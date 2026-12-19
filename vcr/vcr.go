// Package vcr provides HTTP traffic recording, deterministic offline replay,
// persistent JSON storage, and cURL / HAR 1.2 export using only the Go stdlib.
package vcr

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mode controls how the VCR RoundTripper handles requests.
type Mode string

const (
	ModeOff    Mode = "off"
	ModeRecord Mode = "record"
	ModeReplay Mode = "replay"
	ModeAuto   Mode = "auto"
)

// ErrNotFound is returned when no recorded interaction matches a MatchKey.
var ErrNotFound = errors.New("vcr: interaction not found")

type ctxKeySubject struct{}

// WithSubject attaches a caller subject identifier to ctx for VCR matching and recording.
func WithSubject(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, ctxKeySubject{}, subject)
}

// SubjectFromContext extracts the caller subject identifier from ctx.
func SubjectFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxKeySubject{}).(string)
	return v
}

// Interaction represents a single recorded HTTP request/response exchange.
type Interaction struct {
	ID          string        `json:"id"`
	Method      string        `json:"method"`
	URL         string        `json:"url"`
	Host        string        `json:"host"`
	Path        string        `json:"path"`
	Subject     string        `json:"subject,omitempty"`
	ReqHeaders  http.Header   `json:"req_headers,omitempty"`
	ReqBody     []byte        `json:"req_body,omitempty"`
	StatusCode  int           `json:"status_code"`
	RespHeaders http.Header   `json:"resp_headers,omitempty"`
	RespBody    []byte        `json:"resp_body,omitempty"`
	Latency     time.Duration `json:"latency"`
	RecordedAt  time.Time     `json:"recorded_at"`
}

// MatchKey identifies an HTTP interaction for replay lookup.
type MatchKey struct {
	Method      string `json:"method"`
	URL         string `json:"url"`
	Subject     string `json:"subject,omitempty"`
	ReqBodyHash string `json:"req_body_hash,omitempty"`
}

// Store persists and queries recorded HTTP interactions.
type Store interface {
	Save(ctx context.Context, item Interaction) error
	Find(ctx context.Context, key MatchKey) (*Interaction, error)
	List(ctx context.Context, limit int) ([]Interaction, error)
	Clear(ctx context.Context) error
	Close() error
}

// ComputeBodyHash returns the lowercase hex SHA-256 digest of body.
// An empty body returns an empty string.
func ComputeBodyHash(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func matchInteraction(item Interaction, key MatchKey) bool {
	if !strings.EqualFold(item.Method, key.Method) {
		return false
	}
	if item.URL != key.URL {
		return false
	}
	if item.Subject != key.Subject {
		return false
	}
	if ComputeBodyHash(item.ReqBody) != key.ReqBodyHash {
		return false
	}
	return true
}

func cloneInteraction(item Interaction) Interaction {
	out := item
	if item.ReqHeaders != nil {
		out.ReqHeaders = item.ReqHeaders.Clone()
	}
	if item.RespHeaders != nil {
		out.RespHeaders = item.RespHeaders.Clone()
	}
	out.ReqBody = slices.Clone(item.ReqBody)
	out.RespBody = slices.Clone(item.RespBody)
	return out
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// MemoryStore is a thread-safe in-memory VCR Store.
type MemoryStore struct {
	mu    sync.RWMutex
	items []Interaction
}

// NewMemoryStore creates an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{}
}

// Save appends a copy of item to the in-memory store.
func (s *MemoryStore) Save(ctx context.Context, item Interaction) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if item.ID == "" {
		item.ID = newID()
	}
	if item.RecordedAt.IsZero() {
		item.RecordedAt = time.Now().UTC()
	}

	s.mu.Lock()
	s.items = trimHistory(append(s.items, cloneInteraction(item)))
	s.mu.Unlock()
	return nil
}

// Find returns the most recent interaction matching key, or ErrNotFound.
func (s *MemoryStore) Find(ctx context.Context, key MatchKey) (*Interaction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for i := len(s.items) - 1; i >= 0; i-- {
		if matchInteraction(s.items[i], key) {
			cp := cloneInteraction(s.items[i])
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

// List returns up to limit recorded interactions (newest first when limit > 0, or all if limit <= 0).
func (s *MemoryStore) List(ctx context.Context, limit int) ([]Interaction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	n := len(s.items)
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]Interaction, 0, n)
	for i := len(s.items) - 1; i >= len(s.items)-n; i-- {
		out = append(out, cloneInteraction(s.items[i]))
	}
	return out, nil
}

// Clear removes all recorded interactions.
func (s *MemoryStore) Clear(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.items = nil
	s.mu.Unlock()
	return nil
}

// Close is a no-op for MemoryStore.
func (s *MemoryStore) Close() error {
	return nil
}

// JSONFileStore is a thread-safe, atomically persisted JSON file VCR Store.
type JSONFileStore struct {
	mu    sync.RWMutex
	path  string
	items []Interaction
}

type jsonFilePayload struct {
	Version      int           `json:"version"`
	Interactions []Interaction `json:"interactions"`
}

// NewJSONFileStore opens or initializes a JSONFileStore at path.
func NewJSONFileStore(path string) (*JSONFileStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("vcr: file store path cannot be empty")
	}

	s := &JSONFileStore{path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("vcr: read store file: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return s, nil
	}

	var payload jsonFilePayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("vcr: decode store file: %w", err)
	}
	s.items = payload.Interactions
	return s, nil
}

// Save appends item and atomically persists the store to disk.
func (s *JSONFileStore) Save(ctx context.Context, item Interaction) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if item.ID == "" {
		item.ID = newID()
	}
	if item.RecordedAt.IsZero() {
		item.RecordedAt = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	nextItems := trimHistory(append(slices.Clone(s.items), cloneInteraction(item)))
	if err := s.writeAtomicLocked(nextItems); err != nil {
		return err
	}
	s.items = nextItems
	return nil
}

// Find returns the most recent interaction matching key, or ErrNotFound.
func (s *JSONFileStore) Find(ctx context.Context, key MatchKey) (*Interaction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for i := len(s.items) - 1; i >= 0; i-- {
		if matchInteraction(s.items[i], key) {
			cp := cloneInteraction(s.items[i])
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

// List returns up to limit recorded interactions (newest first when limit > 0, or all if limit <= 0).
func (s *JSONFileStore) List(ctx context.Context, limit int) ([]Interaction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	n := len(s.items)
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]Interaction, 0, n)
	for i := len(s.items) - 1; i >= len(s.items)-n; i-- {
		out = append(out, cloneInteraction(s.items[i]))
	}
	return out, nil
}

// Clear removes all recorded interactions and persists the empty store atomically.
func (s *JSONFileStore) Clear(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.writeAtomicLocked(nil); err != nil {
		return err
	}
	s.items = nil
	return nil
}

// Close is a no-op for JSONFileStore because writes are persisted atomically on Save/Clear.
func (s *JSONFileStore) Close() error {
	return nil
}

func (s *JSONFileStore) writeAtomicLocked(items []Interaction) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("vcr: mkdir store dir: %w", err)
	}

	payload := jsonFilePayload{
		Version:      1,
		Interactions: items,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("vcr: encode store payload: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".vcr-*.tmp")
	if err != nil {
		return fmt.Errorf("vcr: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("vcr: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("vcr: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("vcr: close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("vcr: rename temp file: %w", err)
	}
	cleanup = false
	return nil
}

// RoundTripper wraps next with VCR recording/replay behavior according to mode.
func RoundTripper(mode Mode, store Store, next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	if mode == "" || mode == ModeOff || store == nil {
		return next
	}
	return &vcrRoundTripper{
		mode:  mode,
		store: store,
		next:  next,
	}
}

type vcrRoundTripper struct {
	mode  Mode
	store Store
	next  http.RoundTripper
}

func (rt *vcrRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return rt.next.RoundTrip(req)
	}

	if rt.mode == ModeRecord {
		return rt.recordAndSave(req, nil, SubjectFromContext(req.Context()))
	}
	reqBody, err := readAndRestoreReqBody(req)
	if errors.Is(err, errCaptureLimit) && rt.mode == ModeAuto {
		return rt.next.RoundTrip(req)
	}
	if err != nil {
		return nil, fmt.Errorf("vcr: read request body: %w", err)
	}

	ctx := req.Context()
	subject := SubjectFromContext(ctx)
	key := MatchKey{
		Method:      strings.ToUpper(req.Method),
		URL:         req.URL.String(),
		Subject:     subject,
		ReqBodyHash: ComputeBodyHash(reqBody),
	}

	switch rt.mode {
	case ModeReplay:
		item, err := rt.store.Find(ctx, key)
		if err != nil {
			return nil, err
		}
		return buildReplayResponse(req, item), nil

	case ModeAuto:
		item, err := rt.store.Find(ctx, key)
		if err == nil && item != nil {
			return buildReplayResponse(req, item), nil
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		return rt.recordAndSave(req, reqBody, subject)

	case ModeRecord:
		return rt.recordAndSave(req, reqBody, subject)

	default:
		return rt.next.RoundTrip(req)
	}
}

func (rt *vcrRoundTripper) recordAndSave(req *http.Request, reqBody []byte, subject string) (*http.Response, error) {
	start := time.Now()
	var upload *captureBody
	if rt.mode == ModeRecord && req.Body != nil && req.Body != http.NoBody {
		upload = &captureBody{ReadCloser: req.Body, length: req.ContentLength}
		req = req.Clone(req.Context())
		req.Body = upload
	}
	resp, err := rt.next.RoundTrip(req)
	latency := time.Since(start)
	if err != nil {
		return nil, err
	}

	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		return resp, nil
	}
	item := Interaction{
		ID:          newID(),
		Method:      strings.ToUpper(req.Method),
		URL:         req.URL.String(),
		Host:        req.URL.Host,
		Path:        req.URL.Path,
		Subject:     subject,
		ReqHeaders:  cloneHeaders(req.Header),
		ReqBody:     slices.Clone(reqBody),
		StatusCode:  resp.StatusCode,
		RespHeaders: cloneHeaders(resp.Header),

		Latency:    latency,
		RecordedAt: time.Now().UTC(),
	}

	save := func(body []byte) error {
		if upload != nil {
			upload.mu.Lock()
			defer upload.mu.Unlock()
			if !upload.complete || upload.overflow {
				return nil
			}
			item.ReqBody = upload.data
		}
		item.RespBody = body
		if err := rt.store.Save(req.Context(), item); err != nil {
			return fmt.Errorf("vcr: save interaction: %w", err)
		}
		return nil
	}
	if resp.Body == nil || resp.Body == http.NoBody {
		return resp, save(nil)
	}
	resp.Body = &captureBody{ReadCloser: resp.Body, length: resp.ContentLength, save: save}
	return resp, nil
}

const captureLimit = 1 << 20

var errCaptureLimit = errors.New("vcr: request exceeds capture limit")

// Incomplete and oversized streams are passed through but never replayed.
type captureBody struct {
	io.ReadCloser
	mu                 sync.Mutex
	length             int64
	data               []byte
	overflow, complete bool
	save               func([]byte) error
}

func (c *captureBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.overflow && !c.complete {
		if len(c.data)+n > captureLimit {
			c.overflow = true
			c.data = nil
			return n, err
		}
		c.data = append(c.data, p[:n]...)
		if err == io.EOF || (c.save == nil && c.length > 0 && int64(len(c.data)) == c.length && err == nil) {
			c.complete = c.length <= 0 || int64(len(c.data)) == c.length
			if c.complete && c.save != nil {
				if e := c.save(c.data); e != nil {
					return n, e
				}
			}
		} else if err != nil {
			c.overflow = true
		}
	}
	return n, err
}

func trimHistory(items []Interaction) []Interaction {
	budget := 32 << 20
	for i := len(items) - 1; i >= 0; i-- {
		budget -= len(items[i].ReqBody) + len(items[i].RespBody)
		if budget < 0 || len(items)-i > 1024 {
			clear(items[:i+1])
			return items[i+1:]
		}
	}
	return items
}

type restoredBody struct {
	io.Reader
	io.Closer
}

func readAndRestoreReqBody(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, captureLimit+1))
	if len(data) > captureLimit {
		req.Body = restoredBody{io.MultiReader(bytes.NewReader(data), req.Body), req.Body}
		return nil, errCaptureLimit
	}
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	return data, nil
}

func buildReplayResponse(req *http.Request, item *Interaction) *http.Response {
	hdr := cloneHeaders(item.RespHeaders)
	if hdr == nil {
		hdr = make(http.Header)
	}
	hdr.Set("X-Trecta-VCR", "replay")

	body := slices.Clone(item.RespBody)
	return &http.Response{
		StatusCode:    item.StatusCode,
		Status:        fmt.Sprintf("%d %s", item.StatusCode, http.StatusText(item.StatusCode)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

func cloneHeaders(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	maps.Copy(out, h)
	for k, v := range out {
		out[k] = slices.Clone(v)
	}
	return out
}

// ExportCURL formats an Interaction as a reproducible shell-escaped curl command.
func ExportCURL(item Interaction) string {
	method := strings.ToUpper(strings.TrimSpace(item.Method))
	if method == "" {
		method = http.MethodGet
	}

	var b strings.Builder
	b.WriteString("curl -X ")
	b.WriteString(method)
	b.WriteByte(' ')
	b.WriteString(shellQuote(item.URL))

	if len(item.ReqHeaders) > 0 {
		keys := make([]string, 0, len(item.ReqHeaders))
		for k := range item.ReqHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, v := range item.ReqHeaders[k] {
				b.WriteString(" -H ")
				b.WriteString(shellQuote(k + ": " + v))
			}
		}
	}

	if len(item.ReqBody) > 0 {
		b.WriteString(" --data-raw ")
		b.WriteString(shellQuote(string(item.ReqBody)))
	}

	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type harDocument struct {
	Log harLog `json:"log"`
}

type harLog struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         harTimings  `json:"timings"`
}

type harRequest struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []struct{}     `json:"cookies"`
	Headers     []harNameValue `json:"headers"`
	QueryString []harNameValue `json:"queryString"`
	PostData    *harPostData   `json:"postData,omitempty"`
	HeadersSize int64          `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
}

type harPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type harResponse struct {
	Status      int            `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []struct{}     `json:"cookies"`
	Headers     []harNameValue `json:"headers"`
	Content     harContent     `json:"content"`
	RedirectURL string         `json:"redirectURL"`
	HeadersSize int64          `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
}

type harContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
}

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harTimings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

// ExportHAR serializes a slice of Interactions into a valid HAR 1.2 JSON document.
func ExportHAR(items []Interaction) ([]byte, error) {
	entries := make([]harEntry, 0, len(items))
	for _, item := range items {
		ms := float64(item.Latency) / float64(time.Millisecond)
		started := item.RecordedAt
		if started.IsZero() {
			started = time.Now().UTC()
		}

		reqMime := item.ReqHeaders.Get("Content-Type")
		if reqMime == "" {
			reqMime = "application/octet-stream"
		}
		var postData *harPostData
		if len(item.ReqBody) > 0 {
			postData = &harPostData{
				MimeType: reqMime,
				Text:     string(item.ReqBody),
			}
		}

		respMime := item.RespHeaders.Get("Content-Type")
		if respMime == "" {
			respMime = "application/octet-stream"
		}

		entries = append(entries, harEntry{
			StartedDateTime: started.UTC().Format(time.RFC3339Nano),
			Time:            ms,
			Request: harRequest{
				Method:      item.Method,
				URL:         item.URL,
				HTTPVersion: "HTTP/1.1",
				Cookies:     []struct{}{},
				Headers:     headersToHAR(item.ReqHeaders),
				QueryString: queryToHAR(item.URL),
				PostData:    postData,
				HeadersSize: -1,
				BodySize:    int64(len(item.ReqBody)),
			},
			Response: harResponse{
				Status:      item.StatusCode,
				StatusText:  http.StatusText(item.StatusCode),
				HTTPVersion: "HTTP/1.1",
				Cookies:     []struct{}{},
				Headers:     headersToHAR(item.RespHeaders),
				Content: harContent{
					Size:     int64(len(item.RespBody)),
					MimeType: respMime,
					Text:     string(item.RespBody),
				},
				RedirectURL: "",
				HeadersSize: -1,
				BodySize:    int64(len(item.RespBody)),
			},
			Timings: harTimings{
				Send:    0,
				Wait:    ms,
				Receive: 0,
			},
		})
	}

	doc := harDocument{
		Log: harLog{
			Version: "1.2",
			Creator: harCreator{
				Name:    "trectacore-vcr",
				Version: "1.0",
			},
			Entries: entries,
		},
	}

	return json.MarshalIndent(doc, "", "  ")
}

func headersToHAR(h http.Header) []harNameValue {
	if len(h) == 0 {
		return []harNameValue{}
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]harNameValue, 0, len(keys))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, harNameValue{Name: k, Value: v})
		}
	}
	return out
}

func queryToHAR(rawURL string) []harNameValue {
	u, err := url.Parse(rawURL)
	if err != nil {
		return []harNameValue{}
	}
	q := u.Query()
	if len(q) == 0 {
		return []harNameValue{}
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]harNameValue, 0, len(keys))
	for _, k := range keys {
		for _, v := range q[k] {
			out = append(out, harNameValue{Name: k, Value: v})
		}
	}
	return out
}
