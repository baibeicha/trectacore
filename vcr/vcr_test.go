package vcr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVCRRecordAndOfflineReplay(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Server-Hit", fmt.Sprintf("%d", hits.Load()))
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"echo":%q}`, string(body))
	}))

	store := NewMemoryStore()
	defer store.Close()

	// 1. Record mode.
	recRT := RoundTripper(ModeRecord, store, srv.Client().Transport)
	ctx := WithSubject(context.Background(), "agent-1")
	reqBody := []byte(`{"hello":"world"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/items?page=2", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := recRT.RoundTrip(req)
	if err != nil {
		t.Fatalf("record roundtrip failed: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	if !strings.Contains(string(gotBody), `{"echo":"{\"hello\":\"world\"}"}`) {
		t.Fatalf("unexpected recorded body: %s", gotBody)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", hits.Load())
	}

	// Shut down server completely to prove offline replay.
	srv.Close()

	// 2. Replay mode with matching subject & body.
	repRT := RoundTripper(ModeReplay, store, http.DefaultTransport)
	repReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/items?page=2", bytes.NewReader(reqBody))
	repResp, err := repRT.RoundTrip(repReq)
	if err != nil {
		t.Fatalf("replay roundtrip failed: %v", err)
	}
	repBody, _ := io.ReadAll(repResp.Body)
	repResp.Body.Close()

	if repResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected replayed 201, got %d", repResp.StatusCode)
	}
	if string(repBody) != string(gotBody) {
		t.Fatalf("replayed body mismatch: got %q, want %q", repBody, gotBody)
	}
	if repResp.Header.Get("X-Trecta-VCR") != "replay" {
		t.Fatalf("expected X-Trecta-VCR=replay header")
	}

	// 3. Replay miss for different subject or different body.
	otherCtx := WithSubject(context.Background(), "agent-2")
	missReq, _ := http.NewRequestWithContext(otherCtx, http.MethodPost, srv.URL+"/api/v1/items?page=2", bytes.NewReader(reqBody))
	_, err = repRT.RoundTrip(missReq)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for different subject, got %v", err)
	}

	diffBodyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/items?page=2", strings.NewReader(`{"hello":"other"}`))
	_, err = repRT.RoundTrip(diffBodyReq)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for different body, got %v", err)
	}
}

func TestVCRModeAutoAndOff(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "hit-%d", n)
	}))
	defer srv.Close()

	store := NewMemoryStore()
	autoRT := RoundTripper(ModeAuto, store, srv.Client().Transport)

	// First call misses store -> hits server and records.
	req1, _ := http.NewRequest(http.MethodGet, srv.URL+"/data", nil)
	r1, err := autoRT.RoundTrip(req1)
	if err != nil {
		t.Fatalf("auto miss failed: %v", err)
	}
	b1, _ := io.ReadAll(r1.Body)
	r1.Body.Close()
	if string(b1) != "hit-1" || hits.Load() != 1 {
		t.Fatalf("expected hit-1, got %q (hits=%d)", b1, hits.Load())
	}

	// Second call hits store -> does not hit server.
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/data", nil)
	r2, err := autoRT.RoundTrip(req2)
	if err != nil {
		t.Fatalf("auto hit failed: %v", err)
	}
	b2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if string(b2) != "hit-1" || hits.Load() != 1 {
		t.Fatalf("expected cached hit-1 without upstream call, got %q (hits=%d)", b2, hits.Load())
	}

	// ModeOff bypasses store.
	offRT := RoundTripper(ModeOff, store, srv.Client().Transport)
	req3, _ := http.NewRequest(http.MethodGet, srv.URL+"/data", nil)
	r3, err := offRT.RoundTrip(req3)
	if err != nil {
		t.Fatalf("off failed: %v", err)
	}
	b3, _ := io.ReadAll(r3.Body)
	r3.Body.Close()
	if string(b3) != "hit-2" || hits.Load() != 2 {
		t.Fatalf("expected hit-2 in ModeOff, got %q (hits=%d)", b3, hits.Load())
	}
}

func TestJSONFileStorePersistenceAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cassettes", "vcr.json")

	fs, err := NewJSONFileStore(path)
	if err != nil {
		t.Fatalf("new json file store: %v", err)
	}

	ctx := context.Background()
	var wg sync.WaitGroup
	const workers = 10
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			item := Interaction{
				Method:     http.MethodGet,
				URL:        fmt.Sprintf("https://example.com/item/%d", idx),
				Host:       "example.com",
				Path:       fmt.Sprintf("/item/%d", idx),
				Subject:    "tester",
				StatusCode: http.StatusOK,
				RespBody:   []byte(fmt.Sprintf("body-%d", idx)),
				Latency:    12 * time.Millisecond,
			}
			if err := fs.Save(ctx, item); err != nil {
				t.Errorf("save %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
	_ = fs.Close()

	// Reopen from disk and verify all items persisted.
	fs2, err := NewJSONFileStore(path)
	if err != nil {
		t.Fatalf("reopen json file store: %v", err)
	}
	defer fs2.Close()

	listAll, err := fs2.List(ctx, 0)
	if err != nil {
		t.Fatalf("list all: %v", err)
	}
	if len(listAll) != workers {
		t.Fatalf("expected %d persisted items, got %d", workers, len(listAll))
	}

	listLimited, err := fs2.List(ctx, 3)
	if err != nil {
		t.Fatalf("list limited: %v", err)
	}
	if len(listLimited) != 3 {
		t.Fatalf("expected 3 items, got %d", len(listLimited))
	}

	found, err := fs2.Find(ctx, MatchKey{
		Method:  http.MethodGet,
		URL:     "https://example.com/item/4",
		Subject: "tester",
	})
	if err != nil {
		t.Fatalf("find persisted item: %v", err)
	}
	if string(found.RespBody) != "body-4" {
		t.Fatalf("unexpected body: %q", found.RespBody)
	}

	if err := fs2.Clear(ctx); err != nil {
		t.Fatalf("clear: %v", err)
	}
	afterClear, err := fs2.List(ctx, 0)
	if err != nil {
		t.Fatalf("list after clear: %v", err)
	}
	if len(afterClear) != 0 {
		t.Fatalf("expected 0 items after clear, got %d", len(afterClear))
	}
}

func TestExportCURLAndHAR(t *testing.T) {
	item := Interaction{
		ID:      "id-1",
		Method:  http.MethodPost,
		URL:     "https://api.example.com/v1/orders?dry_run=true",
		Host:    "api.example.com",
		Path:    "/v1/orders",
		Subject: "checkout",
		ReqHeaders: http.Header{
			"Authorization": []string{"Bearer tok'en"},
			"Content-Type":  []string{"application/json"},
		},
		ReqBody:    []byte(`{"item":"book's"}`),
		StatusCode: http.StatusOK,
		RespHeaders: http.Header{
			"Content-Type": []string{"application/json"},
		},
		RespBody:   []byte(`{"ok":true}`),
		Latency:    42 * time.Millisecond,
		RecordedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
	}

	curlCmd := ExportCURL(item)
	if !strings.HasPrefix(curlCmd, "curl -X POST 'https://api.example.com/v1/orders?dry_run=true'") {
		t.Fatalf("unexpected curl prefix: %s", curlCmd)
	}
	if !strings.Contains(curlCmd, `-H 'Authorization: Bearer tok'\''en'`) {
		t.Fatalf("expected escaped Authorization header in curl: %s", curlCmd)
	}
	if !strings.Contains(curlCmd, `--data-raw '{"item":"book'\''s"}'`) {
		t.Fatalf("expected escaped body in curl: %s", curlCmd)
	}

	harBytes, err := ExportHAR([]Interaction{item})
	if err != nil {
		t.Fatalf("export HAR failed: %v", err)
	}

	var parsed struct {
		Log struct {
			Version string `json:"version"`
			Creator struct {
				Name string `json:"name"`
			} `json:"creator"`
			Entries []struct {
				StartedDateTime string  `json:"startedDateTime"`
				Time            float64 `json:"time"`
				Request         struct {
					Method      string `json:"method"`
					URL         string `json:"url"`
					QueryString []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"queryString"`
					PostData *struct {
						MimeType string `json:"mimeType"`
						Text     string `json:"text"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Status  int `json:"status"`
					Content struct {
						Size     int64  `json:"size"`
						MimeType string `json:"mimeType"`
						Text     string `json:"text"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(harBytes, &parsed); err != nil {
		t.Fatalf("invalid HAR JSON: %v", err)
	}
	if parsed.Log.Version != "1.2" {
		t.Fatalf("expected HAR version 1.2, got %q", parsed.Log.Version)
	}
	if len(parsed.Log.Entries) != 1 {
		t.Fatalf("expected 1 HAR entry, got %d", len(parsed.Log.Entries))
	}
	e := parsed.Log.Entries[0]
	if e.Request.Method != http.MethodPost || e.Response.Status != http.StatusOK {
		t.Fatalf("unexpected HAR entry request/response: %+v", e)
	}
	if len(e.Request.QueryString) != 1 || e.Request.QueryString[0].Name != "dry_run" || e.Request.QueryString[0].Value != "true" {
		t.Fatalf("unexpected HAR queryString: %+v", e.Request.QueryString)
	}
	if e.Request.PostData == nil || e.Request.PostData.Text != `{"item":"book's"}` {
		t.Fatalf("unexpected HAR postData: %+v", e.Request.PostData)
	}
	if e.Response.Content.Text != `{"ok":true}` || e.Response.Content.Size != 11 {
		t.Fatalf("unexpected HAR response content: %+v", e.Response.Content)
	}
}

func TestStreamingRecord(t *testing.T) {
	for _, mime := range []string{"text/event-stream", "text/plain"} {
		t.Run(mime, func(t *testing.T) {
			release := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", mime)
				io.WriteString(w, "start")
				w.(http.Flusher).Flush()
				<-release
				io.WriteString(w, "done")
			}))
			defer srv.Close()
			defer close(release)
			store := NewMemoryStore()
			client := http.Client{Transport: RoundTripper(ModeRecord, store, nil), Timeout: time.Second}
			resp, err := client.Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 5)
			if _, err = io.ReadFull(resp.Body, buf); err != nil || string(buf) != "start" {
				t.Fatal(err)
			}
			resp.Body.Close()
			items, _ := store.List(context.Background(), 0)
			if len(items) != 0 {
				t.Fatal("partial response recorded")
			}
		})
	}
}
