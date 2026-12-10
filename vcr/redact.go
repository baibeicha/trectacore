package vcr

import (
	"context"
	"net/http"
	"strings"
	"sync"
)

const redactedMarker = "[REDACTED]"

var defaultSecretHeaders = []string{
	"authorization",
	"proxy-authorization",
	"cookie",
	"set-cookie",
	"x-api-key",
	"api-key",
	"x-auth-token",
	"x-vault-token",
	"x-trecta-token",
}

// RedactingStore wraps a vcr.Store and redacts sensitive headers and registered
// secret values before persisting any Interaction.
type RedactingStore struct {
	inner   Store
	mu      sync.RWMutex
	secrets []string
}

// NewRedactingStore wraps inner so sensitive headers and extraSecrets are
// replaced with "[REDACTED]" before Save.
func NewRedactingStore(inner Store, extraSecrets ...string) *RedactingStore {
	rs := &RedactingStore{inner: inner}
	rs.AddSecrets(extraSecrets...)
	return rs
}

// AddSecrets registers additional secret substrings to scrub from saved
// interactions (thread-safe).
func (r *RedactingStore) AddSecrets(secrets ...string) {
	if r == nil || len(secrets) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range secrets {
		if s == "" {
			continue
		}
		found := false
		for _, existing := range r.secrets {
			if existing == s {
				found = true
				break
			}
		}
		if !found {
			r.secrets = append(r.secrets, s)
		}
	}
}

func (r *RedactingStore) snapshotSecrets() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.secrets) == 0 {
		return nil
	}
	out := make([]string, len(r.secrets))
	copy(out, r.secrets)
	return out
}

// Save redacts item and delegates to the wrapped Store.
func (r *RedactingStore) Save(ctx context.Context, item Interaction) error {
	if r == nil || r.inner == nil {
		return nil
	}
	secrets := r.snapshotSecrets()
	clean := cloneInteraction(item)
	clean.URL = scrubSecrets(clean.URL, secrets)
	clean.ReqHeaders = redactHeaderMap(clean.ReqHeaders, secrets)
	clean.RespHeaders = redactHeaderMap(clean.RespHeaders, secrets)
	if len(clean.ReqBody) > 0 && len(secrets) > 0 {
		clean.ReqBody = []byte(scrubSecrets(string(clean.ReqBody), secrets))
	}
	if len(clean.RespBody) > 0 && len(secrets) > 0 {
		clean.RespBody = []byte(scrubSecrets(string(clean.RespBody), secrets))
	}
	return r.inner.Save(ctx, clean)
}

// Find delegates to the wrapped Store.
func (r *RedactingStore) Find(ctx context.Context, key MatchKey) (*Interaction, error) {
	if r == nil || r.inner == nil {
		return nil, ErrNotFound
	}
	return r.inner.Find(ctx, key)
}

// List delegates to the wrapped Store.
func (r *RedactingStore) List(ctx context.Context, limit int) ([]Interaction, error) {
	if r == nil || r.inner == nil {
		return nil, nil
	}
	return r.inner.List(ctx, limit)
}

// Clear delegates to the wrapped Store.
func (r *RedactingStore) Clear(ctx context.Context) error {
	if r == nil || r.inner == nil {
		return nil
	}
	return r.inner.Clear(ctx)
}

// Close delegates to the wrapped Store.
func (r *RedactingStore) Close() error {
	if r == nil || r.inner == nil {
		return nil
	}
	return r.inner.Close()
}

func isSensitiveHeaderName(name string) bool {
	norm := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(name)))
	if norm == "" {
		return false
	}
	for _, h := range defaultSecretHeaders {
		hNorm := strings.NewReplacer("-", "").Replace(h)
		if norm == hNorm {
			return true
		}
	}
	for _, marker := range []string{"authorization", "cookie", "apikey", "token", "secret", "password", "credential"} {
		if strings.Contains(norm, marker) {
			return true
		}
	}
	return false
}

func scrubSecrets(s string, secrets []string) string {
	if s == "" || len(secrets) == 0 {
		return s
	}
	out := s
	for _, sec := range secrets {
		if sec != "" {
			out = strings.ReplaceAll(out, sec, redactedMarker)
		}
	}
	return out
}

func redactHeaderMap(h http.Header, secrets []string) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	for k, vals := range h {
		if isSensitiveHeaderName(k) {
			out[k] = []string{redactedMarker}
			continue
		}
		cloned := make([]string, len(vals))
		for i, v := range vals {
			cloned[i] = scrubSecrets(v, secrets)
		}
		out[k] = cloned
	}
	return out
}
