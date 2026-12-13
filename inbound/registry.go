package inbound

import (
	"errors"
	"fmt"
	"strings"
	"sync"
)

// UserEntry defines a single user credential entry for zero-downtime hot user reload.
type UserEntry struct {
	ID       string
	Username string
	Password string
	Token    string
	UUID     string
	Flow     string
}

// UserUpdateConfig carries updated user credentials for a running inbound listener.
type UserUpdateConfig struct {
	Users        []UserEntry
	Tokens       []string
	Password     string
	PreSharedKey string
	UUIDs        []string
}

// UserUpdater is an optional interface implemented by ListenerServer types that
// support zero-downtime atomic user credential updates without restarting listeners.
type UserUpdater interface {
	UpdateUsers(cfg UserUpdateConfig) error
}

// Factory constructs a ListenerServer from an inbound Spec.
type Factory func(spec Spec) (ListenerServer, error)

// Registry maps listener type names (e.g. "mixed", "http", "https-proxy",
// "vless-reality", "trojan", "ss2022", "reverse-egress") to factories.
type Registry struct {
	mu        sync.RWMutex
	factories map[string]Factory
}

// NewRegistry returns a Registry pre-populated with built-in "mixed" and "http"
// inbound listener factories.
func NewRegistry() *Registry {
	r := &Registry{
		factories: make(map[string]Factory),
	}
	mixedFactory := func(spec Spec) (ListenerServer, error) {
		m, err := NewMixedFromSpec(spec)
		if err != nil {
			return nil, err
		}
		return m, nil
	}
	r.Register("mixed", mixedFactory)
	r.Register("http", mixedFactory)

	httpsFactory := func(spec Spec) (ListenerServer, error) {
		return NewHTTPSProxyFromSpec(spec)
	}
	r.Register("https-proxy", httpsFactory)
	r.Register("https", httpsFactory)
	return r
}

// Register adds or replaces a listener factory under typ (case-insensitive).
func (r *Registry) Register(typ string, f Factory) {
	if r == nil || f == nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(typ))
	r.mu.Lock()
	if r.factories == nil {
		r.factories = make(map[string]Factory)
	}
	r.factories[key] = f
	r.mu.Unlock()
}

// Has reports whether a factory is registered for typ (case-insensitive).
func (r *Registry) Has(typ string) bool {
	if r == nil {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(typ))
	r.mu.RLock()
	_, ok := r.factories[key]
	r.mu.RUnlock()
	return ok
}

// Build instantiates a ListenerServer for spec.Type. An empty spec.Type defaults
// to "mixed".
func (r *Registry) Build(spec Spec) (ListenerServer, error) {
	if r == nil {
		return nil, errors.New("inbound: nil registry")
	}
	key := strings.ToLower(strings.TrimSpace(spec.Type))
	if key == "" {
		key = "mixed"
	}
	r.mu.RLock()
	f, ok := r.factories[key]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("inbound: unsupported listener type %q", spec.Type)
	}
	return f(spec)
}
