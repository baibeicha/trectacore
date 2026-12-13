package inbound

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/baibeicha/trectacore/pipeline"
)

type testReloadBackend struct{}

func (testReloadBackend) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func (testReloadBackend) DialTarget(context.Context, pipeline.Subject, string, string) (net.Conn, error) {
	return nil, nil
}

func (testReloadBackend) DialPacket(context.Context, pipeline.Subject) (net.PacketConn, error) {
	return nil, nil
}

func makeBasicReq(user, pass string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
	return r
}

func makeBearerReq(tok string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	r.Header.Set("Proxy-Authorization", "Bearer "+tok)
	return r
}

func TestMixedUpdateUsersConcurrent(t *testing.T) {
	m, err := NewMixedFromSpec(Spec{
		Type:    "mixed",
		Backend: testReloadBackend{},
		Auth: &AuthSpec{
			Required: true,
			Mode:     "any",
			Users: []UserSpec{
				{ID: "u1", Username: "alice", Password: "p1", Token: "t1"},
			},
			Tokens: []string{"flat-1"},
		},
	})
	if err != nil {
		t.Fatalf("NewMixedFromSpec: %v", err)
	}

	var updater UserUpdater = m

	// Initial auth works.
	if subj, ok, err := m.authenticator().AuthenticateHTTP(makeBasicReq("alice", "p1")); !ok || err != nil || subj.ID != "u1" {
		t.Fatalf("initial basic auth failed: ok=%v err=%v subj=%+v", ok, err, subj)
	}
	if subj, ok, err := m.authenticator().AuthenticateHTTP(makeBearerReq("t1")); !ok || err != nil || subj.ID != "u1" {
		t.Fatalf("initial bearer auth failed: ok=%v err=%v subj=%+v", ok, err, subj)
	}
	if subj, ok := m.authenticator().AuthenticateSOCKS5("alice", "p1"); !ok || subj.ID != "u1" {
		t.Fatalf("initial socks5 auth failed: ok=%v subj=%+v", ok, subj)
	}

	// Update users atomically.
	if err := updater.UpdateUsers(UserUpdateConfig{
		Users: []UserEntry{
			{ID: "u2", Username: "bob", Password: "p2", Token: "t2"},
		},
		Tokens: []string{"flat-2"},
	}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}

	// Old credentials rejected, new credentials accepted.
	if _, ok, _ := m.authenticator().AuthenticateHTTP(makeBasicReq("alice", "p1")); ok {
		t.Fatal("old basic user should be rejected after UpdateUsers")
	}
	if _, ok, _ := m.authenticator().AuthenticateHTTP(makeBearerReq("flat-1")); ok {
		t.Fatal("old flat token should be rejected after UpdateUsers")
	}
	if _, ok := m.authenticator().AuthenticateSOCKS5("alice", "p1"); ok {
		t.Fatal("old socks5 user should be rejected after UpdateUsers")
	}

	if subj, ok, err := m.authenticator().AuthenticateHTTP(makeBasicReq("bob", "p2")); !ok || err != nil || subj.ID != "u2" {
		t.Fatalf("new basic auth failed: ok=%v err=%v subj=%+v", ok, err, subj)
	}
	if subj, ok, err := m.authenticator().AuthenticateHTTP(makeBearerReq("t2")); !ok || err != nil || subj.ID != "u2" {
		t.Fatalf("new bearer auth failed: ok=%v err=%v subj=%+v", ok, err, subj)
	}
	if _, ok, err := m.authenticator().AuthenticateHTTP(makeBearerReq("flat-2")); !ok || err != nil {
		t.Fatalf("new flat token failed: ok=%v err=%v", ok, err)
	}
	if subj, ok := m.authenticator().AuthenticateSOCKS5("bob", "p2"); !ok || subj.ID != "u2" {
		t.Fatalf("new socks5 auth failed: ok=%v subj=%+v", ok, subj)
	}

	// Concurrent -race stress test.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_, _, _ = m.authenticator().AuthenticateHTTP(makeBasicReq("bob", "p2"))
				_, _, _ = m.authenticator().AuthenticateHTTP(makeBearerReq("t2"))
				_, _ = m.authenticator().AuthenticateSOCKS5("bob", "p2")
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = updater.UpdateUsers(UserUpdateConfig{
				Users:  []UserEntry{{ID: "u2", Username: "bob", Password: "p2", Token: "t2"}},
				Tokens: []string{"flat-2"},
			})
		}
	}()
	wg.Wait()
}

func TestHTTPSProxyUpdateUsersConcurrent(t *testing.T) {
	pki := generateTestPKI(t, "client")
	p, err := NewHTTPSProxy(HTTPSProxyConfig{
		Backend: testReloadBackend{},
		TLS:     &TLSSpec{Enabled: true, CertPEM: pki.serverPEM, KeyPEM: pki.serverKey},
		Auth: &AuthSpec{
			Required: true,
			Mode:     "any",
			Users: []UserSpec{
				{ID: "u1", Username: "alice", Password: "p1", Token: "t1"},
			},
			Tokens: []string{"flat-1"},
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPSProxy: %v", err)
	}
	defer p.Shutdown(context.Background())

	var updater UserUpdater = p

	if subj, ok := p.authenticateRequest(makeBasicReq("alice", "p1")); !ok || subj.ID != "u1" {
		t.Fatalf("initial https basic auth failed: ok=%v subj=%+v", ok, subj)
	}

	if err := updater.UpdateUsers(UserUpdateConfig{
		Users: []UserEntry{
			{ID: "u2", Username: "bob", Password: "p2", Token: "t2"},
		},
		Tokens: []string{"flat-2"},
	}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}

	if _, ok := p.authenticateRequest(makeBasicReq("alice", "p1")); ok {
		t.Fatal("old https basic user should be rejected")
	}
	if subj, ok := p.authenticateRequest(makeBasicReq("bob", "p2")); !ok || subj.ID != "u2" {
		t.Fatalf("new https basic auth failed: ok=%v subj=%+v", ok, subj)
	}
	if subj, ok := p.authenticateRequest(makeBearerReq("t2")); !ok || subj.ID != "u2" {
		t.Fatalf("new https bearer auth failed: ok=%v subj=%+v", ok, subj)
	}
	if _, ok := p.authenticateRequest(makeBearerReq("flat-2")); !ok {
		t.Fatal("new https flat token failed")
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_, _ = p.authenticateRequest(makeBasicReq("bob", "p2"))
				_, _ = p.authenticateRequest(makeBearerReq("t2"))
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = updater.UpdateUsers(UserUpdateConfig{
				Users:  []UserEntry{{ID: "u2", Username: "bob", Password: "p2", Token: "t2"}},
				Tokens: []string{"flat-2"},
			})
		}
	}()
	wg.Wait()
}
