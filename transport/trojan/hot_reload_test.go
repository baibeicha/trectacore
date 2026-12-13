package trojan

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"

	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/pipeline"
)

type trojanTestBackend struct{}

func (trojanTestBackend) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func (trojanTestBackend) DialTarget(context.Context, pipeline.Subject, string, string) (net.Conn, error) {
	return nil, nil
}

func (trojanTestBackend) DialPacket(context.Context, pipeline.Subject) (net.PacketConn, error) {
	return nil, nil
}

func trojanKeyHex(pw string) []byte {
	sum := sha256.Sum224([]byte(pw))
	return []byte(fmt.Sprintf("%x", sum))
}

func TestTrojanUpdateUsersConcurrent(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t)
	srv, err := NewServer(ServerConfig{
		Users:   []ServerUser{{ID: "u1", Password: "secret-1"}},
		TLS:     &inbound.TLSSpec{Enabled: true, CertPEM: certPEM, KeyPEM: keyPEM},
		Backend: trojanTestBackend{},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Shutdown(context.Background())

	var updater inbound.UserUpdater = srv

	if entry, ok := srv.authenticate(trojanKeyHex("secret-1")); !ok || entry.id != "u1" {
		t.Fatalf("initial trojan auth failed: ok=%v entry=%+v", ok, entry)
	}
	if _, ok := srv.authenticate(trojanKeyHex("unknown")); ok {
		t.Fatal("unknown trojan password should fail")
	}

	if err := updater.UpdateUsers(inbound.UserUpdateConfig{
		Users: []inbound.UserEntry{
			{ID: "u2", Password: "secret-2"},
		},
	}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}

	if _, ok := srv.authenticate(trojanKeyHex("secret-1")); ok {
		t.Fatal("old trojan password should be rejected after UpdateUsers")
	}
	if entry, ok := srv.authenticate(trojanKeyHex("secret-2")); !ok || entry.id != "u2" {
		t.Fatalf("new trojan auth failed: ok=%v entry=%+v", ok, entry)
	}

	// Concurrent -race test.
	var wg sync.WaitGroup
	k2 := trojanKeyHex("secret-2")
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_, _ = srv.authenticate(k2)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = updater.UpdateUsers(inbound.UserUpdateConfig{
				Users: []inbound.UserEntry{{ID: "u2", Password: "secret-2"}},
			})
		}
	}()
	wg.Wait()
}
