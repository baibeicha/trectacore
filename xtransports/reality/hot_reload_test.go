package reality

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"sync"
	"testing"

	"github.com/baibeicha/trectacore/inbound"
)

func TestRealityUpdateUsersConcurrent(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())

	uuid1Str := "11111111-2222-3333-4444-555555555555"
	uuid2Str := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	uuid3Str := "99999999-8888-7777-6666-555555555555"

	u1, err := ParseUUID(uuid1Str)
	if err != nil {
		t.Fatalf("ParseUUID u1: %v", err)
	}
	u2, err := ParseUUID(uuid2Str)
	if err != nil {
		t.Fatalf("ParseUUID u2: %v", err)
	}
	u3, err := ParseUUID(uuid3Str)
	if err != nil {
		t.Fatalf("ParseUUID u3: %v", err)
	}

	srv, err := NewServer(ServerConfig{
		PrivateKey:  privB64,
		ShortIDs:    []string{"0123456789abcdef"},
		Dest:        "example.com:443",
		ServerNames: []string{"example.com"},
		Users:       []ServerUser{{ID: "user-1", UUID: uuid1Str}},
		Backend:     &testInboundBackend{},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Shutdown(context.Background())

	var updater inbound.UserUpdater = srv

	if got, ok := srv.authenticateUUID(u1); !ok || got.id != "user-1" {
		t.Fatalf("initial authenticateUUID(u1) = (%+v, %v), want user-1", got, ok)
	}

	// Invalid UUID update must fail without clobbering existing table.
	if err := updater.UpdateUsers(inbound.UserUpdateConfig{
		Users: []inbound.UserEntry{{ID: "bad", UUID: "not-a-uuid"}},
	}); err == nil {
		t.Fatal("expected error for invalid UUID in UpdateUsers")
	}
	if got, ok := srv.authenticateUUID(u1); !ok || got.id != "user-1" {
		t.Fatalf("existing user should remain after failed UpdateUsers")
	}

	// Valid update with both UserEntry{ID, UUID} and UUIDs list.
	if err := updater.UpdateUsers(inbound.UserUpdateConfig{
		Users: []inbound.UserEntry{{ID: "user-2", UUID: uuid2Str, Flow: "xtls-rprx-vision"}},
		UUIDs: []string{uuid3Str},
	}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}

	if _, ok := srv.authenticateUUID(u1); ok {
		t.Fatal("u1 should be rejected after UpdateUsers")
	}
	if got, ok := srv.authenticateUUID(u2); !ok || got.id != "user-2" || got.flow != "xtls-rprx-vision" {
		t.Fatalf("authenticateUUID(u2) = (%+v, %v), want user-2", got, ok)
	}
	if got, ok := srv.authenticateUUID(u3); !ok || got.id != uuid3Str {
		t.Fatalf("authenticateUUID(u3) = (%+v, %v), want %s", got, ok, uuid3Str)
	}

	// Concurrent -race stress test.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_, _ = srv.authenticateUUID(u2)
				_, _ = srv.authenticateUUID(u3)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = updater.UpdateUsers(inbound.UserUpdateConfig{
				Users: []inbound.UserEntry{{ID: "user-2", UUID: uuid2Str}},
				UUIDs: []string{uuid3Str},
			})
		}
	}()
	wg.Wait()
}
