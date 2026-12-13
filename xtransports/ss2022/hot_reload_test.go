package ss2022

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"sync"
	"testing"

	"github.com/baibeicha/trectacore/inbound"
)

func TestSS2022UpdateUsersConcurrent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		keyLen int
	}{
		{name: "aes128", method: "2022-blake3-aes-128-gcm", keyLen: 16},
		{name: "aes256", method: "2022-blake3-aes-256-gcm", keyLen: 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k1 := make([]byte, tc.keyLen)
			k2 := make([]byte, tc.keyLen)
			k3 := make([]byte, tc.keyLen)
			_, _ = rand.Read(k1)
			_, _ = rand.Read(k2)
			_, _ = rand.Read(k3)
			psk1 := base64.StdEncoding.EncodeToString(k1)
			psk2 := base64.StdEncoding.EncodeToString(k2)
			psk3 := base64.StdEncoding.EncodeToString(k3)

			srv, err := NewServer(ServerConfig{
				Method:  tc.method,
				Users:   []inbound.UserSpec{{ID: "u1", Password: psk1}},
				Backend: &mockSSInboundBackend{},
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			defer srv.Shutdown(context.Background())

			var updater inbound.UserUpdater = srv

			if tbl := srv.users.Load(); tbl == nil || len(tbl.entries) != 1 || tbl.entries[0].id != "u1" {
				t.Fatalf("unexpected initial users table: %+v", tbl)
			}

			// Invalid PSK must error without clobbering existing table.
			if err := updater.UpdateUsers(inbound.UserUpdateConfig{
				Users: []inbound.UserEntry{{ID: "bad", Password: "not-valid-base64-or-length"}},
			}); err == nil {
				t.Fatal("expected error for invalid PSK")
			}
			if tbl := srv.users.Load(); tbl == nil || len(tbl.entries) != 1 || tbl.entries[0].id != "u1" {
				t.Fatalf("existing users table should remain after failed UpdateUsers")
			}

			// Multi-user update.
			if err := updater.UpdateUsers(inbound.UserUpdateConfig{
				Users: []inbound.UserEntry{
					{ID: "u2", Password: psk2},
					{ID: "u3", Password: psk3},
				},
			}); err != nil {
				t.Fatalf("UpdateUsers: %v", err)
			}
			tbl := srv.users.Load()
			if tbl == nil || len(tbl.entries) != 2 || tbl.entries[0].id != "u2" || tbl.entries[1].id != "u3" {
				t.Fatalf("unexpected updated users table: %+v", tbl)
			}

			// Concurrent -race stress test.
			var wg sync.WaitGroup
			for g := 0; g < 6; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < 200; i++ {
						if cur := srv.users.Load(); cur != nil {
							_ = len(cur.entries)
						}
					}
				}()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 50; i++ {
					_ = updater.UpdateUsers(inbound.UserUpdateConfig{
						Users: []inbound.UserEntry{
							{ID: "u2", Password: psk2},
							{ID: "u3", Password: psk3},
						},
					})
				}
			}()
			wg.Wait()
		})
	}
}
