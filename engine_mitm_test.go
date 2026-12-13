package trectacore

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/mitm"
)

func TestWithMITMConfig(t *testing.T) {
	ca, err := mitm.GenerateCA("test-mitm-config-ca", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	var exchangeCalled bool
	extCfg := mitm.Config{
		CA:              ca,
		BypassDomains:   []string{"bypass.example"},
		BypassSuffixes:  []string{".internal"},
		MaxCaptureBytes: 4096,
		IdleTimeout:     15 * time.Second,
		EnableHTTP2:     true,
		WrapRequestBody: func(_ *http.Request, body io.ReadCloser) (io.ReadCloser, error) {
			return body, nil
		},
		WrapResponseBody: func(_ *http.Request, _ *http.Response, body io.ReadCloser) (io.ReadCloser, error) {
			return body, nil
		},
		CheckRequest: func(_ context.Context, _ *http.Request) error {
			return nil
		},
		OnExchange: func(_ mitm.Exchange) {
			exchangeCalled = true
		},
	}

	cfg := DefaultConfig()
	cfg.MITM.Enabled = true

	eng, err := New(cfg, WithMITMConfig(extCfg))
	if err != nil {
		t.Fatalf("New with WithMITMConfig: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	if eng.mitmCA != ca {
		t.Fatalf("expected eng.mitmCA to be set from WithMITMConfig")
	}
	st := eng.state.Load()
	if st == nil || st.mitm == nil {
		t.Fatalf("expected runtimeState.mitm to be initialized")
	}
	if err := eng.Reload(cfg); err != nil {
		t.Fatalf("Reload with WithMITMConfig: %v", err)
	}
	if eng.state.Load().mitm == nil {
		t.Fatalf("expected runtimeState.mitm to remain initialized after Reload")
	}
	_ = exchangeCalled
}
