package vaulttransit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/interposed/sdk-go/cred"
)

// fakeTransit mimics Vault/OpenBao Transit: encrypt wraps the base64 plaintext in
// a vault:v1: envelope, decrypt unwraps it. Enough to exercise the real binding
// (HTTP, headers, base64, JSON) without a live Vault.
func fakeTransit(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") == "" {
			http.Error(w, "no token", 403)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var in map[string]string
		_ = json.Unmarshal(body, &in)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/encrypt/") {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + in["plaintext"]}})
			return
		}
		if strings.Contains(r.URL.Path, "/decrypt/") {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": strings.TrimPrefix(in["ciphertext"], "vault:v1:")}})
			return
		}
		http.NotFound(w, r)
	}))
}

func TestVaultTransitEnvelopeRoundTrip(t *testing.T) {
	srv := fakeTransit(t)
	defer srv.Close()

	kc, err := New(context.Background(), Config{Addr: srv.URL, Token: "s.abc", Key: "agents"})
	if err != nil {
		t.Fatal(err)
	}
	// Drive the full credential-plane envelope (seal -> grant -> release) through
	// the Transit-backed KMSClient, exactly as BuildSource would.
	k := cred.NewKMS("vault", cred.KindKMS, "org1", kc)
	if err := k.Seal(context.Background(), "github.com", "ghp_secret"); err != nil {
		t.Fatal(err)
	}
	k.Grant("agent-a", "github.com")
	inj, err := k.Release(context.Background(), cred.CredentialRequest{Agent: cred.AgentIdentity{Subject: "agent-a"}, Target: "github.com"})
	if err != nil {
		t.Fatal(err)
	}
	if inj.Value != "Bearer ghp_secret" {
		t.Fatalf("value = %q", inj.Value)
	}
}

func TestVaultTransitRequiresFields(t *testing.T) {
	if _, err := New(context.Background(), Config{Addr: "https://x", Token: ""}); err == nil {
		t.Fatal("missing token must error")
	}
}
