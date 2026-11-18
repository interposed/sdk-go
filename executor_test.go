package interpose

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/interposed/sdk-go/vault"
)

// TestExecutorPassReversesThroughRegistryAndVault closes the loop end to end,
// here, without a real daemon: a mock daemon reports one requested session and
// serves its reversal plan; the executor leases the provider credential from a
// sealed local vault, builds the provider, reverses the write, and reports the
// result back. It proves P1 - the operator-trigger loop that nothing previously
// closed - on the registry + vault seams from P0.
func TestExecutorPassReversesThroughRegistryAndVault(t *testing.T) {
	ctx := context.Background()

	// The provider the executor will build from the leased key. Pre-populated so
	// we can prove the write was reversed. Captured by the factory so the test
	// can inspect it after the pass.
	prov := newMemFake()
	prov.store["ns1"] = map[string][]byte{"a": []byte("x"), "b": []byte("y")}

	var mu sync.Mutex
	var gotResult map[string]any
	resultReceived := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rollback/requested":
			_ = json.NewEncoder(w).Encode(map[string]any{"sessions": []string{"sess-1"}})

		case r.Method == http.MethodGet && r.URL.Path == "/rollback/plan":
			if r.URL.Query().Get("session") != "sess-1" {
				http.Error(w, "unexpected session", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(planResponse{
				Session: "sess-1",
				Steps: []PlanStep{{
					NodeID:         "sess-1:req-1",
					Class:          "compensate",
					Target:         "memfake:ns1",
					Inverse:        "ns1|a,b",
					IdempotencyKey: "sess-1:req-1",
				}},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/rollback/result":
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&gotResult)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			select {
			case resultReceived <- struct{}{}:
			default:
			}

		default:
			http.Error(w, "not found: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// A sealed local vault holding the provider credential. The agent never sees
	// this; only this executor leases it.
	vlt, err := vault.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := vlt.Put("memfake-cred", "the-provider-key"); err != nil {
		t.Fatal(err)
	}

	var leasedKey string
	reg := NewRegistry()
	reg.Register("memfake", "memfake-cred", func(secret string) (MemoryProvider, error) {
		leasedKey = secret
		return prov, nil
	})

	// The client points at the mock daemon (New prepends http://). The mock
	// ignores the signature; we are exercising the executor loop, not auth.
	c, err := New("executor-test", WithAddr(strings.TrimPrefix(srv.URL, "http://")))
	if err != nil {
		t.Fatal(err)
	}

	reports, err := c.RunPendingRollbacks(ctx, reg, vlt)
	if err != nil {
		t.Fatalf("run pass: %v", err)
	}

	// The provider was built with the leased credential, not an empty string.
	if leasedKey != "the-provider-key" {
		t.Fatalf("provider built with %q, want the leased key", leasedKey)
	}
	// One session, reversed.
	if len(reports) != 1 || len(reports[0].Failed) != 0 || len(reports[0].Applied) != 1 {
		t.Fatalf("reports = %+v, want one session with one applied step and no failures", reports)
	}
	// The write is actually gone from the provider.
	if n := len(prov.store["ns1"]); n != 0 {
		t.Fatalf("provider still holds %d rows in ns1, want 0 (write not reversed)", n)
	}
	// The daemon heard the result.
	select {
	case <-resultReceived:
	default:
		t.Fatal("executor did not report the result back to the daemon")
	}
	mu.Lock()
	defer mu.Unlock()
	if gotResult["session"] != "sess-1" {
		t.Fatalf("result reported for %v, want sess-1", gotResult["session"])
	}
}
