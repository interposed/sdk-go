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

// TestExecutorReversesMixedProviderPlan is the P3 proof that the plane is real,
// not a story: one plan spans two providers of different rollback classes - a
// compensate provider (memfake) and a snapshot provider (snapfake, the shape
// turbopuffer has) - and the SAME executor, registry and vault reverse both,
// dispatching each step to the right provider and leasing each provider's own
// credential from the vault. The executor loop did not change to add the second
// class; only a Register call did.
func TestExecutorReversesMixedProviderPlan(t *testing.T) {
	ctx := context.Background()

	comp := newMemFake()
	comp.store["ns1"] = map[string][]byte{"a": []byte("x")}
	snap := &snapFake{restoreDigest: "DIG-1"}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rollback/requested":
			_ = json.NewEncoder(w).Encode(map[string]any{"sessions": []string{"sess-2"}})
		case r.URL.Path == "/rollback/plan":
			_ = json.NewEncoder(w).Encode(planResponse{
				Session: "sess-2",
				Steps: []PlanStep{
					{NodeID: "sess-2:r1", Class: "compensate", Target: "memfake:ns1", Inverse: "ns1|a", IdempotencyKey: "sess-2:r1"},
					{NodeID: "sess-2:r2", Class: "snapshot", Target: "snapfake:ns2", Checkpoint: "cp-1", CheckpointDigest: "DIG-1"},
				},
			})
		case r.URL.Path == "/rollback/result":
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	vlt, err := vault.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Each provider has its own credential under its own ref.
	_ = vlt.Put("memfake-cred", "comp-key")
	_ = vlt.Put("snapfake-cred", "snap-key")

	var compKey, snapKey string
	reg := NewRegistry()
	reg.Register("memfake", "memfake-cred", func(s string) (MemoryProvider, error) { compKey = s; return comp, nil })
	reg.Register("snapfake", "snapfake-cred", func(s string) (MemoryProvider, error) { snapKey = s; return snap, nil })

	c, err := New("executor-mixed", WithAddr(strings.TrimPrefix(srv.URL, "http://")))
	if err != nil {
		t.Fatal(err)
	}

	reports, err := c.RunPendingRollbacks(ctx, reg, vlt)
	if err != nil {
		t.Fatalf("run pass: %v", err)
	}
	if len(reports) != 1 || len(reports[0].Failed) != 0 || len(reports[0].Applied) != 2 {
		t.Fatalf("reports = %+v, want one session with two applied steps and no failures", reports)
	}
	// Each provider was built with its own leased credential (not swapped, not shared).
	if compKey != "comp-key" || snapKey != "snap-key" {
		t.Fatalf("leased keys: comp=%q snap=%q, want comp-key/snap-key", compKey, snapKey)
	}
	// Compensate step reversed the write.
	if len(comp.store["ns1"]) != 0 {
		t.Fatalf("compensate provider still holds rows, want 0")
	}
	// Snapshot step restored the recorded checkpoint, verified against its digest.
	if snap.restoredTo != "cp-1" {
		t.Fatalf("snapshot provider restored %q, want cp-1", snap.restoredTo)
	}
}

// snapFake is a minimal snapshot-class provider: it records the checkpoint it is
// asked to restore and reports a configured digest, so the executor's restore
// verification path can be exercised without turbopuffer's API. It is the same
// shape (Branch/Restore) the real turbopuffer adapter implements.
type snapFake struct {
	restoreDigest string
	restoredTo    string
}

func (s *snapFake) Name() string         { return "snapfake" }
func (s *snapFake) Class() RollbackClass { return ClassSnapshot }
func (s *snapFake) Read(context.Context, string, Query) ([]Record, error) {
	return nil, nil
}
func (s *snapFake) Write(context.Context, string, []Record) (WriteRef, error) {
	return WriteRef{}, nil
}
func (s *snapFake) Branch(_ context.Context, _ string) (string, string, error) {
	return "cp-1", s.restoreDigest, nil
}
func (s *snapFake) Restore(_ context.Context, _ns, checkpoint string) (string, error) {
	s.restoredTo = checkpoint
	return s.restoreDigest, nil
}

var (
	_ MemoryProvider = (*snapFake)(nil)
	_ Snapshotter    = (*snapFake)(nil)
)
