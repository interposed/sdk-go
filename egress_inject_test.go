package interpose

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Proves the agent egress path injects the broker-released credential just before
// the request goes on the wire, after the gate allows.
func TestEgressInjectsReleasedCredential(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	e := &Egress{
		rec:     noopRecorder{},
		session: "sess",
		client:  srv.Client(),
		gate:    func(ctx context.Context, tc ToolCall) (Verdict, error) { return Verdict{Decision: DecisionAllow}, nil },
		release: func(ctx context.Context, target string) (string, string, bool) {
			if target == "" {
				t.Error("release got empty target")
			}
			return "Authorization", "Bearer brokered-123", true
		},
	}
	if err := e.Send(context.Background(), "GET", srv.URL, true); err != nil {
		t.Fatal(err)
	}
	if got != "Bearer brokered-123" {
		t.Fatalf("egress did not inject the released credential, got %q", got)
	}
}

// A refused release (no grant) must not block an already-allowed send.
func TestEgressUncredentialedWhenNoGrant(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	e := &Egress{
		rec: noopRecorder{}, session: "s", client: srv.Client(),
		gate:    func(ctx context.Context, tc ToolCall) (Verdict, error) { return Verdict{Decision: DecisionAllow}, nil },
		release: func(ctx context.Context, target string) (string, string, bool) { return "", "", false },
	}
	if err := e.Send(context.Background(), "GET", srv.URL, true); err != nil {
		t.Fatalf("send must proceed uncredentialed, got %v", err)
	}
}
