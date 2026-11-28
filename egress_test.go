package interpose

import (
	"context"
	"errors"
	"testing"
)

// TestEgressSendRecordsPivot: a governed egress records a pivot node targeting
// the host, and (record-only) puts nothing on the wire.
func TestEgressSendRecordsPivot(t *testing.T) {
	rec := &recordingRecorder{}
	e := &Egress{rec: rec, session: "s", gate: allowGate("req1")}

	if err := e.Send(context.Background(), "POST", "https://api.github.com/issues", false); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(rec.got) != 1 {
		t.Fatalf("recorded %d mutations, want 1", len(rec.got))
	}
	m := rec.got[0]
	if m.Capability != NetworkEgress || m.Target != "egress:api.github.com" || m.Class != ClassPivot {
		t.Fatalf("node = %+v, want network.egress egress:api.github.com pivot", m)
	}
}

// TestEgressDeniedBlocks: a non-allow verdict blocks the send and records nothing.
func TestEgressDeniedBlocks(t *testing.T) {
	rec := &recordingRecorder{}
	gate := func(context.Context, ToolCall) (Verdict, error) {
		return Verdict{Decision: DecisionDeny, Reasoning: "policy"}, nil
	}
	e := &Egress{rec: rec, session: "s", gate: gate}

	if err := e.Send(context.Background(), "GET", "https://x.example", false); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied send err = %v, want ErrDenied", err)
	}
	if len(rec.got) != 0 {
		t.Fatalf("a denied send recorded a node")
	}
}

func TestEgressHost(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"https://api.github.com/user", "api.github.com"},
		{"http://127.0.0.1:7455/x", "127.0.0.1:7455"},
		{"api.example.com", "api.example.com"},
	} {
		if got := egressHost(c.in); got != c.want {
			t.Fatalf("egressHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
