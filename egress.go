package interpose

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Egress is a governed client for outbound calls. An outbound call that leaves
// the box is recorded as a PIVOT: sent bytes cannot be recalled, so the rollback
// graph records it as a visible, audited, irreversible node rather than
// pretending it can be undone. The value here is the front-door gate and the
// record, not an undo - a send is gated hard at the front because it cannot be
// taken back.
//
// This is the "record sends as visible pivot nodes" half of the egress decision:
// there is deliberately no egress reversal adapter. A pivot node shows in the
// operator as not-reversible and the rollback planner stops at it.
type Egress struct {
	rec     MutationRecorder
	session string
	gate    func(ctx context.Context, tc ToolCall) (Verdict, error)
	client  *http.Client
	// release asks the daemon's credential broker to release the credential for a
	// target, as this agent, just before the request goes on the wire. The agent
	// holds nothing; the daemon brokers and audits. ok is false when no source
	// serves the target or the agent has no grant - the send proceeds uncredentialed
	// (the upstream refuses it), rather than the egress being blocked here.
	release func(ctx context.Context, target string) (header, value string, ok bool)
}

// Egress returns a governed egress client.
func (c *Client) Egress() *Egress {
	rec := c.recorder
	if rec == nil {
		rec = noopRecorder{}
	}
	return &Egress{rec: rec, session: c.session, gate: c.Do, client: http.DefaultClient, release: c.releaseCredential}
}

// Send governs an outbound request and records it as a pivot node. When perform
// is true the request is actually made; when false the intent is recorded without
// putting bytes on the wire (so a local, isolated demo can show an egress pivot
// without real external traffic). The host is the rollback target. A refused
// egress never sends and records nothing.
func (e *Egress) Send(ctx context.Context, method, rawURL string, perform bool) error {
	if method == "" {
		method = http.MethodGet
	}
	host := egressHost(rawURL)
	target := "egress:" + host
	v, err := e.gate(ctx, ToolCall{
		Capability: NetworkEgress,
		Tool:       "egress",
		Operation:  strings.ToLower(method),
		Target:     target,
		Session:    e.session,
	})
	if err != nil {
		return err
	}
	if !v.Allowed() {
		return fmt.Errorf("%w: %s", ErrDenied, v.Reasoning)
	}

	var hash string
	if perform {
		req, rerr := http.NewRequestWithContext(ctx, method, rawURL, nil)
		if rerr != nil {
			return fmt.Errorf("egress: build request: %w", rerr)
		}
		// Inject the credential at egress, as this agent: the broker releases it for
		// this one request and the agent never held it. A target with no source or
		// no grant returns ok=false and the request goes out uncredentialed.
		if e.release != nil {
			if h, val, ok := e.release(ctx, host); ok && h != "" {
				req.Header.Set(h, val)
			}
		}
		resp, derr := e.client.Do(req)
		if derr != nil {
			return fmt.Errorf("egress %s %s: %w", method, rawURL, derr)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		h := sha256.Sum256(b)
		hash = hex.EncodeToString(h[:])
	}

	// Record the pivot: the graph shows it, the planner never tries to reverse it.
	_ = e.rec.Record(ctx, Mutation{
		Capability: NetworkEgress,
		Target:     target,
		Class:      ClassPivot,
		Hash:       hash,
		RequestID:  v.RequestID,
		Session:    e.session,
	})
	return nil
}

// releaseCredential asks the daemon's credential broker to release the credential
// for target, signed as this agent (the same proof-of-possession the ACS gate
// uses). It returns ok=false on any refusal or error, so a missing grant or an
// unreachable broker never blocks an already-allowed send - the request simply
// goes out without a credential and the upstream decides.
func (c *Client) releaseCredential(ctx context.Context, target string) (header, value string, ok bool) {
	if c.aac == nil {
		return "", "", false
	}
	body, _ := json.Marshal(map[string]string{"target": target, "session": c.session})
	resp, err := c.signedPost(ctx, c.aac.PSBase+"/api/cred/release", body)
	if err != nil {
		return "", "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", false
	}
	var out struct {
		Header string `json:"header"`
		Value  string `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Header == "" {
		return "", "", false
	}
	return out.Header, out.Value, true
}

// egressHost extracts the host from a URL for the rollback target; a bare value
// with no scheme is used as-is.
func egressHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}
