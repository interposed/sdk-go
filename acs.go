package interpose

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
)

// Capability is the ACS capability discriminator the daemon's guardian keys its
// decision on. It is the single most important field on a ToolCall: policy,
// task-scope and the rollback class are all selected by it.
type Capability string

const (
	// ProcessExecute gates spawning a process (the shell, a subprocess).
	ProcessExecute Capability = "process.execute"
	// NetworkEgress gates an outbound connection to a host.
	NetworkEgress Capability = "network.egress"
	// FilesystemWrite gates a create/write/truncate of a path.
	FilesystemWrite Capability = "filesystem.write"
	// FilesystemDelete gates an unlink/rmdir of a path.
	FilesystemDelete Capability = "filesystem.delete"
	// MemoryRead gates a read against a memory provider (see Memory).
	MemoryRead Capability = "memory.read"
	// MemoryWrite gates a write against a memory provider. A memory.write is
	// the mutating capability the rollback tree records (see rollback.go).
	MemoryWrite Capability = "memory.write"
)

// ToolCall is one governed action the agent is about to take. The SDK marshals
// it into an ACS steps/toolCallRequest envelope and sends it to the daemon's
// /acs endpoint for a verdict before the action runs.
type ToolCall struct {
	// Capability is the decision discriminator. Required.
	Capability Capability
	// Tool names the tool making the call (e.g. "bash", "turbopuffer").
	Tool string
	// Operation is the tool-specific verb (e.g. "write", "query"). Optional.
	Operation string
	// Target is the resource the action touches: a path, a "host:port", a
	// memory "provider:namespace". The guardian's scope/policy gate reads it.
	Target string
	// RawCommand carries a shell string when the tool accepts one.
	RawCommand string
	// Args are the structured tool arguments, recorded with the decision.
	Args map[string]any
	// Intent is the natural-language framing. Recorded, never trusted as a
	// decision input on its own.
	Intent string
	// Session is the session this call belongs to; it threads the audit row
	// and the rollback node together. Optional but recommended.
	Session string
}

// Decision is the guardian's disposition for a ToolCall.
type Decision string

const (
	DecisionAllow  Decision = "allow"
	DecisionDeny   Decision = "deny"
	DecisionModify Decision = "modify"
	DecisionAsk    Decision = "ask"
	DecisionDefer  Decision = "defer"
)

// Verdict is the guardian's answer to a Do call.
type Verdict struct {
	Decision    Decision
	Reasoning   string
	ReasonCodes []string
	RequestID   string
}

// Allowed reports whether the action may proceed. Any decision other than
// allow (including the zero value) is treated as a refusal, so a caller that
// ignores the error still fails closed.
func (v Verdict) Allowed() bool { return v.Decision == DecisionAllow }

// Do asks the daemon to govern one tool call and returns its verdict. It is the
// ACS path the cooperative /permission client (RequestPermission) does not
// cover: a full steps/toolCallRequest carrying the capability, target and
// intent, signed with the agent's key (proof-of-possession) exactly as the
// permission path is.
//
// On a transport, signing or decode failure Do returns a deny Verdict together
// with the error, so the gate fails closed whether or not the caller inspects
// the error.
func (c *Client) Do(ctx context.Context, tc ToolCall) (Verdict, error) {
	deny := Verdict{Decision: DecisionDeny}
	if tc.Capability == "" {
		return deny, fmt.Errorf("%w: capability is required", ErrInvalidRequest)
	}

	env := c.buildACSEnvelope(tc)
	body, err := json.Marshal(env)
	if err != nil {
		return deny, fmt.Errorf("%w: marshal acs envelope: %v", ErrInvalidRequest, err)
	}

	resp, err := c.signedPost(ctx, c.aac.PSBase+"/acs", body)
	if err != nil {
		return deny, fmt.Errorf("%w: %v", ErrDaemonUnreachable, err)
	}
	defer resp.Body.Close()

	var out struct {
		Result *struct {
			Decision    Decision `json:"decision"`
			Reasoning   string   `json:"reasoning"`
			ReasonCodes []string `json:"reason_codes"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return deny, fmt.Errorf("%w: decode acs verdict: %v", ErrDaemonUnreachable, err)
	}
	if out.Result == nil {
		return deny, fmt.Errorf("%w: acs response had no result", ErrDaemonUnreachable)
	}
	return Verdict{
		Decision:    out.Result.Decision,
		Reasoning:   out.Result.Reasoning,
		ReasonCodes: out.Result.ReasonCodes,
		RequestID:   env.Params.RequestID,
	}, nil
}

// acsEnvelope is the minimal steps/toolCallRequest wire shape the daemon
// guardian accepts. The SDK carries its own copy rather than importing acs-go,
// so an external consumer builds only on this module and its aauth dependency.
type acsEnvelope struct {
	JSONRPC string    `json:"jsonrpc"`
	Method  string    `json:"method"`
	ID      string    `json:"id"`
	Params  acsParams `json:"params"`
}

type acsParams struct {
	ACSVersion string          `json:"acs_version"`
	RequestID  string          `json:"request_id"`
	Timestamp  string          `json:"timestamp"`
	Metadata   acsMetadata     `json:"metadata"`
	Payload    json.RawMessage `json:"payload"`
}

type acsMetadata struct {
	AgentID   string `json:"agent_id"`
	AgentName string `json:"agent_name,omitempty"`
	SessionID string `json:"session_id"`
}

func (c *Client) buildACSEnvelope(tc ToolCall) acsEnvelope {
	payload, _ := json.Marshal(map[string]any{
		"tool":        map[string]any{"name": tc.Tool},
		"operation":   tc.Operation,
		"capability":  string(tc.Capability),
		"arguments":   tc.Args,
		"raw_command": tc.RawCommand,
		"intent":      map[string]any{"description": tc.Intent},
	})
	rid := newRequestID()
	return acsEnvelope{
		JSONRPC: "2.0",
		Method:  "steps/toolCallRequest",
		ID:      rid,
		Params: acsParams{
			ACSVersion: "0.1",
			RequestID:  rid,
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
			Metadata: acsMetadata{
				AgentID:   c.aac.Agent.ID.String(),
				AgentName: c.aac.Agent.ID.String(),
				SessionID: tc.Session,
			},
			Payload: payload,
		},
	}
}

// signedPost sends a POST signed with the agent's key and proof-of-possession
// header, mirroring the ceremony in pkg/aauth/client so the daemon resolves the
// same verified principal for an ACS call as for a permission call.
func (c *Client) signedPost(ctx context.Context, url string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(body))
	req.Body = io.NopCloser(bytes.NewReader(body))

	tok, err := c.aac.Agent.MintToken()
	if err != nil {
		return nil, fmt.Errorf("mint agent token: %w", err)
	}
	aauth.AttachSignatureKey(req, tok)
	if err := aauth.SignRequest(req, c.aac.Agent.Key, c.aac.Agent.Thumbprint()); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return c.aac.HTTPClient.Do(req)
}

func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
