package interpose

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// daemonRecorder posts mutations to the daemon's /rollback/node endpoint, signed
// with the agent's key (proof-of-possession) exactly as a governed Do call is.
// The daemon appends them to the per-session rollback tree, taking the agent
// from the verified token rather than from the body.
type daemonRecorder struct{ c *Client }

// WithDaemonRecorder records every governed mutation into the daemon's rollback
// tree. Opt-in: the default recorder is a no-op, so a caller that does not want
// its writes tracked (or runs without a reachable daemon) is unaffected. A
// recording failure never fails the write that produced it.
func WithDaemonRecorder() Option {
	return func(c *Client) { c.recorder = daemonRecorder{c} }
}

// mutationWire is the JSON contract the daemon's /rollback/node expects. It
// mirrors the daemon's mutationIn; the agent is omitted on purpose, the daemon
// sets it from the verified principal.
type mutationWire struct {
	Capability string   `json:"capability"`
	Target     string   `json:"target"`
	Class            string   `json:"class"`
	Checkpoint       string   `json:"checkpoint,omitempty"`
	CheckpointDigest string   `json:"checkpoint_digest,omitempty"`
	Inverse          string   `json:"inverse,omitempty"`
	Hash             string   `json:"hash,omitempty"`
	Parents          []string `json:"parents,omitempty"`
	RequestID        string   `json:"request_id"`
	Session          string   `json:"session"`
}

func (d daemonRecorder) Record(ctx context.Context, m Mutation) error {
	body, err := json.Marshal(mutationWire{
		Capability: string(m.Capability),
		Target:     m.Target,
		Class:            string(m.Class),
		Checkpoint:       m.Checkpoint,
		CheckpointDigest: m.CheckpointDigest,
		Inverse:          m.Inverse,
		Hash:             m.Hash,
		Parents:          m.Parents,
		RequestID:        m.RequestID,
		Session:          m.Session,
	})
	if err != nil {
		return err
	}
	resp, err := d.c.signedPost(ctx, d.c.aac.PSBase+"/rollback/node", body)
	if err != nil {
		return fmt.Errorf("%w: record mutation: %v", ErrDaemonUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return fmt.Errorf("record mutation: daemon returned %d: %s", resp.StatusCode, msg)
	}
	return nil
}
