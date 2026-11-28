package interpose

import "context"

// Mutation is one completed mutating action, in the shape the daemon's rollback
// tree builds a node from. The SDK produces these as a side effect of governed
// writes; a MutationRecorder delivers them to wherever the rollback/accountability
// tree lives (the daemon today; a sink the user runs tomorrow).
//
// It is deliberately the provider-neutral subset of the daemon's rollback.Node:
// the capability and target say what was mutated, the class and its undo handle
// (Checkpoint for snapshot, Inverse for compensate) say how it can be reversed,
// and RequestID/Session thread it back to the audit row the same action wrote.
type Mutation struct {
	Capability Capability
	Target     string
	Class            RollbackClass
	Checkpoint       string   // snapshot ref, for ClassSnapshot
	CheckpointDigest string   // digest the checkpoint should restore to (pre-image)
	Inverse          string   // compensation ref, for ClassCompensate
	Hash             string   // content digest of the mutated entity, when known
	Parents          []string // node ids this action was derived from (the DAG edges)
	RequestID        string
	Session          string
}

// MutationRecorder receives mutations so they become nodes in the rollback tree.
// It is an interface, not a hard-wired daemon call, so the same governed write
// path works whether the tree is kept by the daemon, by an operator sink, or
// (in tests) nowhere.
type MutationRecorder interface {
	Record(ctx context.Context, m Mutation) error
}

// WithRecorder sets where governed mutations are recorded. The default is a
// no-op: the rollback tree is not yet wired into the daemon, so until it is, a
// write is governed and performed but its node goes nowhere. Swap in a recorder
// that posts to the daemon's rollback endpoint once that endpoint exists.
func WithRecorder(r MutationRecorder) Option {
	return func(c *Client) {
		if r != nil {
			c.recorder = r
		}
	}
}

// noopRecorder drops mutations. It is the default so Memory works before the
// rollback tree is wired, without pretending a record was kept.
type noopRecorder struct{}

func (noopRecorder) Record(context.Context, Mutation) error { return nil }
