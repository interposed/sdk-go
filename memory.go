package interpose

import (
	"context"
	"fmt"
	"sort"
	"sync"
)

// RollbackClass is how a provider's write can be undone. It decides what the
// rollback tree records for a mutation and whether rollback can cross it. It
// mirrors the daemon's rollback.Class, kept here so a MemoryProvider author
// declares the class without importing the daemon.
type RollbackClass string

const (
	// ClassSnapshot: the provider can branch/version, so an undo is a restore
	// of a cheap checkpoint taken at the write boundary (e.g. turbopuffer
	// namespace branching). Physical undo.
	ClassSnapshot RollbackClass = "snapshot"
	// ClassCompensate: no versioning, so an undo is a registered inverse write
	// (a saga compensation). Logical undo; the inverse must be idempotent.
	ClassCompensate RollbackClass = "compensate"
	// ClassPivot: the write cannot be undone (an external, irreversible
	// effect). Rollback stops at it; it is gated harder at the front instead.
	ClassPivot RollbackClass = "pivot"
)

// Record is one memory item moving through a provider. Data is provider-opaque.
type Record struct {
	ID       string
	Data     []byte
	Metadata map[string]any
}

// Query is a read against a memory provider. Its fields are a least-common
// shape across vector/document providers; a provider ignores what it lacks.
type Query struct {
	Text   string
	TopK   int
	Filter map[string]any
}

// WriteRef is the handle a provider returns for a completed write. It is the
// address the rollback tree needs to undo it: the namespace and ids touched,
// plus whichever undo primitive the provider's class supplies.
type WriteRef struct {
	Namespace string
	IDs       []string
	// Checkpoint is set for ClassSnapshot providers: the branch/version to
	// restore to. Captured before the write, carried back on the ref.
	Checkpoint string
	// Inverse is set for ClassCompensate providers: the reference a later
	// compensation replays to offset this write.
	Inverse string
}

// MemoryProvider is the adapter seam: one implementation per memory backend the
// user already runs (turbopuffer, mem0, pinecone, pgvector, their own). The SDK
// governs the call; the provider talks to the backend. Implementations are
// community-contributable glue, which is why this interface — not any backend —
// is what the SDK ships.
type MemoryProvider interface {
	// Name is the stable provider id used in the ACS Target ("turbopuffer").
	Name() string
	// Read returns records for a query in a namespace.
	Read(ctx context.Context, namespace string, q Query) ([]Record, error)
	// Write upserts records into a namespace and returns the undo handle.
	Write(ctx context.Context, namespace string, recs []Record) (WriteRef, error)
	// Class declares how this provider's writes can be rolled back.
	Class() RollbackClass
}

// Snapshotter is the optional capability of a ClassSnapshot provider: take a
// cheap checkpoint before a write and restore it on rollback.
type Snapshotter interface {
	// Branch takes a checkpoint of a namespace before a write and returns the
	// checkpoint ref plus the content digest of the pre-write state. The digest
	// is what a later restore is verified against.
	Branch(ctx context.Context, namespace string) (checkpoint, digest string, err error)
	// Restore reverts namespace to a checkpoint and returns the content digest
	// the state has afterward, so the caller can confirm the restore reproduced
	// the recorded pre-image rather than trust the handle blindly. namespace is
	// the step's own target: an implementation MUST refuse a checkpoint that
	// names a different namespace, so a rollback cannot be steered to touch a
	// namespace other than the one the step declares.
	Restore(ctx context.Context, namespace, checkpoint string) (digest string, err error)
}

// Compensator is the optional capability of a ClassCompensate provider: derive
// the inverse of a write (at write time) and run it (at rollback time).
type Compensator interface {
	// Invert derives the inverse of a write, called at write time.
	Invert(ctx context.Context, ref WriteRef) (inverse string, err error)
	// Compensate runs a recorded inverse against namespace at rollback time. It
	// must be idempotent (the same idempotencyKey may be applied more than once)
	// and MUST refuse an inverse that targets a namespace other than the one
	// passed, so the undo cannot be retargeted away from the step's declaration.
	Compensate(ctx context.Context, namespace, inverse, idempotencyKey string) error
}

// ListPage is one bounded page of a namespace listing. Next is an opaque cursor
// for the following page; empty means there is no more.
type ListPage struct {
	Records []Record
	Next    string
}

// Lister is the optional capability of a provider that can enumerate a
// namespace without a query, one bounded page at a time (for a console that
// shows what an agent's memory holds). limit is the page size; cursor is the
// Next of the previous page, empty for the first. A missing namespace lists as
// empty. A record's creation time, when the backend reports one, is in
// Metadata["created_at"].
type Lister interface {
	List(ctx context.Context, namespace string, limit int, cursor string) (ListPage, error)
}

// Deleter is the optional capability of a provider that can delete records by
// id. Delete MUST refuse an id that belongs to a namespace other than the one
// passed, so a caller scoped to one namespace cannot delete another's records.
// An id that is already gone is not an error.
type Deleter interface {
	Delete(ctx context.Context, namespace string, ids []string) error
}

// Memory is a governed client for one memory provider. Every Read and Write is
// checked against the daemon (policy + task-scope + audit) before it reaches
// the provider, and every Write that mutates records a rollback node.
//
// Create one with Client.Memory. The provider is the user's backend adapter;
// the SDK owns the governance and the accountability record around it.
type Memory struct {
	provider MemoryProvider
	rec      MutationRecorder
	session  string
	// gate governs one call. It defaults to the Client's Do; tests inject a
	// fake so the decision ordering can be pinned without a daemon.
	gate func(ctx context.Context, tc ToolCall) (Verdict, error)

	// DAG-edge tracking. A write derives from the writes whose records it read
	// in this session since the last write. written maps a record id this Memory
	// created to the node id that created it; readHits are those record ids seen
	// in reads since the last write. One Memory is one session: reuse it.
	mu       sync.Mutex
	written  map[string]string
	readHits map[string]bool
}

// Memory returns a governed client for the given provider. The provider is the
// only part a user supplies; governance and the rollback record are the SDK's.
func (c *Client) Memory(p MemoryProvider) *Memory {
	rec := c.recorder
	if rec == nil {
		rec = noopRecorder{}
	}
	return &Memory{
		provider: p,
		rec:      rec,
		session:  c.session,
		gate:     c.Do,
		written:  map[string]string{},
		readHits: map[string]bool{},
	}
}

// Read governs then performs a memory read. A non-allow verdict blocks it.
func (m *Memory) Read(ctx context.Context, namespace string, q Query) ([]Record, error) {
	v, err := m.gate(ctx, ToolCall{
		Capability: MemoryRead,
		Tool:       m.provider.Name(),
		Operation:  "read",
		Target:     m.provider.Name() + ":" + namespace,
		Session:    m.session,
	})
	if err != nil {
		return nil, err
	}
	if !v.Allowed() {
		return nil, fmt.Errorf("%w: %s", ErrDenied, v.Reasoning)
	}
	out, err := m.provider.Read(ctx, namespace, q)
	if err == nil {
		// Note which of our own writes this read surfaced: a later write that
		// follows is derived from them.
		m.mu.Lock()
		if m.readHits == nil {
			m.readHits = map[string]bool{}
		}
		for _, r := range out {
			if _, ok := m.written[r.ID]; ok {
				m.readHits[r.ID] = true
			}
		}
		m.mu.Unlock()
	}
	return out, err
}

// Write governs, snapshots, performs, then records a memory write. The order is
// the whole point: the daemon decides first; a snapshot is taken before the
// mutation so the undo handle predates the change; the provider then writes;
// and the mutation (with its undo handle and rollback class) is recorded so the
// rollback tree can reverse it. A refused write never touches the provider.
func (m *Memory) Write(ctx context.Context, namespace string, recs []Record) (WriteRef, error) {
	v, err := m.gate(ctx, ToolCall{
		Capability: MemoryWrite,
		Tool:       m.provider.Name(),
		Operation:  "write",
		Target:     m.provider.Name() + ":" + namespace,
		Session:    m.session,
	})
	if err != nil {
		return WriteRef{}, err
	}
	if !v.Allowed() {
		return WriteRef{}, fmt.Errorf("%w: %s", ErrDenied, v.Reasoning)
	}

	// Snapshot before mutating, if the provider can version. Best-effort: a
	// failed checkpoint downgrades the node from snapshot to compensate rather
	// than blocking the write, so the undo path is recorded honestly. The
	// pre-image digest is captured here so a later restore can be verified.
	var checkpoint, preDigest string
	if s, ok := m.provider.(Snapshotter); ok && m.provider.Class() == ClassSnapshot {
		checkpoint, preDigest, _ = s.Branch(ctx, namespace)
	}

	ref, err := m.provider.Write(ctx, namespace, recs)
	if err != nil {
		return WriteRef{}, err
	}
	ref.Namespace = namespace
	if checkpoint != "" {
		ref.Checkpoint = checkpoint
	}

	// Derive the compensation inverse when the provider offers one.
	if comp, ok := m.provider.(Compensator); ok && m.provider.Class() == ClassCompensate {
		if inv, ierr := comp.Invert(ctx, ref); ierr == nil {
			ref.Inverse = inv
		}
	}

	// Derive the DAG edges: this write descends from the writes whose records it
	// read in this session since the last write. This is a real used-then-produced
	// relationship, not an inferred one. Then register this write's own records
	// and reset the read set for the next write.
	m.mu.Lock()
	if m.written == nil {
		m.written = map[string]string{}
	}
	parentSet := map[string]bool{}
	for rid := range m.readHits {
		if nid := m.written[rid]; nid != "" {
			parentSet[nid] = true
		}
	}
	nodeID := m.session + ":" + v.RequestID // matches the daemon's node id
	for _, id := range ref.IDs {
		m.written[id] = nodeID
	}
	m.readHits = map[string]bool{}
	m.mu.Unlock()

	parents := make([]string, 0, len(parentSet))
	for p := range parentSet {
		parents = append(parents, p)
	}
	sort.Strings(parents) // deterministic order

	m.recordWrite(ctx, namespace, ref, preDigest, parents, v)
	return ref, nil
}

// recordWrite hands the completed mutation to the recorder so it becomes a node
// in the rollback/accountability tree. A recording failure is not surfaced to
// the caller: the write already happened, and a lost record is an operator
// concern, not something to make the write look failed.
func (m *Memory) recordWrite(ctx context.Context, namespace string, ref WriteRef, preDigest string, parents []string, v Verdict) {
	class := m.provider.Class()
	if class == ClassSnapshot && ref.Checkpoint == "" {
		// No checkpoint captured: this write cannot be physically restored, so
		// record it as a compensation (or pivot) rather than a false snapshot.
		class = ClassCompensate
	}
	_ = m.rec.Record(ctx, Mutation{
		Capability:       MemoryWrite,
		Target:           m.provider.Name() + ":" + namespace,
		Class:            class,
		Checkpoint:       ref.Checkpoint,
		CheckpointDigest: preDigest,
		Inverse:          ref.Inverse,
		Parents:          parents,
		RequestID:        v.RequestID,
		Session:          m.session,
	})
}
