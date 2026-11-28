package interpose

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// derivProvider returns scripted write ids and a fixed read result, so the
// read-then-write derivation can be tested.
type derivProvider struct {
	writeIDs [][]string
	wi       int
	readOut  []Record
}

func (d *derivProvider) Name() string         { return "deriv" }
func (d *derivProvider) Class() RollbackClass { return ClassCompensate }
func (d *derivProvider) Read(context.Context, string, Query) ([]Record, error) {
	return d.readOut, nil
}
func (d *derivProvider) Write(context.Context, string, []Record) (WriteRef, error) {
	ids := d.writeIDs[d.wi]
	d.wi++
	return WriteRef{IDs: ids}, nil
}

// TestWriteDerivesParentsFromReads: a write that follows reading a record an
// earlier write produced records that earlier write as its parent (a real
// used-then-produced DAG edge), while a write that read nothing of ours is a root.
func TestWriteDerivesParentsFromReads(t *testing.T) {
	n := 0
	gate := func(context.Context, ToolCall) (Verdict, error) {
		n++
		return Verdict{Decision: DecisionAllow, RequestID: fmt.Sprintf("req%d", n)}, nil
	}
	rec := &recordingRecorder{}
	prov := &derivProvider{
		writeIDs: [][]string{{"recA"}, {"recB"}},
		readOut:  []Record{{ID: "recA"}},
	}
	m := &Memory{provider: prov, rec: rec, session: "s", gate: gate,
		written: map[string]string{}, readHits: map[string]bool{}}
	ctx := context.Background()

	if _, err := m.Write(ctx, "ns", []Record{{}}); err != nil { // write1 -> node s:req1
		t.Fatalf("write1: %v", err)
	}
	if _, err := m.Read(ctx, "ns", Query{}); err != nil { // read surfaces recA (from write1)
		t.Fatalf("read: %v", err)
	}
	if _, err := m.Write(ctx, "ns", []Record{{}}); err != nil { // write2 -> node s:req3
		t.Fatalf("write2: %v", err)
	}

	if len(rec.got) != 2 {
		t.Fatalf("recorded %d mutations, want 2", len(rec.got))
	}
	if len(rec.got[0].Parents) != 0 {
		t.Fatalf("write1 parents = %v, want none (a root)", rec.got[0].Parents)
	}
	if len(rec.got[1].Parents) != 1 || rec.got[1].Parents[0] != "s:req1" {
		t.Fatalf("write2 parents = %v, want [s:req1] (derived from the read of recA)", rec.got[1].Parents)
	}
}

// fakeProvider is a MemoryProvider that records the order of operations against
// it, and optionally implements Snapshotter, so a test can prove the governed
// write path's ordering without a real backend.
type fakeProvider struct {
	class RollbackClass
	calls *[]string
	snap  bool // also implement Snapshotter
}

func (f *fakeProvider) Name() string         { return "fake" }
func (f *fakeProvider) Class() RollbackClass { return f.class }

func (f *fakeProvider) Read(context.Context, string, Query) ([]Record, error) {
	*f.calls = append(*f.calls, "read")
	return nil, nil
}

func (f *fakeProvider) Write(context.Context, string, []Record) (WriteRef, error) {
	*f.calls = append(*f.calls, "write")
	return WriteRef{IDs: []string{"r1"}}, nil
}

// snapProvider embeds fakeProvider and adds Snapshotter.
type snapProvider struct{ *fakeProvider }

func (s snapProvider) Branch(context.Context, string) (string, string, error) {
	*s.calls = append(*s.calls, "branch")
	return "cp-1", "dig-1", nil
}
func (s snapProvider) Restore(context.Context, string, string) (string, error) { return "dig-1", nil }

// recordingRecorder captures the mutations handed to it.
type recordingRecorder struct{ got []Mutation }

func (r *recordingRecorder) Record(_ context.Context, m Mutation) error {
	r.got = append(r.got, m)
	return nil
}

func allow(context.Context, ToolCall) (Verdict, error) {
	return Verdict{Decision: DecisionAllow, RequestID: "req-1"}, nil
}
func deny(context.Context, ToolCall) (Verdict, error) {
	return Verdict{Decision: DecisionDeny, Reasoning: "policy"}, nil
}

// TestGovernedWriteSnapshotsBeforeMutating: for a snapshot-class provider, the
// governed write must branch before it writes, so the undo handle predates the
// change, and must record a snapshot-class node carrying that checkpoint.
func TestGovernedWriteSnapshotsBeforeMutating(t *testing.T) {
	var calls []string
	rec := &recordingRecorder{}
	m := &Memory{
		provider: snapProvider{&fakeProvider{class: ClassSnapshot, calls: &calls}},
		rec:      rec,
		gate:     allow,
	}
	ref, err := m.Write(context.Background(), "ns", []Record{{ID: "r1"}})
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if len(calls) != 2 || calls[0] != "branch" || calls[1] != "write" {
		t.Fatalf("order = %v, want [branch write]", calls)
	}
	if ref.Checkpoint != "cp-1" {
		t.Fatalf("checkpoint = %q, want cp-1", ref.Checkpoint)
	}
	if len(rec.got) != 1 || rec.got[0].Class != ClassSnapshot || rec.got[0].Checkpoint != "cp-1" {
		t.Fatalf("recorded node = %+v, want one snapshot node with cp-1", rec.got)
	}
	if rec.got[0].CheckpointDigest != "dig-1" {
		t.Fatalf("node CheckpointDigest = %q, want dig-1 (pre-image captured at branch)", rec.got[0].CheckpointDigest)
	}
	if rec.got[0].RequestID != "req-1" {
		t.Fatalf("node RequestID = %q, want req-1 (threaded from the verdict)", rec.got[0].RequestID)
	}
}

// TestGovernedWriteDeniedNeverTouchesProvider: a non-allow verdict must stop the
// write before the provider or the recorder is reached.
func TestGovernedWriteDeniedNeverTouchesProvider(t *testing.T) {
	var calls []string
	rec := &recordingRecorder{}
	m := &Memory{
		provider: &fakeProvider{class: ClassSnapshot, calls: &calls},
		rec:      rec,
		gate:     deny,
	}
	_, err := m.Write(context.Background(), "ns", []Record{{ID: "r1"}})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if len(calls) != 0 {
		t.Fatalf("provider was touched on a denied write: %v", calls)
	}
	if len(rec.got) != 0 {
		t.Fatalf("a denied write recorded a node: %+v", rec.got)
	}
}

// TestSnapshotProviderWithoutCheckpointDowngradesToCompensate: a snapshot-class
// provider that is not a Snapshotter cannot restore, so the recorded node must
// fall back to compensate rather than claim a snapshot it cannot honor.
func TestSnapshotProviderWithoutCheckpointDowngradesToCompensate(t *testing.T) {
	var calls []string
	rec := &recordingRecorder{}
	m := &Memory{
		provider: &fakeProvider{class: ClassSnapshot, calls: &calls}, // no Snapshotter
		rec:      rec,
		gate:     allow,
	}
	if _, err := m.Write(context.Background(), "ns", []Record{{ID: "r1"}}); err != nil {
		t.Fatalf("write: %v", err)
	}
	if len(rec.got) != 1 || rec.got[0].Class != ClassCompensate {
		t.Fatalf("recorded node = %+v, want one compensate node (no checkpoint captured)", rec.got)
	}
}
