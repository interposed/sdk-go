package interpose

import (
	"context"
	"errors"
	"testing"
)

// fakeVCS records the order of operations and lets a test script the checkpoint
// and commit results, so the governed commit path's ordering and fail-closed
// behavior can be pinned without a real git repo.
type fakeVCS struct {
	calls      []string
	checkpoint string
	digest     string
	branchErr  error
	commitErr  error
}

func (f *fakeVCS) Name() string { return "git" }
func (f *fakeVCS) Branch(context.Context, string) (string, string, error) {
	f.calls = append(f.calls, "branch")
	return f.checkpoint, f.digest, f.branchErr
}
func (f *fakeVCS) Restore(context.Context, string, string) (string, error) {
	f.calls = append(f.calls, "restore")
	return f.digest, nil
}
func (f *fakeVCS) Commit(context.Context, string, string) (string, error) {
	f.calls = append(f.calls, "commit")
	return "newhead", f.commitErr
}

func allowGate(id string) func(context.Context, ToolCall) (Verdict, error) {
	return func(context.Context, ToolCall) (Verdict, error) {
		return Verdict{Decision: DecisionAllow, RequestID: id}, nil
	}
}

// TestVCSCommitRecordsSnapshotNode: a governed commit checkpoints HEAD before it
// commits, and records a Snapshot node carrying the pre-commit checkpoint so the
// graph can reset the branch back.
func TestVCSCommitRecordsSnapshotNode(t *testing.T) {
	rec := &recordingRecorder{}
	prov := &fakeVCS{checkpoint: "abc123", digest: "abc123"}
	v := &VCS{prov: prov, rec: rec, session: "s", gate: allowGate("req1")}

	head, err := v.Commit(context.Background(), "/repo", "msg")
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if head != "newhead" {
		t.Fatalf("head = %q, want newhead", head)
	}
	// Checkpoint must be taken BEFORE the commit.
	if len(prov.calls) != 2 || prov.calls[0] != "branch" || prov.calls[1] != "commit" {
		t.Fatalf("call order = %v, want [branch commit]", prov.calls)
	}
	if len(rec.got) != 1 {
		t.Fatalf("recorded %d mutations, want 1", len(rec.got))
	}
	m := rec.got[0]
	if m.Capability != FilesystemWrite || m.Target != "git:/repo" || m.Class != ClassSnapshot {
		t.Fatalf("node = %+v, want filesystem.write git:/repo snapshot", m)
	}
	if m.Checkpoint != "abc123" || m.CheckpointDigest != "abc123" || m.Hash != "newhead" {
		t.Fatalf("node undo handle = %+v, want checkpoint abc123 / head newhead", m)
	}
}

// TestVCSCommitFailsClosedOnCheckpoint: if HEAD cannot be checkpointed, the
// commit is refused rather than made un-reversibly, and nothing is recorded.
func TestVCSCommitFailsClosedOnCheckpoint(t *testing.T) {
	rec := &recordingRecorder{}
	prov := &fakeVCS{branchErr: errors.New("boom")}
	v := &VCS{prov: prov, rec: rec, session: "s", gate: allowGate("req1")}

	if _, err := v.Commit(context.Background(), "/repo", "msg"); err == nil {
		t.Fatal("commit should fail closed when the checkpoint fails")
	}
	for _, c := range prov.calls {
		if c == "commit" {
			t.Fatal("commit ran despite a failed checkpoint (not fail-closed)")
		}
	}
	if len(rec.got) != 0 {
		t.Fatalf("recorded %d mutations on a failed-closed commit, want 0", len(rec.got))
	}
}

// TestVCSCommitDeniedBlocks: a non-allow verdict blocks the commit before any
// checkpoint or commit touches the repo.
func TestVCSCommitDeniedBlocks(t *testing.T) {
	rec := &recordingRecorder{}
	prov := &fakeVCS{checkpoint: "abc", digest: "abc"}
	gate := func(context.Context, ToolCall) (Verdict, error) {
		return Verdict{Decision: DecisionDeny, Reasoning: "policy"}, nil
	}
	v := &VCS{prov: prov, rec: rec, session: "s", gate: gate}

	_, err := v.Commit(context.Background(), "/repo", "msg")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("denied commit err = %v, want ErrDenied", err)
	}
	if len(prov.calls) != 0 {
		t.Fatalf("a denied commit touched the repo: %v", prov.calls)
	}
}
