package interpose

import (
	"context"
	"errors"
	"testing"
)

// rbProvider is a MemoryProvider that also implements Snapshotter and
// Compensator, with controllable restore digest and compensation error, so the
// executor's verify-and-stop behavior can be pinned without a daemon.
type rbProvider struct {
	restoreDigest string
	restoreErr    error
	compErr       error
	calls         []string
}

func (p *rbProvider) Name() string         { return "rb" }
func (p *rbProvider) Class() RollbackClass { return ClassSnapshot }
func (p *rbProvider) Read(context.Context, string, Query) ([]Record, error) {
	return nil, nil
}
func (p *rbProvider) Write(context.Context, string, []Record) (WriteRef, error) {
	return WriteRef{}, nil
}
func (p *rbProvider) Branch(context.Context, string) (string, string, error) {
	return "cp", "dig", nil
}
func (p *rbProvider) Restore(_ context.Context, _ns, cp string) (string, error) {
	p.calls = append(p.calls, "restore:"+cp)
	return p.restoreDigest, p.restoreErr
}
func (p *rbProvider) Invert(context.Context, WriteRef) (string, error) { return "inv", nil }
func (p *rbProvider) Compensate(_ context.Context, _ns, inv, _ string) error {
	p.calls = append(p.calls, "compensate:"+inv)
	return p.compErr
}

// TestApplyStepsVerifiesRestoreAndHaltsOnFailure covers the three executor
// outcomes: a clean plan applies every step; a restore whose digest does not
// match the recorded pre-image halts and is reported; and a stuck compensation
// halts while keeping the steps already undone.
func TestApplyStepsVerifiesRestoreAndHaltsOnFailure(t *testing.T) {
	ctx := context.Background()

	// Clean: compensate then verified restore, both applied in order.
	clean := &rbProvider{restoreDigest: "D"}
	steps := []PlanStep{
		{NodeID: "n2", Class: "compensate", Inverse: "undo:9", IdempotencyKey: "n2:compensate"},
		{NodeID: "n1", Class: "snapshot", Checkpoint: "cp-1", CheckpointDigest: "D"},
	}
	rep := applySteps(ctx, steps, only(clean))
	if len(rep.Applied) != 2 || len(rep.Failed) != 0 {
		t.Fatalf("clean plan: applied=%v failed=%v, want both applied", rep.Applied, rep.Failed)
	}

	// Restore digest mismatch: the step that cannot be verified halts the plan.
	bad := &rbProvider{restoreDigest: "WRONG"}
	mism := applySteps(ctx, []PlanStep{{NodeID: "n1", Class: "snapshot", Checkpoint: "cp-1", CheckpointDigest: "D"}}, only(bad))
	if len(mism.Applied) != 0 || len(mism.Failed) != 1 || mism.Failed[0].NodeID != "n1" {
		t.Fatalf("digest mismatch: applied=%v failed=%v, want one failure on n1", mism.Applied, mism.Failed)
	}

	// Stuck compensation: the restore before it stays applied, the plan halts.
	stuck := &rbProvider{restoreDigest: "D", compErr: errors.New("remote refused")}
	halt := applySteps(ctx, []PlanStep{
		{NodeID: "n1", Class: "snapshot", Checkpoint: "cp-1", CheckpointDigest: "D"},
		{NodeID: "n2", Class: "compensate", Inverse: "undo:9", IdempotencyKey: "n2:compensate"},
	}, only(stuck))
	if len(halt.Applied) != 1 || halt.Applied[0] != "n1" || len(halt.Failed) != 1 || halt.Failed[0].NodeID != "n2" {
		t.Fatalf("stuck compensation: applied=%v failed=%v, want n1 applied and n2 failed", halt.Applied, halt.Failed)
	}
}

// TestApplyStepsFailsClosedOnUnknownClass proves an unrecognized reversal class
// halts the plan and is reported, rather than being silently skipped while the
// session is reported reversed.
func TestApplyStepsFailsClosedOnUnknownClass(t *testing.T) {
	rep := applySteps(context.Background(),
		[]PlanStep{{NodeID: "n1", Class: "teleport", Target: "x:ns"}},
		only(&rbProvider{}))
	if len(rep.Applied) != 0 || len(rep.Failed) != 1 || rep.Failed[0].NodeID != "n1" {
		t.Fatalf("unknown class should fail closed, got %+v", rep)
	}
}
