package interpose

import (
	"context"
	"errors"
	"testing"
)

// fakeSpawner records spawn calls and returns a scripted handle.
type fakeSpawner struct {
	calls   []string
	handle  ProcessHandle
	spawnEr error
}

func (f *fakeSpawner) Name() string { return "process" }
func (f *fakeSpawner) Spawn(_ context.Context, name string, args []string) (ProcessHandle, error) {
	f.calls = append(f.calls, name)
	return f.handle, f.spawnEr
}

// TestProcessSpawnRecordsCompensateNode: a governed spawn records a Compensate
// node whose inverse kills the process, targeted at the resulting pid.
func TestProcessSpawnRecordsCompensateNode(t *testing.T) {
	rec := &recordingRecorder{}
	prov := &fakeSpawner{handle: ProcessHandle{PID: 4321, Target: "process:4321", Inverse: `{"pid":4321}`}}
	pc := &Process{prov: prov, rec: rec, session: "s", gate: allowGate("req1")}

	pid, err := pc.Spawn(context.Background(), "sleep", "300")
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if pid != 4321 {
		t.Fatalf("pid = %d, want 4321", pid)
	}
	if len(prov.calls) != 1 || prov.calls[0] != "sleep" {
		t.Fatalf("spawn calls = %v, want [sleep]", prov.calls)
	}
	if len(rec.got) != 1 {
		t.Fatalf("recorded %d mutations, want 1", len(rec.got))
	}
	m := rec.got[0]
	if m.Capability != ProcessExecute || m.Target != "process:4321" || m.Class != ClassCompensate {
		t.Fatalf("node = %+v, want process.execute process:4321 compensate", m)
	}
	if m.Inverse != `{"pid":4321}` {
		t.Fatalf("inverse = %q, want the kill handle", m.Inverse)
	}
}

// TestProcessSpawnDeniedBlocks: a non-allow verdict blocks the spawn before the
// provider starts anything.
func TestProcessSpawnDeniedBlocks(t *testing.T) {
	rec := &recordingRecorder{}
	prov := &fakeSpawner{handle: ProcessHandle{PID: 1}}
	gate := func(context.Context, ToolCall) (Verdict, error) {
		return Verdict{Decision: DecisionDeny, Reasoning: "policy"}, nil
	}
	pc := &Process{prov: prov, rec: rec, session: "s", gate: gate}

	_, err := pc.Spawn(context.Background(), "sleep", "300")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("denied spawn err = %v, want ErrDenied", err)
	}
	if len(prov.calls) != 0 {
		t.Fatalf("a denied spawn started a process: %v", prov.calls)
	}
	if len(rec.got) != 0 {
		t.Fatalf("a denied spawn recorded a node")
	}
}
