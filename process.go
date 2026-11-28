package interpose

import (
	"context"
	"fmt"
)

// ProcessHandle is what a process provider returns for a spawned process: the
// pid, the rollback target ("process:<pid>"), and the encoded kill inverse the
// recorder stores so the executor can terminate it later.
type ProcessHandle struct {
	PID     int
	Target  string
	Inverse string
}

// ProcessSpawner is the capability the Process client needs from a process
// backend: a stable name (for the rollback target) and Spawn, which starts the
// process detached and returns the handle. The process provider implements it.
type ProcessSpawner interface {
	Name() string
	Spawn(ctx context.Context, name string, args []string) (ProcessHandle, error)
}

// Process is a governed client for rollbackable process spawns. Every Spawn is
// decided by the daemon, the process is started, and the mutation is recorded as
// a Compensate node so the rollback graph can KILL it if it is still running.
//
// A spawn is recorded under the process.execute capability. Honest scope: this
// reverses a still-live process by terminating it; a process that already ran to
// completion cannot be un-run, and its side effects (files, egress) are their own
// rollback nodes. It governs the cooperative path - an agent (or a `process` CLI
// a launcher points a session at) that spawns through this client.
type Process struct {
	prov    ProcessSpawner
	rec     MutationRecorder
	session string
	gate    func(ctx context.Context, tc ToolCall) (Verdict, error)
}

// Process returns a governed process client backed by a process provider.
func (c *Client) Process(p ProcessSpawner) *Process {
	rec := c.recorder
	if rec == nil {
		rec = noopRecorder{}
	}
	return &Process{prov: p, rec: rec, session: c.session, gate: c.Do}
}

// Spawn governs then starts a process, and records it as a Compensate node whose
// inverse terminates it. A refused spawn never starts the process. The gate
// decides on the command; the recorded node targets the resulting pid, so a
// later rollback kills that specific instance (guarded against pid reuse by the
// provider).
func (pc *Process) Spawn(ctx context.Context, name string, args ...string) (int, error) {
	verdict, err := pc.gate(ctx, ToolCall{
		Capability: ProcessExecute,
		Tool:       pc.prov.Name(),
		Operation:  "spawn",
		Target:     pc.prov.Name() + ":" + name,
		Session:    pc.session,
	})
	if err != nil {
		return 0, err
	}
	if !verdict.Allowed() {
		return 0, fmt.Errorf("%w: %s", ErrDenied, verdict.Reasoning)
	}

	h, err := pc.prov.Spawn(ctx, name, args)
	if err != nil {
		return 0, err
	}

	_ = pc.rec.Record(ctx, Mutation{
		Capability: ProcessExecute,
		Target:     h.Target,
		Class:      ClassCompensate,
		Inverse:    h.Inverse,
		RequestID:  verdict.RequestID,
		Session:    pc.session,
	})
	return h.PID, nil
}
