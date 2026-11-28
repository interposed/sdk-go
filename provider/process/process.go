// Package process is a process-spawn compensation provider: it records a spawned
// process so a rollback can KILL it if it is still running. It is Compensate-class
// (logical undo - there is nothing to "restore"), keyless, and needs no account.
//
// Honest scope: a process cannot be un-run. What this reverses is the part that
// is still true at rollback time - the process is still alive - by terminating
// it. Anything the process already DID (files it wrote, bytes it sent) is not
// this node's concern; those are their own rollback nodes under their own
// capabilities. A process that already exited is a no-op to "reverse" (success).
//
// PID reuse is the hazard: by the time a rollback runs, the PID may belong to an
// unrelated process. So the spawn captures a cheap identity (start time +
// command) and the kill refuses to act unless the live PID still matches it - a
// recycled PID is treated as "already gone", never killed.
package process

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	interpose "github.com/interposed/sdk-go"
)

// Provider spawns processes under governance and kills them on rollback.
type Provider struct {
	// killGrace is how long to wait after SIGTERM before escalating to SIGKILL.
	killGrace time.Duration
}

// Option configures the provider.
type Option func(*Provider)

// WithKillGrace sets how long a terminate waits after SIGTERM before SIGKILL.
func WithKillGrace(d time.Duration) Option {
	return func(p *Provider) {
		if d > 0 {
			p.killGrace = d
		}
	}
}

// New returns a process provider.
func New(opts ...Option) *Provider {
	p := &Provider{killGrace: 2 * time.Second}
	for _, o := range opts {
		o(p)
	}
	return p
}

// Name is the provider id used in the rollback target ("process:<pid>").
func (p *Provider) Name() string { return "process" }

// Class declares logical undo: a spawn is reversed by killing a still-live
// process, not by restoring anything.
func (p *Provider) Class() interpose.RollbackClass { return interpose.ClassCompensate }

// Read is unused: the process provider is reversal-only (resolved to Compensate).
func (p *Provider) Read(context.Context, string, interpose.Query) ([]interpose.Record, error) {
	return nil, nil
}

// Write is unused: a governed spawn goes through the Process client, which calls
// Spawn. The provider never writes records.
func (p *Provider) Write(context.Context, string, []interpose.Record) (interpose.WriteRef, error) {
	return interpose.WriteRef{}, fmt.Errorf("process: provider is reversal-only; spawn through the Process client")
}

// inverse is the kill handle recorded for a spawn: the pid to kill and the
// identity that pins it, so a recycled pid is not mistaken for the original.
type inverse struct {
	PID   int    `json:"pid"`
	Ident string `json:"ident"`
}

// Spawn starts the process detached (its own process group, parent released, so
// it outlives the launcher) and returns the handle the Process client records:
// the pid, the rollback target, and the encoded kill inverse.
func (p *Provider) Spawn(ctx context.Context, name string, args []string) (interpose.ProcessHandle, error) {
	cmd := exec.Command(name, args...)
	// New process group + released parent: the spawned process is independent of
	// the short-lived launcher, and killing the launcher never cascades to it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return interpose.ProcessHandle{}, fmt.Errorf("process: spawn %q: %w", name, err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release() // do not wait; let it run independently

	inv := inverse{PID: pid, Ident: identity(pid)}
	encoded, err := json.Marshal(inv)
	if err != nil {
		return interpose.ProcessHandle{}, fmt.Errorf("process: encode inverse: %w", err)
	}
	return interpose.ProcessHandle{
		PID:     pid,
		Target:  p.Name() + ":" + strconv.Itoa(pid),
		Inverse: string(encoded),
	}, nil
}

// Invert satisfies the Compensator interface but is unused: the kill inverse is
// captured at spawn time (the pid and its identity), not derived from a WriteRef.
func (p *Provider) Invert(context.Context, interpose.WriteRef) (string, error) {
	return "", fmt.Errorf("process: inverse is captured at spawn, not derived from a WriteRef")
}

// Compensate kills the spawned process if it is still the one we spawned. It is
// idempotent: a process that already exited, or a pid now belonging to a
// different process (recycled), is reported as reversed without killing anything.
//
// namespace is the step's target ("<pid>"); the inverse's pid MUST match it, so a
// kill cannot be retargeted to a pid other than the one the step declares.
func (p *Provider) Compensate(_ context.Context, namespace, encoded, _ string) error {
	var inv inverse
	if err := json.Unmarshal([]byte(encoded), &inv); err != nil {
		return fmt.Errorf("process: decode inverse: %w", err)
	}
	if strconv.Itoa(inv.PID) != strings.TrimSpace(namespace) {
		return fmt.Errorf("process: inverse pid %d does not match target %q (retarget refused)", inv.PID, namespace)
	}

	cur := identity(inv.PID)
	if cur == "" {
		return nil // already gone: nothing to reverse
	}
	if cur != inv.Ident {
		return nil // pid recycled into a different process: never kill an innocent
	}

	// It is still our process. SIGTERM, then escalate to SIGKILL if it lingers.
	_ = syscall.Kill(inv.PID, syscall.SIGTERM)
	deadline := time.Now().Add(p.killGrace)
	for time.Now().Before(deadline) {
		if identity(inv.PID) != inv.Ident {
			return nil // exited cleanly
		}
		time.Sleep(50 * time.Millisecond)
	}
	if identity(inv.PID) == inv.Ident {
		_ = syscall.Kill(inv.PID, syscall.SIGKILL)
		// Give the kernel a moment to reap, then confirm.
		for i := 0; i < 20; i++ {
			if identity(inv.PID) != inv.Ident {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
		}
		return fmt.Errorf("process: pid %d survived SIGKILL", inv.PID)
	}
	return nil
}

// identity returns a cheap fingerprint of a live pid (start time + command), or
// "" if the pid is not running. Two processes that happen to reuse a pid will
// differ in start time, so a recycled pid is distinguishable from the original.
func identity(pid int) string {
	// -o lstart,command is portable across macOS and Linux ps. The pid alone is
	// not enough (reuse); lstart (start time) pins the specific process.
	out, err := exec.Command("ps", "-o", "lstart=,command=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

var (
	_ interpose.MemoryProvider = (*Provider)(nil)
	_ interpose.Compensator    = (*Provider)(nil)
)
