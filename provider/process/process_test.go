package process

import (
	"context"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// alive reports whether pid is a genuinely running process. A zombie (state Z)
// counts as NOT alive: the process was killed but the test, being its parent,
// has not reaped it (in production the short-lived CLI exits and init reaps).
func alive(pid int) bool {
	out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	st := strings.TrimSpace(string(out))
	if err != nil || st == "" || strings.HasPrefix(st, "Z") {
		return false
	}
	return true
}

// TestSpawnThenCompensateKills: a spawned long-running process is terminated by
// Compensate, and the kill is confirmed.
func TestSpawnThenCompensateKills(t *testing.T) {
	ctx := context.Background()
	p := New(WithKillGrace(500 * time.Millisecond))

	h, err := p.Spawn(ctx, "sleep", []string{"300"})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Kill(h.PID, syscall.SIGKILL) })
	if !alive(h.PID) {
		t.Fatalf("spawned pid %d is not alive", h.PID)
	}
	if h.Target != "process:"+strconv.Itoa(h.PID) {
		t.Fatalf("target = %q, want process:%d", h.Target, h.PID)
	}

	ns := strconv.Itoa(h.PID)
	if err := p.Compensate(ctx, ns, h.Inverse, "k1"); err != nil {
		t.Fatalf("compensate: %v", err)
	}
	// Give the OS a beat to reap, then confirm dead.
	for i := 0; i < 40 && alive(h.PID); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(h.PID) {
		t.Fatalf("pid %d still alive after compensate", h.PID)
	}
}

// TestCompensateIdempotentOnDeadProcess: reversing an already-gone process is a
// success, not an error (a second rollback, or a process that already exited).
func TestCompensateIdempotentOnDeadProcess(t *testing.T) {
	ctx := context.Background()
	p := New(WithKillGrace(300 * time.Millisecond))
	h, err := p.Spawn(ctx, "sleep", []string{"300"})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	ns := strconv.Itoa(h.PID)
	if err := p.Compensate(ctx, ns, h.Inverse, "k1"); err != nil {
		t.Fatalf("first compensate: %v", err)
	}
	// Second compensate on the now-dead pid must still succeed.
	if err := p.Compensate(ctx, ns, h.Inverse, "k1"); err != nil {
		t.Fatalf("idempotent compensate: %v", err)
	}
}

// TestCompensateRefusesRetarget: the inverse's pid must match the step target, so
// a kill cannot be steered to a different pid.
func TestCompensateRefusesRetarget(t *testing.T) {
	ctx := context.Background()
	p := New()
	inv, _ := json.Marshal(inverse{PID: 4242, Ident: "x"})
	if err := p.Compensate(ctx, "9999", string(inv), "k1"); err == nil {
		t.Fatal("compensate should refuse an inverse whose pid != the target namespace")
	}
}

// TestCompensateSkipsRecycledPid: if the pid is alive but its identity differs
// from what was recorded (pid reused by another process), the kill is skipped and
// reported as reversed - never kill an innocent process.
func TestCompensateSkipsRecycledPid(t *testing.T) {
	ctx := context.Background()
	p := New()
	// A real, alive pid (this test process) but with a bogus recorded identity.
	self := syscall.Getpid()
	inv, _ := json.Marshal(inverse{PID: self, Ident: "not-the-real-identity"})
	if err := p.Compensate(ctx, strconv.Itoa(self), string(inv), "k1"); err != nil {
		t.Fatalf("compensate on a recycled pid should be a no-op success, got %v", err)
	}
	if !alive(self) {
		t.Fatal("compensate killed the test process on an identity mismatch (should have skipped)")
	}
}
