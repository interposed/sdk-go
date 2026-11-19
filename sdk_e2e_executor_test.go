package interpose

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/interposed/sdk-go/vault"
)

// TestE2E_StandingExecutorLoop proves the full confused-deputy-safe rollback
// loop end to end against a real `interposed up` daemon: an agent records a
// batch of governed memory writes, an operator requests the session be reversed,
// and the STANDING EXECUTOR path - poll /rollback/requested, dispatch by the
// target's provider namespace through the registry, lease the provider credential
// from the box-local sealed vault for the apply, undo each node, report the
// result - actually reverses every write and clears the request.
//
// Unlike TestE2E_RollbackAgainstDaemon (which calls Rollback against a provider
// handed in directly), this drives RunPendingRollbacks, the loop the executor
// binary runs: provider from the registry, credential from the vault, trigger
// from the operator queue. It is the "request -> executor -> provider undo" proof.
//
// Deliberately modest - 15 records, one pass, no external provider account - so
// it exercises the plumbing without a heavy write load. Skipped unless
// INTERPOSED_BIN points at an interposed binary:
//
//	GOWORK=off go build -o /tmp/interposed ../interposed/cmd/interposed
//	INTERPOSED_BIN=/tmp/interposed GOWORK=off go test -run TestE2E_StandingExecutorLoop -v
func TestE2E_StandingExecutorLoop(t *testing.T) {
	bin := os.Getenv("INTERPOSED_BIN")
	if bin == "" {
		t.Skip("set INTERPOSED_BIN to an interposed binary to run the live executor-loop e2e")
	}
	dir := t.TempDir()
	const addr = "127.0.0.1:7437"
	const session = "exec-loop"
	const recordCount = 15
	const sealedKey = "memfake-credential-v1" // the "provider key" the executor must lease

	cmd := exec.Command(bin, "up", "--listen", addr, "--posture", "observe", "--state", dir)
	cmd.Env = append(os.Environ(), "HOME="+dir)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	token := readToken(t, stderr)
	waitReady(t, addr, token)

	ctx := context.Background()
	c, err := New("exec-e2e",
		WithAddr(addr),
		WithSession(session),
		WithDaemonRecorder(),
		WithKeyFile(filepath.Join(dir, "agent.key")),
	)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if err := c.EnrollSelf(ctx, token); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	// Rollbacks are opt-in: the operator turns them on. Without this the executor
	// queue stays empty and a request is refused - prove the opt-in gate is in the
	// path, not bypassed.
	if code := opPost(t, addr, token, "/api/rollbacks", `{"enabled":true}`); code != http.StatusOK {
		t.Fatalf("enable rollbacks: status %d", code)
	}

	// The executor's credential source: a box-local sealed vault holding the
	// provider key under its ref. The agent never sees this; only the executor
	// leases it, for the length of one apply.
	vdir := filepath.Join(dir, "vault")
	br, err := vault.OpenLocal(vdir)
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	if err := br.Put("memfake", sealedKey); err != nil {
		t.Fatalf("seal provider key: %v", err)
	}

	// The provider is reached only through the registry, and built only from the
	// leased secret. The factory asserts it actually received the sealed key, so a
	// green run proves the vault -> executor lease path carried the credential.
	fake := newMemFake()
	var factoryGotSecret string
	reg := NewRegistry().Register("memfake", "memfake", func(secret string) (MemoryProvider, error) {
		factoryGotSecret = secret
		if secret != sealedKey {
			return nil, fmt.Errorf("executor built the provider without the leased credential (got %q)", secret)
		}
		return fake, nil
	})

	// Record a modest batch of governed writes. Each is one /acs decision + one
	// provider write + one rollback node (distinct request ids), so the session
	// holds recordCount reversible nodes.
	mem := c.Memory(fake)
	for i := 0; i < recordCount; i++ {
		id := fmt.Sprintf("rec-%02d", i)
		if _, err := mem.Write(ctx, "ns1", []Record{{ID: id, Data: []byte("v-" + id)}}); err != nil {
			t.Fatalf("governed write %d: %v", i, err)
		}
	}
	if got, _ := fake.Read(ctx, "ns1", Query{}); len(got) != recordCount {
		t.Fatalf("provider should hold %d rows after writes, has %d", recordCount, len(got))
	}

	// Piece-1 integration: the operator sees the session as reversible with the
	// right step count, without recalling a session id from the Observatory.
	sessions := operatorSessions(t, addr, token)
	row, ok := sessions[session]
	if !ok {
		t.Fatalf("session %q absent from operator reversible list: %v", session, sessions)
	}
	if int(row["reversible_steps"].(float64)) != recordCount {
		t.Fatalf("operator shows %v reversible steps, want %d", row["reversible_steps"], recordCount)
	}

	// The operator requests the reversal. Nothing runs yet; the request is queued
	// for the executor's next poll.
	if code := opPost(t, addr, token, "/api/rollback/request", `{"session":"`+session+`"}`); code != http.StatusOK {
		t.Fatalf("request rollback: status %d", code)
	}

	// The standing-executor pass: poll the queue, dispatch by namespace, lease the
	// key, undo each node, report the result. This is the loop the executor binary
	// runs on a ticker; one pass reverses the whole session.
	reports, err := c.RunPendingRollbacks(ctx, reg, br)
	if err != nil {
		t.Fatalf("executor pass: %v", err)
	}
	if len(reports) != 1 {
		t.Fatalf("want 1 session report, got %d: %+v", len(reports), reports)
	}
	rep := reports[0]
	if rep.Session != session {
		t.Fatalf("report session = %q, want %q", rep.Session, session)
	}
	if len(rep.Failed) != 0 || rep.BlockedBy != "" {
		t.Fatalf("rollback did not fully apply: failed=%v blockedBy=%q", rep.Failed, rep.BlockedBy)
	}
	if len(rep.Applied) != recordCount {
		t.Fatalf("applied %d nodes, want %d: %+v", len(rep.Applied), recordCount, rep)
	}

	// The effect: every write reversed at the provider.
	if got, _ := fake.Read(ctx, "ns1", Query{}); len(got) != 0 {
		t.Fatalf("executor did not reverse the writes: %d rows remain", len(got))
	}
	// The credential path: the provider was built from the leased secret.
	if factoryGotSecret != sealedKey {
		t.Fatalf("provider factory did not receive the leased credential (got %q)", factoryGotSecret)
	}
	// The queue: a clean run clears the request, so it is not re-run forever.
	pending, err := c.PendingRollbacks(ctx)
	if err != nil {
		t.Fatalf("pending after rollback: %v", err)
	}
	for _, s := range pending {
		if s == session {
			t.Fatalf("session %q still queued after a clean rollback", session)
		}
	}
	t.Logf("executor-loop e2e ok: wrote %d, executor reversed applied=%d, request cleared", recordCount, len(rep.Applied))
}

// TestE2E_LaunchedSessionMemoryRecorded proves the launcher contract: an enrolled
// agent, the launcher's environment, and the real `memory` binary calling a BARE
// `memory save` (identity from env, no flags) produce governed, recorded memory
// that the operator lists as reversible. It is the join a real Claude session
// takes - launch wires the env, the session calls `memory save`, and its memory
// becomes rollbackable. (The reversal mechanics themselves are proven by the
// executor-loop and local-provider tests.)
//
// Skipped unless INTERPOSED_BIN is set (see TestE2E_StandingExecutorLoop).
func TestE2E_LaunchedSessionMemoryRecorded(t *testing.T) {
	bin := os.Getenv("INTERPOSED_BIN")
	if bin == "" {
		t.Skip("set INTERPOSED_BIN to an interposed binary to run the launcher e2e")
	}
	dir := t.TempDir()
	const addr = "127.0.0.1:7439"
	const session = "launch-session"
	const subject = "launch-bot"

	cmd := exec.Command(bin, "up", "--listen", addr, "--posture", "observe", "--state", dir)
	cmd.Env = append(os.Environ(), "HOME="+dir)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	token := readToken(t, stderr)
	waitReady(t, addr, token)

	// Provision + enroll the session's agent, exactly as `launch` does.
	keyPath := filepath.Join(dir, "launch-bot.key")
	c, err := New(subject, WithAddr(addr), WithSubject(subject), WithKeyFile(keyPath))
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if err := c.EnrollSelf(context.Background(), token); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if code := opPost(t, addr, token, "/api/rollbacks", `{"enabled":true}`); code != http.StatusOK {
		t.Fatalf("enable rollbacks: status %d", code)
	}

	// Build the real memory binary and run it as a launched session would: the
	// identity comes from the environment `launch` sets, so the invocation carries
	// no identity flags.
	memBin := filepath.Join(dir, "memory")
	build := exec.Command("go", "build", "-o", memBin, "./cmd/memory")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build memory binary: %v\n%s", err, out)
	}
	storeDir := filepath.Join(dir, "memstore")
	sessionEnv := append(os.Environ(),
		"INTERPOSE_ADDR="+addr,
		"INTERPOSE_AGENT="+subject,
		"INTERPOSE_AGENT_KEY="+keyPath,
		"INTERPOSE_SESSION="+session,
		"INTERPOSE_MEMORY_STORE="+storeDir,
	)

	const saves = 3
	for i := 0; i < saves; i++ {
		save := exec.Command(memBin, "save", "--ns", "notes", "--id", fmt.Sprintf("n%d", i), "--data", fmt.Sprintf("remember %d", i))
		save.Env = sessionEnv
		if out, err := save.CombinedOutput(); err != nil {
			t.Fatalf("bare `memory save` %d failed: %v\n%s", i, err, out)
		}
	}

	// The read path works too, through the same governed floor.
	recall := exec.Command(memBin, "recall", "--ns", "notes")
	recall.Env = sessionEnv
	out, err := recall.CombinedOutput()
	if err != nil {
		t.Fatalf("`memory recall` failed: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("remember 0")) {
		t.Fatalf("recall did not return the saved data:\n%s", out)
	}

	// The operator lists the launched session as reversible - its memory is now
	// rollbackable, recorded under the enrolled agent.
	sessions := operatorSessions(t, addr, token)
	row, ok := sessions[session]
	if !ok {
		t.Fatalf("launched session %q not listed reversible: %v", session, sessions)
	}
	if int(row["reversible_steps"].(float64)) != saves {
		t.Fatalf("operator shows %v reversible steps, want %d", row["reversible_steps"], saves)
	}
	if row["agent"] != subject {
		t.Fatalf("session recorded under %v, want %q", row["agent"], subject)
	}
	t.Logf("launcher e2e ok: %d bare `memory save` calls recorded under %q, listed reversible by the operator", saves, subject)
}

// TestE2E_FileWriteRollback proves a file/code change is rollbackable through the
// same graph/plan/executor the memory path uses: a governed `files write`
// checkpoints the pre-image and records a filesystem.write Snapshot node; the
// operator lists it reversible; the executor restores the pre-image. Overwrite
// here (a new file would be deleted on restore, covered by the fs provider unit
// tests). Uses the real `files` and `executor` binaries, so no import cycle.
//
// Skipped unless INTERPOSED_BIN is set (see TestE2E_StandingExecutorLoop).
func TestE2E_FileWriteRollback(t *testing.T) {
	bin := os.Getenv("INTERPOSED_BIN")
	if bin == "" {
		t.Skip("set INTERPOSED_BIN to an interposed binary to run the file-rollback e2e")
	}
	dir := t.TempDir()
	const addr = "127.0.0.1:7440"
	const session = "file-session"
	const subject = "file-bot"

	cmd := exec.Command(bin, "up", "--listen", addr, "--posture", "observe", "--state", dir)
	cmd.Env = append(os.Environ(), "HOME="+dir)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	token := readToken(t, stderr)
	waitReady(t, addr, token)

	keyPath := filepath.Join(dir, "file-bot.key")
	c, err := New(subject, WithAddr(addr), WithSubject(subject), WithKeyFile(keyPath))
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if err := c.EnrollSelf(context.Background(), token); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if code := opPost(t, addr, token, "/api/rollbacks", `{"enabled":true}`); code != http.StatusOK {
		t.Fatalf("enable rollbacks: status %d", code)
	}

	// Build the real binaries.
	filesBin := filepath.Join(dir, "files")
	execBin := filepath.Join(dir, "executor")
	for _, b := range []struct{ out, pkg string }{{filesBin, "./cmd/files"}, {execBin, "./cmd/executor"}} {
		build := exec.Command("go", "build", "-o", b.out, b.pkg)
		build.Env = append(os.Environ(), "GOWORK=off")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b.pkg, err, out)
		}
	}

	// A file with original contents, then a governed overwrite through the floor.
	target := filepath.Join(dir, "code.txt")
	if err := os.WriteFile(target, []byte("original\n"), 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	ckptDir := filepath.Join(dir, "ckpt")
	env := append(os.Environ(),
		"INTERPOSE_ADDR="+addr,
		"INTERPOSE_AGENT="+subject,
		"INTERPOSE_AGENT_KEY="+keyPath,
		"INTERPOSE_SESSION="+session,
		"INTERPOSE_FS_CHECKPOINTS="+ckptDir,
	)
	w := exec.Command(filesBin, "write", target, "--data", "MODIFIED\n")
	w.Env = env
	if out, err := w.CombinedOutput(); err != nil {
		t.Fatalf("files write failed: %v\n%s", err, out)
	}
	if b, _ := os.ReadFile(target); string(b) != "MODIFIED\n" {
		t.Fatalf("file not written: %q", b)
	}

	// The operator lists the file change as reversible.
	row, ok := operatorSessions(t, addr, token)[session]
	if !ok {
		t.Fatalf("file session not listed reversible: %v", operatorSessions(t, addr, token))
	}
	caps, _ := row["capabilities"].([]any)
	if len(caps) != 1 || caps[0] != "filesystem.write" {
		t.Fatalf("capabilities = %v, want [filesystem.write]", row["capabilities"])
	}
	if int(row["reversible_steps"].(float64)) != 1 {
		t.Fatalf("reversible steps = %v, want 1", row["reversible_steps"])
	}

	// Request + reverse: the executor restores the pre-image.
	if code := opPost(t, addr, token, "/api/rollback/request", `{"session":"`+session+`"}`); code != http.StatusOK {
		t.Fatalf("request rollback: status %d", code)
	}
	ex := exec.Command(execBin, "run", "--once",
		"--subject", subject, "--key", keyPath, "--addr", addr,
		"--vault", filepath.Join(dir, "vault"), "--fs-checkpoints", ckptDir)
	if out, err := ex.CombinedOutput(); err != nil {
		t.Fatalf("executor run: %v\n%s", err, out)
	}

	if b, _ := os.ReadFile(target); string(b) != "original\n" {
		t.Fatalf("rollback did not restore the file: got %q", b)
	}
	t.Logf("file-rollback e2e ok: governed overwrite recorded, operator listed it, executor restored the pre-image")
}

// TestE2E_GitCommitRollback proves the version-control snapshot adapter end to
// end against a real daemon: a governed `vcs commit` checkpoints the pre-commit
// HEAD and records a filesystem.write snapshot node, the operator lists it
// reversible, and the executor resets the branch (and working tree) back to the
// pre-commit HEAD. Local only.
//
// Skipped unless INTERPOSED_BIN is set (see TestE2E_StandingExecutorLoop).
func TestE2E_GitCommitRollback(t *testing.T) {
	bin := os.Getenv("INTERPOSED_BIN")
	if bin == "" {
		t.Skip("set INTERPOSED_BIN to an interposed binary to run the git-rollback e2e")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	const addr = "127.0.0.1:7441"
	const session = "git-session"
	const subject = "git-bot"

	cmd := exec.Command(bin, "up", "--listen", addr, "--posture", "observe", "--state", dir)
	cmd.Env = append(os.Environ(), "HOME="+dir)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	token := readToken(t, stderr)
	waitReady(t, addr, token)

	keyPath := filepath.Join(dir, "git-bot.key")
	c, err := New(subject, WithAddr(addr), WithSubject(subject), WithKeyFile(keyPath))
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if err := c.EnrollSelf(context.Background(), token); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if code := opPost(t, addr, token, "/api/rollbacks", `{"enabled":true}`); code != http.StatusOK {
		t.Fatalf("enable rollbacks: status %d", code)
	}

	// Build the real binaries.
	vcsBin := filepath.Join(dir, "vcs")
	execBin := filepath.Join(dir, "executor")
	for _, b := range []struct{ out, pkg string }{{vcsBin, "./cmd/vcs"}, {execBin, "./cmd/executor"}} {
		build := exec.Command("go", "build", "-o", b.out, b.pkg)
		build.Env = append(os.Environ(), "GOWORK=off")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b.pkg, err, out)
		}
	}

	// A repo with one committed file (the pre-image), then an agent change.
	repo := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	git := func(args ...string) {
		t.Helper()
		g := exec.Command("git", append([]string{"-C", repo}, args...)...)
		g.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := g.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	git("config", "user.name", "t")
	git("config", "user.email", "t@t")
	tracked := filepath.Join(repo, "app.txt")
	if err := os.WriteFile(tracked, []byte("original\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	git("add", "-A")
	git("commit", "-q", "-m", "first")
	before, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("rev-parse: %v", err)
	}
	beforeHEAD := strings.TrimSpace(string(before))

	// Governed commit of the agent's change through the floor.
	if err := os.WriteFile(tracked, []byte("MODIFIED\n"), 0o644); err != nil {
		t.Fatalf("edit: %v", err)
	}
	env := append(os.Environ(),
		"INTERPOSE_ADDR="+addr,
		"INTERPOSE_AGENT="+subject,
		"INTERPOSE_AGENT_KEY="+keyPath,
		"INTERPOSE_SESSION="+session,
	)
	w := exec.Command(vcsBin, "commit", repo, "-m", "agent change")
	w.Env = env
	if out, err := w.CombinedOutput(); err != nil {
		t.Fatalf("vcs commit failed: %v\n%s", err, out)
	}
	after, _ := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if strings.TrimSpace(string(after)) == beforeHEAD {
		t.Fatalf("commit did not advance HEAD")
	}

	// The operator lists the commit as reversible under filesystem.write.
	row, ok := operatorSessions(t, addr, token)[session]
	if !ok {
		t.Fatalf("git session not listed reversible: %v", operatorSessions(t, addr, token))
	}
	caps, _ := row["capabilities"].([]any)
	if len(caps) != 1 || caps[0] != "filesystem.write" {
		t.Fatalf("capabilities = %v, want [filesystem.write]", row["capabilities"])
	}
	if int(row["reversible_steps"].(float64)) != 1 {
		t.Fatalf("reversible steps = %v, want 1", row["reversible_steps"])
	}

	// Request + reverse: the executor resets the branch to the pre-commit HEAD.
	if code := opPost(t, addr, token, "/api/rollback/request", `{"session":"`+session+`"}`); code != http.StatusOK {
		t.Fatalf("request rollback: status %d", code)
	}
	ex := exec.Command(execBin, "run", "--once",
		"--subject", subject, "--key", keyPath, "--addr", addr,
		"--vault", filepath.Join(dir, "vault"))
	if out, err := ex.CombinedOutput(); err != nil {
		t.Fatalf("executor run: %v\n%s", err, out)
	}

	head, _ := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if strings.TrimSpace(string(head)) != beforeHEAD {
		t.Fatalf("rollback did not reset HEAD: got %s want %s", strings.TrimSpace(string(head)), beforeHEAD)
	}
	if b, _ := os.ReadFile(tracked); string(b) != "original\n" {
		t.Fatalf("rollback did not restore the working tree: got %q", b)
	}
	t.Logf("git-rollback e2e ok: governed commit recorded, operator listed it, executor reset the branch to the pre-commit HEAD")
}

// TestE2E_ProcessSpawnRollback proves the process-spawn compensation adapter end
// to end against a real daemon: a governed `process spawn` starts a long-running
// process and records a process.execute compensate node, the operator lists it
// reversible, and the executor KILLS the process.
//
// Skipped unless INTERPOSED_BIN is set (see TestE2E_StandingExecutorLoop).
func TestE2E_ProcessSpawnRollback(t *testing.T) {
	bin := os.Getenv("INTERPOSED_BIN")
	if bin == "" {
		t.Skip("set INTERPOSED_BIN to an interposed binary to run the process-rollback e2e")
	}
	dir := t.TempDir()
	const addr = "127.0.0.1:7442"
	const session = "proc-session"
	const subject = "proc-bot"

	cmd := exec.Command(bin, "up", "--listen", addr, "--posture", "observe", "--state", dir)
	cmd.Env = append(os.Environ(), "HOME="+dir)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	token := readToken(t, stderr)
	waitReady(t, addr, token)

	keyPath := filepath.Join(dir, "proc-bot.key")
	c, err := New(subject, WithAddr(addr), WithSubject(subject), WithKeyFile(keyPath))
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if err := c.EnrollSelf(context.Background(), token); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if code := opPost(t, addr, token, "/api/rollbacks", `{"enabled":true}`); code != http.StatusOK {
		t.Fatalf("enable rollbacks: status %d", code)
	}

	procBin := filepath.Join(dir, "process")
	execBin := filepath.Join(dir, "executor")
	for _, b := range []struct{ out, pkg string }{{procBin, "./cmd/process"}, {execBin, "./cmd/executor"}} {
		build := exec.Command("go", "build", "-o", b.out, b.pkg)
		build.Env = append(os.Environ(), "GOWORK=off")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b.pkg, err, out)
		}
	}

	// Governed spawn of a long-running process through the floor.
	env := append(os.Environ(),
		"INTERPOSE_ADDR="+addr,
		"INTERPOSE_AGENT="+subject,
		"INTERPOSE_AGENT_KEY="+keyPath,
		"INTERPOSE_SESSION="+session,
	)
	w := exec.Command(procBin, "spawn", "--", "sleep", "300")
	w.Env = env
	out, err := w.CombinedOutput()
	if err != nil {
		t.Fatalf("process spawn failed: %v\n%s", err, out)
	}
	var pid int
	if _, err := fmt.Sscanf(string(out), "spawned pid %d", &pid); err != nil || pid == 0 {
		t.Fatalf("could not parse pid from %q: %v", out, err)
	}
	t.Cleanup(func() { _ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run() })
	if !procAlive(pid) {
		t.Fatalf("spawned pid %d is not alive", pid)
	}

	// The operator lists the spawn as reversible under process.execute.
	row, ok := operatorSessions(t, addr, token)[session]
	if !ok {
		t.Fatalf("process session not listed reversible: %v", operatorSessions(t, addr, token))
	}
	caps, _ := row["capabilities"].([]any)
	if len(caps) != 1 || caps[0] != "process.execute" {
		t.Fatalf("capabilities = %v, want [process.execute]", row["capabilities"])
	}

	// Request + reverse: the executor kills the process.
	if code := opPost(t, addr, token, "/api/rollback/request", `{"session":"`+session+`"}`); code != http.StatusOK {
		t.Fatalf("request rollback: status %d", code)
	}
	ex := exec.Command(execBin, "run", "--once",
		"--subject", subject, "--key", keyPath, "--addr", addr,
		"--vault", filepath.Join(dir, "vault"))
	if out, err := ex.CombinedOutput(); err != nil {
		t.Fatalf("executor run: %v\n%s", err, out)
	}

	for i := 0; i < 40 && procAlive(pid); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if procAlive(pid) {
		t.Fatalf("rollback did not kill pid %d", pid)
	}
	t.Logf("process-rollback e2e ok: governed spawn recorded, operator listed it, executor killed the process")
}

// procAlive reports whether pid is a genuinely running process (a zombie or an
// absent pid counts as not alive).
func procAlive(pid int) bool {
	out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	st := strings.TrimSpace(string(out))
	if err != nil || st == "" || strings.HasPrefix(st, "Z") {
		return false
	}
	return true
}

// operatorSessions fetches the operator reversible-sessions list (piece 1) and
// indexes it by session id.
func operatorSessions(t *testing.T, addr, token string) map[string]map[string]any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/rollback/sessions", nil)
	req.Header.Set("X-Operator-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("operator sessions: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		Sessions []map[string]any `json:"sessions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode sessions: %v", err)
	}
	m := map[string]map[string]any{}
	for _, s := range out.Sessions {
		if id, ok := s["session"].(string); ok {
			m[id] = s
		}
	}
	return m
}

// opPost sends an operator-token-gated POST (the api() wrapper) and returns the
// status code.
func opPost(t *testing.T, addr, token, path, body string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+path, bytes.NewReader([]byte(body)))
	req.Header.Set("X-Operator-Token", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("operator post %s: %v", path, err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}
