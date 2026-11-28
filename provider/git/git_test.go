package git

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// initRepo makes a throwaway git repo with one commit and returns its path.
func initRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q")
	run("config", "user.name", "t")
	run("config", "user.email", "t@t")
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("original\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	run("add", "-A")
	run("commit", "-q", "-m", "first")
	return dir
}

func headOf(t *testing.T, dir string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("rev-parse: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// TestBranchCommitRestore: checkpoint HEAD, commit a change, then restore moves
// the branch back to the pre-commit HEAD and the working tree with it.
func TestBranchCommitRestore(t *testing.T) {
	ctx := context.Background()
	dir := initRepo(t)
	p := New()

	before := headOf(t, dir)
	checkpoint, digest, err := p.Branch(ctx, dir)
	if err != nil {
		t.Fatalf("branch: %v", err)
	}
	if checkpoint != before || digest != before {
		t.Fatalf("checkpoint=%q digest=%q, want pre-commit HEAD %q", checkpoint, digest, before)
	}

	// The governed commit that follows the checkpoint.
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("MODIFIED\n"), 0o644); err != nil {
		t.Fatalf("edit: %v", err)
	}
	head, err := p.Commit(ctx, dir, "agent change")
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if head == before {
		t.Fatalf("commit did not advance HEAD (still %s)", before)
	}

	got, err := p.Restore(ctx, dir, checkpoint)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got != digest {
		t.Fatalf("restore HEAD %q != recorded pre-commit %q (unverified restore)", got, digest)
	}
	if h := headOf(t, dir); h != before {
		t.Fatalf("branch not reset: HEAD=%s want %s", h, before)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "f.txt"))
	if string(b) != "original\n" {
		t.Fatalf("working tree not restored: %q", b)
	}
}

// TestRestoreRejectsUnknownCheckpoint: a sha that is not a commit in this repo is
// the retarget guard's job to refuse, not reset to.
func TestRestoreRejectsUnknownCheckpoint(t *testing.T) {
	ctx := context.Background()
	dir := initRepo(t)
	p := New()
	bogus := "0123456789012345678901234567890123456789"
	if _, err := p.Restore(ctx, dir, bogus); err == nil {
		t.Fatal("restore should refuse a checkpoint that is not a commit in the repo")
	}
}

func TestRestoreRejectsEmptyCheckpoint(t *testing.T) {
	dir := initRepo(t)
	if _, err := New().Restore(context.Background(), dir, ""); err == nil {
		t.Fatal("restore should reject an empty checkpoint ref")
	}
}
