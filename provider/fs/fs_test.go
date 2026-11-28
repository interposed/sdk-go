package fs

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestBranchRestoreOverwrite(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p, err := New(filepath.Join(dir, "ckpt"))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	path := filepath.Join(dir, "code.txt")
	if err := os.WriteFile(path, []byte("original\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}

	checkpoint, digest, err := p.Branch(ctx, path)
	if err != nil {
		t.Fatalf("branch: %v", err)
	}
	if checkpoint == "" || digest == "" || digest == absentDigest {
		t.Fatalf("branch of existing file: ckpt=%q digest=%q", checkpoint, digest)
	}

	// Simulate the write that follows the snapshot.
	if err := os.WriteFile(path, []byte("MODIFIED\n"), 0o644); err != nil {
		t.Fatalf("overwrite: %v", err)
	}

	got, err := p.Restore(ctx, path, checkpoint)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got != digest {
		t.Fatalf("restore digest %q != recorded pre-image %q (unverified restore)", got, digest)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "original\n" {
		t.Fatalf("file not restored: %q", b)
	}
}

func TestBranchRestoreNewFileDeletes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p, _ := New(filepath.Join(dir, "ckpt"))
	path := filepath.Join(dir, "new.txt") // does not exist yet

	checkpoint, digest, err := p.Branch(ctx, path)
	if err != nil {
		t.Fatalf("branch absent: %v", err)
	}
	if digest != absentDigest {
		t.Fatalf("pre-image of a new file should be absent, got %q", digest)
	}

	// The write that creates the file.
	if err := os.WriteFile(path, []byte("created\n"), 0o644); err != nil {
		t.Fatalf("create: %v", err)
	}

	got, err := p.Restore(ctx, path, checkpoint)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got != absentDigest {
		t.Fatalf("restore of an absence checkpoint should report absent, got %q", got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("restoring a new-file write should delete it; stat err=%v", err)
	}
}

func TestRestoreRejectsEmptyCheckpoint(t *testing.T) {
	p, _ := New(t.TempDir())
	if _, err := p.Restore(context.Background(), "/tmp/x", ""); err == nil {
		t.Fatal("restore should reject an empty checkpoint ref")
	}
}
