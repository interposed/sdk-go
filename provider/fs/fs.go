// Package fs is a filesystem snapshot provider: it checkpoints a file's
// pre-image before a governed write and restores it on rollback, so a file or
// code change is reversible through the same graph/plan/executor the memory
// providers use. It is Snapshot-class (physical undo), keyless, and needs no
// account - the reference backend for rollbackable file writes.
//
// A write to a NEW file has "absence" as its pre-image: restoring it deletes the
// file. A write that OVERWRITES captures the prior bytes: restoring rewrites
// them. Restore verifies the recorded pre-image digest, so a tampered or missing
// checkpoint is caught rather than trusted.
//
// Checkpoints are stored under one directory; the executor that reverses must be
// pointed at the SAME directory (its --fs-checkpoints must match the recorder's).
package fs

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	interpose "github.com/interposed/sdk-go"
)

// absentDigest is the pre-image digest of a file that did not exist before the
// write; restoring such a checkpoint deletes the file.
const absentDigest = "absent"

// Provider checkpoints and restores files.
type Provider struct {
	dir string
}

// New returns a provider storing checkpoints under dir (created 0700).
func New(dir string) (*Provider, error) {
	if dir == "" {
		return nil, fmt.Errorf("fs: checkpoint dir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("fs: create checkpoint dir: %w", err)
	}
	return &Provider{dir: dir}, nil
}

// Name is the provider id used in the rollback target ("fs:<path>").
func (p *Provider) Name() string { return "fs" }

// Class declares physical undo: a write is reversed by restoring the pre-image.
func (p *Provider) Class() interpose.RollbackClass { return interpose.ClassSnapshot }

// Read is unused: the fs provider is reversal-only (it is resolved by the
// executor to Restore, never to Read).
func (p *Provider) Read(context.Context, string, interpose.Query) ([]interpose.Record, error) {
	return nil, nil
}

// Write is unused: a governed file write goes through the Files client, which
// calls Branch then writes the file itself. The provider never writes content.
func (p *Provider) Write(context.Context, string, []interpose.Record) (interpose.WriteRef, error) {
	return interpose.WriteRef{}, fmt.Errorf("fs: provider is reversal-only; write files through the Files client")
}

// Branch captures path's pre-image before a write and returns a checkpoint ref
// plus the pre-image digest. A path that does not exist yet yields an absence
// checkpoint, so a later restore removes the file.
func (p *Provider) Branch(_ context.Context, path string) (checkpoint, digest string, err error) {
	id, err := newRef()
	if err != nil {
		return "", "", err
	}
	content, rerr := os.ReadFile(path)
	if os.IsNotExist(rerr) {
		if werr := os.WriteFile(p.marker(id), nil, 0o600); werr != nil {
			return "", "", fmt.Errorf("fs: write absence marker: %w", werr)
		}
		return id, absentDigest, nil
	}
	if rerr != nil {
		return "", "", fmt.Errorf("fs: read pre-image of %s: %w", path, rerr)
	}
	if werr := os.WriteFile(p.blob(id), content, 0o600); werr != nil {
		return "", "", fmt.Errorf("fs: store pre-image: %w", werr)
	}
	return id, sha256hex(content), nil
}

// Restore reverts path to the checkpoint and returns the digest the file has
// afterward, so the executor can verify the restore reproduced the recorded
// pre-image. An absence checkpoint deletes the file (and reports absentDigest).
// path is the step's own target; the checkpoint ref is opaque and never encodes
// a path, so a restore cannot be retargeted to a different file.
func (p *Provider) Restore(_ context.Context, path, checkpoint string) (digest string, err error) {
	if checkpoint == "" {
		return "", fmt.Errorf("fs: empty checkpoint ref")
	}
	if _, serr := os.Stat(p.marker(checkpoint)); serr == nil {
		if rerr := os.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
			return "", fmt.Errorf("fs: restore-to-absent remove %s: %w", path, rerr)
		}
		return absentDigest, nil
	}
	content, rerr := os.ReadFile(p.blob(checkpoint))
	if rerr != nil {
		return "", fmt.Errorf("fs: read checkpoint %s: %w", checkpoint, rerr)
	}
	if werr := os.WriteFile(path, content, 0o644); werr != nil {
		return "", fmt.Errorf("fs: restore %s: %w", path, werr)
	}
	return sha256hex(content), nil
}

func (p *Provider) blob(id string) string   { return filepath.Join(p.dir, id+".blob") }
func (p *Provider) marker(id string) string { return filepath.Join(p.dir, id+".absent") }

func newRef() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

var (
	_ interpose.MemoryProvider = (*Provider)(nil)
	_ interpose.Snapshotter    = (*Provider)(nil)
)
