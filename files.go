package interpose

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

// FileSnapshotter is the capability the Files client needs from a filesystem
// provider: a stable name (for the rollback target) plus Branch/Restore. The fs
// provider implements it; so can a CoW/reflink or git-backed backend.
type FileSnapshotter interface {
	Name() string
	Snapshotter
}

// Files is a governed client for rollbackable file writes. Every Write is
// decided by the daemon, the pre-image is checkpointed before the file changes,
// the file is written, and the mutation is recorded so the rollback graph can
// restore it - the same decide/snapshot/perform/record order as a memory write,
// for the filesystem.write capability.
//
// It does not try to capture a session's native editor: it is the governed path
// a cooperative agent (or a `files` CLI a launcher points a session at) writes
// through. Capturing an arbitrary tool's file writes is a governor-side snapshot,
// a separate step; this is the recorder and the restore machinery it feeds.
type Files struct {
	prov    FileSnapshotter
	rec     MutationRecorder
	session string
	gate    func(ctx context.Context, tc ToolCall) (Verdict, error)
}

// Files returns a governed file client backed by a filesystem snapshot provider.
func (c *Client) Files(p FileSnapshotter) *Files {
	rec := c.recorder
	if rec == nil {
		rec = noopRecorder{}
	}
	return &Files{prov: p, rec: rec, session: c.session, gate: c.Do}
}

// Write governs, snapshots, performs, then records a file write. A refused write
// never touches the file. If the pre-image cannot be checkpointed the write is
// refused rather than performed un-reversibly: a governed write that promises
// rollback must be restorable, so a failed snapshot fails closed.
func (f *Files) Write(ctx context.Context, path string, content []byte, perm os.FileMode) error {
	target := f.prov.Name() + ":" + path
	v, err := f.gate(ctx, ToolCall{
		Capability: FilesystemWrite,
		Tool:       f.prov.Name(),
		Operation:  "write",
		Target:     target,
		Session:    f.session,
	})
	if err != nil {
		return err
	}
	if !v.Allowed() {
		return fmt.Errorf("%w: %s", ErrDenied, v.Reasoning)
	}

	// Snapshot the pre-image before mutating. Fail closed: no restorable
	// checkpoint means no governed write.
	checkpoint, digest, serr := f.prov.Branch(ctx, path)
	if serr != nil {
		return fmt.Errorf("snapshot before write: %w", serr)
	}

	if perm == 0 {
		perm = 0o644
	}
	if err := os.WriteFile(path, content, perm); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	// Record the mutation (Snapshot class): the graph can restore the pre-image.
	post := sha256.Sum256(content)
	_ = f.rec.Record(ctx, Mutation{
		Capability:       FilesystemWrite,
		Target:           target,
		Class:            ClassSnapshot,
		Checkpoint:       checkpoint,
		CheckpointDigest: digest,
		Hash:             hex.EncodeToString(post[:]),
		RequestID:        v.RequestID,
		Session:          f.session,
	})
	return nil
}
