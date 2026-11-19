package interpose

import (
	"context"
	"fmt"
)

// VCSProvider is the capability the VCS client needs from a version-control
// backend: a stable name (for the rollback target), Branch/Restore (to
// checkpoint and restore HEAD), and Commit (the forward operation). The git
// provider implements it; so could a jj or hg backend.
type VCSProvider interface {
	Name() string
	Snapshotter
	// Commit stages and commits the working tree, returning the new HEAD.
	Commit(ctx context.Context, repo, message string) (head string, err error)
}

// VCS is a governed client for rollbackable version-control commits. Every
// Commit is decided by the daemon, the pre-commit HEAD is checkpointed before
// the commit, the commit is made, and the mutation is recorded so the rollback
// graph can reset the branch back - the same decide/snapshot/perform/record
// order as a file or memory write.
//
// A commit is recorded under the filesystem.write capability: a commit mutates
// the repository on disk (its objects and refs), and reusing that capability
// keeps the rollback plane within the fixed ACS capability set. The Tool and
// Target ("git:<repo>") carry that it was a version-control change specifically.
//
// It governs the cooperative path: an agent (or a `vcs` CLI a launcher points a
// session at) that commits through this client. Capturing a session's NATIVE
// `git commit` run over Bash is a governor-side snapshot, a separate step; this
// is the recorder and the restore machinery it feeds.
type VCS struct {
	prov    VCSProvider
	rec     MutationRecorder
	session string
	gate    func(ctx context.Context, tc ToolCall) (Verdict, error)
}

// VCS returns a governed version-control client backed by a VCS provider.
func (c *Client) VCS(p VCSProvider) *VCS {
	rec := c.recorder
	if rec == nil {
		rec = noopRecorder{}
	}
	return &VCS{prov: p, rec: rec, session: c.session, gate: c.Do}
}

// Commit governs, checkpoints HEAD, commits, then records the commit. A refused
// commit never touches the repo. If HEAD cannot be checkpointed the commit is
// refused rather than made un-reversibly: a governed commit that promises
// rollback must be restorable, so a failed checkpoint fails closed.
func (v *VCS) Commit(ctx context.Context, repo, message string) (string, error) {
	target := v.prov.Name() + ":" + repo
	verdict, err := v.gate(ctx, ToolCall{
		Capability: FilesystemWrite,
		Tool:       v.prov.Name(),
		Operation:  "commit",
		Target:     target,
		Session:    v.session,
	})
	if err != nil {
		return "", err
	}
	if !verdict.Allowed() {
		return "", fmt.Errorf("%w: %s", ErrDenied, verdict.Reasoning)
	}

	// Checkpoint the pre-commit HEAD before mutating. Fail closed: no restorable
	// checkpoint means no governed commit.
	checkpoint, digest, serr := v.prov.Branch(ctx, repo)
	if serr != nil {
		return "", fmt.Errorf("checkpoint before commit: %w", serr)
	}

	head, cerr := v.prov.Commit(ctx, repo, message)
	if cerr != nil {
		return "", cerr
	}

	// Record the mutation (Snapshot class): the graph can reset HEAD to the
	// pre-commit checkpoint. Hash is the new HEAD, so the node names what it made.
	_ = v.rec.Record(ctx, Mutation{
		Capability:       FilesystemWrite,
		Target:           target,
		Class:            ClassSnapshot,
		Checkpoint:       checkpoint,
		CheckpointDigest: digest,
		Hash:             head,
		RequestID:        verdict.RequestID,
		Session:          v.session,
	})
	return head, nil
}
