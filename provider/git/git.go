// Package git is a version-control snapshot provider: it checkpoints a repo's
// HEAD before a governed commit and restores the branch to that commit on
// rollback, so an agent's commit is reversible through the same graph / plan /
// executor the memory and filesystem providers use. It is Snapshot-class
// (physical undo), keyless, and needs no account - the reference backend for
// rollbackable version-control changes.
//
// The checkpoint is the pre-commit HEAD sha. Restore moves the currently
// checked-out branch back to it (git reset --hard), so "roll this session's
// commit back" returns the working tree and history to where they were before
// the agent committed. Restore verifies the resulting HEAD against the recorded
// checkpoint, so a tampered or missing checkpoint is caught rather than trusted.
//
// Scope, stated honestly:
//   - LOCAL only. It rewrites a local branch; it does not touch a remote. A
//     commit that was already PUSHED is undone by rolling back locally and
//     pushing the rolled-back state as a NEW (revert-style) commit - a
//     non-destructive forward push that does not break anyone's pull - which is
//     a separate, later step, not this provider.
//   - It restores the currently checked-out branch. A session that commits on
//     one branch and is rolled back while another is checked out is out of
//     scope; the common case (commit, then roll back) is on the same branch.
package git

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"

	interpose "github.com/interposed/sdk-go"
)

// Provider checkpoints and restores a git repository's HEAD.
type Provider struct {
	authorName  string
	authorEmail string
}

// Option configures the provider.
type Option func(*Provider)

// WithAuthor sets the identity used for governed commits, so a commit does not
// fail on a box with no configured git user (CI, a fresh container).
func WithAuthor(name, email string) Option {
	return func(p *Provider) {
		if name != "" {
			p.authorName = name
		}
		if email != "" {
			p.authorEmail = email
		}
	}
}

// New returns a git snapshot provider.
func New(opts ...Option) *Provider {
	p := &Provider{authorName: "interposed-agent", authorEmail: "agent@interposed.local"}
	for _, o := range opts {
		o(p)
	}
	return p
}

// Name is the provider id used in the rollback target ("git:<repo>").
func (p *Provider) Name() string { return "git" }

// Class declares physical undo: a commit is reversed by restoring HEAD.
func (p *Provider) Class() interpose.RollbackClass { return interpose.ClassSnapshot }

// Read is unused: the git provider is reversal-only (resolved to Restore).
func (p *Provider) Read(context.Context, string, interpose.Query) ([]interpose.Record, error) {
	return nil, nil
}

// Write is unused: a governed commit goes through the VCS client, which calls
// Branch then Commit. The provider never writes records.
func (p *Provider) Write(context.Context, string, []interpose.Record) (interpose.WriteRef, error) {
	return interpose.WriteRef{}, fmt.Errorf("git: provider is reversal-only; commit through the VCS client")
}

// Branch captures repo's current HEAD before a commit and returns it as both the
// checkpoint ref and the pre-image digest (a commit sha is its own content
// address, so the ref and the digest a later restore is verified against are the
// same value). repo is the path to the working tree.
func (p *Provider) Branch(ctx context.Context, repo string) (checkpoint, digest string, err error) {
	if strings.TrimSpace(repo) == "" {
		return "", "", fmt.Errorf("git: repo path is required")
	}
	head, err := p.head(ctx, repo)
	if err != nil {
		return "", "", err
	}
	return head, head, nil
}

// Restore moves repo's currently checked-out branch back to the checkpoint
// commit and returns the resulting HEAD, so the executor can verify the restore
// reproduced the recorded pre-commit HEAD. repo is the step's own target; the
// checkpoint is a commit sha that MUST exist in that repo, so a restore cannot be
// steered to an arbitrary value or a different repository.
func (p *Provider) Restore(ctx context.Context, repo, checkpoint string) (digest string, err error) {
	if strings.TrimSpace(repo) == "" {
		return "", fmt.Errorf("git: repo path is required")
	}
	if strings.TrimSpace(checkpoint) == "" {
		return "", fmt.Errorf("git: empty checkpoint ref")
	}
	// The checkpoint must be a real commit object in THIS repo. This is the
	// retarget guard: a sha that does not exist here is refused rather than reset
	// to, so a rollback cannot move the branch to an attacker-chosen value.
	if _, err := p.git(ctx, repo, "cat-file", "-e", checkpoint+"^{commit}"); err != nil {
		return "", fmt.Errorf("git: checkpoint %s is not a commit in %s: %w", checkpoint, repo, err)
	}
	if _, err := p.git(ctx, repo, "reset", "--hard", checkpoint); err != nil {
		return "", fmt.Errorf("git: reset to %s: %w", checkpoint, err)
	}
	return p.head(ctx, repo)
}

// Commit stages every change in the working tree and commits it, returning the
// new HEAD. It is the forward operation the VCS client governs and records; the
// checkpoint taken just before it is what Restore returns to.
func (p *Provider) Commit(ctx context.Context, repo, message string) (head string, err error) {
	if strings.TrimSpace(message) == "" {
		return "", fmt.Errorf("git: commit message is required")
	}
	if _, err := p.git(ctx, repo, "add", "-A"); err != nil {
		return "", fmt.Errorf("git: stage: %w", err)
	}
	// Identity on the command, not the repo config, so a box with no configured
	// git user still commits and we do not mutate the user's global config.
	_, err = p.git(ctx, repo,
		"-c", "user.name="+p.authorName,
		"-c", "user.email="+p.authorEmail,
		"commit", "-m", message,
	)
	if err != nil {
		return "", fmt.Errorf("git: commit: %w", err)
	}
	return p.head(ctx, repo)
}

// head returns the full sha of repo's current HEAD.
func (p *Provider) head(ctx context.Context, repo string) (string, error) {
	out, err := p.git(ctx, repo, "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git: rev-parse HEAD: %w", err)
	}
	return strings.TrimSpace(out), nil
}

// git runs one git command in repo and returns stdout, with stderr folded into
// the error so a failure is legible.
func (p *Provider) git(ctx context.Context, repo string, args ...string) (string, error) {
	full := append([]string{"-C", repo}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s", msg)
	}
	return stdout.String(), nil
}

var (
	_ interpose.MemoryProvider = (*Provider)(nil)
	_ interpose.Snapshotter    = (*Provider)(nil)
)
