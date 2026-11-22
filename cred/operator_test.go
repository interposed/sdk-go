package cred

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestReleaseInjectsForGrantedAgent(t *testing.T) {
	o := NewOperator()
	o.Put("github.com", "ghp_realsecret")
	o.Grant("research-agent", "github.com")

	inj, err := o.Release(context.Background(), CredentialRequest{
		Agent:  AgentIdentity{Subject: "research-agent", Session: "s1"},
		Target: "github.com",
	})
	if err != nil {
		t.Fatalf("release: %v", err)
	}
	if inj.Header != "Authorization" || inj.Value != "Bearer ghp_realsecret" {
		t.Fatalf("injection = %q: %q, want Authorization: Bearer ghp_realsecret", inj.Header, inj.Value)
	}
	// The fingerprint must identify the secret without being reversible to it.
	want := hex.EncodeToString(func() []byte { h := sha256.Sum256([]byte("ghp_realsecret")); return h[:] }())[:12]
	if inj.Fingerprint != want {
		t.Fatalf("fingerprint = %q, want %q", inj.Fingerprint, want)
	}
	if inj.Fingerprint == "ghp_realsecret" {
		t.Fatal("fingerprint is the secret itself")
	}
}

func TestReleaseRefusesUngrantedTarget(t *testing.T) {
	o := NewOperator()
	o.Put("github.com", "ghp_realsecret")
	// No grant for this agent.
	_, err := o.Release(context.Background(), CredentialRequest{
		Agent:  AgentIdentity{Subject: "rogue-agent"},
		Target: "github.com",
	})
	if !errors.Is(err, ErrNoGrant) {
		t.Fatalf("release err = %v, want ErrNoGrant (fail closed on no grant)", err)
	}
}

func TestReleaseRefusesStaleProof(t *testing.T) {
	fixed := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	o := NewOperator()
	o.now = func() time.Time { return fixed }
	o.Put("github.com", "s")
	o.Grant("a", "github.com")

	// Expired proof.
	_, err := o.Release(context.Background(), CredentialRequest{
		Agent:  AgentIdentity{Subject: "a"},
		Target: "github.com",
		Proof:  FreshnessProof{JTI: "j1", Target: "github.com", ExpiresAt: fixed.Add(-time.Second)},
	})
	if !errors.Is(err, ErrStaleProof) {
		t.Fatalf("expired proof err = %v, want ErrStaleProof", err)
	}

	// Proof bound to a different target (a replay against another resource).
	_, err = o.Release(context.Background(), CredentialRequest{
		Agent:  AgentIdentity{Subject: "a"},
		Target: "github.com",
		Proof:  FreshnessProof{JTI: "j2", Target: "slack.com", ExpiresAt: fixed.Add(time.Minute)},
	})
	if !errors.Is(err, ErrStaleProof) {
		t.Fatalf("mismatched-target proof err = %v, want ErrStaleProof", err)
	}

	// A live, matching proof is accepted.
	if _, err := o.Release(context.Background(), CredentialRequest{
		Agent:  AgentIdentity{Subject: "a"},
		Target: "github.com",
		Proof:  FreshnessProof{JTI: "j3", Target: "github.com", ExpiresAt: fixed.Add(time.Minute)},
	}); err != nil {
		t.Fatalf("live proof should be accepted: %v", err)
	}
}

func TestWithAttachCustomHeader(t *testing.T) {
	o := NewOperator(WithAttach(func(secret string) (string, string) {
		return "X-Api-Key", secret
	}))
	o.Put("mem0:alice", "m0_key")
	o.Grant("a", "mem0:alice")
	inj, err := o.Release(context.Background(), CredentialRequest{
		Agent:  AgentIdentity{Subject: "a"},
		Target: "mem0:alice",
	})
	if err != nil {
		t.Fatalf("release: %v", err)
	}
	if inj.Header != "X-Api-Key" || inj.Value != "m0_key" {
		t.Fatalf("custom attach = %q: %q, want X-Api-Key: m0_key", inj.Header, inj.Value)
	}
}
