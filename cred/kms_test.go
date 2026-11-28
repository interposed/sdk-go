package cred

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

var errBadWrap = errors.New("fakeKMS: context mismatch")

// fakeKMS mimics a real KMS: it binds the wrapped DEK to the encryption context
// and refuses to unwrap under a different one (the AAD check).
type fakeKMS struct{}

func (fakeKMS) GenerateDEK(_ context.Context, bind EncryptionContext) ([]byte, []byte, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, err
	}
	meta, _ := json.Marshal(bind)
	wrapped := append(append([]byte{byte(len(meta))}, meta...), dek...)
	return dek, wrapped, nil
}
func (fakeKMS) UnwrapDEK(_ context.Context, wrapped []byte, bind EncryptionContext) ([]byte, error) {
	if len(wrapped) < 1 {
		return nil, errBadWrap
	}
	n := int(wrapped[0])
	if len(wrapped) < 1+n+32 {
		return nil, errBadWrap
	}
	var got EncryptionContext
	_ = json.Unmarshal(wrapped[1:1+n], &got)
	if got != bind {
		return nil, errBadWrap
	}
	return wrapped[1+n:], nil
}

func TestKMSSealReleaseRoundTrip(t *testing.T) {
	k := NewKMS("aws-kms", KindKMS, "org1", fakeKMS{})
	if err := k.Seal(context.Background(), "github.com", "ghp_secret"); err != nil {
		t.Fatal(err)
	}
	k.Grant("agent-a", "github.com")
	inj, err := k.Release(context.Background(), CredentialRequest{Agent: AgentIdentity{Subject: "agent-a"}, Target: "github.com"})
	if err != nil {
		t.Fatal(err)
	}
	if inj.Header != "Authorization" || inj.Value != "Bearer ghp_secret" {
		t.Fatalf("injection = %q %q", inj.Header, inj.Value)
	}
	if inj.Fingerprint != fingerprint("ghp_secret") {
		t.Fatalf("fingerprint mismatch")
	}
}

func TestKMSNoGrantFailsClosed(t *testing.T) {
	k := NewKMS("aws-kms", KindKMS, "org1", fakeKMS{})
	_ = k.Seal(context.Background(), "github.com", "s")
	_, err := k.Release(context.Background(), CredentialRequest{Agent: AgentIdentity{Subject: "nope"}, Target: "github.com"})
	if !errors.Is(err, ErrNoGrant) {
		t.Fatalf("want ErrNoGrant, got %v", err)
	}
}

func TestKMSStaleProofRefused(t *testing.T) {
	k := NewKMS("aws-kms", KindKMS, "org1", fakeKMS{})
	_ = k.Seal(context.Background(), "github.com", "s")
	k.Grant("agent-a", "github.com")
	_, err := k.Release(context.Background(), CredentialRequest{
		Agent:  AgentIdentity{Subject: "agent-a"},
		Target: "github.com",
		Proof:  FreshnessProof{JTI: "x", Target: "github.com", ExpiresAt: time.Now().Add(-time.Second)},
	})
	if !errors.Is(err, ErrStaleProof) {
		t.Fatalf("want ErrStaleProof, got %v", err)
	}
}

func TestKMSBindingEnforced(t *testing.T) {
	_, wrapped, _ := fakeKMS{}.GenerateDEK(context.Background(), EncryptionContext{Owner: "org1", Resource: "github.com"})
	if _, err := (fakeKMS{}).UnwrapDEK(context.Background(), wrapped, EncryptionContext{Owner: "org1", Resource: "evil.com"}); err == nil {
		t.Fatal("unwrap under a different resource must fail")
	}
}
