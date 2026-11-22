// Package cred is the credential plane: the bring-your-own custody seam for the
// secrets an agent's calls need. It is the same shape as the memory plane - a
// local-first default plus an interface anyone can implement for their own
// backend - applied to credentials instead of memory.
//
// The principle is CB4A Model A (the Credential Broker for Agents draft): the
// agent holds NOTHING - no API key, not even a bearer token. At the moment of an
// outbound call, a broker at the egress boundary asks a CredentialSource to
// release the credential for that one request, scoped to the agent's verified
// identity, and injects it just-in-time; the agent never sees it and cannot leak
// it. interposed never holds the master key: the source (operator-held, OpenBao,
// a cloud KMS, ...) decides per agent, so a genuine agent without a grant is
// refused by the source, not by a broker rule.
//
// What interposed standardizes (this package): the CredentialSource interface,
// the agent identity a source authorizes against, the freshness proof that keeps
// a captured identity from being replayed, and the injection shape (what the
// broker attaches at egress, and the fingerprint it audits - never the secret).
// What the user brings: the custodian behind the interface. We do not dictate the
// stack; Operator here is the batteries-included default, the credential-plane
// equivalent of the `local` memory provider.
package cred

import (
	"context"
	"errors"
	"time"
)

// SourceKind labels a source's backend, for config and display. It is not an
// allow-list: a new backend is a new implementation, not a new constant here.
type SourceKind string

const (
	KindOperator    SourceKind = "operator"    // operator-held: the solo default
	KindOpenBao     SourceKind = "openbao"      // OpenBao (KV + Transit + PKI)
	KindKMS         SourceKind = "kms"          // a cloud KMS (AWS/GCP/Azure) as KEK custodian
	KindVaultwarden SourceKind = "vaultwarden"  // a Vaultwarden/Bitwarden organization
)

// AgentIdentity is the verified identity a source authorizes against: the agent's
// own attested identity (its enrolled subject and the proof-of-possession key it
// just signed with), never a shared secret. The source decides per identity, the
// way a vault that knows who is asking decides, which is what lets a compromised
// broker get only what the live agent may read.
type AgentIdentity struct {
	Subject    string // the enrolled agent subject
	Thumbprint string // the PoP key thumbprint that proved possession on this call
	Session    string // the session this request belongs to
}

// FreshnessProof proves a release request is live, not a replay of a captured
// identity. The broker at the egress boundary mints it per request; a source
// SHOULD verify it so a harvested token cannot be replayed later to pull
// credentials while the agent is idle. A zero proof means "none supplied".
type FreshnessProof struct {
	JTI       string    // single-use id
	Target    string    // bound to the target being requested
	ExpiresAt time.Time // short-lived (seconds); a release after this is refused
}

func (p FreshnessProof) zero() bool { return p.JTI == "" && p.ExpiresAt.IsZero() }

// CredentialRequest is one just-in-time request the broker makes on behalf of a
// verified agent, at the moment of an outbound call.
type CredentialRequest struct {
	Agent  AgentIdentity
	Target string // provider id + resource, e.g. "github.com" or "mem0:alice"
	Proof  FreshnessProof
}

// Injection is how a released credential attaches to the outbound request. The
// broker applies it at the egress boundary and zeroes it after the call; the
// agent never sees it. Only Fingerprint is ever logged.
type Injection struct {
	Header      string        // header to set, e.g. "Authorization"
	Value       string        // the value, e.g. "Bearer <token>" or "token <key>"
	Fingerprint string        // sha256 prefix of the secret, for audit - NEVER the secret
	TTL         time.Duration // how long the material is valid; do not cache beyond it
}

// CredentialSource is the bring-your-own custody seam. One implementation per
// backend a user already runs (operator-held, OpenBao, a cloud KMS, Vaultwarden,
// their own). interposed asks; the source decides and releases. This interface,
// not any backend, is what the SDK ships - exactly as MemoryProvider, not any
// vector store, is what the memory plane ships.
type CredentialSource interface {
	// Name is the stable source id used in config and audit.
	Name() string
	// Kind labels the backend for display.
	Kind() SourceKind
	// Release returns the injection for one request, authorizing the agent. It
	// MUST refuse a target the agent holds no grant for (ErrNoGrant), and SHOULD
	// refuse a missing or expired freshness proof (ErrStaleProof) so a captured
	// identity cannot be replayed. It never returns the secret to the caller as
	// data to keep - only the injection the broker applies once, at egress.
	Release(ctx context.Context, req CredentialRequest) (Injection, error)
}

// Provisioner is a source that can be loaded, owner-side, with the secrets it
// releases and the per-agent grants that authorize them. The operator source and
// the KMS source both implement it (Put/Seal + Grant). The broker never provisions;
// only the owner's control plane does, out of band from any agent.
type Provisioner interface {
	// Provision stores (or rotates) the secret for a target: a plain store for the
	// operator source, an envelope seal for a KMS source.
	Provision(ctx context.Context, target, secret string) error
	// Grant authorizes an agent subject to obtain the credential for a target.
	Grant(subject, target string)
}

// BlobSealer is a KEK-custodian source that can export a secret as a portable,
// at-rest-safe sealed blob and re-import it later. interposed uses it so a daemon
// holds only sealed blobs at rest: the secret is sealed with the custodian's KEK
// at provision time, persisted as an opaque blob, and unwrapped (via the
// custodian) only at release. The plaintext never touches disk. The operator
// source is NOT a BlobSealer - it has no KEK, so its secrets stay in memory only.
type BlobSealer interface {
	// SealToBlob seals the secret for a target and returns the portable blob to
	// persist; the plaintext is not recoverable from it without the custodian.
	SealToBlob(ctx context.Context, target, secret string) (blob []byte, err error)
	// LoadBlob re-imports a previously sealed blob so Release can unwrap it, with
	// no plaintext and no fresh seal.
	LoadBlob(target string, blob []byte) error
}

// Unwrapper is the optional capability of a KEK-custodian source (a cloud KMS or
// OpenBao Transit). interposed holds the envelope-encrypted secret and the source
// only unwraps the per-write data-encryption key, authorized per request and
// bound to the agent + target, so a key sealed for one agent cannot be opened for
// another and the source never sees the credential payload. This is the Mode-3
// posture from the credential-broker work: a compromised broker cannot bulk-
// decrypt the store, only what it is authorized for, right now, for one row.
type Unwrapper interface {
	// UnwrapDEK authorizes and unwraps one wrapped data-encryption key, bound to
	// the encryption context so a DEK sealed for one owner cannot be opened for
	// another. The source authenticates the request as the agent; it never sees
	// the ciphertext the DEK protects.
	UnwrapDEK(ctx context.Context, wrappedDEK []byte, bind EncryptionContext) (dek []byte, err error)
}

// EncryptionContext binds a wrapped DEK to its owner and resource (the KMS/Transit
// "encryption context" / additional authenticated data). The custodian checks it
// on every unwrap, so ciphertext cannot be moved between agents or resources.
type EncryptionContext struct {
	Owner    string // HMAC(agent subject): the row's owner binding
	Resource string // the target the credential is for
}

var (
	// ErrNoGrant: the agent has no grant for the requested target. Fail closed.
	ErrNoGrant = errors.New("cred: agent has no grant for target")
	// ErrStaleProof: the freshness proof is missing, expired, or names a
	// different target - the request may be a replay, so it is refused.
	ErrStaleProof = errors.New("cred: freshness proof missing, expired, or mismatched")
)
