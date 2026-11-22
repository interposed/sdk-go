package cred

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// Operator is the solo / local default source: the operator holds the secrets and
// releases them per request after checking a per-agent grant. It is the
// credential-plane equivalent of the `local` memory provider - the
// batteries-included default before a bring-your-own custodian (OpenBao, a cloud
// KMS, Vaultwarden) is wired.
//
// Scope, honestly: this reference implementation keeps secrets in memory, set by
// the operator out of band. It proves the seam - per-agent grants, freshness
// verification, just-in-time release, fingerprint-only audit - not the at-rest
// custody. A real operator deployment seals these with the operator's own key,
// held where no agent can reach it; a compliance deployment points a KMS/OpenBao
// source at the same interface instead. Nothing here is ever handed to an agent.
type Operator struct {
	mu      sync.RWMutex
	secrets map[string]string          // target -> secret
	grants  map[string]map[string]bool // agent subject -> set of allowed targets
	attach  func(secret string) (header, value string)
	now     func() time.Time
}

// Option configures an Operator source.
type Option func(*Operator)

// WithAttach sets how a released secret is attached to the outbound request. The
// default is a bearer token in the Authorization header; a provider that wants a
// different header or scheme supplies its own.
func WithAttach(f func(secret string) (header, value string)) Option {
	return func(o *Operator) {
		if f != nil {
			o.attach = f
		}
	}
}

// NewOperator returns an empty operator source. Load it with Put and Grant.
func NewOperator(opts ...Option) *Operator {
	o := &Operator{
		secrets: map[string]string{},
		grants:  map[string]map[string]bool{},
		attach:  bearerAttach,
		now:     time.Now,
	}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

func bearerAttach(secret string) (string, string) { return "Authorization", "Bearer " + secret }

// Put sets the secret for a target (owner-side configuration, never from an
// agent). Replacing a target's secret rotates it.
func (o *Operator) Put(target, secret string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.secrets[target] = secret
}

// Provision stores the secret for a target (Put), satisfying Provisioner.
func (o *Operator) Provision(_ context.Context, target, secret string) error {
	o.Put(target, secret)
	return nil
}

// Grant allows an agent subject to obtain the credential for a target. Without a
// grant, Release fails closed - the grant is the per-agent decision the source
// owns, the same shape as the rollback namespace grants.
func (o *Operator) Grant(subject, target string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.grants[subject] == nil {
		o.grants[subject] = map[string]bool{}
	}
	o.grants[subject][target] = true
}

// Name is the stable source id.
func (o *Operator) Name() string { return "operator" }

// Kind labels this as the operator-held default.
func (o *Operator) Kind() SourceKind { return KindOperator }

// Release verifies the agent's grant and the request's freshness, then returns
// the injection the broker attaches at egress. The secret itself is never
// returned as something to keep: only the header/value to apply once, plus a
// fingerprint for the audit record.
func (o *Operator) Release(_ context.Context, req CredentialRequest) (Injection, error) {
	if req.Agent.Subject == "" || req.Target == "" {
		return Injection{}, fmt.Errorf("cred: release needs an agent subject and a target")
	}
	// Freshness: if a proof is supplied, it must be live and bound to this target,
	// so a captured identity cannot be replayed later for an idle agent. A v0
	// caller with no proof is allowed, but the proof path is enforced when present.
	if !req.Proof.zero() {
		if req.Proof.Target != req.Target || !o.now().Before(req.Proof.ExpiresAt) {
			return Injection{}, ErrStaleProof
		}
	}

	o.mu.RLock()
	allowed := o.grants[req.Agent.Subject][req.Target]
	secret, have := o.secrets[req.Target]
	o.mu.RUnlock()

	if !allowed {
		return Injection{}, fmt.Errorf("%w: %s -> %s", ErrNoGrant, req.Agent.Subject, req.Target)
	}
	if !have {
		return Injection{}, fmt.Errorf("cred: no secret configured for target %q", req.Target)
	}

	header, value := o.attach(secret)
	return Injection{
		Header:      header,
		Value:       value,
		Fingerprint: fingerprint(secret),
		TTL:         0, // operator-held secrets are static until rotated
	}, nil
}

// Fingerprint is the exported form of fingerprint, for owner-side code that must
// show a secret is set without revealing it (e.g. a redacted provisioning view).
func Fingerprint(secret string) string { return fingerprint(secret) }

// fingerprint is the first 12 hex chars of the secret's SHA-256 - enough to
// correlate two independent witnesses (broker and tool) that the same credential
// was used, never enough to reconstruct it.
func fingerprint(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])[:12]
}

var (
	_ CredentialSource = (*Operator)(nil)
	_ Provisioner      = (*Operator)(nil)
)
