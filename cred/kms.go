package cred

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// KMSClient is the minimal KEK-custodian seam a cloud KMS (AWS, GCP, Azure) or
// OpenBao Transit implements: generate and unwrap a 256-bit data-encryption key,
// each call bound to an EncryptionContext so a key sealed for one owner/resource
// cannot be opened for another. The cloud SDK bindings live outside this package
// (so core stays dependency-free and testable); they implement exactly this.
type KMSClient interface {
	// GenerateDEK returns a fresh 32-byte data key: the plaintext for immediate
	// single use, and the wrapped form to store, bound to bind (AAD / encryption
	// context). The caller zeroes the plaintext after sealing.
	GenerateDEK(ctx context.Context, bind EncryptionContext) (plaintext, wrapped []byte, err error)
	// UnwrapDEK authorizes and unwraps one wrapped data key, bound to bind. The
	// KMS checks the binding, so ciphertext cannot be moved between owners or
	// resources. The custodian never sees the secret the DEK protects.
	UnwrapDEK(ctx context.Context, wrapped []byte, bind EncryptionContext) (plaintext []byte, err error)
}

// sealed is one envelope-encrypted secret: the wrapped DEK plus the AES-256-GCM
// ciphertext of the secret under that DEK. Only the wrapped DEK and ciphertext
// are ever at rest; the plaintext DEK lives only for the moment of a seal/open.
type sealed struct {
	wrappedDEK []byte
	nonce      []byte
	ct         []byte
	bind       EncryptionContext
}

// KMS is a KEK-custodian CredentialSource: interposed holds envelope-encrypted
// secrets, the cloud KMS only unwraps the per-write DEK (bound to the resource),
// and the plaintext is reconstructed for exactly one injection and never stored.
// This is the Mode-3 posture from the credential-broker work: a compromised
// broker cannot bulk-decrypt the store, only what it is authorized for, one row
// at a time. Per-agent authorization is the grant check this source owns; the
// KMS binding keeps a row from being opened for the wrong resource.
type KMS struct {
	name   string
	kind   SourceKind
	owner  string // the EncryptionContext owner binding (the org/operator), stable
	kc     KMSClient
	attach func(secret string) (header, value string)
	now    func() time.Time

	mu     sync.RWMutex
	store  map[string]sealed          // target -> sealed secret
	grants map[string]map[string]bool // agent subject -> allowed targets
}

// NewKMS builds a KEK-custodian source. kind is the backend label (KindKMS for a
// cloud KMS); owner is the stable EncryptionContext owner the DEKs bind to; kc is
// the cloud binding. Load it with Seal and Grant, owner-side.
func NewKMS(name string, kind SourceKind, owner string, kc KMSClient, opts ...Option) *KMS {
	k := &KMS{
		name: name, kind: kind, owner: owner, kc: kc,
		attach: bearerAttach, now: time.Now,
		store: map[string]sealed{}, grants: map[string]map[string]bool{},
	}
	// Reuse Operator's WithAttach shape: apply to a throwaway to extract the attach.
	if len(opts) > 0 {
		tmp := &Operator{attach: bearerAttach}
		for _, opt := range opts {
			opt(tmp)
		}
		k.attach = tmp.attach
	}
	return k
}

// Seal envelope-encrypts a secret for a target (owner-side configuration, never
// from an agent): it asks the KMS for a fresh DEK, AES-256-GCM encrypts the
// secret under it bound to {owner, target}, stores only the wrapped DEK + the
// ciphertext, and zeroes the plaintext DEK. Replacing a target rotates it.
func (k *KMS) Seal(ctx context.Context, target, secret string) error {
	if target == "" {
		return fmt.Errorf("cred: seal needs a target")
	}
	bind := EncryptionContext{Owner: k.owner, Resource: target}
	dek, wrapped, err := k.kc.GenerateDEK(ctx, bind)
	if err != nil {
		return fmt.Errorf("cred/kms: generate DEK: %w", err)
	}
	defer zero(dek)
	nonce, ct, err := gcmSeal(dek, []byte(secret), aad(bind))
	if err != nil {
		return fmt.Errorf("cred/kms: seal: %w", err)
	}
	k.mu.Lock()
	k.store[target] = sealed{wrappedDEK: wrapped, nonce: nonce, ct: ct, bind: bind}
	k.mu.Unlock()
	return nil
}

// Provision envelope-seals the secret for a target (Seal), satisfying Provisioner.
func (k *KMS) Provision(ctx context.Context, target, secret string) error {
	return k.Seal(ctx, target, secret)
}

// sealedBlob is the portable at-rest form of one sealed secret: the wrapped DEK
// and the AES-256-GCM ciphertext, with the binding. The plaintext cannot be
// recovered from it without the custodian unwrapping the DEK.
type sealedBlob struct {
	WrappedDEK []byte `json:"wrapped_dek"`
	Nonce      []byte `json:"nonce"`
	CT         []byte `json:"ct"`
	Owner      string `json:"owner"`
	Resource   string `json:"resource"`
}

// SealToBlob seals the secret and returns the portable blob to persist at rest.
func (k *KMS) SealToBlob(ctx context.Context, target, secret string) ([]byte, error) {
	if err := k.Seal(ctx, target, secret); err != nil {
		return nil, err
	}
	k.mu.RLock()
	s := k.store[target]
	k.mu.RUnlock()
	return json.Marshal(sealedBlob{WrappedDEK: s.wrappedDEK, Nonce: s.nonce, CT: s.ct, Owner: s.bind.Owner, Resource: s.bind.Resource})
}

// LoadBlob re-imports a previously sealed blob so Release can unwrap it, with no
// plaintext and no fresh custodian call until release.
func (k *KMS) LoadBlob(target string, blob []byte) error {
	var sb sealedBlob
	if err := json.Unmarshal(blob, &sb); err != nil {
		return err
	}
	k.mu.Lock()
	k.store[target] = sealed{wrappedDEK: sb.WrappedDEK, nonce: sb.Nonce, ct: sb.CT, bind: EncryptionContext{Owner: sb.Owner, Resource: sb.Resource}}
	k.mu.Unlock()
	return nil
}

// Grant allows an agent subject to obtain the credential for a target; without a
// grant Release fails closed, the same per-agent decision the operator source owns.
func (k *KMS) Grant(subject, target string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.grants[subject] == nil {
		k.grants[subject] = map[string]bool{}
	}
	k.grants[subject][target] = true
}

func (k *KMS) Name() string     { return k.name }
func (k *KMS) Kind() SourceKind { return k.kind }

// Release verifies the agent's grant and the request's freshness, asks the KMS to
// unwrap just this row's DEK (bound to the resource), decrypts the secret for one
// injection, and returns the header/value to attach plus a fingerprint. The
// plaintext DEK and secret are zeroed; nothing is kept.
func (k *KMS) Release(ctx context.Context, req CredentialRequest) (Injection, error) {
	if req.Agent.Subject == "" || req.Target == "" {
		return Injection{}, fmt.Errorf("cred: release needs an agent subject and a target")
	}
	if !req.Proof.zero() {
		if req.Proof.Target != req.Target || !k.now().Before(req.Proof.ExpiresAt) {
			return Injection{}, ErrStaleProof
		}
	}
	k.mu.RLock()
	allowed := k.grants[req.Agent.Subject][req.Target]
	s, have := k.store[req.Target]
	k.mu.RUnlock()
	if !allowed {
		return Injection{}, fmt.Errorf("%w: %s -> %s", ErrNoGrant, req.Agent.Subject, req.Target)
	}
	if !have {
		return Injection{}, fmt.Errorf("cred: no secret sealed for target %q", req.Target)
	}
	dek, err := k.kc.UnwrapDEK(ctx, s.wrappedDEK, s.bind)
	if err != nil {
		return Injection{}, fmt.Errorf("cred/kms: unwrap DEK: %w", err)
	}
	defer zero(dek)
	pt, err := gcmOpen(dek, s.nonce, s.ct, aad(s.bind))
	if err != nil {
		return Injection{}, fmt.Errorf("cred/kms: open: %w", err)
	}
	defer zero(pt)
	secret := string(pt)
	header, value := k.attach(secret)
	return Injection{Header: header, Value: value, Fingerprint: fingerprint(secret), TTL: 0}, nil
}

// UnwrapDEK exposes the raw KEK-custody capability (Mode-3): unwrap one wrapped
// DEK bound to an encryption context, without this source seeing the ciphertext
// it protects. interposed uses it when it holds the sealed payload itself.
func (k *KMS) UnwrapDEK(ctx context.Context, wrappedDEK []byte, bind EncryptionContext) ([]byte, error) {
	return k.kc.UnwrapDEK(ctx, wrappedDEK, bind)
}

// aad binds the AES-GCM ciphertext to the same owner+resource the DEK is wrapped
// under, so the envelope cannot be mixed across rows even if the store leaks.
func aad(b EncryptionContext) []byte { return []byte("iop.cred:" + b.Owner + "\x00" + b.Resource) }

func gcmSeal(key, plaintext, additional []byte) (nonce, ct []byte, err error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, g.Seal(nil, nonce, plaintext, additional), nil
}

func gcmOpen(key, nonce, ct, additional []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nonce, ct, additional)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("cred/kms: DEK must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

var (
	_ CredentialSource = (*KMS)(nil)
	_ Unwrapper        = (*KMS)(nil)
	_ Provisioner      = (*KMS)(nil)
	_ BlobSealer       = (*KMS)(nil)
)
