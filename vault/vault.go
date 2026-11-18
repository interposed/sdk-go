// Package vault is the secret-broker seam: the executor leases a provider
// credential for the length of one operation and returns it, and never holds a
// key statically. The Broker interface is the whole contract; the backend
// behind it is the user's choice.
//
// interposed does not own or dictate the vault. This package ships two
// backends: LocalVault, a box-local file sealed at rest, which is the default;
// and EnvBroker, a dev-only fallback that reads the process environment behind
// the same interface so callers never special-case env. An operator-hosted
// vault, OpenBao, or a cloud secret manager are additional backends that
// implement Broker, never requirements.
//
// The invariant this seam exists to hold: agents are isolated from keys. Only a
// trusted executor leases, and only for one apply.
package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// ErrNotFound is returned by a Broker when no secret is stored for a ref.
var ErrNotFound = errors.New("vault: secret not found for ref")

// Secret is a leased credential. Value is the credential itself; Ref is the
// reference it was leased under. A backend with revocable leases carries its
// handle in lease, which Return consumes; for static backends (local file, env)
// Return is a no-op.
type Secret struct {
	Ref   string
	Value string
	lease any
}

// Broker leases secrets to the executor and takes them back. A Lease is scoped
// to one operation: the caller uses Value, then calls Return so a backend that
// mints dynamic, revocable credentials can revoke them. Implementations must be
// safe for concurrent use.
type Broker interface {
	// Lease resolves ref to a secret. It returns ErrNotFound if ref is unknown.
	Lease(ctx context.Context, ref string) (Secret, error)
	// Return ends a lease. It is always safe to call, including on a zero
	// Secret, and is a no-op for backends without revocable leases.
	Return(ctx context.Context, s Secret) error
}

// --- LocalVault: box-local, sealed at rest -------------------------------

// LocalVault is the default backend: a directory holding a sealed store file
// and the seal key that opens it. Secrets are AES-256-GCM sealed at rest; the
// seal key lives in a 0600 file beside the store, which is the trust anchor
// (the same posture as the daemon's token file). It protects the store at rest,
// not against a reader who already holds the key file.
type LocalVault struct {
	dir     string
	sealKey []byte
	mu      sync.Mutex
}

const (
	sealKeyFile = "seal.key"
	storeFile   = "store.sealed"
)

// OpenLocal opens (or initializes) a LocalVault rooted at dir. It creates dir
// (0700) and a fresh 32-byte seal key (0600) on first use. Reusing the same dir
// reuses the same seal key, so a sealed store stays readable across restarts.
func OpenLocal(dir string) (*LocalVault, error) {
	if dir == "" {
		return nil, fmt.Errorf("vault: local vault dir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("vault: create dir: %w", err)
	}
	keyPath := filepath.Join(dir, sealKeyFile)
	key, err := os.ReadFile(keyPath)
	switch {
	case err == nil:
		if len(key) != 32 {
			return nil, fmt.Errorf("vault: seal key %s is %d bytes, want 32", keyPath, len(key))
		}
	case os.IsNotExist(err):
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, key, 0o600); err != nil {
			return nil, fmt.Errorf("vault: write seal key: %w", err)
		}
	default:
		return nil, fmt.Errorf("vault: read seal key: %w", err)
	}
	return &LocalVault{dir: dir, sealKey: key}, nil
}

// Put stores value under ref, sealing the updated store. It is the write path
// an operator or a setup step uses to seed a provider credential; agents never
// call it.
func (v *LocalVault) Put(ref, value string) error {
	if ref == "" {
		return fmt.Errorf("vault: ref is required")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	m, err := v.load()
	if err != nil {
		return err
	}
	m[ref] = value
	return v.store(m)
}

// Delete removes ref from the store, if present.
func (v *LocalVault) Delete(ref string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	m, err := v.load()
	if err != nil {
		return err
	}
	delete(m, ref)
	return v.store(m)
}

// Refs lists the refs currently stored (not their values), for a setup UI that
// shows which providers are wired without exposing secrets.
func (v *LocalVault) Refs() ([]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	m, err := v.load()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out, nil
}

// Lease resolves ref from the sealed store.
func (v *LocalVault) Lease(_ context.Context, ref string) (Secret, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	m, err := v.load()
	if err != nil {
		return Secret{}, err
	}
	val, ok := m[ref]
	if !ok {
		return Secret{}, fmt.Errorf("%w: %q", ErrNotFound, ref)
	}
	return Secret{Ref: ref, Value: val}, nil
}

// Return is a no-op: the local vault holds static secrets with no revocation.
func (v *LocalVault) Return(context.Context, Secret) error { return nil }

// load reads and unseals the store, returning an empty map if it does not exist.
func (v *LocalVault) load() (map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(v.dir, storeFile))
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vault: read store: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil {
		return nil, fmt.Errorf("vault: store not base64: %w", err)
	}
	gcm, err := v.gcm()
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return nil, fmt.Errorf("vault: store truncated")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return nil, fmt.Errorf("vault: unseal store (wrong seal key or tampered): %w", err)
	}
	m := map[string]string{}
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, fmt.Errorf("vault: decode store: %w", err)
	}
	return m, nil
}

// store seals and writes the map atomically (write temp, rename).
func (v *LocalVault) store(m map[string]string) error {
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	gcm, err := v.gcm()
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	enc := base64.StdEncoding.EncodeToString(sealed)
	tmp := filepath.Join(v.dir, storeFile+".tmp")
	if err := os.WriteFile(tmp, []byte(enc), 0o600); err != nil {
		return fmt.Errorf("vault: write store: %w", err)
	}
	return os.Rename(tmp, filepath.Join(v.dir, storeFile))
}

func (v *LocalVault) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(v.sealKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// --- EnvBroker: dev-only fallback ----------------------------------------

// EnvBroker reads secrets from the process environment, behind the Broker
// interface so the executor leases the same way regardless of backend. It is a
// development fallback, not for production: a key in the environment is visible
// to the whole process tree. A ref is an env var name, optionally with Prefix.
type EnvBroker struct {
	// Prefix is prepended to a ref to form the env var name (e.g. "INTERPOSED_").
	Prefix string
}

// Lease resolves ref from the environment, returning ErrNotFound if unset.
func (e EnvBroker) Lease(_ context.Context, ref string) (Secret, error) {
	name := e.Prefix + ref
	val, ok := os.LookupEnv(name)
	if !ok || val == "" {
		return Secret{}, fmt.Errorf("%w: env %q", ErrNotFound, name)
	}
	return Secret{Ref: ref, Value: val}, nil
}

// Return is a no-op for the environment backend.
func (EnvBroker) Return(context.Context, Secret) error { return nil }

// Compile-time checks that the shipped backends satisfy Broker.
var (
	_ Broker = (*LocalVault)(nil)
	_ Broker = EnvBroker{}
)
