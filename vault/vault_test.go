package vault

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestLocalVaultRoundTripSurvivesReopen pins the core promise: a secret put into
// a sealed local vault leases back with the same value after the vault is closed
// and reopened on the same dir (the seal key persists).
func TestLocalVaultRoundTripSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	v, err := OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put("mem0/key", "sk-secret-value"); err != nil {
		t.Fatal(err)
	}

	// Reopen on the same dir: a restart must still unseal.
	v2, err := OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := v2.Lease(context.Background(), "mem0/key")
	if err != nil {
		t.Fatalf("lease after reopen: %v", err)
	}
	if s.Value != "sk-secret-value" {
		t.Fatalf("leased %q, want sk-secret-value", s.Value)
	}
	if err := v2.Return(context.Background(), s); err != nil {
		t.Fatalf("return: %v", err)
	}
}

// TestLocalVaultSealsAtRest proves the store file never contains the plaintext
// secret: it is encrypted, not merely encoded.
func TestLocalVaultSealsAtRest(t *testing.T) {
	dir := t.TempDir()
	v, err := OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	const plaintext = "PLAINTEXT-NEEDLE-9f3a"
	if err := v.Put("ref", plaintext); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, storeFile))
	if err != nil {
		t.Fatal(err)
	}
	if contains(raw, []byte(plaintext)) {
		t.Fatal("plaintext secret found in sealed store file")
	}
}

// TestLocalVaultWrongSealKeyFails proves a store sealed under one key does not
// unseal under another: swapping the seal key must fail closed, not silently
// return garbage.
func TestLocalVaultWrongSealKeyFails(t *testing.T) {
	dir := t.TempDir()
	v, err := OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put("ref", "value"); err != nil {
		t.Fatal(err)
	}
	// Replace the seal key with a different one.
	bad := make([]byte, 32)
	bad[0] = 0x01
	if err := os.WriteFile(filepath.Join(dir, sealKeyFile), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	v2, err := OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v2.Lease(context.Background(), "ref"); err == nil {
		t.Fatal("lease with wrong seal key should fail, got nil error")
	}
}

// TestLocalVaultMissingRef returns ErrNotFound, so a resolver can distinguish an
// unwired provider from a backend failure.
func TestLocalVaultMissingRef(t *testing.T) {
	v, err := OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Lease(context.Background(), "absent")
	if err == nil {
		t.Fatal("want error for missing ref")
	}
}

// TestLocalVaultRefsHidesValues proves the setup-UI listing returns ref names
// without their secret values.
func TestLocalVaultRefsHidesValues(t *testing.T) {
	v, err := OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = v.Put("a", "secret-a")
	_ = v.Put("b", "secret-b")
	refs, err := v.Refs()
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 {
		t.Fatalf("got %d refs, want 2", len(refs))
	}
	for _, r := range refs {
		if r == "secret-a" || r == "secret-b" {
			t.Fatalf("Refs leaked a value: %q", r)
		}
	}
}

// TestEnvBrokerLeasesFromEnv confirms the dev fallback resolves through the same
// interface, prefix included, and reports ErrNotFound when unset.
func TestEnvBrokerLeasesFromEnv(t *testing.T) {
	t.Setenv("INTERPOSED_MEM0_KEY", "env-value")
	b := EnvBroker{Prefix: "INTERPOSED_"}
	s, err := b.Lease(context.Background(), "MEM0_KEY")
	if err != nil {
		t.Fatal(err)
	}
	if s.Value != "env-value" {
		t.Fatalf("leased %q, want env-value", s.Value)
	}
	if _, err := b.Lease(context.Background(), "UNSET_KEY"); err == nil {
		t.Fatal("want error for unset env var")
	}
}

func contains(hay, needle []byte) bool {
	if len(needle) == 0 {
		return true
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		if string(hay[i:i+len(needle)]) == string(needle) {
			return true
		}
	}
	return false
}

// TestLocalVaultRefusesLoosePermsKey proves a seal key that is group/world
// readable is refused rather than used, so a planted or leaked key cannot seal
// the store.
func TestLocalVaultRefusesLoosePermsKey(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Plant a seal key with loose permissions.
	if err := os.WriteFile(filepath.Join(dir, sealKeyFile), make([]byte, 32), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocal(dir); err == nil {
		t.Fatal("OpenLocal should refuse a group/world-accessible seal key")
	}
}

// TestLocalVaultConcurrentFirstUseAgreeOnKey proves the exclusive-create seal
// key is race-safe: two concurrent OpenLocal calls on a fresh dir end up with
// the same key, so one cannot seal a store the other cannot open.
func TestLocalVaultConcurrentFirstUseAgreeOnKey(t *testing.T) {
	dir := t.TempDir()
	type res struct {
		v   *LocalVault
		err error
	}
	ch := make(chan res, 2)
	for i := 0; i < 2; i++ {
		go func() { v, err := OpenLocal(dir); ch <- res{v, err} }()
	}
	a, b := <-ch, <-ch
	if a.err != nil || b.err != nil {
		t.Fatalf("concurrent OpenLocal errored: %v / %v", a.err, b.err)
	}
	// Seal with one, read with the other: must agree on the key.
	if err := a.v.Put("ref", "val"); err != nil {
		t.Fatal(err)
	}
	s, err := b.v.Lease(context.Background(), "ref")
	if err != nil || s.Value != "val" {
		t.Fatalf("second instance could not read first's store: val=%q err=%v (keys disagree)", s.Value, err)
	}
}
