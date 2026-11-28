package interpose

import (
	"context"
	"testing"

	"github.com/interposed/sdk-go/vault"
)

// TestProviderNameParsesTarget pins the dispatch key: the provider id is the
// part of a Target before the first colon, and a bare id is itself.
func TestProviderNameParsesTarget(t *testing.T) {
	cases := map[string]string{
		"mem0:alice":         "mem0",
		"turbopuffer:ns/a:b": "turbopuffer",
		"memfake":            "memfake",
		"":                   "",
	}
	for target, want := range cases {
		if got := ProviderName(target); got != want {
			t.Errorf("ProviderName(%q) = %q, want %q", target, got, want)
		}
	}
}

// TestRegistryResolverLeasesBuildsAndDispatches is the P0 seam proof: the
// resolver the executor runs on looks a provider up by its target's id, leases
// its credential from the vault, builds it with that credential, caches it per
// id (one lease, not one per step), and fails closed on an unregistered id.
func TestRegistryResolverLeasesBuildsAndDispatches(t *testing.T) {
	ctx := context.Background()

	// A sealed local vault holding the provider's credential. The agent never
	// sees this; the resolver (the executor) leases it.
	vlt, err := vault.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := vlt.Put("mem0-credential", "SECRET-KEY"); err != nil {
		t.Fatal(err)
	}

	// Register one provider, built from the leased secret.
	var builtWithSecret string
	var buildCount int
	reg := NewRegistry()
	reg.Register("memfake", "mem0-credential", func(secret string) (MemoryProvider, error) {
		builtWithSecret = secret
		buildCount++
		return newMemFake(), nil
	})

	resolve, done := newRegistryResolver(reg, vlt)
	defer done(ctx)

	// Dispatch by the target's id, and the provider is built with the leased key.
	p, err := resolve(ctx, "memfake:ns1")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if p.Name() != "memfake" {
		t.Fatalf("resolved %q, want memfake", p.Name())
	}
	if builtWithSecret != "SECRET-KEY" {
		t.Fatalf("provider built with %q, want the leased SECRET-KEY", builtWithSecret)
	}

	// A second target for the same provider id reuses the built provider: one
	// lease per provider, not one per step.
	p2, err := resolve(ctx, "memfake:ns2")
	if err != nil {
		t.Fatal(err)
	}
	if p2 != p {
		t.Fatal("same provider id should return the cached provider, not rebuild it")
	}
	if buildCount != 1 {
		t.Fatalf("provider built %d times, want 1 (cached across steps)", buildCount)
	}

	// An unregistered provider fails closed, so a plan step for a provider the
	// executor does not have halts rather than being silently skipped.
	if _, err := resolve(ctx, "unregistered:x"); err == nil {
		t.Fatal("resolving an unregistered provider should fail")
	}
}

// TestRegistryResolverMissingSecretFailsClosed proves that a registered provider
// whose credential is not in the vault cannot be built: the step fails rather
// than running with an empty key.
func TestRegistryResolverMissingSecretFailsClosed(t *testing.T) {
	ctx := context.Background()
	vlt, err := vault.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	reg.Register("memfake", "absent-ref", func(string) (MemoryProvider, error) {
		return newMemFake(), nil
	})
	resolve, done := newRegistryResolver(reg, vlt)
	defer done(ctx)
	if _, err := resolve(ctx, "memfake:ns"); err == nil {
		t.Fatal("resolving a provider whose secret is not in the vault should fail")
	}
}

// TestApplyStepsHaltsOnUnresolvableProvider confirms the apply loop surfaces a
// resolve failure as a halted step, consistent with the other saga halts.
func TestApplyStepsHaltsOnUnresolvableProvider(t *testing.T) {
	ctx := context.Background()
	steps := []PlanStep{{NodeID: "n1", Class: "compensate", Target: "gone:ns", Inverse: "x"}}
	rep := applySteps(ctx, steps, func(context.Context, string) (MemoryProvider, error) {
		return nil, errNoProvider("gone:ns")
	})
	if len(rep.Applied) != 0 || len(rep.Failed) != 1 || rep.Failed[0].NodeID != "n1" {
		t.Fatalf("want one failed step n1, got applied=%v failed=%v", rep.Applied, rep.Failed)
	}
}

// only wraps a single provider as a resolver, for tests that exercise the apply
// loop with one fixed provider.
func only(p MemoryProvider) providerResolver {
	return func(context.Context, string) (MemoryProvider, error) { return p, nil }
}
