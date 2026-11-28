package cred

import (
	"context"
	"testing"
)

func TestBuildSourceOperator(t *testing.T) {
	s, err := BuildSource(context.Background(), "op", SourceConfig{Provider: ProviderOperator}, nil)
	if err != nil || s == nil || s.Kind() != KindOperator {
		t.Fatalf("operator build: %v", err)
	}
}

func TestBuildSourceKMSNeedsFactory(t *testing.T) {
	if _, err := BuildSource(context.Background(), "aws", SourceConfig{Provider: ProviderAWS}, nil); err == nil {
		t.Fatal("cloud kms without factory must fail closed")
	}
}

func TestBuildSourceStubsFailClosed(t *testing.T) {
	for _, p := range []string{ProviderVault, ProviderOpenBao, ProviderCipherTrust, ProviderIBM, ProviderOCI} {
		if _, err := BuildSource(context.Background(), p, SourceConfig{Provider: p}, nil); err == nil {
			t.Fatalf("stub provider %q must fail closed, not return a silent source", p)
		}
	}
}

func TestBuildRegistryFromConfigs(t *testing.T) {
	factory := func(_ context.Context, _ SourceConfig) (KMSClient, error) { return fakeKMS{}, nil }
	cfgs := map[string]SourceConfig{
		"operator": {Provider: ProviderOperator},
		"aws":      {Provider: ProviderAWS, Fields: map[string]string{"region": "eu-north-1"}},
		"bad":      {Provider: "nope"},
	}
	reg, errs := BuildRegistry(context.Background(), cfgs, "operator", factory)
	if errs == nil || errs["bad"] == nil {
		t.Fatalf("expected an error for the bad source, got %v", errs)
	}
	if s, ok := reg.Resolve("operator"); !ok || s.Kind() != KindOperator {
		t.Fatal("operator not registered")
	}
	if s, ok := reg.Resolve("aws"); !ok || s.Kind() != KindKMS {
		t.Fatal("aws kms not registered")
	}
	if s, ok := reg.Resolve("anything-else"); !ok || s.Kind() != KindOperator {
		t.Fatal("default route (operator) not applied")
	}
}
