package cred

import (
	"context"
	"fmt"
)

// Provider is the concrete custodian a source speaks to. Kind is the broad
// backend category (for audit/display); Provider is what selects the binding and
// the egress endpoints. The console persists the Provider string per source.
const (
	ProviderOperator    = "operator"    // operator-held, built-in
	ProviderAWS         = "aws"         // AWS KMS
	ProviderGCP         = "gcp"         // Google Cloud KMS
	ProviderAzure       = "azure"       // Azure Key Vault
	ProviderVault       = "vault"       // HashiCorp Vault
	ProviderOpenBao     = "openbao"     // OpenBao
	ProviderCipherTrust = "ciphertrust" // Thales CipherTrust Manager
	ProviderIBM         = "ibm"         // IBM Key Protect
	ProviderOCI         = "oci"         // Oracle Cloud Infrastructure Vault
)

// SourceConfig is the persisted shape the operator stores per credential source
// (operator.json `vaults`). Provider selects the custodian; Kind is the broad
// category; Fields carries the adapter's connection settings (region, key_id,
// addr, token, ...) exactly as the console collected them. Secrets in Fields stay
// on the operator's ground.
type SourceConfig struct {
	Provider string            `json:"provider"`
	Kind     SourceKind        `json:"kind,omitempty"`
	Owner    string            `json:"owner,omitempty"` // EncryptionContext owner binding; defaults to "operator"
	Fields   map[string]string `json:"fields,omitempty"`
}

// KMSClientFactory builds a KMSClient for a cloud-KMS provider (aws/gcp/azure)
// from its config. The caller supplies it because the cloud bindings (awskms,
// gcpkms, azurekv) live in their own packages and import cred, so cred cannot
// import them. The factory dispatches on cfg.Provider.
type KMSClientFactory func(ctx context.Context, cfg SourceConfig) (KMSClient, error)

// kmsProvider reports whether a provider is an envelope-custody custodian wired
// through the KMSClient seam (cloud KMS, or Vault/OpenBao Transit).
func kmsProvider(p string) bool {
	return p == ProviderAWS || p == ProviderGCP || p == ProviderAzure ||
		p == ProviderVault || p == ProviderOpenBao
}

// BuildSource turns one stored config into a live CredentialSource. The operator
// source needs nothing external; a cloud-KMS source needs the factory to supply
// the binding. Providers that are listed but not yet wired (HashiCorp Vault,
// OpenBao, CipherTrust, IBM Key Protect, OCI Vault) fail closed with a clear
// "not wired yet" error rather than returning a source that releases nothing.
func BuildSource(ctx context.Context, name string, cfg SourceConfig, kmsFactory KMSClientFactory) (CredentialSource, error) {
	switch {
	case cfg.Provider == ProviderOperator:
		return NewOperator(), nil
	case kmsProvider(cfg.Provider):
		if kmsFactory == nil {
			return nil, fmt.Errorf("cred: %s source %q needs a KMS client factory", cfg.Provider, name)
		}
		kc, err := kmsFactory(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("cred: %s source %q: %w", cfg.Provider, name, err)
		}
		owner := cfg.Owner
		if owner == "" {
			owner = "operator"
		}
		return NewKMS(name, KindKMS, owner, kc), nil
	case cfg.Provider == ProviderCipherTrust, cfg.Provider == ProviderIBM, cfg.Provider == ProviderOCI:
		return nil, fmt.Errorf("cred: provider %q is listed but not wired yet", cfg.Provider)
	default:
		return nil, fmt.Errorf("cred: unknown provider %q", cfg.Provider)
	}
}

// BuildRegistry builds a routing Registry from the operator's stored sources:
// each entry's key is the source name, its config says which custodian, and the
// resulting source is registered under that name. A source may also be made the
// default (for targets with no explicit route). Sources that fail to build are
// returned as errors keyed by name; the registry holds the ones that succeeded.
func BuildRegistry(ctx context.Context, cfgs map[string]SourceConfig, defaultName string, kmsFactory KMSClientFactory) (*Registry, map[string]error) {
	reg := NewRegistry()
	errs := map[string]error{}
	for name, cfg := range cfgs {
		src, err := BuildSource(ctx, name, cfg, kmsFactory)
		if err != nil {
			errs[name] = err
			continue
		}
		reg.Register(name, src)
		if name == defaultName {
			reg.Default(src)
		}
	}
	if len(errs) == 0 {
		errs = nil
	}
	return reg, errs
}
