// Package sources wires the credential-plane bindings to the config the operator
// persists: it is the one place that imports every cloud binding and maps a
// stored SourceConfig to the live custodian. Importing this package pulls the
// AWS/GCP/Azure SDKs; code that only needs the cred seam does not import it.
package sources

import (
	"context"
	"fmt"

	"github.com/interposed/sdk-go/cred"
	"github.com/interposed/sdk-go/cred/awskms"
	"github.com/interposed/sdk-go/cred/azurekv"
	"github.com/interposed/sdk-go/cred/gcpkms"
	"github.com/interposed/sdk-go/cred/vaulttransit"
)

// Factory is the cred.KMSClientFactory that turns a stored SourceConfig into the
// matching KMSClient binding. It covers every envelope-custody provider (AWS, GCP,
// Azure, HashiCorp Vault, OpenBao); the operator source needs no client and the
// not-yet-wired providers never reach here (BuildSource fails them closed first).
func Factory(ctx context.Context, cfg cred.SourceConfig) (cred.KMSClient, error) {
	f := cfg.Fields
	switch cfg.Provider {
	case cred.ProviderAWS:
		return awskms.New(ctx, awskms.Config{
			Region: f["region"], KeyID: f["key_id"],
			AccessKeyID: f["access_key_id"], SecretAccessKey: f["secret_access_key"],
		})
	case cred.ProviderGCP:
		return gcpkms.New(ctx, gcpkms.Config{
			Project: f["project"], Location: f["location"],
			KeyRing: f["keyring"], Key: f["key"], SAJSON: f["sa_json"],
		})
	case cred.ProviderAzure:
		return azurekv.New(ctx, azurekv.Config{
			VaultURL: f["vault_url"], KeyName: f["key_name"],
			TenantID: f["tenant"], ClientID: f["client_id"], ClientSecret: f["client_secret"],
		})
	case cred.ProviderVault, cred.ProviderOpenBao:
		return vaulttransit.New(ctx, vaulttransit.Config{
			Addr: f["addr"], Token: f["token"], Key: f["key"],
		})
	default:
		return nil, fmt.Errorf("sources: no KMS binding for provider %q", cfg.Provider)
	}
}

// BuildBroker assembles a live credential broker from the operator's stored
// sources: it builds a routing registry (every provider wired through Factory) and
// returns the broker plus any per-source build errors. audit (may be nil) receives
// one fingerprint-only event per release.
func BuildBroker(ctx context.Context, cfgs map[string]cred.SourceConfig, defaultName string, audit func(cred.ReleaseEvent)) (*cred.Broker, map[string]error) {
	reg, errs := cred.BuildRegistry(ctx, cfgs, defaultName, Factory)
	return cred.NewBroker(reg.Resolve, audit), errs
}
