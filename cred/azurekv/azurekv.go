// Package azurekv is the Azure Key Vault binding for the credential plane: a
// cred.KMSClient that wraps a locally generated data key with a Key Vault key
// (WrapKey/UnwrapKey). Same shape as the awskms and gcpkms bindings; the Azure
// dependency lives only here.
//
// Note on binding: Key Vault WrapKey/UnwrapKey takes no additional-authenticated-
// data, so the {owner, resource} context is NOT enforced at the Key Vault layer
// the way it is for AWS and GCP. The credential plane's own AES-256-GCM envelope
// (cred.KMS) still binds the ciphertext to that context as AAD, so a row still
// cannot be opened for the wrong resource; only the key-wrap step is unbound.
package azurekv

import (
	"context"
	"crypto/rand"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/keyvault/azkeys"

	"github.com/interposed/sdk-go/cred"
)

// Config configures the Azure Key Vault binding. VaultURL and KeyName are
// required. When TenantID/ClientID/ClientSecret are all set, that service
// principal is used; otherwise the default Azure credential chain (managed
// identity, environment, CLI).
type Config struct {
	VaultURL     string
	KeyName      string
	KeyVersion   string // "" => latest
	TenantID     string
	ClientID     string
	ClientSecret string
}

// Client implements cred.KMSClient against Azure Key Vault.
type Client struct {
	kv      *azkeys.Client
	name    string
	version string
}

// New builds the binding.
func New(ctx context.Context, c Config) (*Client, error) {
	var tokenCred azcore.TokenCredential
	var err error
	if c.TenantID != "" && c.ClientID != "" && c.ClientSecret != "" {
		tokenCred, err = azidentity.NewClientSecretCredential(c.TenantID, c.ClientID, c.ClientSecret, nil)
	} else {
		tokenCred, err = azidentity.NewDefaultAzureCredential(nil)
	}
	if err != nil {
		return nil, err
	}
	kv, err := azkeys.NewClient(c.VaultURL, tokenCred, nil)
	if err != nil {
		return nil, err
	}
	return &Client{kv: kv, name: c.KeyName, version: c.KeyVersion}, nil
}

// GenerateDEK makes a fresh 32-byte data key locally and wraps it with the Key
// Vault key.
func (c *Client) GenerateDEK(ctx context.Context, _ cred.EncryptionContext) (plaintext, wrapped []byte, err error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, err
	}
	alg := azkeys.JSONWebKeyEncryptionAlgorithmRSAOAEP256
	resp, err := c.kv.WrapKey(ctx, c.name, c.version, azkeys.KeyOperationsParameters{Algorithm: &alg, Value: dek}, nil)
	if err != nil {
		return nil, nil, err
	}
	return dek, resp.Result, nil
}

// UnwrapDEK asks Key Vault to unwrap the data key.
func (c *Client) UnwrapDEK(ctx context.Context, wrapped []byte, _ cred.EncryptionContext) ([]byte, error) {
	alg := azkeys.JSONWebKeyEncryptionAlgorithmRSAOAEP256
	resp, err := c.kv.UnwrapKey(ctx, c.name, c.version, azkeys.KeyOperationsParameters{Algorithm: &alg, Value: wrapped}, nil)
	if err != nil {
		return nil, err
	}
	return resp.Result, nil
}

var _ cred.KMSClient = (*Client)(nil)
