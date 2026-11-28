// Package vaulttransit is the HashiCorp Vault / OpenBao binding for the credential
// plane: a cred.KMSClient backed by the Transit secrets engine (encrypt/decrypt),
// so a data key is wrapped by a Transit key that never leaves the Vault. Vault and
// OpenBao share this API, so one binding serves both. It speaks plain HTTP + JSON,
// so it adds no SDK dependency.
//
// Note on binding: by default this does not pass a Transit "context" (that needs a
// derivation-enabled key), so the {owner, resource} bind is enforced by the
// credential plane's own AES-256-GCM envelope (cred.KMS), not at the Transit layer
// - the same posture as the Azure binding.
package vaulttransit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/interposed/sdk-go/cred"
)

// Config configures the Vault/OpenBao Transit binding. Addr, Token and Key are
// required; Mount defaults to "transit".
type Config struct {
	Addr  string // https://vault.example:8200
	Token string // Vault token
	Key   string // Transit key name
	Mount string // Transit mount path; "" => "transit"
}

// Client implements cred.KMSClient against Vault/OpenBao Transit.
type Client struct {
	addr  string
	token string
	key   string
	mount string
	http  *http.Client
}

// New builds the binding.
func New(_ context.Context, c Config) (*Client, error) {
	if c.Addr == "" || c.Token == "" || c.Key == "" {
		return nil, fmt.Errorf("cred/vaulttransit: addr, token and key are required")
	}
	mount := c.Mount
	if mount == "" {
		mount = "transit"
	}
	return &Client{
		addr:  strings.TrimRight(c.Addr, "/"),
		token: c.Token,
		key:   c.Key,
		mount: mount,
		http:  &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// GenerateDEK makes a fresh 32-byte data key locally and wraps it with the Transit
// key (Transit encrypt). The plaintext DEK is for immediate single use; the
// returned ciphertext ("vault:v1:...") is what is stored.
func (c *Client) GenerateDEK(ctx context.Context, _ cred.EncryptionContext) (plaintext, wrapped []byte, err error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, err
	}
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if err := c.call(ctx, "encrypt", map[string]string{"plaintext": base64.StdEncoding.EncodeToString(dek)}, &out); err != nil {
		return nil, nil, err
	}
	if out.Data.Ciphertext == "" {
		return nil, nil, fmt.Errorf("cred/vaulttransit: empty ciphertext from Transit")
	}
	return dek, []byte(out.Data.Ciphertext), nil
}

// UnwrapDEK asks Transit to decrypt the wrapped data key.
func (c *Client) UnwrapDEK(ctx context.Context, wrapped []byte, _ cred.EncryptionContext) ([]byte, error) {
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := c.call(ctx, "decrypt", map[string]string{"ciphertext": string(wrapped)}, &out); err != nil {
		return nil, err
	}
	dek, err := base64.StdEncoding.DecodeString(out.Data.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("cred/vaulttransit: decode plaintext: %w", err)
	}
	return dek, nil
}

func (c *Client) call(ctx context.Context, op string, body map[string]string, out any) error {
	b, _ := json.Marshal(body)
	url := c.addr + "/v1/" + c.mount + "/" + op + "/" + c.key
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("cred/vaulttransit: %s %s: HTTP %d", op, c.key, resp.StatusCode)
	}
	return json.Unmarshal(data, out)
}

var _ cred.KMSClient = (*Client)(nil)
