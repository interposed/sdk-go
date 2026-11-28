package interpose

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/interposed/sdk-go/vault"
)

// daemonBroker leases a provider credential from the local daemon's
// /api/memory/lease endpoint, signed with the agent's key (proof of
// possession). It is how the governed memory floor builds a real provider
// (mem0, turbopuffer) whose API key is held under the operator's keyslot vault
// and released just-in-time - never stored with the agent, and only while the
// operator's vault is warm. It satisfies vault.Broker, so the write-side CLI
// leases exactly the way the reversal executor already does.
type daemonBroker struct {
	c    *Client
	path string
}

// NewDaemonBroker returns a vault.Broker that leases secrets from the daemon the
// client is bound to. A ref is the provider id (for example "mem0"); the daemon
// resolves the operator-sealed key for that provider and releases it to this
// agent when the agent is granted the provider and the vault is warm. A cold
// vault or a missing grant fails closed with ErrNotFound.
func NewDaemonBroker(c *Client) vault.Broker {
	return &daemonBroker{c: c, path: "/api/memory/lease"}
}

func (b *daemonBroker) Lease(ctx context.Context, ref string) (vault.Secret, error) {
	if ref == "" {
		return vault.Secret{}, fmt.Errorf("%w: empty ref", vault.ErrNotFound)
	}
	body, _ := json.Marshal(map[string]string{"ref": ref})
	resp, err := b.c.signedPost(ctx, b.c.aac.PSBase+b.path, body)
	if err != nil {
		return vault.Secret{}, fmt.Errorf("memory lease: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		return vault.Secret{}, fmt.Errorf("%w: daemon refused the lease for %q (%d)", vault.ErrNotFound, ref, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return vault.Secret{}, fmt.Errorf("memory lease: daemon returned %d: %s", resp.StatusCode, string(msg))
	}
	var out struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return vault.Secret{}, fmt.Errorf("memory lease: decode: %w", err)
	}
	if out.Value == "" {
		return vault.Secret{}, fmt.Errorf("%w: empty value for %q", vault.ErrNotFound, ref)
	}
	return vault.Secret{Ref: ref, Value: out.Value}, nil
}

// Return is a no-op: the daemon lease is a point-in-time release, not a revocable
// dynamic credential the agent must hand back.
func (b *daemonBroker) Return(context.Context, vault.Secret) error { return nil }

// ProviderConfig is a connected provider's NON-SECRET behavior, served by the
// daemon's /api/memory/describe to a granted, PoP-proving session. It carries no
// key; it is how a launcher sets a session's memory defaults (extraction mode,
// auto-recall, default namespace, base/region) from the owner's Memory settings.
type ProviderConfig struct {
	ID         string   `json:"id"`
	Provider   string   `json:"provider"`
	Base       string   `json:"base"`
	Region     string   `json:"region"`
	Namespaces []string `json:"namespaces"`
	Extraction string   `json:"extraction"`  // "agent" | "native"
	AutoRecall bool     `json:"auto_recall"` // recall relevant memories at session start
	DefaultNS  string   `json:"default_ns"`
	Keyed      bool     `json:"keyed"`
}

// DescribeProvider fetches a connected provider's non-secret behavior from the
// daemon, signed with the agent key (same proof of possession as the lease, but no
// key is returned and no warm vault is needed). It returns a wrapped
// vault.ErrNotFound when the daemon has no such provider or this agent is not
// granted it, so a caller can fall back to its own defaults.
func (c *Client) DescribeProvider(ctx context.Context, ref string) (ProviderConfig, error) {
	if ref == "" {
		return ProviderConfig{}, fmt.Errorf("%w: empty ref", vault.ErrNotFound)
	}
	resp, err := c.signedGet(ctx, c.aac.PSBase+"/api/memory/describe?ref="+url.QueryEscape(ref))
	if err != nil {
		return ProviderConfig{}, fmt.Errorf("describe provider: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		return ProviderConfig{}, fmt.Errorf("%w: daemon has no granted provider %q (%d)", vault.ErrNotFound, ref, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return ProviderConfig{}, fmt.Errorf("describe provider: daemon returned %d: %s", resp.StatusCode, string(msg))
	}
	var out ProviderConfig
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ProviderConfig{}, fmt.Errorf("describe provider: decode: %w", err)
	}
	return out, nil
}

var _ vault.Broker = (*daemonBroker)(nil)
