package interpose

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// ProviderFactory builds a MemoryProvider from a leased secret. The executor
// registers one per provider id; the secret is leased from the vault at apply
// time and passed here, so a provider is constructed with its credential and
// never holds one statically. A factory with no credential ignores the string.
type ProviderFactory func(secret string) (MemoryProvider, error)

// regEntry ties a provider factory to the vault ref its credential is leased
// under. The pair is the integration-plane / vault-plane join: a target names a
// provider, the registry says how to build it and where its key lives.
type regEntry struct {
	factory   ProviderFactory
	secretRef string
}

// Registry maps provider ids to how they are built and where their credential
// lives. The executor dispatches a rollback step to a provider by the id in the
// step's Target ("mem0:ns" -> "mem0"). The registry is provider-agnostic: it
// holds functions, not provider packages, so the SDK core never imports a
// backend and there is no import cycle. Safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	entries map[string]regEntry
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{entries: map[string]regEntry{}}
}

// Register adds (or replaces) the provider under id, built by f, with its
// credential leased from the vault under secretRef. An empty secretRef means the
// provider needs no credential. Returns the registry for chaining.
func (r *Registry) Register(id, secretRef string, f ProviderFactory) *Registry {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.entries == nil {
		r.entries = map[string]regEntry{}
	}
	r.entries[id] = regEntry{factory: f, secretRef: secretRef}
	return r
}

// Names lists the registered provider ids, sorted, for a setup UI that shows
// which integrations are wired.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.entries))
	for k := range r.entries {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// lookup resolves a provider id to its entry.
func (r *Registry) lookup(id string) (regEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[id]
	return e, ok
}

// ProviderName extracts the provider id from a rollback Target. The Target is
// "<provider>:<namespace>" (what Memory writes as the ACS target), so the id is
// everything before the first colon. A target with no colon is treated as the
// id itself.
func ProviderName(target string) string {
	if i := strings.IndexByte(target, ':'); i >= 0 {
		return target[:i]
	}
	return target
}

// TargetNamespace extracts the namespace from a rollback Target
// ("<provider>:<namespace>") - everything after the first colon. A target with
// no colon has an empty namespace. The executor passes this to an adapter's
// undo call so the adapter can refuse a checkpoint or inverse that names a
// different namespace.
func TargetNamespace(target string) string {
	if i := strings.IndexByte(target, ':'); i >= 0 {
		return target[i+1:]
	}
	return ""
}

// errNoProvider reports a target whose provider id is not registered.
func errNoProvider(target string) error {
	return fmt.Errorf("no provider registered for %q (target %q)", ProviderName(target), target)
}
