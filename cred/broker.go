package cred

import (
	"context"
	"fmt"
	"net/http"
	"sync"
)

// Resolver picks the CredentialSource for a target (provider id + resource). The
// broker owns no sources itself; it is handed a resolver so routing (one source
// for all, or per-provider) is the caller's policy.
type Resolver func(target string) (CredentialSource, bool)

// SingleResolver routes every target to one source.
func SingleResolver(s CredentialSource) Resolver {
	return func(string) (CredentialSource, bool) { return s, s != nil }
}

// Registry routes a target to a source: an exact-target match first, then the
// provider prefix ("github.com" matches a source registered for "github.com";
// "mem0:alice" falls back to one registered for "mem0"), then a default.
type Registry struct {
	mu       sync.RWMutex
	byTarget map[string]CredentialSource
	def      CredentialSource
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{byTarget: map[string]CredentialSource{}} }

// Register maps a target or provider prefix to a source.
func (r *Registry) Register(target string, s CredentialSource) {
	r.mu.Lock()
	r.byTarget[target] = s
	r.mu.Unlock()
}

// Default sets the fallback source used when nothing else matches.
func (r *Registry) Default(s CredentialSource) {
	r.mu.Lock()
	r.def = s
	r.mu.Unlock()
}

// Resolve implements the routing. It does not fall through to the default for an
// empty target.
func (r *Registry) Resolve(target string) (CredentialSource, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if s, ok := r.byTarget[target]; ok {
		return s, true
	}
	if i := indexByte(target, ':'); i > 0 {
		if s, ok := r.byTarget[target[:i]]; ok {
			return s, true
		}
	}
	if r.def != nil && target != "" {
		return r.def, true
	}
	return nil, false
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// ReleaseEvent is the fingerprint-only audit record of one release. It NEVER
// carries the secret - only a fingerprint that correlates two witnesses.
type ReleaseEvent struct {
	Agent       string
	Target      string
	Source      string
	Fingerprint string
	Err         error
}

// Broker is the credential delivery plane (CB4A's CDP). At the egress boundary it
// asks the resolved CredentialSource to Release the credential for one request,
// authorized as the agent, attaches it, and records the fingerprint. It decides
// no policy (the daemon does) and holds no master key (the source does). Only the
// broker->upstream hop ever carries a secret.
type Broker struct {
	resolve Resolver
	audit   func(ReleaseEvent)
}

// NewBroker builds a broker over a resolver; audit (may be nil) receives one
// fingerprint-only event per release attempt.
func NewBroker(resolve Resolver, audit func(ReleaseEvent)) *Broker {
	if audit == nil {
		audit = func(ReleaseEvent) {}
	}
	return &Broker{resolve: resolve, audit: audit}
}

// Inject resolves the source for the request's target, releases as the agent, and
// returns the injection to apply once. This is the only place the secret appears,
// for one call; the agent never holds it.
func (b *Broker) Inject(ctx context.Context, req CredentialRequest) (Injection, error) {
	src, ok := b.resolve(req.Target)
	if !ok || src == nil {
		err := fmt.Errorf("cred: no credential source for target %q", req.Target)
		b.audit(ReleaseEvent{Agent: req.Agent.Subject, Target: req.Target, Err: err})
		return Injection{}, err
	}
	inj, err := src.Release(ctx, req)
	b.audit(ReleaseEvent{Agent: req.Agent.Subject, Target: req.Target, Source: src.Name(), Fingerprint: inj.Fingerprint, Err: err})
	return inj, err
}

// RoundTripper wraps next so every outbound request is injected at egress: the
// broker resolves the target and the acting agent from the request, releases as
// that agent, attaches the credential, and forwards. The agent's process never
// holds the secret. This is the injector the kernel egress floor forces all
// traffic through - deny direct egress, allow only the path to here, and the
// "credential goes on at the boundary" becomes a guarantee, not a convention.
//
// agentOf extracts the verified agent identity for a request (from the mesh /
// PoP context the daemon attaches); targetOf maps a request to its provider
// target. A release failure fails the request closed - nothing leaves without a
// credential the source authorized.
func (b *Broker) RoundTripper(next http.RoundTripper, agentOf func(*http.Request) AgentIdentity, targetOf func(*http.Request) string) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	return rtFunc(func(r *http.Request) (*http.Response, error) {
		inj, err := b.Inject(r.Context(), CredentialRequest{Agent: agentOf(r), Target: targetOf(r)})
		if err != nil {
			return nil, err
		}
		r2 := r.Clone(r.Context())
		if inj.Header != "" {
			r2.Header.Set(inj.Header, inj.Value)
		}
		return next.RoundTrip(r2)
	})
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
