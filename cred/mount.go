package cred

import (
	"context"
	"net/http"
)

// This is the live broker mount for a cooperative agent: the agent makes requests
// through the http.Client the broker hands it, and the credential goes on at
// egress, resolved for the acting agent and the target host. The agent's code
// never holds the secret. The kernel egress floor is what forces the agent's
// traffic through this path (deny direct egress, allow only to the broker's
// upstreams), so injection is a guarantee rather than a convention.

type agentCtxKey struct{}

// WithAgent attaches the verified agent identity to a context, so requests made
// with that context release as that agent. The daemon / SDK sets it once per
// session from the agent's attested identity.
func WithAgent(ctx context.Context, id AgentIdentity) context.Context {
	return context.WithValue(ctx, agentCtxKey{}, id)
}

// AgentFromContext returns the agent identity attached by WithAgent, if any.
func AgentFromContext(ctx context.Context) (AgentIdentity, bool) {
	id, ok := ctx.Value(agentCtxKey{}).(AgentIdentity)
	return id, ok
}

// TargetFromRequest is the default target mapping: the request's host, which is
// the provider id for host-scoped credentials ("github.com"). A caller that
// addresses providers differently supplies its own targetOf to RoundTripper.
func TargetFromRequest(r *http.Request) string { return r.URL.Hostname() }

// Transport wraps next so every request carries the agent from its context and is
// injected for its host target. It is RoundTripper with the conventional
// agent-from-context and host-as-target wiring already applied.
func (b *Broker) Transport(next http.RoundTripper) http.RoundTripper {
	return b.RoundTripper(next,
		func(r *http.Request) AgentIdentity { id, _ := AgentFromContext(r.Context()); return id },
		TargetFromRequest)
}

// HTTPClient returns an http.Client that injects credentials at egress through
// the broker. Hand it to a cooperative agent; it then does
// client.Do(req.WithContext(cred.WithAgent(ctx, id))) and never sees the secret.
func (b *Broker) HTTPClient() *http.Client {
	return &http.Client{Transport: b.Transport(http.DefaultTransport)}
}
