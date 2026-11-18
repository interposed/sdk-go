// Package interpose is the cooperative-agent client for the interpose
// daemon. Agents call RequestPermission (or one of the typed helpers)
// before performing a gated action; the daemon either auto-allows under
// policy, prompts the user for hardware-backed approval, or denies.
//
// Quick start:
//
//	c, err := interpose.New("my-agent")
//	if err != nil { return err }
//	if err := c.RequestFileWrite(ctx, "/tmp/output.txt"); err != nil {
//	    return err  // user denied or daemon unreachable
//	}
//	// approved — proceed with the write
package interpose

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	aauthclient "github.com/interposed/interpose/pkg/aauth/client"
)

// DefaultAddr is the address the SDK connects to when neither WithAddr
// nor the INTERPOSE_ADDR env var supply one. It matches the interposed
// daemon's default listen address (`interposed up --listen`).
const DefaultAddr = "127.0.0.1:7425"

// Client connects to a local interpose daemon and requests permission
// for agent actions. One Client per agent process; safe for concurrent
// use across goroutines.
//
// Under the hood, Client delegates to interpose's pkg/aauth/client which
// implements the full AAuth wire protocol: Signature-Key header, RFC 9421
// HTTP Message Signatures, Content-Digest. The one thing the SDK overrides is
// the token: instead of a bare aauth agent token (typ aa-agent+jwt, which the
// daemon rejects), it self-mints the auth token the interposed daemon expects
// (typ aa-auth+jwt) via WithTokenSource - see mintInterposedAuthToken. The SDK
// exposes a small, opinionated API on top of that ceremony so agent code never
// has to think about JWTs or signatures.
type Client struct {
	aac      *aauthclient.Client
	pid      int
	recorder MutationRecorder
	session  string // threads governed calls + rollback nodes to one session

	// identity + connection config, resolved in New after options are applied.
	addr       string
	httpClient *http.Client
	timeout    time.Duration
	keyFile    string
	issuer     string
	resource   string
	subject    string
	key        ed25519.PrivateKey
}

// Option configures a Client. See WithAddr, WithKeyFile, WithSubject,
// WithSession, WithHTTPClient, WithTimeout.
type Option func(*Client)

// WithAddr overrides the daemon address (host:port form). Precedence:
// explicit WithAddr > INTERPOSE_ADDR env var > DefaultAddr.
func WithAddr(addr string) Option {
	return func(c *Client) { c.addr = addr }
}

// WithKeyFile persists the agent's signing key at path (PKCS#8 PEM, created on
// first use, 0600) and reuses it on later runs, so the identity is stable and
// can be enrolled once. Without it, each process gets a fresh in-memory key -
// fine for a throwaway, but an enrolled identity would go stale next run.
func WithKeyFile(path string) Option {
	return func(c *Client) { c.keyFile = path }
}

// WithSubject overrides the token subject (the principal the daemon records).
// Defaults to the agent name. Enroll the same subject you run with.
func WithSubject(sub string) Option {
	return func(c *Client) { c.subject = sub }
}

// WithIssuer overrides the token issuer id (default InternalIssuer). The enrolled
// agent key is registered under this issuer.
func WithIssuer(iss string) Option {
	return func(c *Client) { c.issuer = iss }
}

// WithResource overrides the daemon audience the token is minted for (default
// DefaultResource). Must match the daemon's configured resource.
func WithResource(resource string) Option {
	return func(c *Client) { c.resource = resource }
}

// WithSession sets the session id that threads this client's governed calls and
// rollback nodes together, so a reversal plan can be scoped to one session.
func WithSession(id string) Option {
	return func(c *Client) { c.session = id }
}

// WithHTTPClient injects a custom http.Client. Useful for tests, custom
// transports, or shared connection pools. The default client has a 5
// minute timeout — long enough to wait for a hardware-authenticator
// touch but short enough to detect a dead broker.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) { c.httpClient = h }
}

// WithTimeout sets the HTTP client timeout. Overrides the default 5 min.
// Use a context with a deadline for finer per-call control.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) { c.timeout = d }
}

// New creates a Client for an agent with the given name. agentName is a
// human-readable label that appears in the audit log (e.g. "claude-code",
// "research-bot-v2").
//
// Identity: pass WithKeyFile to persist the agent's signing key, so the same
// identity can be enrolled once and reused across runs. Without it, a fresh
// Ed25519 key is generated per-process - fine for a throwaway, but an enrolled
// identity would go stale next run. Either way the client signs its calls with
// that key and self-mints the auth token the interposed daemon expects (not a
// bare aauth agent token); the subject, issuer and resource come from
// WithSubject / WithIssuer / WithResource (defaults: agentName, InternalIssuer,
// DefaultResource). Register the identity once with EnrollSelf (or cmd/enroll).
//
// Returns an error if agentName is empty or key loading/generation fails. Does
// NOT contact the daemon - connection happens lazily on the first
// RequestPermission call.
func New(agentName string, opts ...Option) (*Client, error) {
	if agentName == "" {
		return nil, fmt.Errorf("%w: agentName is required", ErrInvalidRequest)
	}
	addr := os.Getenv("INTERPOSE_ADDR")
	if addr == "" {
		addr = DefaultAddr
	}
	c := &Client{
		pid:      os.Getpid(),
		recorder: noopRecorder{},
		addr:     addr,
		issuer:   InternalIssuer,
		resource: DefaultResource,
		subject:  agentName,
	}
	for _, opt := range opts {
		opt(c)
	}

	// Resolve the signing key: persisted (stable, enrollable) when WithKeyFile is
	// set, else a fresh per-process key.
	key, err := LoadOrCreateKey(c.keyFile)
	if err != nil {
		return nil, fmt.Errorf("agent key: %w", err)
	}
	c.key = key

	// The agent signs requests with this key and mints the auth token the
	// interposed daemon expects (not a bare aauth agent token): issuer, resource
	// and subject are captured from the resolved config.
	hostname, _ := os.Hostname()
	sub, iss, resource := c.subject, c.issuer, c.resource
	agent, err := aauth.NewAgent(
		aauth.AgentIdentifier{Name: aauthSafeName(agentName), Domain: aauthSafeDomain(hostname)},
		aauth.WithKey(key),
		aauth.WithPersonServer("http://"+c.addr),
		aauth.WithTokenSource(func() (string, error) {
			return mintInterposedAuthToken(key, sub, iss, resource)
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("create agent identity: %w", err)
	}

	c.aac = aauthclient.New("http://"+c.addr, agent)
	if c.httpClient != nil {
		c.aac.HTTPClient = c.httpClient
	}
	if c.timeout > 0 {
		if c.aac.HTTPClient == nil {
			c.aac.HTTPClient = &http.Client{}
		}
		c.aac.HTTPClient.Timeout = c.timeout
	}
	return c, nil
}

// AgentID returns the AAuth-scheme agent identifier this client uses.
// Format: "aauth:<name>@<hostname>". Useful for log lines and for
// matching audit log entries on the broker side.
func (c *Client) AgentID() string { return c.aac.Agent.ID.String() }

// aauthSafeDomain lowercases and trims a hostname for use as an aauth
// identifier domain (the verifier rejects a mixed-case domain).
func aauthSafeDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		host = "localhost"
	}
	return host
}

// aauthSafeName strips the aauth identifier separators ('+' and '@', plus
// spaces) so an arbitrary agent name is safe to embed in an AgentIdentifier.
func aauthSafeName(s string) string {
	return strings.NewReplacer("+", "-", "@", "-", " ", "-").Replace(s)
}

// RequestPermission is the underlying primitive: synchronously asks the
// daemon to gate an action. Blocks until the user approves, denies, or
// the context cancels.
//
// scope is a string the broker policy understands. Standard scopes:
//
//	"file.read"   "file.write"   "file.delete"
//	"exec"        "net.connect"
//
// Custom scopes are fine if your broker policy is configured for them.
//
// target is the resource the action operates on (file path, "host:port",
// binary path, etc.). The interpretation is scope-dependent.
//
// Returns nil on approval. Returns ErrDenied on user denial or policy
// auto-deny. Returns ErrUnauthorized if the broker rejected the agent
// token. Returns ErrInvalidRequest for bad input (caught either side).
// Returns ErrDaemonUnreachable for transport / signing failures.
func (c *Client) RequestPermission(ctx context.Context, scope, target string) error {
	if scope == "" || target == "" {
		return fmt.Errorf("%w: scope and target are required", ErrInvalidRequest)
	}
	res, err := c.aac.RequestPermission(ctx, aauthclient.PermissionRequest{
		Scope:  scope,
		Target: target,
		PID:    c.pid,
	})
	if err != nil {
		// Underlying client returns errors for network failures, agent-
		// token minting, and RFC 9421 signing. All three mean "we couldn't
		// get a verdict from the broker" — bundle as ErrDaemonUnreachable
		// rather than expose three sentinels for the same caller decision.
		return fmt.Errorf("%w: %v", ErrDaemonUnreachable, err)
	}
	if res.Approved {
		return nil
	}
	switch res.StatusCode {
	case http.StatusForbidden:
		return fmt.Errorf("%w: %s", ErrDenied, res.Reason)
	case http.StatusUnauthorized:
		return fmt.Errorf("%w: %s", ErrUnauthorized, res.Reason)
	case http.StatusBadRequest:
		return fmt.Errorf("%w: %s", ErrInvalidRequest, res.Reason)
	default:
		return fmt.Errorf("unexpected broker response %d: %s — %s",
			res.StatusCode, res.Error, res.Reason)
	}
}

// Typed helpers — thin wrappers over RequestPermission with the right
// scope baked in. Use these for discoverability and to avoid scope typos.
// Agents using custom scopes should call RequestPermission directly.

// RequestFileWrite gates an upcoming write/create to path.
func (c *Client) RequestFileWrite(ctx context.Context, path string) error {
	return c.RequestPermission(ctx, "file.write", path)
}

// RequestFileRead gates an upcoming read/open of path.
func (c *Client) RequestFileRead(ctx context.Context, path string) error {
	return c.RequestPermission(ctx, "file.read", path)
}

// RequestFileDelete gates an upcoming unlink/rmdir of path.
func (c *Client) RequestFileDelete(ctx context.Context, path string) error {
	return c.RequestPermission(ctx, "file.delete", path)
}

// RequestExec gates an upcoming exec of binary (absolute path).
func (c *Client) RequestExec(ctx context.Context, binary string) error {
	return c.RequestPermission(ctx, "exec", binary)
}

// RequestConnect gates an upcoming TCP/UDP connect to host:port. host
// should be an IP address (resolve hostnames on the agent side before
// calling — the broker can't gate what it can't name).
func (c *Client) RequestConnect(ctx context.Context, host string, port int) error {
	return c.RequestPermission(ctx, "net.connect", fmt.Sprintf("%s:%d", host, port))
}
