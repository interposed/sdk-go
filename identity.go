package interpose

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/golang-jwt/jwt/v5"
)

// Identity defaults. The SDK targets the interposed daemon, whose internal
// agents share one issuer and whose default resource audience is fixed. Override
// with WithIssuer / WithResource for a non-default deployment.
const (
	// InternalIssuer is the issuer id interposed internal agents mint under
	// (interposed/agent.InternalIssuer). The daemon resolves an agent's key by
	// this issuer, so the SDK's self-minted auth token must claim it.
	InternalIssuer = "https://agents.interposed.local"
	// DefaultResource is the daemon's default audience (daemon.Options.Resource).
	DefaultResource = "https://interposed.local/"
)

// LoadOrCreateKey loads an Ed25519 private key (PKCS#8 PEM) from path, or
// generates one and writes it there (0600) if the file does not exist. An empty
// path returns a fresh in-memory key that is not persisted. The PEM format
// matches what `interposed agent token --key` expects, so the same file works
// for the SDK and the daemon CLI.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	switch b, err := os.ReadFile(path); {
	case err == nil:
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("key file %s: not PEM", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("key file %s: %w", path, err)
		}
		ed, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key file %s: %T, want ed25519", path, k)
		}
		return ed, nil
	case !os.IsNotExist(err):
		return nil, fmt.Errorf("key file %s: %w", path, err)
	}
	// Not present: generate and persist.
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// mintInterposedAuthToken self-mints the auth token the interposed daemon
// expects on agent calls (typ aa-auth+jwt): it mirrors interposed's
// agent.MintSelfToken exactly - issuer and ps are the internal-agent issuer, the
// audience is the daemon resource, and the agent's key is bound in cnf, signed
// under its thumbprint. Capped at the one-hour aauth ceiling; the token source
// is invoked per request, so it refreshes on its own.
func mintInterposedAuthToken(key ed25519.PrivateKey, sub, issuer, resource string) (string, error) {
	jwk := aauth.NewEd25519JWK(key.Public().(ed25519.PublicKey))
	var jti [12]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", err
	}
	now := time.Now()
	return aauth.MintAuthToken(aauth.AuthClaims{
		DWK: aauth.WellKnownPerson,
		PS:  issuer,
		Cnf: aauth.Cnf{JWK: &jwk},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{resource},
			ID:        hex.EncodeToString(jti[:]),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	}, key, jwk.Kid)
}

// Subject returns the token subject this client authenticates as - the principal
// the daemon records on every governed action and rollback node. It is the agent
// name unless overridden with WithSubject, and is what you enroll.
func (c *Client) Subject() string { return c.subject }

// Issuer returns the issuer id this client's tokens claim (InternalIssuer by
// default). Enrollment registers the agent key under this issuer.
func (c *Client) Issuer() string { return c.issuer }

// EnrollSelf registers this client's identity (its key, under its issuer and
// subject) with the daemon, using an operator token. It is the one-time step
// that makes the agent's signed calls verifiable: the daemon can only resolve a
// token's key if that key was enrolled.
//
// The operator token is printed by `interposed up` (the `--token` value in its
// banner). On a daemon started without an owner trust anchor (--owner-pub),
// enrollment needs only that token; with an owner anchor it must be owner-signed
// through the operator console instead, and this call is refused.
//
// Enrollment is idempotent for the same key; re-enrolling refreshes the record.
func (c *Client) EnrollSelf(ctx context.Context, operatorToken string) error {
	if operatorToken == "" {
		return fmt.Errorf("%w: operator token is required to enroll", ErrInvalidRequest)
	}
	jwk := aauth.NewEd25519JWK(c.key.Public().(ed25519.PublicKey))
	body, err := json.Marshal(map[string]any{
		"issuer": map[string]any{"id": c.issuer, "jwks": map[string]any{"keys": []any{jwk}}},
		"agent":  map[string]any{"sub": c.subject, "name": c.subject, "kind": "internal", "issuer": c.issuer, "kid": jwk.Kid},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.aac.PSBase+"/api/agents", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Operator-Token", operatorToken)
	hc := c.aac.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%w: enroll: %v", ErrDaemonUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		if resp.StatusCode == http.StatusUnauthorized {
			return fmt.Errorf("%w: enroll refused (owner-signed enrollment required, or bad operator token): %s", ErrUnauthorized, b)
		}
		return fmt.Errorf("enroll: daemon returned %d: %s", resp.StatusCode, b)
	}
	return nil
}
