// Command gen emits golden wire vectors for cross-SDK compatibility testing.
//
// It exercises the REAL implementation the SDK signs with (aauth-go, the same
// calls psclient.go makes) with a fixed Ed25519 seed and fixed JWT timestamps
// and jti, then records every
// byte a conforming SDK must reproduce: the aa-agent+jwt, the Signature-Key
// header, Content-Digest, Signature-Input, and Signature.
//
// The RFC 9421 `created` parameter cannot be frozen through the public
// httpsign API, so the generator records the value it observed; consuming
// test suites feed that same `created` back into their signer — Ed25519 is
// deterministic, so all bytes must then match exactly.
//
// Usage: go run ./internal/vectors/gen > docs/vectors.json
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/golang-jwt/jwt/v5"
)

// Fixed inputs — never change these once vectors ship, add new vector sets instead.
const (
	seedHex  = "0101010101010101010101010101010101010101010101010101010101010101"
	agentID  = "aauth:vector-agent@vector-host"
	psURL    = "http://127.0.0.1:7421"
	iatFixed = 1800000000 // 2027-01-15T08:00:00Z
	ttlSec   = 86400      // aauth-go caps agent tokens at 24h
	jtiFixed = "vector-jti-0001"
	reqURL   = "http://127.0.0.1:7421/permission"
)

type vectors struct {
	Comment    string            `json:"_comment"`
	SeedHex    string            `json:"seed_hex"`
	PubHex     string            `json:"pub_hex"`
	JWK        aauth.JWK         `json:"jwk"`
	Thumbprint string            `json:"thumbprint"`
	AgentJWT   agentJWTVec       `json:"agent_jwt"`
	Permission permissionVec     `json:"permission_request"`
}

type agentJWTVec struct {
	ID     string `json:"agent_id"`
	PS     string `json:"ps"`
	Iat    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
	Token  string `json:"token"`
	Header string `json:"decoded_header"`
	Claims string `json:"decoded_claims"`
}

type permissionVec struct {
	Method         string `json:"method"`
	URL            string `json:"url"`
	Body           string `json:"body"`
	Created        int64  `json:"created"` // observed; feed back into your signer
	ContentType    string `json:"content_type"`
	SignatureKey   string `json:"signature_key_header"`
	ContentDigest  string `json:"content_digest_header"`
	SignatureInput string `json:"signature_input_header"`
	Signature      string `json:"signature_header"`
}

func main() {
	seed, err := hex.DecodeString(seedHex)
	must(err)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	jwk := aauth.NewEd25519JWK(pub)
	thumb := jwk.Thumbprint()

	// Deterministic mint: same claim shape as aauth-go Agent.MintToken for a
	// self-issued token with no issuer, with fixed times and jti.
	claims := aauth.AgentClaims{
		DWK: aauth.WellKnownAgent,
		PS:  psURL,
		Cnf: aauth.Cnf{JWK: &jwk},
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   agentID,
			ID:        jtiFixed,
			IssuedAt:  jwt.NewNumericDate(unix(iatFixed)),
			ExpiresAt: jwt.NewNumericDate(unix(iatFixed + ttlSec)),
		},
	}
	tok, err := aauth.MintAgentToken(claims, priv, jwk.Kid)
	must(err)

	parts := strings.Split(tok, ".")
	hdr := b64urlDecode(parts[0])
	cls := b64urlDecode(parts[1])

	// Permission request: exactly the psClient.RequestPermission path.
	body, err := json.Marshal(struct {
		Scope  string `json:"scope"`
		Target string `json:"target"`
	}{Scope: "file.write", Target: "/tmp/output.txt"})
	must(err)
	req, err := http.NewRequest("POST", reqURL, strings.NewReader(string(body)))
	must(err)
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(body))
	aauth.AttachSignatureKey(req, tok)
	must(aauth.SignRequest(req, priv, thumb))

	created := extractCreated(req.Header.Get("Signature-Input"))

	v := vectors{
		Comment:    "Golden wire vectors generated from aauth-go. Do not edit; regenerate with `go run ./internal/vectors/gen`. Consumers must byte-match every field.",
		SeedHex:    seedHex,
		PubHex:     hex.EncodeToString(pub),
		JWK:        jwk,
		Thumbprint: thumb,
		AgentJWT: agentJWTVec{
			ID: agentID, PS: psURL, Iat: iatFixed, Exp: iatFixed + ttlSec,
			Token: tok, Header: hdr, Claims: cls,
		},
		Permission: permissionVec{
			Method:         "POST",
			URL:            reqURL,
			Body:           string(body),
			Created:        created,
			ContentType:    req.Header.Get("Content-Type"),
			SignatureKey:   req.Header.Get("Signature-Key"),
			ContentDigest:  req.Header.Get("Content-Digest"),
			SignatureInput: req.Header.Get("Signature-Input"),
			Signature:      req.Header.Get("Signature"),
		},
	}
	out, err := json.MarshalIndent(v, "", "  ")
	must(err)
	fmt.Println(string(out))
}

func extractCreated(sigInput string) int64 {
	m := regexp.MustCompile(`created=(\d+)`).FindStringSubmatch(sigInput)
	if len(m) != 2 {
		must(fmt.Errorf("no created param in %q", sigInput))
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	must(err)
	return n
}

func unix(sec int64) time.Time { return time.Unix(sec, 0).UTC() }

func b64urlDecode(s string) string {
	b, err := base64.RawURLEncoding.DecodeString(s)
	must(err)
	return string(b)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}
