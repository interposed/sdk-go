# SDK identity against the interposed daemon

How the SDK proves who it is to the daemon, why the stock aauth path did not
work, and what the SDK does instead. For the hands-on steps (build, enroll, run)
see [RUNBOOK.md](RUNBOOK.md); this is the why behind them.

## The short version

Two things stood between an SDK agent and a daemon that would accept its calls.
Both are now handled inside `New()`, so a caller does not have to know any of
this:

1. **Token type.** The daemon wants a self-minted *auth* token, exactly like its
   own internal agents. The stock aauth client mints an *agent* token, which the
   daemon rejects. The SDK now mints the auth token.
2. **Key persistence.** An enrolled identity is only useful if the key survives
   the next run. The stock client made a throwaway key each process. The SDK can
   now persist and reuse one (`WithKeyFile`).

Everything below is detail on those two.

## 1. Token type: auth token, not agent token

aauth defines two token types, and they are not interchangeable:

| | agent token | auth token |
|---|---|---|
| `typ` | `aa-agent+jwt` | `aa-auth+jwt` |
| `dwk` (document well-known) | `aauth-agent.json` | `aauth-person.json` |
| `sub` constraint | must be an agent of `iss` (domain must match) | arbitrary subject |
| who mints it in this stack | the stock aauth client | the interposed daemon's own internal agents |

The interposed daemon's `VerifyAndExtractAuth` wants the **auth** token. Point
the stock aauth client at it and you get, in order, exactly these rejections:

- `iss` missing - the stock agent sets no issuer claim.
- `sub not an agent of iss` - once you set an issuer, the agent token requires
  the agent's domain to equal the issuer's domain.
- `wrong token type: typ='aa-agent+jwt' want 'aa-auth+jwt'` - the real blocker:
  even a well-formed agent token is the wrong *kind*.

The fix is to stop minting an agent token and mint the same auth token the
daemon's internal agents mint. The daemon has a `MintSelfToken`;
`mintInterposedAuthToken` in [identity.go](identity.go) mirrors it field for
field:

```go
aauth.MintAuthToken(aauth.AuthClaims{
    DWK: aauth.WellKnownPerson,              // person doc, not agent doc
    PS:  issuer,                             // https://agents.interposed.local
    Cnf: aauth.Cnf{JWK: &jwk},               // the agent's key, bound (proof of possession)
    RegisteredClaims: jwt.RegisteredClaims{
        Issuer:   issuer,                    // https://agents.interposed.local
        Subject:  sub,                       // your agent name (arbitrary, enrolled)
        Audience: jwt.ClaimStrings{resource}, // https://interposed.local/
        // jti, iat, exp (one-hour aauth ceiling)
    },
}, key, jwk.Kid)
```

The SDK installs this as the agent's token source in `New()`:

```go
aauth.NewAgent(id,
    aauth.WithKey(key),
    aauth.WithPersonServer("http://"+addr),
    aauth.WithTokenSource(func() (string, error) {
        return mintInterposedAuthToken(key, sub, iss, resource)
    }),
)
```

So the token source is called once per request and re-mints on its own; the
one-hour expiry ceiling is invisible to a long-running agent.

The three values that make the token match the daemon are defaults you rarely
touch, overridable for a non-default deployment:

| value | default | override | must match |
|---|---|---|---|
| issuer | `InternalIssuer` = `https://agents.interposed.local` | `WithIssuer` | the issuer the agent key is enrolled under |
| resource (audience) | `DefaultResource` = `https://interposed.local/` | `WithResource` | the daemon's configured resource |
| subject | agent name | `WithSubject` | the subject you enrolled |

## 2. Key persistence: a stable, enrollable identity

Minting the right token is only half of it. The daemon can verify a token only
if it can resolve the signing key - which means the key has to be **enrolled**,
and enrollment is pointless if the key changes every run.

`LoadOrCreateKey(path)` in [identity.go](identity.go) loads a PKCS#8 PEM key
from disk, or creates one (0600) if the file is missing. An empty path keeps the
old throwaway behavior (a fresh in-memory key), so nothing breaks for a caller
that does not care about identity. The PEM format is the same one
`interposed agent token --key` reads, so one key file works for both the SDK and
the daemon CLI.

`New()` resolves the key from `WithKeyFile` before building the agent, so the
persisted key is the one that both signs requests and is bound into the token's
`cnf`.

## Enrollment ties it together

Enrollment registers the agent's public key under its issuer and subject, so the
daemon can resolve the key a token claims. The SDK does it with `EnrollSelf`,
and `cmd/enroll` is the one-time CLI wrapper:

```go
c, _ := interpose.New("my-agent", interpose.WithKeyFile("./my-agent.key"))
err := c.EnrollSelf(ctx, operatorToken) // operator token from the `interposed up` banner
```

It POSTs the issuer JWKS plus the agent record to the daemon's `/api/agents`
with the operator token in `X-Operator-Token`. It is idempotent for the same
key.

**Owner-anchor caveat.** On a daemon started **without** `--owner-pub` (the
local/dev path), the operator token alone is enough. On a daemon started **with**
an owner trust anchor, enrollment must be owner-signed through the operator
console, and `EnrollSelf` is refused by design (you get `ErrUnauthorized`).

## Putting it together

```go
// one time, after `interposed up` prints its operator token:
//   go run ./cmd/enroll -name my-agent -key ./my-agent.key -token <operator-token>

c, _ := interpose.New("my-agent",
    interpose.WithKeyFile("./my-agent.key"), // same key you enrolled
    interpose.WithSession("sess-1"),
    interpose.WithDaemonRecorder(),
)
mem := c.Memory(provider)          // turbopuffer, mem0, or your own MemoryProvider
mem.Write(ctx, namespace, records) // governed, signed, recorded, snapshotted
c.Rollback(ctx, "sess-1", provider)
```

No JWTs, no token types, no signature headers in the caller's code. The two
fixes above are what make that line `interpose.New(...)` actually talk to the
daemon instead of being rejected at the door.

## Proof

`sdk_e2e_rollback_test.go` spawns a real `interposed up`, enrolls through the
SDK's own path, writes two records and rolls them back - all via `New()` +
`EnrollSelf`, no hand-rolled identity. Run it:

```sh
GOWORK=off go build -o /tmp/interposed ../interposed/cmd/interposed
INTERPOSED_BIN=/tmp/interposed GOWORK=off go test -run TestE2E_RollbackAgainstDaemon -v
```
