# Running the SDK against a live daemon

The governed memory + rollback loop, end to end, on your own machine. Nothing is
committed or pushed; this is a local dev walkthrough.

What you prove: an agent writes memory through the SDK, the daemon governs and
records it, and `c.Rollback` reverses the whole session. The governance and
rollback plane runs on macOS or Linux; kernel (BPF-LSM) enforcement is
Linux-only and is a separate layer, not exercised here.

## 1. Build and start the daemon

From the `interposed` repo (sibling of this one):

```sh
cd ../interposed
GOWORK=off go build -o ./interposed ./cmd/interposed
./interposed up --listen 127.0.0.1:7425 --posture observe --state ./.devstate
```

`--posture observe` lets governed calls through while recording them (no owner
approval loop). No `--owner-pub` means agents can enroll with just the operator
token, no owner signature.

Copy the operator token from the banner:

```
pair   operator --daemon http://127.0.0.1:7425 --token <OPERATOR_TOKEN>
```

Leave the daemon running.

## 2. Enroll your agent (one time)

From this repo. Pick a name; the key file is created if missing and reused after.

```sh
go run ./cmd/enroll \
  -name my-agent \
  -key  ./my-agent.key \
  -addr 127.0.0.1:7425 \
  -token <OPERATOR_TOKEN>
```

Enrollment registers the agent's key under the internal issuer so the daemon can
verify its signed calls. It is idempotent: re-run it any time, and after a key
rotation. Keep `my-agent.key` safe (it is the agent's identity) and out of git.

## 3. Run a governed, reversible session

Each example uses a provider; set its key in your own env (the SDK never handles
your key - it only passes the calls you make through the daemon).

mem0 (compensate-class: rollback deletes exactly what was written):

```sh
export MEM0_API_KEY=...
go run ./cmd/enroll -name mem0-demo -key ./mem0-demo.key -token <OPERATOR_TOKEN>
go run ./examples/mem0
```

turbopuffer (snapshot-class: rollback restores a branch, digest-verified):

```sh
export TURBOPUFFER_API_KEY=...
export TURBOPUFFER_REGION=gcp-us-central1   # if not the default
go run ./cmd/enroll -name turbopuffer-demo -key ./turbopuffer-demo.key -token <OPERATOR_TOKEN>
go run ./examples/turbopuffer
```

Expected: the write prints the ids it stored, the read prints them back, and the
rollback prints `applied=[...]` and reverses the provider.

## 4. Your own agent

```go
c, _ := interpose.New("my-agent",
    interpose.WithKeyFile("./my-agent.key"), // the enrolled identity
    interpose.WithSession(sessionID),
    interpose.WithDaemonRecorder(),
)
mem := c.Memory(turbopuffer.New(key)) // or mem0, or your own MemoryProvider
mem.Write(ctx, namespace, records)    // governed, signed, recorded, snapshotted
c.Rollback(ctx, sessionID, provider)  // reverse the session
```

Run with the **same name and key file** you enrolled. Point at a non-default
daemon with `interpose.WithAddr("host:port")` or `INTERPOSE_ADDR`.

## Notes and gotchas

- **Addresses**: the SDK defaults to `127.0.0.1:7425`, the daemon's default
  listen address. Override both together if you change it.
- **Token lifetime**: agent tokens are capped at one hour; the SDK re-mints per
  request, so long sessions just keep working.
- **Owner anchor**: if you start the daemon with `--owner-pub`, enrollment must
  be owner-signed through the operator console, and `cmd/enroll` is refused
  (by design). The no-owner path above is for local/dev.
- **A reproducible self-test** lives in `sdk_e2e_rollback_test.go`; it spawns the
  daemon and runs this whole loop with an in-memory provider (no external key):

  ```sh
  GOWORK=off go build -o /tmp/interposed ../interposed/cmd/interposed
  INTERPOSED_BIN=/tmp/interposed GOWORK=off go test -run TestE2E_RollbackAgainstDaemon -v
  ```
