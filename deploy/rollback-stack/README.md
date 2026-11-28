# Rollback stack (reference bundle)

This is an **optional** starting point for running the rollback executor next to
a box's `interposed` daemon. It is offered, not imposed: if you already run a
memory provider and can run the executor, you do not need any of this.

What it bundles is only what interposed owns:

- the **rollback executor** (`cmd/executor`), the trusted process that polls the
  daemon for requested reversals and carries them out, and
- a **box-local sealed vault** (a named volume) the executor leases provider
  credentials from.

What it does **not** bundle is your memory provider. mem0, turbopuffer, or your
own cluster stay yours; interposed governs and records the writes and holds no
provider keys. A commented `qdrant` service is included only as an example of a
self-hosted vector store you could point an adapter at.

## Setup checklist

This mirrors the operator's Rollback page.

1. **Enable rollbacks on the node** (operator -> Rollback -> Enable, or
   `curl -XPOST .../api/rollbacks -d '{"enabled":true}'` with the operator
   token). Rollbacks are opt-in and off by default.

2. **Build the executor for the box** (its import of the private `interpose`
   module means it builds from the workspace, not a standalone image):

   ```sh
   ./build.sh            # cross-builds bin/executor for linux/amd64
   ```

3. **Seal your provider credential into the vault** - never into the agent, and
   never on a command line:

   ```sh
   # into the named volume the compose mounts (run once):
   docker compose run --rm executor vault-put --ref mem0 < your-mem0.key
   ```

4. **Run the executor**:

   ```sh
   SUBJECT=my-agent KEYFILE=/vault/agent.key DAEMON_ADDR=127.0.0.1:7425 \
     docker compose up -d executor
   ```

The executor now reverses any session an operator requests on this node,
leasing the mem0 credential from the sealed vault for the length of each apply
and returning it afterward. The agent never sees the key.

## Not using Docker?

Everything above is just the `executor` binary. Build it and run it directly:

```sh
GOWORK=off go build -o executor ./cmd/executor
./executor vault-put --ref mem0 --vault ~/.interposed/vault < your-mem0.key
./executor run --subject my-agent --key ~/.interposed/agent.key \
  --addr 127.0.0.1:7425 --vault ~/.interposed/vault --interval 10s
```

For a throwaway dev run only, `--env-keys` leases from the environment behind the
same broker interface (then `--ref mem0` names an env var). Do not use it in
production: a key in the environment is visible to the whole process tree.
