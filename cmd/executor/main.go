// Command executor is the standing rollback executor: the trusted process that
// closes the operator-trigger loop. It polls the daemon for sessions an operator
// has asked to roll back, and reverses each one through the provider the
// rollback targets, leasing that provider's credential from a vault for the
// length of the apply.
//
// It is the only party that holds provider credentials. The agent proves its
// identity and asks; the daemon decides and records; this executor, which is not
// the agent, carries out a reversal with a leased key. That split is the point:
// agents stay isolated from keys. For that isolation to hold against a local
// attacker, run this executor under its own OS user (or in a container): the
// local vault's seal key is a file its owning user can read, so sharing a uid
// with the agents would let them read it.
//
// Usage:
//
//	# seed a provider credential into the box-local sealed vault (no key on argv)
//	executor vault-put --vault ~/.interposed/vault --ref mem0 < mem0.key
//
//	# run the loop (keys leased from the vault, never from the environment)
//	executor run --subject my-agent --key ~/.interposed/agent.key \
//	    --addr 127.0.0.1:7425 --vault ~/.interposed/vault --interval 10s
//
// For a throwaway dev run, --env-keys swaps the sealed vault for the process
// environment behind the same broker interface (a ref then names an env var).
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	interpose "github.com/interposed/sdk-go"
	fsprov "github.com/interposed/sdk-go/provider/fs"
	gitprov "github.com/interposed/sdk-go/provider/git"
	"github.com/interposed/sdk-go/provider/local"
	procprov "github.com/interposed/sdk-go/provider/process"
	"github.com/interposed/sdk-go/provider/mem0"
	"github.com/interposed/sdk-go/provider/turbopuffer"
	"github.com/interposed/sdk-go/vault"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "run":
		runCmd(os.Args[2:])
	case "vault-put":
		vaultPutCmd(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `executor - standing rollback executor

  executor run         poll the daemon and reverse requested sessions
  executor vault-put   seal a provider credential into the local vault

Run `+"`executor run -h`"+` or `+"`executor vault-put -h`"+` for flags.
`)
	os.Exit(2)
}

// defaultVaultDir is the box-local sealed vault location.
func defaultVaultDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".interposed", "vault")
}

// defaultLocalStore is where the keyless local provider keeps its store, matching
// the memory floor's default (INTERPOSE_MEMORY_STORE).
func defaultLocalStore() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".interposed", "memory")
}

// defaultFsCheckpoints is where the fs provider keeps file pre-images, matching
// the file recorder's default.
func defaultFsCheckpoints() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".interposed", "fs-checkpoints")
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	addr := fs.String("addr", interpose.DefaultAddr, "daemon address host:port")
	subject := fs.String("subject", "", "enrolled agent subject this executor authenticates as (required)")
	keyFile := fs.String("key", "", "path to the agent signing key (required; must be enrolled)")
	vaultDir := fs.String("vault", defaultVaultDir(), "box-local sealed vault directory")
	envKeys := fs.Bool("env-keys", false, "dev only: lease credentials from the environment instead of the vault")
	interval := fs.Duration("interval", 10*time.Second, "poll interval")
	once := fs.Bool("once", false, "run a single poll-and-reverse pass, then exit (for cron or a one-shot reversal)")
	mem0Ref := fs.String("mem0-ref", "mem0", "vault ref (or env var with --env-keys) the mem0 credential is stored under")
	tpufRef := fs.String("turbopuffer-ref", "turbopuffer", "vault ref (or env var with --env-keys) the turbopuffer credential is stored under")
	tpufRegion := fs.String("turbopuffer-region", "", "turbopuffer region (optional; adapter default if empty)")
	localStore := fs.String("local-store", defaultLocalStore(), "store dir for the keyless local provider (must match the memory floor's store)")
	fsCheckpoints := fs.String("fs-checkpoints", defaultFsCheckpoints(), "checkpoint dir for the fs provider (must match the file recorder's)")
	_ = fs.Parse(args)

	if *subject == "" || *keyFile == "" {
		fmt.Fprintln(os.Stderr, "run: --subject and --key are required")
		fs.Usage()
		os.Exit(2)
	}

	broker, err := openBroker(*vaultDir, *envKeys)
	if err != nil {
		log.Fatalf("vault: %v", err)
	}

	// The integration plane: register the providers this executor can reverse.
	// Each is a factory plus the vault ref its credential lives under. Adding a
	// provider is one more Register call; the loop below does not change.
	reg := interpose.NewRegistry()
	reg.Register("mem0", *mem0Ref, func(secret string) (interpose.MemoryProvider, error) {
		if secret == "" {
			return nil, fmt.Errorf("mem0: no credential leased (seed it with `executor vault-put --ref %s`)", *mem0Ref)
		}
		return mem0.New(secret), nil
	})
	// The second adapter drops in as one more Register call: the loop above does
	// not change. A snapshot-class provider (branch/restore) reverses through the
	// exact same executor, registry and vault as the compensate-class one.
	reg.Register("turbopuffer", *tpufRef, func(secret string) (interpose.MemoryProvider, error) {
		if secret == "" {
			return nil, fmt.Errorf("turbopuffer: no credential leased (seed it with `executor vault-put --ref %s`)", *tpufRef)
		}
		var opts []turbopuffer.Option
		if *tpufRegion != "" {
			opts = append(opts, turbopuffer.WithRegion(*tpufRegion))
		}
		return turbopuffer.New(secret, opts...), nil
	})
	// The keyless local provider: no credential (empty ref), so the executor
	// reverses a session written through the memory floor's default store without
	// a vault entry. Its store dir must match the floor's (--local-store).
	reg.Register("local", "", func(string) (interpose.MemoryProvider, error) {
		return local.New(*localStore)
	})
	// The filesystem snapshot provider: reverses a `fs:<path>` snapshot node by
	// restoring the checkpointed pre-image. Keyless; its checkpoint dir must match
	// the file recorder's.
	reg.Register("fs", "", func(string) (interpose.MemoryProvider, error) {
		return fsprov.New(*fsCheckpoints)
	})
	// The git snapshot provider: reverses a `git:<repo>` snapshot node by
	// resetting the branch to the checkpointed pre-commit HEAD. Keyless; it reads
	// the checkpoint sha from the node and needs no state of its own. Local only.
	reg.Register("git", "", func(string) (interpose.MemoryProvider, error) {
		return gitprov.New(), nil
	})
	// The process provider: reverses a `process:<pid>` compensate node by killing
	// the spawned process if it is still running (guarded against pid reuse).
	// Keyless; the kill inverse is carried in the node.
	reg.Register("process", "", func(string) (interpose.MemoryProvider, error) {
		return procprov.New(), nil
	})

	c, err := interpose.New(*subject,
		interpose.WithAddr(*addr),
		interpose.WithSubject(*subject),
		interpose.WithKeyFile(*keyFile),
	)
	if err != nil {
		log.Fatalf("client: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *once {
		log.Printf("executor one-shot: subject=%s addr=%s vault=%s providers=%v",
			*subject, *addr, brokerLabel(*vaultDir, *envKeys), reg.Names())
		pass(ctx, c, reg, broker)
		return
	}

	log.Printf("executor up: subject=%s addr=%s vault=%s providers=%v interval=%s",
		*subject, *addr, brokerLabel(*vaultDir, *envKeys), reg.Names(), *interval)

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		pass(ctx, c, reg, broker)
		select {
		case <-ctx.Done():
			log.Printf("executor shutting down")
			return
		case <-ticker.C:
		}
	}
}

// pass runs one poll-and-reverse cycle and logs each outcome. A panic in a
// provider call is contained here so one bad step cannot crash-loop the standing
// executor with the request still queued.
func pass(ctx context.Context, c *interpose.Client, reg *interpose.Registry, broker vault.Broker) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("pass: recovered from panic: %v", r)
		}
	}()
	reports, err := c.RunPendingRollbacks(ctx, reg, broker)
	if err != nil {
		log.Printf("poll: %v", err)
		return
	}
	for _, r := range reports {
		switch {
		case len(r.Failed) > 0:
			log.Printf("rollback %s: HALTED applied=%v failed=%+v", r.Session, r.Applied, r.Failed)
		case r.BlockedBy != "":
			log.Printf("rollback %s: stopped at pivot %s applied=%v", r.Session, r.BlockedBy, r.Applied)
		case len(r.Applied) > 0:
			log.Printf("rollback %s: reversed %v", r.Session, r.Applied)
		default:
			log.Printf("rollback %s: nothing to reverse", r.Session)
		}
	}
}

func openBroker(dir string, envKeys bool) (vault.Broker, error) {
	if envKeys {
		return vault.EnvBroker{}, nil
	}
	return vault.OpenLocal(dir)
}

func brokerLabel(dir string, envKeys bool) string {
	if envKeys {
		return "env (dev)"
	}
	return dir
}

// vaultPutCmd seals a provider credential into the local vault, reading the
// secret from stdin so it never appears on a command line or in the process
// table.
func vaultPutCmd(args []string) {
	fs := flag.NewFlagSet("vault-put", flag.ExitOnError)
	vaultDir := fs.String("vault", defaultVaultDir(), "box-local sealed vault directory")
	ref := fs.String("ref", "", "ref to store the secret under (e.g. mem0) (required)")
	_ = fs.Parse(args)
	if *ref == "" {
		fmt.Fprintln(os.Stderr, "vault-put: --ref is required")
		fs.Usage()
		os.Exit(2)
	}
	v, err := vault.OpenLocal(*vaultDir)
	if err != nil {
		log.Fatalf("vault: %v", err)
	}
	// Read the whole of stdin as the secret, trimming a single trailing newline
	// (so a heredoc or `< file` works) but nothing else.
	r := bufio.NewReader(os.Stdin)
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	secret := strings.TrimSuffix(b.String(), "\n")
	if secret == "" {
		log.Fatalf("vault-put: empty secret on stdin")
	}
	if err := v.Put(*ref, secret); err != nil {
		log.Fatalf("vault-put: %v", err)
	}
	fmt.Fprintf(os.Stderr, "sealed %q into %s\n", *ref, *vaultDir)
}
