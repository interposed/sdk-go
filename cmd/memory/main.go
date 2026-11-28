// Command memory is the governed memory floor for an agent session: a
// Bash-callable `memory save|recall` that routes every write through the SDK's
// governed Memory, so each write is decided by the daemon, performed against the
// session's provider, and RECORDED as a rollback node. It is the new-stack
// counterpart to the legacy `interpose memory` CLI, and the join that makes a
// governed session's memory rollbackable: point a session at this instead of a
// store it writes directly, and its memory shows up in the operator's reversible
// sessions and can be rolled back by the executor.
//
// The agent identity (an enrolled subject + its signing key) is provisioned by
// whatever launches the session; this CLI signs with that key, exactly as the
// executor does. It never holds a provider credential beyond what the chosen
// provider needs - the default `local` provider needs none.
//
// Usage:
//
//	# a governed, recorded write (records a rollback node)
//	memory save --subject my-agent --key ~/.interposed/agent.key \
//	    --session sess-1 --ns notes --id n1 --data "remember this"
//
//	# a governed read
//	memory recall --subject my-agent --key ~/.interposed/agent.key \
//	    --session sess-1 --ns notes --query remember
//
// The default provider is `local`, a keyless file-backed store under --store, so
// the path works before mem0/turbopuffer keys exist. Wiring a real provider is a
// follow-on (the same seam the executor registers).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	interpose "github.com/interposed/sdk-go"
	"github.com/interposed/sdk-go/provider/local"
	"github.com/interposed/sdk-go/provider/mem0"
	"github.com/interposed/sdk-go/provider/turbopuffer"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "save":
		saveCmd(os.Args[2:])
	case "recall":
		recallCmd(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `memory - governed, rollbackable agent memory

  memory save     govern + perform + record a memory write (records a rollback node)
  memory recall   govern + perform a memory read

Run `+"`memory save -h`"+` or `+"`memory recall -h`"+` for flags.

The agent subject must already be enrolled on the daemon; this CLI signs with its
key. Every save is recorded so the operator can reverse the session.
`)
	os.Exit(2)
}

func defaultStoreDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".interposed", "memory")
}

// common holds the flags every subcommand shares and builds the governed client.
type common struct {
	addr, subject, keyFile, session, store, ns string
	provider, base, region, secretRef          string
	infer                                      bool
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// bindCommon binds the shared flags, defaulting each from the environment the
// launcher sets, so a launched session calls bare `memory save --id .. --data ..`
// with no identity flags to repeat. An explicit flag always overrides the env.
func bindCommon(fs *flag.FlagSet, c *common) {
	fs.StringVar(&c.addr, "addr", os.Getenv("INTERPOSE_ADDR"), "daemon address host:port (env INTERPOSE_ADDR)")
	fs.StringVar(&c.subject, "subject", os.Getenv("INTERPOSE_AGENT"), "enrolled agent subject (env INTERPOSE_AGENT)")
	fs.StringVar(&c.keyFile, "key", os.Getenv("INTERPOSE_AGENT_KEY"), "agent signing key path (env INTERPOSE_AGENT_KEY)")
	fs.StringVar(&c.session, "session", os.Getenv("INTERPOSE_SESSION"), "session id (env INTERPOSE_SESSION)")
	fs.StringVar(&c.store, "store", envOr("INTERPOSE_MEMORY_STORE", defaultStoreDir()), "local provider store dir (env INTERPOSE_MEMORY_STORE)")
	fs.StringVar(&c.ns, "ns", envOr("INTERPOSE_MEMORY_NS", "default"), "memory namespace (env INTERPOSE_MEMORY_NS)")
	fs.StringVar(&c.provider, "provider", envOr("INTERPOSE_MEMORY_PROVIDER", "local"), "memory provider: local|mem0|turbopuffer (env INTERPOSE_MEMORY_PROVIDER)")
	fs.StringVar(&c.base, "base", os.Getenv("INTERPOSE_MEMORY_BASE"), "provider base URL override (env INTERPOSE_MEMORY_BASE)")
	fs.StringVar(&c.region, "region", os.Getenv("INTERPOSE_MEMORY_REGION"), "turbopuffer region, e.g. gcp-us-central1 (env INTERPOSE_MEMORY_REGION)")
	fs.StringVar(&c.secretRef, "secret-ref", os.Getenv("INTERPOSE_MEMORY_REF"), "lease ref for the provider key (default: the provider id)")
	fs.BoolVar(&c.infer, "infer", os.Getenv("INTERPOSE_MEMORY_INFER") == "1", "let the provider's own extractor decide what to keep from the saved turns (mem0); default verbatim (env INTERPOSE_MEMORY_INFER=1)")
}

func (c common) validate(fs *flag.FlagSet) {
	if c.subject == "" || c.keyFile == "" || c.session == "" {
		fmt.Fprintln(os.Stderr, "--subject, --key and --session are required")
		fs.Usage()
		os.Exit(2)
	}
}

// client builds a governed client with the daemon recorder on, so writes record
// rollback nodes, then the configured provider. For a keyed provider (mem0,
// turbopuffer) the API key is leased from the daemon just-in-time (held under the
// operator's keyslot vault, never with this process), so the client must be built
// first - it carries the agent key the lease is signed with.
func (c common) client() (*interpose.Client, interpose.MemoryProvider) {
	opts := []interpose.Option{
		interpose.WithSubject(c.subject),
		interpose.WithSession(c.session),
		interpose.WithDaemonRecorder(),
		interpose.WithKeyFile(c.keyFile),
	}
	if c.addr != "" {
		opts = append(opts, interpose.WithAddr(c.addr))
	}
	cl, err := interpose.New(c.subject, opts...)
	if err != nil {
		log.Fatalf("memory: client: %v", err)
	}
	prov, err := c.buildProvider(cl)
	if err != nil {
		log.Fatalf("memory: provider: %v", err)
	}
	return cl, prov
}

// buildProvider constructs the configured memory provider. The keyless `local`
// store is the default so the floor works before any key exists; mem0 and
// turbopuffer lease their API key from the daemon (DaemonBroker). This is the
// write-side counterpart of the registry the reversal executor already uses;
// both lease the same way through vault.Broker.
func (c common) buildProvider(cl *interpose.Client) (interpose.MemoryProvider, error) {
	switch c.provider {
	case "", "local":
		return local.New(c.store)
	case "mem0":
		key, err := c.leaseKey(cl)
		if err != nil {
			return nil, err
		}
		var opts []mem0.Option
		if c.base != "" {
			opts = append(opts, mem0.WithBaseURL(c.base))
		}
		if c.infer {
			opts = append(opts, mem0.WithInfer(true))
		}
		return mem0.New(key, opts...), nil
	case "turbopuffer":
		key, err := c.leaseKey(cl)
		if err != nil {
			return nil, err
		}
		var opts []turbopuffer.Option
		if c.base != "" {
			opts = append(opts, turbopuffer.WithBaseURL(c.base))
		}
		if c.region != "" {
			opts = append(opts, turbopuffer.WithRegion(c.region))
		}
		return turbopuffer.New(key, opts...), nil
	default:
		return nil, fmt.Errorf("provider %q is not writable via `memory save` (use local, mem0, or turbopuffer)", c.provider)
	}
}

// leaseKey leases the provider's API key from the daemon, signed with the agent
// key. The ref defaults to the provider id.
func (c common) leaseKey(cl *interpose.Client) (string, error) {
	ref := c.secretRef
	if ref == "" {
		ref = c.provider
	}
	s, err := interpose.NewDaemonBroker(cl).Lease(context.Background(), ref)
	if err != nil {
		return "", fmt.Errorf("lease %s key: %w", c.provider, err)
	}
	return s.Value, nil
}

func saveCmd(args []string) {
	fs := flag.NewFlagSet("save", flag.ExitOnError)
	var c common
	bindCommon(fs, &c)
	id := fs.String("id", "", "record id (required; the rollback inverse deletes by id)")
	data := fs.String("data", "", "record data (if empty, read from stdin)")
	_ = fs.Parse(args)
	c.validate(fs)
	if *id == "" {
		fmt.Fprintln(os.Stderr, "save: --id is required")
		fs.Usage()
		os.Exit(2)
	}

	body := []byte(*data)
	if *data == "" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			log.Fatalf("save: read stdin: %v", err)
		}
		body = b
	}

	cl, prov := c.client()
	mem := cl.Memory(prov)
	ref, err := mem.Write(context.Background(), c.ns, []interpose.Record{{ID: *id, Data: body}})
	if err != nil {
		log.Fatalf("save: %v", err)
	}
	fmt.Printf("saved %v into %s:%s (session %s) - recorded for rollback\n", ref.IDs, prov.Name(), c.ns, c.session)
}

func recallCmd(args []string) {
	fs := flag.NewFlagSet("recall", flag.ExitOnError)
	var c common
	bindCommon(fs, &c)
	query := fs.String("query", "", "optional substring filter")
	_ = fs.Parse(args)
	c.validate(fs)

	cl, prov := c.client()
	mem := cl.Memory(prov)
	recs, err := mem.Read(context.Background(), c.ns, interpose.Query{Text: *query})
	if err != nil {
		log.Fatalf("recall: %v", err)
	}
	if len(recs) == 0 {
		fmt.Printf("(no records in %s:%s)\n", prov.Name(), c.ns)
		return
	}
	for _, r := range recs {
		fmt.Printf("%s\t%s\n", r.ID, string(r.Data))
	}
}
