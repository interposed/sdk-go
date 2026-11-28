// Command launch runs an agent session - a Claude session, a shell, any command -
// as an enrolled agent with its memory pointed at the governed memory floor, so
// everything the session remembers is governed and rollbackable.
//
// It is the join between a real session and the rollback plane: it provisions and
// (optionally) enrolls the session's agent identity, exports the environment the
// `memory` CLI reads, and execs the session command. Inside that session a bare
// `memory save|recall` runs as the enrolled agent, records a rollback node, and
// so shows up in the operator's reversible sessions and can be reversed by the
// executor. No legacy `interpose memory`.
//
// By default the session's memory lands in the keyless `local` floor. Point it at
// a connected provider (mem0, turbopuffer) with --provider; launch exports the
// env the `memory` CLI reads, so a bare `memory save` inside the session leases
// that provider's key from the daemon (held sealed under the operator's vault)
// and writes there - no provider flags to repeat inside the session.
//
// Usage:
//
//	# enroll the agent on a dev daemon, then run a Claude session wired to memory
//	launch --subject notes-bot --session today \
//	    --enroll-token "$INTERPOSED_TOKEN" --memory-bin ./bin -- claude
//
//	# a Claude session whose memory lands in the connected mem0 provider
//	launch --subject notes-bot --session today \
//	    --provider mem0 --secret-ref mem0 --ns notes --memory-bin ./bin -- claude
//
//	# already-enrolled agent, run any command with governed memory in its env
//	launch --subject notes-bot --session today -- bash
//
// On a daemon started with an owner trust anchor, self-enrollment is refused;
// enroll the agent through the operator console first, then run launch without
// --enroll-token.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	interpose "github.com/interposed/sdk-go"
)

type config struct {
	subject, session, addr, keyFile, store, enrollToken, memoryBin string
	provider, secretRef, base, region, ns                          string
	extraction, recall                                             string // "" = inherit from the provider's Memory settings
	instruct                                                       bool
}

// memoryInstruction builds the system-prompt nudge appended to a Claude session so
// the model uses the governed memory floor. It is tailored to the session's
// resolved behavior: a recall line unless recall is off, and a save line that
// matches the extraction mode (agent-driven verbatim saves, or native where the
// model hands the provider recent turns to extract). The provider, key lease and
// default namespace are wired through the environment, so the model never names a
// provider.
func memoryInstruction(cfg config) string {
	var b strings.Builder
	b.WriteString("You have durable, governed memory. ")
	if cfg.recall != "off" {
		b.WriteString("At the start of the session run `memory recall [--query <text>]` to pull any relevant past memories into context. ")
	}
	if cfg.extraction == "native" {
		b.WriteString("As you work, periodically run `memory save --data <recent conversation turns>`; the memory provider extracts and dedupes the facts worth keeping. ")
	} else {
		b.WriteString("To remember something across turns, run `memory save --id <id> --data <text>`; it is stored verbatim. ")
	}
	b.WriteString("Pass --ns <namespace> to group related memories; it defaults to the session's configured namespace. Every save is governed and recorded, so it can be rolled back. Prefer this over keeping notes in context.")
	return b.String()
}

func main() {
	cfg, cmd := parseArgs(os.Args[1:])
	if cfg.subject == "" || len(cmd) == 0 {
		fmt.Fprintln(os.Stderr, "usage: launch --subject <agent> [flags] -- <command> [args...]")
		os.Exit(2)
	}
	if cfg.session == "" {
		cfg.session = cfg.subject + "-" + time.Now().UTC().Format("20060102T150405")
	}
	if cfg.keyFile == "" {
		home, _ := os.UserHomeDir()
		cfg.keyFile = filepath.Join(home, ".interposed", "agents", cfg.subject+".key")
	}
	if err := os.MkdirAll(filepath.Dir(cfg.keyFile), 0o700); err != nil {
		fatal("key dir: %v", err)
	}

	// Provision the identity (persist/load the key) and enroll if a token was
	// given. An already-enrolled agent needs no token - launch just wires the env.
	opts := []interpose.Option{interpose.WithSubject(cfg.subject), interpose.WithKeyFile(cfg.keyFile)}
	if cfg.addr != "" {
		opts = append(opts, interpose.WithAddr(cfg.addr))
	}
	c, err := interpose.New(cfg.subject, opts...)
	if err != nil {
		fatal("identity: %v", err)
	}
	if cfg.enrollToken != "" {
		if err := c.EnrollSelf(context.Background(), cfg.enrollToken); err != nil {
			fatal("enroll: %v (on an owner-anchored daemon, enroll via the operator and omit --enroll-token)", err)
		}
		fmt.Fprintf(os.Stderr, "launch: enrolled %q\n", cfg.subject)
	}

	// Put --memory-bin on this process's PATH so a bare `memory` in the command
	// resolves here, and the child (which inherits os.Environ) finds it too.
	if cfg.memoryBin != "" {
		_ = os.Setenv("PATH", cfg.memoryBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	}

	// Resolve the session's memory behavior from the provider's Memory settings
	// (the owner's defaults), so `launch --provider mem0 -- claude` inherits them;
	// explicit flags above already won and are left untouched.
	resolveMemoryDefaults(c, &cfg)

	args := maybeInstruct(cmd, cfg.instruct, memoryInstruction(cfg))
	env := mergeEnv(os.Environ(), sessionEnv(cfg), "")

	bin, err := exec.LookPath(args[0])
	if err != nil {
		fatal("command %q not found: %v", args[0], err)
	}
	fmt.Fprintf(os.Stderr, "launch: session=%q agent=%q memory=governed+recorded; running %s\n", cfg.session, cfg.subject, args[0])

	proc := exec.Command(bin, args[1:]...)
	proc.Env = env
	proc.Stdin, proc.Stdout, proc.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := proc.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fatal("run: %v", err)
	}
}

// parseArgs splits the launch flags (before `--`) from the session command
// (after `--`). It is a hand parse so the command's own flags pass through
// untouched.
func parseArgs(argv []string) (config, []string) {
	cfg := config{instruct: true}
	var cmd []string
	i := 0
	for ; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			cmd = argv[i+1:]
			break
		}
		next := func() string {
			if i+1 < len(argv) {
				i++
				return argv[i]
			}
			return ""
		}
		switch a {
		case "--subject":
			cfg.subject = next()
		case "--session":
			cfg.session = next()
		case "--addr":
			cfg.addr = next()
		case "--key":
			cfg.keyFile = next()
		case "--store":
			cfg.store = next()
		case "--enroll-token":
			cfg.enrollToken = next()
		case "--memory-bin":
			cfg.memoryBin = next()
		case "--provider":
			cfg.provider = next()
		case "--secret-ref":
			cfg.secretRef = next()
		case "--base":
			cfg.base = next()
		case "--region":
			cfg.region = next()
		case "--ns":
			cfg.ns = next()
		case "--extraction":
			cfg.extraction = next()
		case "--recall":
			cfg.recall = next()
		case "--no-instruct":
			cfg.instruct = false
		case "-h", "--help":
			cfg.subject = "" // force usage
			return cfg, nil
		default:
			fmt.Fprintf(os.Stderr, "launch: unknown flag %q\n", a)
			os.Exit(2)
		}
	}
	return cfg, cmd
}

// sessionEnv is the environment the memory CLI reads, so a bare `memory save`
// inside the session runs as the enrolled agent on the right session and store.
func sessionEnv(cfg config) map[string]string {
	store := cfg.store
	if store == "" {
		home, _ := os.UserHomeDir()
		store = filepath.Join(home, ".interposed", "memory")
	}
	kv := map[string]string{
		"INTERPOSE_AGENT":        cfg.subject,
		"INTERPOSE_AGENT_KEY":    cfg.keyFile,
		"INTERPOSE_SESSION":      cfg.session,
		"INTERPOSE_MEMORY_STORE": store,
	}
	if cfg.addr != "" {
		kv["INTERPOSE_ADDR"] = cfg.addr
	}
	// Provider routing: a bare `memory save` inside the session reads these, so it
	// targets the connected provider and leases its key without the session naming
	// a provider. Unset values leave the memory CLI on its own defaults (local,
	// ns "default", ref = provider id).
	if cfg.provider != "" {
		kv["INTERPOSE_MEMORY_PROVIDER"] = cfg.provider
	}
	if cfg.secretRef != "" {
		kv["INTERPOSE_MEMORY_REF"] = cfg.secretRef
	}
	if cfg.base != "" {
		kv["INTERPOSE_MEMORY_BASE"] = cfg.base
	}
	if cfg.region != "" {
		kv["INTERPOSE_MEMORY_REGION"] = cfg.region
	}
	if cfg.ns != "" {
		kv["INTERPOSE_MEMORY_NS"] = cfg.ns
	}
	if cfg.extraction == "native" {
		kv["INTERPOSE_MEMORY_INFER"] = "1"
	}
	return kv
}

// resolveMemoryDefaults fills the session's memory behavior from the connected
// provider's owner-set Memory settings (served by the daemon's describe), leaving
// any value an explicit flag already set. Best-effort: a keyless/local or unset
// provider needs none, and a daemon that cannot describe it (older build, agent not
// granted, unreachable) leaves launch on its flags and built-in defaults.
func resolveMemoryDefaults(c *interpose.Client, cfg *config) {
	if cfg.provider == "" || cfg.provider == "local" {
		return
	}
	ref := cfg.secretRef
	if ref == "" {
		ref = cfg.provider
	}
	pc, err := c.DescribeProvider(context.Background(), ref)
	if err != nil {
		fmt.Fprintf(os.Stderr, "launch: memory defaults not resolved, using flags (%v)\n", err)
		return
	}
	if cfg.extraction == "" {
		cfg.extraction = pc.Extraction
	}
	if cfg.ns == "" {
		cfg.ns = pc.DefaultNS
	}
	if cfg.base == "" {
		cfg.base = pc.Base
	}
	if cfg.region == "" {
		cfg.region = pc.Region
	}
	if cfg.recall == "" {
		if pc.AutoRecall {
			cfg.recall = "on"
		} else {
			cfg.recall = "off"
		}
	}
}

// maybeInstruct appends a memory-usage system prompt when the session command is
// `claude` and instruction is on, so the model actually uses the floor. For any
// other command it is a no-op.
func maybeInstruct(cmd []string, instruct bool, instruction string) []string {
	if !instruct || len(cmd) == 0 || filepath.Base(cmd[0]) != "claude" {
		return cmd
	}
	out := make([]string, 0, len(cmd)+2)
	out = append(out, cmd[0], "--append-system-prompt", instruction)
	out = append(out, cmd[1:]...)
	return out
}

// mergeEnv overlays kv onto base (replacing any existing assignment of the same
// key) and prepends memoryBin to PATH so a bare `memory` resolves.
func mergeEnv(base []string, kv map[string]string, memoryBin string) []string {
	out := make([]string, 0, len(base)+len(kv))
	override := map[string]bool{}
	for k := range kv {
		override[k] = true
	}
	for _, e := range base {
		name, _, _ := strings.Cut(e, "=")
		if name == "PATH" && memoryBin != "" {
			e = "PATH=" + memoryBin + string(os.PathListSeparator) + valueOf(e)
		}
		if override[name] {
			continue
		}
		out = append(out, e)
	}
	for k, v := range kv {
		out = append(out, k+"="+v)
	}
	return out
}

func valueOf(env string) string {
	if _, v, ok := strings.Cut(env, "="); ok {
		return v
	}
	return ""
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "launch: "+format+"\n", a...)
	os.Exit(1)
}
