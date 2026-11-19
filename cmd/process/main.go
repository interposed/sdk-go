// Command process is the governed, rollbackable process-spawn floor: `process
// spawn -- <cmd> <args...>` routes a spawn through the SDK's Process client, so
// the daemon decides it, the process is started detached, and the spawn is
// recorded as a Compensate rollback node. The operator can then list and reverse
// it, and the executor KILLS the process if it is still running.
//
// It is the process counterpart to `files`, `memory` and `vcs`: identity comes
// from the environment a launcher sets, so inside a session `process spawn -- ...`
// carries no identity flags. The process provider is keyless.
//
// Usage:
//
//	process spawn -- sleep 300
//	process spawn -- ./long-running-worker --flag
//
// Honest scope: rollback terminates a still-live process. A process that already
// finished cannot be un-run; its side effects are their own rollback nodes.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	interpose "github.com/interposed/sdk-go"
	procprov "github.com/interposed/sdk-go/provider/process"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "spawn":
		spawnCmd(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `process - governed, rollbackable process spawns

  process spawn -- <cmd> [args...]   govern + spawn detached + record

The agent subject must already be enrolled; this CLI signs with its key. The
spawn is recorded so the operator can kill the process if it is still running.
`)
	os.Exit(2)
}

func spawnCmd(args []string) {
	// Split identity flags from the command at "--": everything after "--" is the
	// command and its args, verbatim.
	var flagArgs, cmdArgs []string
	split := false
	for _, a := range args {
		if !split && a == "--" {
			split = true
			continue
		}
		if split {
			cmdArgs = append(cmdArgs, a)
		} else {
			flagArgs = append(flagArgs, a)
		}
	}

	fs := flag.NewFlagSet("spawn", flag.ExitOnError)
	addr := fs.String("addr", os.Getenv("INTERPOSE_ADDR"), "daemon address host:port (env INTERPOSE_ADDR)")
	subject := fs.String("subject", os.Getenv("INTERPOSE_AGENT"), "enrolled agent subject (env INTERPOSE_AGENT)")
	keyFile := fs.String("key", os.Getenv("INTERPOSE_AGENT_KEY"), "agent signing key path (env INTERPOSE_AGENT_KEY)")
	session := fs.String("session", os.Getenv("INTERPOSE_SESSION"), "session id (env INTERPOSE_SESSION)")
	_ = fs.Parse(flagArgs)

	if len(cmdArgs) == 0 || *subject == "" || *keyFile == "" || *session == "" {
		fmt.Fprintln(os.Stderr, "usage: process spawn -- <cmd> [args...] (needs --subject, --key, --session; from env under a launcher)")
		os.Exit(2)
	}

	opts := []interpose.Option{
		interpose.WithSubject(*subject),
		interpose.WithSession(*session),
		interpose.WithDaemonRecorder(),
		interpose.WithKeyFile(*keyFile),
	}
	if *addr != "" {
		opts = append(opts, interpose.WithAddr(*addr))
	}
	cl, err := interpose.New(*subject, opts...)
	if err != nil {
		log.Fatalf("process: client: %v", err)
	}
	pid, err := cl.Process(procprov.New()).Spawn(context.Background(), cmdArgs[0], cmdArgs[1:]...)
	if err != nil {
		log.Fatalf("spawn: %v", err)
	}
	fmt.Printf("spawned pid %d (session %s) - recorded for rollback (kill-on-reverse)\n", pid, *session)
}
