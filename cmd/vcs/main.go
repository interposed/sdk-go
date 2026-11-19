// Command vcs is the governed, rollbackable version-control floor: `vcs commit
// <repo> -m <msg>` routes a commit through the SDK's VCS client, so the daemon
// decides it, the pre-commit HEAD is checkpointed before the commit, and the
// mutation is recorded as a rollback node. The operator can then list and
// reverse it, and the executor resets the branch back to the pre-commit HEAD.
//
// It is the version-control counterpart to `files` and `memory`: identity comes
// from the environment a launcher sets, so inside a session `vcs commit .`
// carries no identity flags. The git provider is keyless and needs no account.
//
// Usage:
//
//	vcs commit ./myrepo -m "agent change"
//
// Rollback is LOCAL: it rewrites the local branch. A commit that was already
// pushed is undone later by pushing the rolled-back state as a new commit, which
// this CLI does not do.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	interpose "github.com/interposed/sdk-go"
	gitprov "github.com/interposed/sdk-go/provider/git"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "commit":
		commitCmd(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `vcs - governed, rollbackable version-control commits

  vcs commit <repo> -m <msg>   govern + checkpoint HEAD + commit + record

The agent subject must already be enrolled; this CLI signs with its key. Every
commit checkpoints the pre-commit HEAD so the operator can reset the branch back.
`)
	os.Exit(2)
}

func commitCmd(args []string) {
	// The repo path is the first positional. Pull it before flag parsing so both
	// `vcs commit ./r -m x` and `vcs commit -m x ./r` work (Go's flag package
	// otherwise stops at the first positional and ignores later flags).
	var leadRepo string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadRepo, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("commit", flag.ExitOnError)
	addr := fs.String("addr", os.Getenv("INTERPOSE_ADDR"), "daemon address host:port (env INTERPOSE_ADDR)")
	subject := fs.String("subject", os.Getenv("INTERPOSE_AGENT"), "enrolled agent subject (env INTERPOSE_AGENT)")
	keyFile := fs.String("key", os.Getenv("INTERPOSE_AGENT_KEY"), "agent signing key path (env INTERPOSE_AGENT_KEY)")
	session := fs.String("session", os.Getenv("INTERPOSE_SESSION"), "session id (env INTERPOSE_SESSION)")
	message := fs.String("m", "", "commit message (required)")
	_ = fs.Parse(args)

	repo := leadRepo
	if repo == "" {
		repo = fs.Arg(0)
	}
	if repo == "" || *subject == "" || *keyFile == "" || *session == "" || *message == "" {
		fmt.Fprintln(os.Stderr, "usage: vcs commit <repo> -m <msg> (needs --subject, --key, --session; from env under a launcher)")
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
		log.Fatalf("vcs: client: %v", err)
	}
	head, err := cl.VCS(gitprov.New()).Commit(context.Background(), repo, *message)
	if err != nil {
		log.Fatalf("commit: %v", err)
	}
	fmt.Printf("committed %s (session %s) - pre-commit HEAD checkpointed, recorded for rollback\n", head, *session)
}
