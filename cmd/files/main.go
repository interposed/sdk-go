// Command files is the governed, rollbackable file-write floor: `files write
// <path>` routes a write through the SDK's Files client, so the daemon decides
// it, the pre-image is checkpointed before the file changes, and the mutation is
// recorded as a rollback node. The operator can then list and reverse it, and the
// executor restores the pre-image (or deletes a newly created file).
//
// It is the filesystem counterpart to `memory`: identity comes from the
// environment a launcher sets, so inside a session `files write ./x.go` carries
// no identity flags. The default fs provider is keyless and needs no account.
//
// Usage:
//
//	files write ./notes.txt --data "new contents"
//	echo "new contents" | files write ./notes.txt
//
// The executor that reverses must be pointed at the same checkpoint dir
// (--fs-checkpoints / INTERPOSE_FS_CHECKPOINTS).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	interpose "github.com/interposed/sdk-go"
	fsprov "github.com/interposed/sdk-go/provider/fs"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "write":
		writeCmd(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `files - governed, rollbackable file writes

  files write <path>   govern + snapshot + write + record a file write

The agent subject must already be enrolled; this CLI signs with its key. Every
write checkpoints the pre-image so the operator can reverse it.
`)
	os.Exit(2)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func defaultCheckpoints() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".interposed", "fs-checkpoints")
}

func writeCmd(args []string) {
	// The path is the first positional. Pull it before flag parsing so both
	// `files write ./x --data y` and `files write --data y ./x` work (Go's flag
	// package otherwise stops at the first positional and ignores later flags).
	var leadPath string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadPath, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("write", flag.ExitOnError)
	addr := fs.String("addr", os.Getenv("INTERPOSE_ADDR"), "daemon address host:port (env INTERPOSE_ADDR)")
	subject := fs.String("subject", os.Getenv("INTERPOSE_AGENT"), "enrolled agent subject (env INTERPOSE_AGENT)")
	keyFile := fs.String("key", os.Getenv("INTERPOSE_AGENT_KEY"), "agent signing key path (env INTERPOSE_AGENT_KEY)")
	session := fs.String("session", os.Getenv("INTERPOSE_SESSION"), "session id (env INTERPOSE_SESSION)")
	checkpoints := fs.String("fs-checkpoints", envOr("INTERPOSE_FS_CHECKPOINTS", defaultCheckpoints()), "pre-image checkpoint dir (env INTERPOSE_FS_CHECKPOINTS)")
	data := fs.String("data", "", "file contents (if empty, read from stdin)")
	perm := fs.Int("perm", 0o644, "file mode when creating")
	_ = fs.Parse(args)

	path := leadPath
	if path == "" {
		path = fs.Arg(0)
	}
	if path == "" || *subject == "" || *keyFile == "" || *session == "" {
		fmt.Fprintln(os.Stderr, "usage: files write <path> (needs --subject, --key, --session; from env under a launcher)")
		os.Exit(2)
	}

	body := []byte(*data)
	if *data == "" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			log.Fatalf("write: read stdin: %v", err)
		}
		body = b
	}

	prov, err := fsprov.New(*checkpoints)
	if err != nil {
		log.Fatalf("files: %v", err)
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
		log.Fatalf("files: client: %v", err)
	}
	if err := cl.Files(prov).Write(context.Background(), path, body, os.FileMode(*perm)); err != nil {
		log.Fatalf("write: %v", err)
	}
	fmt.Printf("wrote %s (session %s) - pre-image checkpointed, recorded for rollback\n", path, *session)
}
