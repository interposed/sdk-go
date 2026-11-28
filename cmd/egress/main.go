// Command egress records a governed outbound call as a rollback PIVOT: a send
// cannot be recalled, so it is recorded as a visible, audited, irreversible node
// rather than pretended reversible. There is deliberately no egress reversal; the
// operator lists it as not-reversible and the planner stops at it.
//
// Usage:
//
//	egress send https://api.github.com/user          # record-only (no real traffic)
//	egress send https://api.example.com --perform     # actually make the request
//
// Identity comes from the environment a launcher sets, like `memory`/`files`.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	interpose "github.com/interposed/sdk-go"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "send":
		sendCmd(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `egress - record a governed outbound call as a rollback pivot

  egress send <url> [--method GET] [--perform]

A send is irreversible, so it is recorded as a pivot (not reversible). --perform
actually makes the request; by default the intent is recorded without traffic.
`)
	os.Exit(2)
}

func sendCmd(args []string) {
	var leadURL string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadURL, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	addr := fs.String("addr", os.Getenv("INTERPOSE_ADDR"), "daemon address host:port (env INTERPOSE_ADDR)")
	subject := fs.String("subject", os.Getenv("INTERPOSE_AGENT"), "enrolled agent subject (env INTERPOSE_AGENT)")
	keyFile := fs.String("key", os.Getenv("INTERPOSE_AGENT_KEY"), "agent signing key path (env INTERPOSE_AGENT_KEY)")
	session := fs.String("session", os.Getenv("INTERPOSE_SESSION"), "session id (env INTERPOSE_SESSION)")
	method := fs.String("method", "GET", "HTTP method")
	perform := fs.Bool("perform", false, "actually make the request (default: record the pivot only)")
	_ = fs.Parse(args)

	url := leadURL
	if url == "" {
		url = fs.Arg(0)
	}
	if url == "" || *subject == "" || *keyFile == "" || *session == "" {
		fmt.Fprintln(os.Stderr, "usage: egress send <url> (needs --subject, --key, --session; from env under a launcher)")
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
		log.Fatalf("egress: client: %v", err)
	}
	if err := cl.Egress().Send(context.Background(), *method, url, *perform); err != nil {
		log.Fatalf("send: %v", err)
	}
	mode := "recorded (no traffic)"
	if *perform {
		mode = "sent"
	}
	fmt.Printf("egress %s %s - %s, recorded as a pivot (not reversible, session %s)\n", *method, url, mode, *session)
}
