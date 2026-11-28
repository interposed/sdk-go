// Command enroll registers an interposed SDK agent identity with a local
// interposed daemon, so the agent's signed calls can be verified.
//
// Run it once, with the operator token from the `interposed up` banner:
//
//	go run ./cmd/enroll \
//	  -name my-agent \
//	  -key  ./agent.key \
//	  -addr 127.0.0.1:7425 \
//	  -token <operator-token-from-the-up-banner>
//
// It creates the key file if it does not exist (PKCS#8 PEM, 0600). Your agent
// then runs with the same name and key file:
//
//	interpose.New("my-agent", interpose.WithKeyFile("./agent.key"))
//
// Enrollment without an owner signature works only on a daemon started without
// an owner trust anchor (`interposed up` with no --owner-pub). With an owner
// anchor, enroll through the operator console's owner-signed flow instead.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	interpose "github.com/interposed/sdk-go"
)

func main() {
	name := flag.String("name", "", "agent name (also the token subject you run with)")
	keyFile := flag.String("key", "", "agent key file (PKCS#8 PEM; created if missing)")
	addr := flag.String("addr", interpose.DefaultAddr, "daemon address, host:port")
	token := flag.String("token", "", "operator token (the --token value in the `interposed up` banner)")
	flag.Parse()

	if *name == "" || *keyFile == "" || *token == "" {
		fmt.Fprintln(os.Stderr, "enroll: -name, -key and -token are required")
		flag.Usage()
		os.Exit(2)
	}

	c, err := interpose.New(*name,
		interpose.WithAddr(*addr),
		interpose.WithKeyFile(*keyFile),
		interpose.WithSubject(*name),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		os.Exit(1)
	}
	if err := c.EnrollSelf(context.Background(), *token); err != nil {
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("enrolled %q (issuer %s, key %s) with %s\n", c.Subject(), c.Issuer(), *keyFile, *addr)
	fmt.Printf("run your agent with: interpose.New(%q, interpose.WithKeyFile(%q))\n", *name, *keyFile)
}
