// Command mem0-demo runs a governed Mem0 memory write and read through the
// interpose daemon, then rolls the session back.
//
//	export MEM0_API_KEY=...                 # your Mem0 platform key
//	# one-time: enroll this agent with your daemon (token from `interposed up`)
//	go run ./cmd/enroll -name mem0-demo -key ./mem0-demo.key -token <operator-token>
//	go run ./examples/mem0
//
// INTERPOSE_ADDR overrides the daemon address (default 127.0.0.1:7425).
//
// Every call is governed by the daemon (policy + task scope + audit) before it
// reaches Mem0, each write records a rollback node, and Rollback reverses the
// session by deleting exactly what it wrote.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	interpose "github.com/interposed/sdk-go"
	"github.com/interposed/sdk-go/provider/mem0"
)

func main() {
	key := os.Getenv("MEM0_API_KEY")
	if key == "" {
		log.Fatal("set MEM0_API_KEY to your Mem0 platform key")
	}
	ctx := context.Background()
	const session = "mem0-demo-session"
	const namespace = "demo-user"

	// A governed client that signs every call (proof of possession) and records
	// its mutations into the daemon's rollback tree.
	c, err := interpose.New("mem0-demo",
		interpose.WithSession(session),
		interpose.WithDaemonRecorder(),
		interpose.WithKeyFile("./mem0-demo.key"), // the identity you enrolled above
	)
	if err != nil {
		log.Fatalf("client: %v", err)
	}

	provider := mem0.New(key)
	mem := c.Memory(provider)

	// Governed write: denied by policy would never reach Mem0.
	ref, err := mem.Write(ctx, namespace, []interpose.Record{
		{Data: []byte("I moved to San Francisco for a new job.")},
	})
	if err != nil {
		log.Fatalf("write: %v", err)
	}
	fmt.Printf("wrote %d memories: %v\n", len(ref.IDs), ref.IDs)

	// Governed read.
	recs, err := mem.Read(ctx, namespace, interpose.Query{Text: "where does the user live?", TopK: 5})
	if err != nil {
		log.Fatalf("read: %v", err)
	}
	for _, r := range recs {
		fmt.Printf("  recall: %s\n", r.Data)
	}

	// Roll the session back: the executor fetches the reviewed plan from the
	// daemon and deletes exactly what this session wrote.
	rep, err := c.Rollback(ctx, session, provider)
	if err != nil {
		log.Fatalf("rollback: %v", err)
	}
	fmt.Printf("rolled back: applied=%v failed=%v blocked_by=%q\n", rep.Applied, rep.Failed, rep.BlockedBy)
}
