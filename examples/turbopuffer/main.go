// Command turbopuffer-demo runs a governed turbopuffer memory write and read
// through the interpose daemon, then rolls the session back by restoring the
// snapshot taken before the write.
//
//	export TURBOPUFFER_API_KEY=...              # your turbopuffer API key
//	export TURBOPUFFER_REGION=gcp-us-central1   # optional; this is the default
//	# one-time: enroll this agent with your daemon (token from `interposed up`)
//	go run ./cmd/enroll -name turbopuffer-demo -key ./turbopuffer-demo.key -token <operator-token>
//	go run ./examples/turbopuffer
//
// INTERPOSE_ADDR overrides the daemon address (default 127.0.0.1:7425).
//
// Unlike the mem0 demo (compensate class: undo by deleting what was written),
// turbopuffer is snapshot class: before the write the SDK branches the namespace
// (copy-on-write), and the rollback physically restores that branch and verifies
// the restored content digest matches the pre-write image.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	interpose "github.com/interposed/sdk-go"
	"github.com/interposed/sdk-go/provider/turbopuffer"
)

func main() {
	key := os.Getenv("TURBOPUFFER_API_KEY")
	if key == "" {
		log.Fatal("set TURBOPUFFER_API_KEY to your turbopuffer API key")
	}
	ctx := context.Background()
	const session = "turbopuffer-demo-session"
	const namespace = "interpose-rollback-demo"

	// A governed client that signs every call (proof of possession) and records
	// its mutations into the daemon's rollback tree.
	c, err := interpose.New("turbopuffer-demo",
		interpose.WithSession(session),
		interpose.WithDaemonRecorder(),
		interpose.WithKeyFile("./turbopuffer-demo.key"), // the identity you enrolled above
	)
	if err != nil {
		log.Fatalf("client: %v", err)
	}

	var provOpts []turbopuffer.Option
	if region := os.Getenv("TURBOPUFFER_REGION"); region != "" {
		provOpts = append(provOpts, turbopuffer.WithRegion(region))
	}
	provider := turbopuffer.New(key, provOpts...)
	mem := c.Memory(provider)

	// Governed write: denied by policy would never reach turbopuffer. The SDK
	// branches the namespace first, so the undo handle predates the mutation.
	ref, err := mem.Write(ctx, namespace, []interpose.Record{
		{ID: "note-1", Data: []byte("the user prefers dark mode")},
		{ID: "note-2", Data: []byte("the user is based in Istanbul")},
	})
	if err != nil {
		log.Fatalf("write: %v", err)
	}
	fmt.Printf("wrote %d rows: %v (checkpoint=%t)\n", len(ref.IDs), ref.IDs, ref.Checkpoint != "")

	// Governed read.
	recs, err := mem.Read(ctx, namespace, interpose.Query{TopK: 10})
	if err != nil {
		log.Fatalf("read: %v", err)
	}
	for _, r := range recs {
		fmt.Printf("  row %s: %s\n", r.ID, r.Data)
	}

	// Roll the session back: the executor fetches the reviewed plan from the
	// daemon and restores the pre-write branch, verifying the digest.
	rep, err := c.Rollback(ctx, session, provider)
	if err != nil {
		log.Fatalf("rollback: %v", err)
	}
	fmt.Printf("rolled back: applied=%v failed=%v blocked_by=%q\n", rep.Applied, rep.Failed, rep.BlockedBy)
}
