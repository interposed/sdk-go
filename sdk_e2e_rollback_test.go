package interpose

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestE2E_RollbackAgainstDaemon drives the whole governed-memory + rollback loop
// against a real `interposed up` daemon spawned as a subprocess: enroll this
// client's identity, govern a write through /acs, record the mutation node, then
// Rollback the session and confirm the provider was reversed. It is the live
// counterpart to the unit + mock tests.
//
// It is skipped unless INTERPOSED_BIN points at an interposed binary:
//
//	GOWORK=off go build -o /tmp/interposed ../interposed/cmd/interposed
//	INTERPOSED_BIN=/tmp/interposed GOWORK=off go test -run TestE2E_RollbackAgainstDaemon -v
func TestE2E_RollbackAgainstDaemon(t *testing.T) {
	bin := os.Getenv("INTERPOSED_BIN")
	if bin == "" {
		t.Skip("set INTERPOSED_BIN to an interposed binary to run the live e2e")
	}
	dir := t.TempDir()
	const addr = "127.0.0.1:7436"

	cmd := exec.Command(bin, "up", "--listen", addr, "--posture", "observe", "--state", dir)
	cmd.Env = append(os.Environ(), "HOME="+dir)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	token := readToken(t, stderr)
	waitReady(t, addr, token)

	ctx := context.Background()
	// The real SDK path: a persisted key + the interposed-compatible auth token
	// are built in by New, so enrollment is one call. No hand-rolled identity.
	c, err := New("sdk-e2e",
		WithAddr(addr),
		WithSession("sess-1"),
		WithDaemonRecorder(),
		WithKeyFile(filepath.Join(dir, "agent.key")),
	)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if err := c.EnrollSelf(ctx, token); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	prov := newMemFake()
	mem := c.Memory(prov)

	// Governed write: /acs decision, provider write, rollback node recorded.
	ref, err := mem.Write(ctx, "ns1", []Record{{ID: "a", Data: []byte("hello")}, {ID: "b", Data: []byte("world")}})
	if err != nil {
		t.Fatalf("governed write: %v", err)
	}
	if len(ref.IDs) != 2 {
		t.Fatalf("want 2 ids written, got %v", ref.IDs)
	}
	if got, _ := prov.Read(ctx, "ns1", Query{}); len(got) != 2 {
		t.Fatalf("provider should hold 2 rows, has %d", len(got))
	}

	// Roll the session back: fetch the plan the daemon recorded and apply it.
	rep, err := c.Rollback(ctx, "sess-1", prov)
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if len(rep.Applied) == 0 {
		t.Fatalf("rollback applied nothing: %+v (failed=%v)", rep, rep.Failed)
	}
	if got, _ := prov.Read(ctx, "ns1", Query{}); len(got) != 0 {
		t.Fatalf("rollback did not reverse the write: %d rows remain", len(got))
	}
	t.Logf("e2e ok: wrote %v, rolled back applied=%v", ref.IDs, rep.Applied)
}

func readToken(t *testing.T, r io.Reader) string {
	t.Helper()
	type res struct {
		tok string
	}
	ch := make(chan res, 1)
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := sc.Text()
			if i := strings.Index(line, "--token "); i >= 0 {
				f := strings.Fields(line[i+len("--token "):])
				if len(f) > 0 {
					ch <- res{f[0]}
					return
				}
			}
		}
		ch <- res{""}
	}()
	select {
	case r := <-ch:
		if r.tok == "" {
			t.Fatal("daemon did not print an operator token")
		}
		return r.tok
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for operator token")
		return ""
	}
}

func waitReady(t *testing.T, addr, token string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/agents", nil)
		req.Header.Set("X-Operator-Token", token)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("daemon did not become ready")
}

// memFake is a minimal in-memory compensate-class provider: it needs no external
// account, so the e2e exercises the governance + rollback plumbing on its own.
type memFake struct {
	mu    sync.Mutex
	store map[string]map[string][]byte // namespace -> id -> data
}

func newMemFake() *memFake { return &memFake{store: map[string]map[string][]byte{}} }

func (m *memFake) Name() string         { return "memfake" }
func (m *memFake) Class() RollbackClass { return ClassCompensate }

func (m *memFake) Read(_ context.Context, ns string, _ Query) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Record
	for id, data := range m.store[ns] {
		out = append(out, Record{ID: id, Data: data})
	}
	return out, nil
}

func (m *memFake) Write(_ context.Context, ns string, recs []Record) (WriteRef, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.store[ns] == nil {
		m.store[ns] = map[string][]byte{}
	}
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		m.store[ns][r.ID] = r.Data
		ids = append(ids, r.ID)
	}
	return WriteRef{Namespace: ns, IDs: ids}, nil
}

func (m *memFake) Invert(_ context.Context, ref WriteRef) (string, error) {
	return ref.Namespace + "|" + strings.Join(ref.IDs, ","), nil
}

func (m *memFake) Compensate(_ context.Context, _ns, inverse, _ string) error {
	ns, ids, ok := strings.Cut(inverse, "|")
	if !ok {
		return fmt.Errorf("memfake: bad inverse %q", inverse)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range strings.Split(ids, ",") {
		delete(m.store[ns], id)
	}
	return nil
}

var (
	_ MemoryProvider = (*memFake)(nil)
	_ Compensator    = (*memFake)(nil)
)
