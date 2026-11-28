package turbopuffer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	interpose "github.com/interposed/sdk-go"
)

// fakeTpuf is an in-memory stand-in for the turbopuffer namespace API: upsert,
// query (ordered by id with id>Gt paging and attribute equality filters),
// copy-on-write branch (a deep copy, independent after creation), and delete.
// It is enough to drive the snapshot/restore round trip without a live account.
type fakeTpuf struct {
	mu sync.Mutex
	ns map[string]map[string]map[string]any // namespace -> id -> row
}

func newFakeTpuf() *fakeTpuf { return &fakeTpuf{ns: map[string]map[string]map[string]any{}} }

func (f *fakeTpuf) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			http.Error(w, `{"status":"error","error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		// Paths: /v2/namespaces/{ns} and /v2/namespaces/{ns}/query
		rest := strings.TrimPrefix(r.URL.Path, "/v2/namespaces/")
		name, isQuery := strings.CutSuffix(rest, "/query")

		f.mu.Lock()
		defer f.mu.Unlock()

		switch {
		case r.Method == http.MethodDelete:
			if _, ok := f.ns[name]; !ok {
				http.Error(w, `{"status":"error","error":"not found"}`, http.StatusNotFound)
				return
			}
			delete(f.ns, name)
			writeJSON(w, map[string]any{"status": "ok"})

		case r.Method == http.MethodPost && isQuery:
			if _, ok := f.ns[name]; !ok {
				http.Error(w, `{"status":"error","error":"not found"}`, http.StatusNotFound)
				return
			}
			var body struct {
				Limit   int   `json:"limit"`
				Filters any   `json:"filters"`
				RankBy  []any `json:"rank_by"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			rows := f.rowsSortedByID(name)
			rows = applyFilter(rows, body.Filters)
			if body.Limit > 0 && len(rows) > body.Limit {
				rows = rows[:body.Limit]
			}
			writeJSON(w, map[string]any{"rows": rows})

		case r.Method == http.MethodPost:
			var body struct {
				BranchFrom string           `json:"branch_from_namespace"`
				UpsertRows []map[string]any `json:"upsert_rows"`
				Deletes    []any            `json:"deletes"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.BranchFrom != "" {
				src, ok := f.ns[body.BranchFrom]
				if !ok {
					http.Error(w, `{"status":"error","error":"source not found"}`, http.StatusNotFound)
					return
				}
				// Copy-on-write clone == a deep, independent copy here.
				dst := map[string]map[string]any{}
				for id, row := range src {
					cp := map[string]any{}
					for k, v := range row {
						cp[k] = v
					}
					dst[id] = cp
				}
				f.ns[name] = dst
				writeJSON(w, map[string]any{"status": "OK"})
				return
			}
			if f.ns[name] == nil {
				f.ns[name] = map[string]map[string]any{}
			}
			for _, row := range body.UpsertRows {
				id := fmt.Sprint(row["id"])
				f.ns[name][id] = row
			}
			for _, d := range body.Deletes {
				delete(f.ns[name], fmt.Sprint(d))
			}
			writeJSON(w, map[string]any{"status": "OK"})

		default:
			http.Error(w, `{"status":"error","error":"bad request"}`, http.StatusBadRequest)
		}
	})
}

func (f *fakeTpuf) rowsSortedByID(name string) []map[string]any {
	rows := make([]map[string]any, 0, len(f.ns[name]))
	for _, row := range f.ns[name] {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return fmt.Sprint(rows[i]["id"]) < fmt.Sprint(rows[j]["id"]) })
	return rows
}

// applyFilter supports the two filter shapes this adapter emits: ["id","Gt",v]
// (the export cursor) and attribute ["k","Eq",v] / ["And",[...]].
func applyFilter(rows []map[string]any, filters any) []map[string]any {
	clause, ok := filters.([]any)
	if !ok || len(clause) == 0 {
		return rows
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if matchClause(row, clause) {
			out = append(out, row)
		}
	}
	return out
}

func matchClause(row map[string]any, clause []any) bool {
	op := fmt.Sprint(clause[0])
	if op == "And" {
		for _, sub := range clause[1].([]any) {
			if !matchClause(row, sub.([]any)) {
				return false
			}
		}
		return true
	}
	// [attr, op, value]
	attr, oper, val := fmt.Sprint(clause[0]), fmt.Sprint(clause[1]), clause[2]
	switch oper {
	case "Gt":
		return fmt.Sprint(row[attr]) > fmt.Sprint(val)
	case "Eq":
		return fmt.Sprint(row[attr]) == fmt.Sprint(val)
	default:
		return false
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func rec(id, data string) interpose.Record {
	return interpose.Record{ID: id, Data: []byte(data)}
}

// TestSnapshotRestoreRoundTrip is the whole reason for a snapshot-class backend:
// branch before a mutation, mutate, restore, and prove the restore reproduced
// the exact pre-image (both by content and by the verified digest).
func TestSnapshotRestoreRoundTrip(t *testing.T) {
	srv := httptest.NewServer(newFakeTpuf().handler())
	defer srv.Close()
	p := New("test-key", WithBaseURL(srv.URL))
	ctx := context.Background()
	const ns = "session-ns"

	// Pre-image: two rows.
	if _, err := p.Write(ctx, ns, []interpose.Record{rec("a", "one"), rec("b", "two")}); err != nil {
		t.Fatalf("seed write: %v", err)
	}

	// Checkpoint the pre-image.
	checkpoint, pre, err := p.Branch(ctx, ns)
	if err != nil {
		t.Fatalf("branch: %v", err)
	}
	if pre == "" {
		t.Fatal("branch returned an empty digest for a non-empty namespace")
	}

	// Mutate: change a, drop nothing, add c. The namespace now diverges.
	if _, err := p.Write(ctx, ns, []interpose.Record{rec("a", "ONE-CHANGED"), rec("c", "three")}); err != nil {
		t.Fatalf("mutating write: %v", err)
	}
	after, err := p.Read(ctx, ns, interpose.Query{})
	if err != nil {
		t.Fatalf("read after mutate: %v", err)
	}
	if len(after) != 3 {
		t.Fatalf("after mutation want 3 rows, got %d", len(after))
	}

	// Restore and verify the digest matches the recorded pre-image.
	got, err := p.Restore(ctx, ns, checkpoint)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got != pre {
		t.Fatalf("restore unverified: pre-image digest %s, restored digest %s", pre, got)
	}

	// And the content is literally back to the pre-image.
	restored, err := p.Read(ctx, ns, interpose.Query{})
	if err != nil {
		t.Fatalf("read after restore: %v", err)
	}
	byID := map[string]string{}
	for _, r := range restored {
		byID[r.ID] = string(r.Data)
	}
	if len(byID) != 2 || byID["a"] != "one" || byID["b"] != "two" {
		t.Fatalf("restore did not reproduce the pre-image: %v", byID)
	}
	if _, revived := byID["c"]; revived {
		t.Fatalf("restore kept a row the pre-image never had: %v", byID)
	}
}

// TestBranchOfEmptyNamespaceRestoresToEmpty covers the first-write case: there
// is nothing to clone, so the checkpoint records an empty pre-image and the undo
// is deleting whatever the write created.
func TestBranchOfEmptyNamespaceRestoresToEmpty(t *testing.T) {
	srv := httptest.NewServer(newFakeTpuf().handler())
	defer srv.Close()
	p := New("test-key", WithBaseURL(srv.URL))
	ctx := context.Background()
	const ns = "fresh-ns"

	// Checkpoint a namespace that does not exist yet.
	checkpoint, pre, err := p.Branch(ctx, ns)
	if err != nil {
		t.Fatalf("branch empty: %v", err)
	}

	// Create it with a first write.
	if _, err := p.Write(ctx, ns, []interpose.Record{rec("x", "hello")}); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if got, _ := p.Read(ctx, ns, interpose.Query{}); len(got) != 1 {
		t.Fatalf("want 1 row after first write, got %d", len(got))
	}

	// Restore should return the namespace to empty and verify against the empty
	// pre-image digest.
	got, err := p.Restore(ctx, ns, checkpoint)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got != pre {
		t.Fatalf("empty restore unverified: pre %s, got %s", pre, got)
	}
	rows, err := p.Read(ctx, ns, interpose.Query{})
	if err != nil {
		t.Fatalf("read after empty restore: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("want empty namespace after restore, got %d rows", len(rows))
	}
}

// TestWithContentDigestOffSkipsVerification proves the large-namespace escape
// hatch: the physical restore still runs, but no digest is computed or checked.
func TestWithContentDigestOffSkipsVerification(t *testing.T) {
	srv := httptest.NewServer(newFakeTpuf().handler())
	defer srv.Close()
	p := New("test-key", WithBaseURL(srv.URL), WithContentDigest(false))
	ctx := context.Background()
	const ns = "no-digest-ns"

	if _, err := p.Write(ctx, ns, []interpose.Record{rec("a", "one")}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	checkpoint, pre, err := p.Branch(ctx, ns)
	if err != nil {
		t.Fatalf("branch: %v", err)
	}
	if pre != "" {
		t.Fatalf("digest disabled but Branch returned %q", pre)
	}
	if _, err := p.Write(ctx, ns, []interpose.Record{rec("b", "two")}); err != nil {
		t.Fatalf("mutate: %v", err)
	}
	got, err := p.Restore(ctx, ns, checkpoint)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got != "" {
		t.Fatalf("digest disabled but Restore returned %q", got)
	}
	// Physical restore still happened.
	rows, err := p.Read(ctx, ns, interpose.Query{})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != "a" {
		t.Fatalf("restore did not revert content: %v", rows)
	}
}

// TestRestoreRejectsNamespaceMismatch proves a crafted checkpoint cannot steer a
// restore onto a namespace other than the step's own target.
func TestRestoreRejectsNamespaceMismatch(t *testing.T) {
	p := New("testkey")
	ck := encodeCheckpoint(ckpt{Live: "victim-namespace", Empty: true})
	if _, err := p.Restore(context.Background(), "my-namespace", ck); err == nil {
		t.Fatal("restore of a checkpoint whose namespace differs from the step target should be refused")
	}
}
