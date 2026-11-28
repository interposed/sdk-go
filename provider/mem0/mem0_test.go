package mem0

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	interpose "github.com/interposed/sdk-go"
)

// TestMem0AdapterRoundTrip exercises the adapter against a mock shaped like the
// Mem0 platform API: a write adds verbatim and returns ids, search returns
// records, invert encodes the delete, and compensate deletes idempotently.
func TestMem0AdapterRoundTrip(t *testing.T) {
	var gotAuth, gotAddBody string
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v3/memories/add/":
			b, _ := io.ReadAll(r.Body)
			gotAddBody = string(b)
			_, _ = w.Write([]byte(`{"results":[{"id":"m1","event":"ADD"},{"id":"m2","event":"ADD"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v3/memories/search/":
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), `"user_id":"alice"`) {
				t.Errorf("search body missing user_id filter: %s", b)
			}
			_, _ = w.Write([]byte(`{"results":[{"id":"m1","memory":"likes cricket","metadata":{"category":"hobbies"}}]}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/memories/"):
			id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/memories/"), "/")
			if id == "gone" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"Memory not found!"}`))
				return
			}
			deleted = append(deleted, id)
			_, _ = w.Write([]byte(`{"message":"Memory deleted successfully!"}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	p := New("testkey", WithBaseURL(srv.URL))
	ctx := context.Background()

	// Write returns the created ids and used verbatim storage.
	ref, err := p.Write(ctx, "alice", []interpose.Record{{Data: []byte("I like cricket")}})
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if len(ref.IDs) != 2 || ref.IDs[0] != "m1" || ref.IDs[1] != "m2" {
		t.Fatalf("write ids = %v, want [m1 m2]", ref.IDs)
	}
	if gotAuth != "Token testkey" {
		t.Fatalf("auth header = %q, want 'Token testkey'", gotAuth)
	}
	if !strings.Contains(gotAddBody, `"infer":false`) {
		t.Fatalf("add body must pin infer:false for reversibility, got %s", gotAddBody)
	}

	// Invert encodes the delete of exactly those ids.
	inv, err := p.Invert(ctx, ref)
	if err != nil || inv != "delete:alice|m1,m2" {
		t.Fatalf("invert = %q, %v; want delete:alice|m1,m2", inv, err)
	}

	// Read maps search results to records.
	recs, err := p.Read(ctx, "alice", interpose.Query{Text: "hobbies"})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(recs) != 1 || string(recs[0].Data) != "likes cricket" || recs[0].ID != "m1" {
		t.Fatalf("read records = %+v, want one m1/'likes cricket'", recs)
	}

	// Compensate deletes the ids, and a 404 (already gone) is not an error.
	if err := p.Compensate(ctx, "alice", "delete:alice|m1,gone", "alice:req:compensate"); err != nil {
		t.Fatalf("compensate must treat a missing id as already-undone: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != "m1" {
		t.Fatalf("deleted = %v, want [m1] (gone returned 404)", deleted)
	}

	if p.Class() != interpose.ClassCompensate {
		t.Fatalf("class = %q, want compensate", p.Class())
	}
}

// TestCompensateScopesToNamespace proves the inverse is bound to the step's
// namespace: a mismatched namespace, an unbound (legacy) inverse, and an inverse
// that names no ids are all refused, so a rollback step cannot be retargeted or
// quietly no-op while counting as applied.
func TestCompensateScopesToNamespace(t *testing.T) {
	p := New("testkey")
	ctx := context.Background()
	if err := p.Compensate(ctx, "alice", "delete:bob|m1", "k"); err == nil {
		t.Fatal("namespace mismatch should be refused")
	}
	if err := p.Compensate(ctx, "alice", "delete:m1", "k"); err == nil {
		t.Fatal("an inverse with no namespace binding should be refused")
	}
	if err := p.Compensate(ctx, "alice", "delete:alice|", "k"); err == nil {
		t.Fatal("an inverse naming no ids should be refused, not a silent no-op")
	}
	if err := p.Compensate(ctx, "alice", "delete:alice| , ", "k"); err == nil {
		t.Fatal("an inverse of only blank ids should be refused")
	}
}
