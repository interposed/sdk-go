package mem0

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	interpose "github.com/interposed/sdk-go"
)

// fakeMem0List holds memories by id with their user_id, serving the paged
// get-all endpoint, the single-memory read and the delete. No network.
type fakeMem0List struct {
	mu      sync.Mutex
	mems    []map[string]any // ordered
	deleted []string
}

func (f *fakeMem0List) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token testkey" {
			http.Error(w, "bad key", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/memories/":
			var body struct {
				Filters struct {
					AND []map[string]string `json:"AND"`
				} `json:"filters"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			user := ""
			for _, c := range body.Filters.AND {
				if u, ok := c["user_id"]; ok {
					user = u
				}
			}
			if user == "" {
				http.Error(w, "filters must name a user_id", http.StatusBadRequest)
				return
			}
			var mine []map[string]any
			for _, m := range f.mems {
				if m["user_id"] == user {
					mine = append(mine, m)
				}
			}
			page, size := atoi(r.URL.Query().Get("page")), atoi(r.URL.Query().Get("page_size"))
			if page < 1 || size < 1 {
				http.Error(w, "page and page_size required", http.StatusBadRequest)
				return
			}
			lo, hi := (page-1)*size, page*size
			if lo > len(mine) {
				lo = len(mine)
			}
			if hi > len(mine) {
				hi = len(mine)
			}
			var next any
			if hi < len(mine) {
				next = "https://api.mem0.ai/v2/memories/?page=" + itoa(page+1)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"count": len(mine), "next": next, "results": mine[lo:hi]})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/memories/"):
			id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/memories/"), "/")
			for _, m := range f.mems {
				if m["id"] == id {
					_ = json.NewEncoder(w).Encode(m)
					return
				}
			}
			http.Error(w, `{"error":"Memory not found!"}`, http.StatusNotFound)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/memories/"):
			id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/memories/"), "/")
			for i, m := range f.mems {
				if m["id"] == id {
					f.mems = append(f.mems[:i], f.mems[i+1:]...)
					f.deleted = append(f.deleted, id)
					_, _ = w.Write([]byte(`{"message":"Memory deleted successfully!"}`))
					return
				}
			}
			http.Error(w, `{"error":"Memory not found!"}`, http.StatusNotFound)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	})
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func itoa(n int) string { return strconv.Itoa(n) }

func TestMem0ListPagesOnlyTheNamespacesMemories(t *testing.T) {
	f := &fakeMem0List{}
	for i, u := range []string{"ns_a", "ns_b", "ns_a", "ns_a"} {
		f.mems = append(f.mems, map[string]any{
			"id": "m" + itoa(i+1), "memory": "fact " + itoa(i+1), "user_id": u,
			"metadata": map[string]any{"kind": "fact"}, "created_at": "2026-11-27T10:0" + itoa(i) + ":00Z",
		})
	}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	var l interpose.Lister = New("testkey", WithBaseURL(srv.URL))
	ctx := context.Background()

	p1, err := l.List(ctx, "ns_a", 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p1.Records) != 2 || p1.Records[0].ID != "m1" || p1.Records[1].ID != "m3" || p1.Next == "" {
		t.Fatalf("first page = %+v", p1)
	}
	if string(p1.Records[0].Data) != "fact 1" || p1.Records[0].Metadata["kind"] != "fact" ||
		p1.Records[0].Metadata["created_at"] != "2026-11-27T10:00:00Z" {
		t.Fatalf("record lost its text, metadata or creation time: %+v", p1.Records[0])
	}
	p2, err := l.List(ctx, "ns_a", 2, p1.Next)
	if err != nil {
		t.Fatal(err)
	}
	if len(p2.Records) != 1 || p2.Records[0].ID != "m4" || p2.Next != "" {
		t.Fatalf("second page = %+v", p2)
	}
	if _, err := l.List(ctx, "", 2, ""); err == nil {
		t.Fatal("listing with no namespace must be refused (mem0 would list the whole account)")
	}
}

func TestMem0DeleteRefusesAnIdFromAnotherNamespace(t *testing.T) {
	f := &fakeMem0List{mems: []map[string]any{
		{"id": "mine", "memory": "a", "user_id": "ns_a"},
		{"id": "theirs", "memory": "b", "user_id": "ns_b"},
	}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	var d interpose.Deleter = New("testkey", WithBaseURL(srv.URL))
	ctx := context.Background()

	if err := d.Delete(ctx, "ns_a", []string{"theirs"}); err == nil {
		t.Fatal("deleting another namespace's memory must be refused")
	}
	if len(f.deleted) != 0 {
		t.Fatalf("a refused delete must touch nothing, deleted %v", f.deleted)
	}
	if err := d.Delete(ctx, "ns_a", []string{"mine", "already-gone"}); err != nil {
		t.Fatalf("delete in own namespace: %v", err)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "mine" {
		t.Fatalf("deleted = %v, want [mine]", f.deleted)
	}
}
