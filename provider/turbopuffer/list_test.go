package turbopuffer

import (
	"context"
	"net/http/httptest"
	"testing"

	interpose "github.com/interposed/sdk-go"
)

func TestTurbopufferListPagesByIdCursorWithinTheNamespace(t *testing.T) {
	f := newFakeTpuf()
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	p := New("test-key", WithBaseURL(srv.URL))
	ctx := context.Background()
	if _, err := p.Write(ctx, "ns_a", []interpose.Record{rec("a1", "one"), rec("a2", "two"), rec("a3", "three")}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Write(ctx, "ns_b", []interpose.Record{rec("b1", "other")}); err != nil {
		t.Fatal(err)
	}
	var l interpose.Lister = p

	p1, err := l.List(ctx, "ns_a", 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p1.Records) != 2 || p1.Records[0].ID != "a1" || p1.Records[1].ID != "a2" || p1.Next != "a2" {
		t.Fatalf("first page = %+v", p1)
	}
	if string(p1.Records[0].Data) != "one" {
		t.Fatalf("record text lost: %+v", p1.Records[0])
	}
	p2, err := l.List(ctx, "ns_a", 2, p1.Next)
	if err != nil {
		t.Fatal(err)
	}
	if len(p2.Records) != 1 || p2.Records[0].ID != "a3" || p2.Next != "" {
		t.Fatalf("second page = %+v", p2)
	}
	empty, err := l.List(ctx, "ns_missing", 2, "")
	if err != nil || len(empty.Records) != 0 || empty.Next != "" {
		t.Fatalf("a missing namespace must list as empty, got %+v, %v", empty, err)
	}
}

func TestTurbopufferDeleteTouchesOnlyTheNamedNamespace(t *testing.T) {
	f := newFakeTpuf()
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	p := New("test-key", WithBaseURL(srv.URL))
	ctx := context.Background()
	_, _ = p.Write(ctx, "ns_a", []interpose.Record{rec("x", "a's")})
	_, _ = p.Write(ctx, "ns_b", []interpose.Record{rec("x", "b's")})

	var d interpose.Deleter = p
	if err := d.Delete(ctx, "ns_a", []string{"x"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.ns["ns_a"]["x"]; ok {
		t.Fatal("the id must be gone from the named namespace")
	}
	if _, ok := f.ns["ns_b"]["x"]; !ok {
		t.Fatal("the same id in another namespace must be untouched")
	}
}
