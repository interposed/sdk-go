package local

import (
	"context"
	"testing"

	interpose "github.com/interposed/sdk-go"
)

func TestLocalWriteReadPersists(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	p, err := New(dir)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	ref, err := p.Write(ctx, "ns1", []interpose.Record{
		{ID: "a", Data: []byte("alpha")},
		{ID: "b", Data: []byte("beta")},
	})
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if ref.Namespace != "ns1" || len(ref.IDs) != 2 {
		t.Fatalf("write ref = %+v, want ns1 + 2 ids", ref)
	}

	// A fresh provider on the same dir sees the persisted write (separate CLI
	// invocations share the store on disk).
	p2, _ := New(dir)
	got, err := p2.Read(ctx, "ns1", interpose.Query{})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("read returned %d records, want 2", len(got))
	}

	// Query text filters by substring.
	hit, _ := p2.Read(ctx, "ns1", interpose.Query{Text: "alph"})
	if len(hit) != 1 || hit[0].ID != "a" {
		t.Fatalf("filtered read = %+v, want only a", hit)
	}
}

func TestLocalCompensateReversesWrite(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	p, _ := New(dir)

	ref, _ := p.Write(ctx, "ns1", []interpose.Record{{ID: "x", Data: []byte("v")}})
	inv, err := p.Invert(ctx, ref)
	if err != nil {
		t.Fatalf("invert: %v", err)
	}
	if err := p.Compensate(ctx, "ns1", inv, "k1"); err != nil {
		t.Fatalf("compensate: %v", err)
	}
	got, _ := p.Read(ctx, "ns1", interpose.Query{})
	if len(got) != 0 {
		t.Fatalf("compensate did not remove the write: %d remain", len(got))
	}
	// Idempotent: running the same compensation again is a no-op, not an error.
	if err := p.Compensate(ctx, "ns1", inv, "k1"); err != nil {
		t.Fatalf("second compensate should be a no-op: %v", err)
	}
}

func TestLocalCompensateRefusesNamespaceMismatch(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	p, _ := New(dir)
	p.Write(ctx, "ns1", []interpose.Record{{ID: "x", Data: []byte("v")}})

	// An inverse naming ns1 must be refused when the step declares ns2, so a
	// rollback cannot be retargeted to a namespace other than the step's.
	if err := p.Compensate(ctx, "ns2", "ns1|x", "k"); err == nil {
		t.Fatal("compensate should refuse an inverse whose namespace differs from the step")
	}
	// The record must still be there - the refused compensation deleted nothing.
	got, _ := p.Read(ctx, "ns1", interpose.Query{})
	if len(got) != 1 {
		t.Fatalf("refused compensation must not delete: %d records", len(got))
	}
}

func TestLocalWriteRejectsIDlessRecord(t *testing.T) {
	dir := t.TempDir()
	p, _ := New(dir)
	if _, err := p.Write(context.Background(), "ns1", []interpose.Record{{Data: []byte("no id")}}); err == nil {
		t.Fatal("write should reject a record with no id (the inverse deletes by id)")
	}
}
