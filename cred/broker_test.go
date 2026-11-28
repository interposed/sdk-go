package cred

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBrokerInjectAndRoute(t *testing.T) {
	op := NewOperator()
	op.Put("github.com", "ghp_1")
	op.Grant("agent-a", "github.com")
	reg := NewRegistry()
	reg.Register("github.com", op)

	var seen ReleaseEvent
	b := NewBroker(reg.Resolve, func(e ReleaseEvent) { seen = e })

	inj, err := b.Inject(context.Background(), CredentialRequest{Agent: AgentIdentity{Subject: "agent-a"}, Target: "github.com"})
	if err != nil {
		t.Fatal(err)
	}
	if inj.Value != "Bearer ghp_1" {
		t.Fatalf("value = %q", inj.Value)
	}
	if seen.Source != "operator" || seen.Fingerprint != inj.Fingerprint || seen.Fingerprint == "" {
		t.Fatalf("audit event wrong: %+v", seen)
	}
}

func TestBrokerNoSourceFailsClosed(t *testing.T) {
	b := NewBroker(NewRegistry().Resolve, nil)
	if _, err := b.Inject(context.Background(), CredentialRequest{Agent: AgentIdentity{Subject: "a"}, Target: "x.com"}); err == nil {
		t.Fatal("want error for unrouted target")
	}
}

func TestRegistryProviderPrefix(t *testing.T) {
	op := NewOperator()
	reg := NewRegistry()
	reg.Register("mem0", op)
	if s, ok := reg.Resolve("mem0:alice"); !ok || s != op {
		t.Fatal("provider-prefix route failed")
	}
	if _, ok := reg.Resolve(""); ok {
		t.Fatal("empty target must not resolve")
	}
}

func TestRoundTripperInjectsAtEgress(t *testing.T) {
	op := NewOperator()
	op.Put("github.com", "ghp_rt")
	op.Grant("agent-a", "github.com")
	b := NewBroker(SingleResolver(op), nil)

	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	rt := b.RoundTripper(http.DefaultTransport,
		func(*http.Request) AgentIdentity { return AgentIdentity{Subject: "agent-a"} },
		func(*http.Request) string { return "github.com" })
	client := &http.Client{Transport: rt}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if gotAuth != "Bearer ghp_rt" {
		t.Fatalf("egress did not inject credential, got %q", gotAuth)
	}
}
