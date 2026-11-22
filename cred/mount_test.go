package cred

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestHTTPClientInjectsForAgentAndHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	host := mustHost(srv.URL)

	op := NewOperator()
	op.Put(host, "tok-123")
	op.Grant("agent-a", host)
	b := NewBroker(SingleResolver(op), nil)

	client := b.HTTPClient()
	// No agent in context => no grant match => fail closed.
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("request without an agent identity must fail closed")
	}
	// With the agent in context, the credential is injected for the host target.
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req = req.WithContext(WithAgent(context.Background(), AgentIdentity{Subject: "agent-a"}))
	var got string
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("Authorization") })
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got != "Bearer tok-123" {
		t.Fatalf("egress did not inject for the context agent, got %q", got)
	}
}

func mustHost(raw string) string { u, _ := url.Parse(raw); return u.Hostname() }
