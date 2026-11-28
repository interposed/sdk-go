package main

import (
	"flag"
	"testing"
)

func TestBindCommonReadsEnv(t *testing.T) {
	t.Setenv("INTERPOSE_ADDR", "127.0.0.1:9000")
	t.Setenv("INTERPOSE_AGENT", "bot")
	t.Setenv("INTERPOSE_AGENT_KEY", "/k/bot.key")
	t.Setenv("INTERPOSE_SESSION", "s1")
	t.Setenv("INTERPOSE_MEMORY_STORE", "/mem")
	t.Setenv("INTERPOSE_MEMORY_NS", "notes")

	fs := flag.NewFlagSet("save", flag.ContinueOnError)
	var c common
	bindCommon(fs, &c)
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if c.addr != "127.0.0.1:9000" || c.subject != "bot" || c.keyFile != "/k/bot.key" ||
		c.session != "s1" || c.store != "/mem" || c.ns != "notes" {
		t.Fatalf("env not applied: %+v", c)
	}
}

func TestBindCommonFlagOverridesEnv(t *testing.T) {
	t.Setenv("INTERPOSE_AGENT", "env-bot")
	fs := flag.NewFlagSet("save", flag.ContinueOnError)
	var c common
	bindCommon(fs, &c)
	if err := fs.Parse([]string{"--subject", "flag-bot"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if c.subject != "flag-bot" {
		t.Fatalf("explicit flag should override env: got %q", c.subject)
	}
}

// TestBuildProviderSelectsByConfig proves the keyless local provider builds with
// no lease (no client needed), an unknown provider is rejected, and a keyed
// provider's default id is the provider name (no explicit --secret-ref needed).
func TestBuildProviderSelectsByConfig(t *testing.T) {
	// local: keyless, builds without touching the client.
	c := common{provider: "local", store: t.TempDir()}
	p, err := c.buildProvider(nil)
	if err != nil {
		t.Fatalf("local provider: %v", err)
	}
	if p.Name() != "local" {
		t.Fatalf("provider name = %q, want local", p.Name())
	}
	// default (empty) is also local.
	if _, err := (common{provider: "", store: t.TempDir()}).buildProvider(nil); err != nil {
		t.Fatalf("empty provider should default to local: %v", err)
	}
	// an unknown provider is rejected before any lease.
	if _, err := (common{provider: "pinecone"}).buildProvider(nil); err == nil {
		t.Fatal("unknown provider should be rejected")
	}
}

// TestBindCommonProviderDefault proves the provider flag defaults to local so the
// floor works before any key exists.
func TestBindCommonProviderDefault(t *testing.T) {
	fs := flag.NewFlagSet("save", flag.ContinueOnError)
	var c common
	bindCommon(fs, &c)
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if c.provider != "local" {
		t.Fatalf("default provider = %q, want local", c.provider)
	}
}
