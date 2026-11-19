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
