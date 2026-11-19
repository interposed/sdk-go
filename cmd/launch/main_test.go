package main

import (
	"strings"
	"testing"
)

func TestMaybeInstructOnlyClaude(t *testing.T) {
	// A claude command gets the memory system prompt inserted after the binary.
	got := maybeInstruct([]string{"claude", "-p", "hi"}, true)
	if len(got) != 5 || got[0] != "claude" || got[1] != "--append-system-prompt" || got[3] != "-p" {
		t.Fatalf("claude instruct = %v", got)
	}
	if got[2] != memoryInstruction {
		t.Fatalf("instruction not inserted: %q", got[2])
	}
	// A pathed claude is still recognized by base name.
	if g := maybeInstruct([]string{"/usr/local/bin/claude"}, true); len(g) != 3 || g[1] != "--append-system-prompt" {
		t.Fatalf("pathed claude = %v", g)
	}
	// Non-claude commands are untouched.
	if g := maybeInstruct([]string{"bash", "-c", "x"}, true); len(g) != 3 || g[0] != "bash" {
		t.Fatalf("bash should be untouched: %v", g)
	}
	// Instruction off is a no-op even for claude.
	if g := maybeInstruct([]string{"claude"}, false); len(g) != 1 {
		t.Fatalf("no-instruct should not modify: %v", g)
	}
}

func TestSessionEnvCarriesIdentity(t *testing.T) {
	env := sessionEnv(config{subject: "bot", session: "s1", keyFile: "/k/bot.key", store: "/mem", addr: "127.0.0.1:7000"})
	for k, want := range map[string]string{
		"INTERPOSE_AGENT":        "bot",
		"INTERPOSE_SESSION":      "s1",
		"INTERPOSE_AGENT_KEY":    "/k/bot.key",
		"INTERPOSE_MEMORY_STORE": "/mem",
		"INTERPOSE_ADDR":         "127.0.0.1:7000",
	} {
		if env[k] != want {
			t.Errorf("env[%s] = %q, want %q", k, env[k], want)
		}
	}
	// No addr -> no INTERPOSE_ADDR (the SDK falls back to its own default).
	if _, ok := sessionEnv(config{subject: "bot"})["INTERPOSE_ADDR"]; ok {
		t.Error("INTERPOSE_ADDR should be absent when addr is empty")
	}
}

func TestMergeEnvOverridesAndPath(t *testing.T) {
	base := []string{"PATH=/usr/bin", "INTERPOSE_AGENT=old", "HOME=/h"}
	out := mergeEnv(base, map[string]string{"INTERPOSE_AGENT": "new"}, "/opt/bin")
	joined := strings.Join(out, "\n")
	if !strings.Contains(joined, "INTERPOSE_AGENT=new") || strings.Contains(joined, "INTERPOSE_AGENT=old") {
		t.Fatalf("override failed: %v", out)
	}
	if !strings.Contains(joined, "PATH=/opt/bin") || !strings.Contains(joined, "/usr/bin") {
		t.Fatalf("memory-bin not prepended to PATH: %v", out)
	}
	if !strings.Contains(joined, "HOME=/h") {
		t.Fatalf("unrelated env dropped: %v", out)
	}
}
