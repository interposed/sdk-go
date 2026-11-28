package main

import (
	"strings"
	"testing"
)

func TestMaybeInstructOnlyClaude(t *testing.T) {
	const instr = "remember stuff"
	// A claude command gets the memory system prompt inserted after the binary.
	got := maybeInstruct([]string{"claude", "-p", "hi"}, true, instr)
	if len(got) != 5 || got[0] != "claude" || got[1] != "--append-system-prompt" || got[3] != "-p" {
		t.Fatalf("claude instruct = %v", got)
	}
	if got[2] != instr {
		t.Fatalf("instruction not inserted: %q", got[2])
	}
	// A pathed claude is still recognized by base name.
	if g := maybeInstruct([]string{"/usr/local/bin/claude"}, true, instr); len(g) != 3 || g[1] != "--append-system-prompt" {
		t.Fatalf("pathed claude = %v", g)
	}
	// Non-claude commands are untouched.
	if g := maybeInstruct([]string{"bash", "-c", "x"}, true, instr); len(g) != 3 || g[0] != "bash" {
		t.Fatalf("bash should be untouched: %v", g)
	}
	// Instruction off is a no-op even for claude.
	if g := maybeInstruct([]string{"claude"}, false, instr); len(g) != 1 {
		t.Fatalf("no-instruct should not modify: %v", g)
	}
}

func TestMemoryInstructionTracksBehavior(t *testing.T) {
	// Native extraction tells the model to hand the provider recent turns.
	native := memoryInstruction(config{extraction: "native", recall: "on"})
	if !strings.Contains(native, "recent conversation turns") || !strings.Contains(native, "memory recall") {
		t.Fatalf("native instruction missing cues: %q", native)
	}
	// Agent-driven tells the model to save verbatim facts.
	agent := memoryInstruction(config{extraction: "agent", recall: "on"})
	if !strings.Contains(agent, "stored verbatim") {
		t.Fatalf("agent instruction missing verbatim cue: %q", agent)
	}
	// Recall off drops the recall line.
	noRecall := memoryInstruction(config{extraction: "agent", recall: "off"})
	if strings.Contains(noRecall, "memory recall") {
		t.Fatalf("recall-off instruction should not mention recall: %q", noRecall)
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

func TestSessionEnvRoutesProvider(t *testing.T) {
	// With a provider configured, launch exports the vars the memory CLI reads so a
	// bare `memory save` inside the session targets that provider and leases its key.
	env := sessionEnv(config{subject: "bot", provider: "mem0", secretRef: "mem0", ns: "notes", base: "https://api.mem0.ai", region: "gcp-us"})
	for k, want := range map[string]string{
		"INTERPOSE_MEMORY_PROVIDER": "mem0",
		"INTERPOSE_MEMORY_REF":      "mem0",
		"INTERPOSE_MEMORY_NS":       "notes",
		"INTERPOSE_MEMORY_BASE":     "https://api.mem0.ai",
		"INTERPOSE_MEMORY_REGION":   "gcp-us",
	} {
		if env[k] != want {
			t.Errorf("env[%s] = %q, want %q", k, env[k], want)
		}
	}
	// Default (no provider) leaves the memory CLI on its own keyless-local default:
	// launch exports none of the provider vars.
	plain := sessionEnv(config{subject: "bot"})
	for _, k := range []string{"INTERPOSE_MEMORY_PROVIDER", "INTERPOSE_MEMORY_REF", "INTERPOSE_MEMORY_NS", "INTERPOSE_MEMORY_BASE", "INTERPOSE_MEMORY_REGION"} {
		if _, ok := plain[k]; ok {
			t.Errorf("%s should be absent when no provider is configured", k)
		}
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
