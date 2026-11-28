package interpose

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// privateDaemonModule is the private daemon module the public SDK must never
// depend on: a consumer outside the org cannot fetch it, and interpose itself
// imports this SDK.
const privateDaemonModule = "github.com/interposed/interpose"

// TestSDKBuildsWithoutPrivateInterpose pins that no package of this module,
// tests and tools included, imports the private daemon module, and that go.mod
// neither requires nor replaces it.
func TestSDKBuildsWithoutPrivateInterpose(t *testing.T) {
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(mod), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		for _, w := range f {
			if w == "//" {
				break
			}
			if w == privateDaemonModule {
				t.Fatalf("go.mod still names %s: %q", privateDaemonModule, line)
			}
		}
	}

	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go tool not on PATH")
	}
	cmd := exec.Command("go", "list", "-deps", "-test", "-f", "{{.ImportPath}}", "./...")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps failed: %v\n%s", err, out)
	}
	for _, p := range strings.Split(string(out), "\n") {
		if p == privateDaemonModule || strings.HasPrefix(p, privateDaemonModule+"/") {
			t.Fatalf("SDK depends on the private daemon module via %s", p)
		}
	}
}
