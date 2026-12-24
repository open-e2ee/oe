package acceptance_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestBuiltBinaryHidesTheAccessServiceTokenFromNode runs the built binary with
// the token in its process environment. The Workers control URL refuses a run
// without a token, so a config that Node evaluates proves that oe read it. The
// config throws, so the run ends before the first request.
func TestBuiltBinaryHidesTheAccessServiceTokenFromNode(t *testing.T) {
	t.Parallel()

	binary := filepath.Join(t.TempDir(), "oe")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, "./cmd/oe")
	build.Dir = repositoryRoot(t)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build oe: %v\n%s", err, output)
	}
	project := t.TempDir()
	source := `throw new Error("node sees the token: " + ("OPEN_E2EE_ACCESS_SERVICE_TOKEN" in process.env));` + "\n"
	if err := os.WriteFile(filepath.Join(project, "open-e2ee.config.ts"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(binary, "--json", "--agent", "no", "--control-url", "https://console-stage-workers.open-e2ee.dev/api/cli", "config", "push", "--dry-run")
	command.Dir = project
	command.Env = append(os.Environ(),
		"OPEN_E2EE_ACCESS_SERVICE_TOKEN=0123456789abcdef.access:ACCESS_SECRET_CANARY",
		"OPEN_E2EE_ACCESS_TOKEN=test-token", "OPEN_E2EE_PROTECTION_BYPASS=", "OE_PROTECTION_BYPASS=", "OPEN_E2EE_ENV=", "OE_ENV=",
		"HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=")
	output, err := command.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "node sees the token: false") || strings.Contains(string(output), "ACCESS_SECRET_CANARY") {
		t.Fatalf("want a config error from a node process without the token: %v\n%s", err, output)
	}
}
