package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
)

func TestProjectResetSandboxCommand(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cli/v1/projects/camzora":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"slug":"camzora","writer":"config","sandbox":{"relayUrl":"` + sandboxSignalProtocolRelayURL + `","revision":"1"}}`))
		case "/api/cli/v1/projects/camzora/sandbox/reset":
			calls++
			var body control.SandboxResetRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.Confirmed {
				t.Errorf("unexpected reset body: %v %+v", err, body)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"projectSlug":"camzora","billingProjectHandle":"project_test_1","environment":"sandbox","previousPublishableKey":"pk_sandbox_old","previousSignalRelayScopeId":"oldScopeId123456789012","publishableKey":"pk_sandbox_new","signalRelayScopeId":"newScopeId123456789012","connectionUrl":"https://sandbox.relay.open-e2ee.dev/signal/v1/connection/pk_sandbox_new"}`))
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	client, err := control.New(server.URL+"/api/cli", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	store := credential.NewMemory()
	storeCredential(t, store, "project:write")
	dir := initializedProject(t, "camzora")

	// Production env is refused.
	exit, stdout, _ := run(t, Dependencies{API: client, Store: store, WorkingDir: dir}, "--json", "--env", "production", "project", "reset-sandbox", "camzora", "--yes")
	if exit != exitUsage || !strings.Contains(stdout, "only in Sandbox") {
		t.Fatalf("expected production refusal, got exit=%d stdout=%s", exit, stdout)
	}

	// Dry run succeeds without calling ResetSandbox.
	exit, stdout, _ = run(t, Dependencies{API: client, Store: store, WorkingDir: dir}, "--json", "project", "reset-sandbox", "camzora", "--dry-run")
	if exit != 0 || calls != 0 || !strings.Contains(stdout, `"dryRun":true`) {
		t.Fatalf("expected dry-run success without API call, got exit=%d calls=%d stdout=%s", exit, calls, stdout)
	}

	// Non-interactive without --yes asks for confirmation.
	exit, stdout, _ = run(t, Dependencies{API: client, Store: store, WorkingDir: dir, Interactive: func() bool { return false }}, "--json", "project", "reset-sandbox", "camzora")
	if exit != exitPersonAction || calls != 0 || !strings.Contains(stdout, "CONFIRMATION_REQUIRED") {
		t.Fatalf("expected confirmation prompt refusal, got exit=%d calls=%d stdout=%s", exit, calls, stdout)
	}

	// Confirmed reset calls ResetSandbox and returns the new Sandbox connection URL.
	exit, stdout, _ = run(t, Dependencies{API: client, Store: store, WorkingDir: dir}, "--json", "project", "reset-sandbox", "camzora", "--yes")
	if exit != 0 || calls != 1 || !strings.Contains(stdout, "pk_sandbox_new") {
		t.Fatalf("expected sandbox reset success, got exit=%d calls=%d stdout=%s", exit, calls, stdout)
	}
}
