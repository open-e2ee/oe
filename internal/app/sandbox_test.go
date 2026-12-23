package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
	"github.com/open-e2ee/oe/internal/envvar"
)

func TestProjectResetSandboxCommand(t *testing.T) {
	calls := 0
	returnSlug := "camzora"
	verified := false
	omitSandboxOnRead := false
	resetStatus := http.StatusOK
	truncateResponse := false
	var lastHeaderOpID, lastBodyOpID string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cli/v1/projects/camzora":
			w.WriteHeader(http.StatusOK)
			if omitSandboxOnRead {
				_, _ = w.Write([]byte(`{"slug":"` + returnSlug + `","writer":"config"}`))
			} else if verified {
				_, _ = w.Write([]byte(targetBody(returnSlug, acmeHandle, firstSandbox, sandboxSignalProtocolRelayURL)))
			} else {
				_, _ = w.Write([]byte(`{"slug":"` + returnSlug + `","writer":"config","sandbox":{"relayUrl":"` + sandboxSignalProtocolRelayURL + `","revision":"1"}}`))
			}
		case "/api/cli/v1/projects/camzora/sandbox/reset":
			calls++
			lastHeaderOpID = r.Header.Get("Idempotency-Key")
			var body control.SandboxResetRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.Confirmed {
				t.Errorf("unexpected reset body: %v %+v", err, body)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			lastBodyOpID = body.OperationID
			if resetStatus != http.StatusOK {
				w.WriteHeader(resetStatus)
				_, _ = w.Write([]byte(`{"error":"temporary upstream error","code":"TEMPORARY_UNAVAILABLE"}`))
				return
			}
			if truncateResponse {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"projectSlug":"camzora","publishableKey":`))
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
	dir := initializedProject(t, "other-project")

	// Production env is refused.
	exit, stdout, _ := run(t, Dependencies{API: client, Store: store, WorkingDir: dir}, "--json", "--env", "production", "project", "reset-sandbox", "camzora", "--yes")
	if exit != exitUsage || !strings.Contains(stdout, "only in Sandbox") {
		t.Fatalf("expected production refusal, got exit=%d stdout=%s", exit, stdout)
	}

	// Invalid OPEN_E2EE_OPERATION_ID is refused before calling API.
	exit, stdout, _ = run(t, Dependencies{
		API: client, Store: store, WorkingDir: dir,
		Getenv: environment(map[string]string{envvar.OperationID.Current: "bad!id"}),
	}, "--json", "project", "reset-sandbox", "camzora", "--yes")
	if exit != exitUsage || calls != 0 {
		t.Fatalf("expected invalid operation ID refusal, got exit=%d calls=%d stdout=%s", exit, calls, stdout)
	}

	// Mismatched project slug returned by control API is refused before confirmation or POST.
	returnSlug = "wrong-project"
	exit, stdout, _ = run(t, Dependencies{API: client, Store: store, WorkingDir: dir}, "--json", "project", "reset-sandbox", "camzora", "--yes")
	if exit != exitFailure || calls != 0 || !strings.Contains(stdout, "PROJECT_MISMATCH") {
		t.Fatalf("expected project mismatch refusal, got exit=%d calls=%d stdout=%s", exit, calls, stdout)
	}
	returnSlug = "camzora"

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

	// Agent mode with an interactive terminal still requires --yes.
	exit, stdout, _ = run(t, Dependencies{
		API: client, Store: store, WorkingDir: dir,
		Interactive: func() bool { return true },
		Getenv:      environment(map[string]string{"CLAUDECODE": "1"}),
	}, "--json", "project", "reset-sandbox", "camzora")
	if exit != exitPersonAction || calls != 0 || !strings.Contains(stdout, "CONFIRMATION_REQUIRED") {
		t.Fatalf("expected agent-mode confirmation refusal even when interactive, got exit=%d calls=%d stdout=%s", exit, calls, stdout)
	}

	// Interactive cancellation aborts without calling ResetSandbox.
	exit, stdout, _ = run(t, Dependencies{
		API: client, Store: store, WorkingDir: dir,
		Interactive: func() bool { return true },
		In:          strings.NewReader("n\n"),
	}, "--json", "project", "reset-sandbox", "camzora")
	if exit != exitPersonAction || calls != 0 || !strings.Contains(stdout, "CANCELED") {
		t.Fatalf("expected interactive cancellation, got exit=%d calls=%d stdout=%s", exit, calls, stdout)
	}

	// Interactive acceptance resets Sandbox and recommends `oe link camzora`.
	exit, stdout, _ = run(t, Dependencies{
		API: client, Store: store, WorkingDir: dir,
		Interactive: func() bool { return true },
		In:          strings.NewReader("y\n"),
	}, "--json", "project", "reset-sandbox", "camzora")
	if exit != 0 || calls != 1 || !strings.Contains(stdout, "pk_sandbox_new") || !strings.Contains(stdout, `"next":"oe link camzora"`) {
		t.Fatalf("expected interactive sandbox reset success with slugged link next, got exit=%d calls=%d stdout=%s", exit, calls, stdout)
	}
	if lastBodyOpID == "" || lastBodyOpID != lastHeaderOpID {
		t.Fatalf("expected matching operation ID in header and body, got header=%q body=%q", lastHeaderOpID, lastBodyOpID)
	}

	// Temporary failure preserves the operation ID in retry next and structured data.
	resetStatus = http.StatusServiceUnavailable
	exit, stdout, _ = run(t, Dependencies{
		API: client, Store: store, WorkingDir: dir,
		Getenv: environment(map[string]string{envvar.OperationID.Current: "oe_sbx_retry_12345"}),
	}, "--json", "project", "reset-sandbox", "camzora", "--yes")
	if exit != exitTemporary || !strings.Contains(stdout, "OPEN_E2EE_OPERATION_ID=oe_sbx_retry_12345 oe project reset-sandbox camzora --yes") || !strings.Contains(stdout, `"operationId":"oe_sbx_retry_12345"`) {
		t.Fatalf("expected temporary failure to preserve operation ID in retry instructions, got exit=%d stdout=%s", exit, stdout)
	}
	resetStatus = http.StatusOK

	// Truncated HTTP 200 response preserves the generated operation ID so a manual retry does not double-reset.
	truncateResponse = true
	exit, stdout, _ = run(t, Dependencies{API: client, Store: store, WorkingDir: dir}, "--json", "project", "reset-sandbox", "camzora", "--yes")
	if exit != exitFailure || lastBodyOpID == "" || !strings.Contains(stdout, "OPEN_E2EE_OPERATION_ID="+lastBodyOpID+" oe project reset-sandbox camzora --yes") || !strings.Contains(stdout, `"operationId":"`+lastBodyOpID+`"`) {
		t.Fatalf("expected truncated 200 response to preserve generated operation ID %q, got exit=%d stdout=%s", lastBodyOpID, exit, stdout)
	}
	truncateResponse = false
	retryOpID := lastBodyOpID
	exit, stdout, _ = run(t, Dependencies{
		API: client, Store: store, WorkingDir: dir,
		Getenv: environment(map[string]string{envvar.OperationID.Current: retryOpID}),
	}, "--json", "project", "reset-sandbox", "camzora", "--yes")
	if exit != 0 || lastBodyOpID != retryOpID || lastHeaderOpID != retryOpID {
		t.Fatalf("expected manual retry to reuse operation ID %q, got exit=%d header=%q body=%q stdout=%s", retryOpID, exit, lastHeaderOpID, lastBodyOpID, stdout)
	}

	// Confirmed retry with an explicit operation ID succeeds even if GET omits Sandbox after mid-reset directory removal.
	omitSandboxOnRead = true
	exit, stdout, _ = run(t, Dependencies{
		API: client, Store: store, WorkingDir: dir,
		Getenv: environment(map[string]string{envvar.OperationID.Current: retryOpID}),
	}, "--json", "project", "reset-sandbox", "camzora", "--yes")
	omitSandboxOnRead = false
	if exit != 0 || !strings.Contains(stdout, "pk_sandbox_new") {
		t.Fatalf("expected mid-reset retry with explicit operation ID to bypass missing sandbox read, got exit=%d stdout=%s", exit, stdout)
	}

	// Confirmed reset with --yes succeeds.
	verified = true
	callsBefore := calls
	exit, stdout, _ = run(t, Dependencies{API: client, Store: store, WorkingDir: dir}, "--json", "project", "reset-sandbox", "camzora", "--yes")
	if exit != 0 || calls != callsBefore+1 || !strings.Contains(stdout, "pk_sandbox_new") || !strings.Contains(stdout, `"next":"oe link camzora --dry-run"`) {
		t.Fatalf("expected sandbox reset success, got exit=%d calls=%d stdout=%s", exit, calls, stdout)
	}
}
