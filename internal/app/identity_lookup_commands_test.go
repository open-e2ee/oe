package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/open-e2ee/oe/internal/config"
	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
)

func TestIdentityLookupCommands(t *testing.T) {
	type committedOp struct {
		expectedVersion int
		resultVersion   int
		enabled         bool
	}
	openLookup := false
	version := 1
	deviceOwned := false
	dropResponseAfterCommit := false
	committed := map[string]committedOp{}
	var lastOperationID string
	var lastExpectedVersion int
	var lastAction string
	var lastCLIVersion string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/session":
			session, err := acmeSession(r.Context(), control.CredentialRequest{})
			if err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(session)
			return
		case "/v1/projects/sample":
			project := control.Project{Slug: "sample", Writer: "config", Sandbox: retention(day, day), Production: retention(day, day)}
			project.Production.State = control.ProductionActive
			project.Production.CardOnFile = true
			_ = json.NewEncoder(w).Encode(project)
			return
		case "/v1/projects/sample/identity":
			action := r.URL.Query().Get("action")
			env := r.URL.Query().Get("environment")
			lastAction = action
			lastCLIVersion = r.Header.Get("OpenE2EE-CLI-Version")
			if action == "lookup-read" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"configurationVersion": version,
					"setting":              map[string]any{"openLookupEnabled": openLookup},
					"precondition": map[string]any{
						"publishableKey":     "pk_" + env + "_sample",
						"recoveryGeneration": 1,
						"scope": map[string]any{
							"environmentId":      "project_sample_" + env,
							"environmentKind":    env,
							"projectId":          "project_sample",
							"protocolProfile":    "signal",
							"relayScopeId":       "aaaaaaaaaaaaaaaaaaaaaa",
							"signalRelayScopeId": "aaaaaaaaaaaaaaaaaaaaaa",
						},
					},
				})
				return
			}
			if action == "lookup-set" {
				var body struct {
					OperationID                  string `json:"operationId"`
					ExpectedConfigurationVersion int    `json:"expectedConfigurationVersion"`
					Setting                      struct {
						OpenLookupEnabled bool `json:"openLookupEnabled"`
					} `json:"setting"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				lastOperationID = body.OperationID
				lastExpectedVersion = body.ExpectedConfigurationVersion
				if deviceOwned && body.Setting.OpenLookupEnabled {
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"code":    "IDENTITY_CHANGE_REFUSED",
						"message": "This identity change is not available. Keep any original attempt.",
					})
					return
				}
				// Mirror Relay's exact (operationId, expectedConfigurationVersion, resultConfigurationVersion, setting) replay rule.
				if prior, exists := committed[body.OperationID]; exists {
					if prior.expectedVersion != body.ExpectedConfigurationVersion ||
						prior.resultVersion != body.ExpectedConfigurationVersion+1 ||
						prior.enabled != body.Setting.OpenLookupEnabled {
						w.WriteHeader(http.StatusConflict)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"code":    "IDENTITY_CONFLICT",
							"message": "The identity operation conflicts with current state.",
						})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"configurationVersion": prior.resultVersion,
						"setting":              map[string]any{"openLookupEnabled": prior.enabled},
					})
					return
				}
				if body.ExpectedConfigurationVersion != version {
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"code":    "IDENTITY_CONFLICT",
						"message": "The identity operation conflicts with current state.",
					})
					return
				}
				nextVersion := body.ExpectedConfigurationVersion + 1
				version = nextVersion
				openLookup = body.Setting.OpenLookupEnabled
				committed[body.OperationID] = committedOp{
					expectedVersion: body.ExpectedConfigurationVersion,
					resultVersion:   nextVersion,
					enabled:         openLookup,
				}
				if dropResponseAfterCommit {
					dropResponseAfterCommit = false
					w.WriteHeader(http.StatusServiceUnavailable)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"code":    "IDENTITY_UNAVAILABLE",
						"message": "The identity operation is unavailable.",
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"configurationVersion": version,
					"setting":              map[string]any{"openLookupEnabled": openLookup},
				})
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)

	directory := t.TempDir()
	if err := config.Create(filepath.Join(directory, config.Filename), config.New("sample")); err != nil {
		t.Fatal(err)
	}
	store := credential.NewMemory()
	profile, err := credential.Profile(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(profile, credential.Credential{AccessToken: "owned_public_token", Source: "keychain"}); err != nil {
		t.Fatal(err)
	}
	actual, err := control.New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	opEnv := ""
	deps := Dependencies{
		API: actual, Identities: actual, HTTP: server.Client(), Store: store,
		WorkingDir: directory,
		Getenv: func(key string) string {
			if key == "OPEN_E2EE_OPERATION_ID" {
				return opEnv
			}
			return ""
		},
	}
	runLookup := func(args ...string) (int, string, string) {
		full := append([]string{"--json", "--control-url", server.URL}, args...)
		return run(t, deps, full...)
	}

	// 1. Show reads current setting and forwards OpenE2EE-CLI-Version.
	exit, out, stderr := runLookup("identity", "lookup", "show", "--env", "sandbox")
	if exit != 0 || stderr != "" {
		t.Fatalf("lookup show failed: exit=%d out=%s stderr=%s", exit, out, stderr)
	}
	event := decodeEvent(t, []byte(out))
	if event.Command != "identity lookup show" || event.Data["openLookupEnabled"] != false || lastAction != "lookup-read" || lastCLIVersion != Version {
		t.Fatalf("unexpected lookup show output: event=%+v cliVersion=%q", event, lastCLIVersion)
	}

	// 2. Invalid --expected-version fails before network.
	lastAction = ""
	exit, out, _ = runLookup("identity", "lookup", "enable", "--expected-version", "0", "--env", "sandbox")
	event = decodeEvent(t, []byte(out))
	if exit != exitUsage || event.Code != "IDENTITY_INPUT_INVALID" || lastAction != "" {
		t.Fatalf("expected invalid expected-version refusal without HTTP: exit=%d event=%+v lastAction=%q", exit, event, lastAction)
	}

	// 3. Dry-run plans without mutating.
	exit, out, stderr = runLookup("identity", "lookup", "enable", "--dry-run", "--env", "sandbox")
	if exit != 0 || stderr != "" || openLookup {
		t.Fatalf("lookup enable dry-run failed: exit=%d out=%s stderr=%s", exit, out, stderr)
	}
	event = decodeEvent(t, []byte(out))
	if event.Data["status"] != "planned" || event.Data["openLookupEnabled"] != true {
		t.Fatalf("unexpected dry-run output: %+v", event)
	}

	// 4. Uncertain write after server commit returns generated operationId, expectedConfigurationVersion, and exact replay command.
	dropResponseAfterCommit = true
	exit, out, _ = runLookup("identity", "lookup", "enable", "--env", "sandbox")
	event = decodeEvent(t, []byte(out))
	if exit != exitTemporary || event.Code != "IDENTITY_UNAVAILABLE" {
		t.Fatalf("expected uncertain IDENTITY_UNAVAILABLE: exit=%d event=%+v", exit, event)
	}
	generatedOpID, _ := event.Data["operationId"].(string)
	if generatedOpID == "" || generatedOpID != lastOperationID || event.Data["expectedConfigurationVersion"] != float64(1) {
		t.Fatalf("missing recovery metadata in uncertain failure: event=%+v lastOp=%q", event, lastOperationID)
	}
	expectedReplay := "OPEN_E2EE_OPERATION_ID=" + generatedOpID + " oe identity lookup enable --expected-version 1 --env sandbox"
	if !strings.Contains(event.Error, expectedReplay) || event.Next != "oe identity lookup show --env sandbox" {
		t.Fatalf("missing replay guidance: error=%q next=%q", event.Error, event.Next)
	}

	// 5. Replaying the exact committed command with --expected-version 1 succeeds even though lookup-read now sees version 2.
	opEnv = generatedOpID
	exit, out, stderr = runLookup("identity", "lookup", "enable", "--expected-version", "1", "--env", "sandbox")
	if exit != 0 || stderr != "" || !openLookup || lastExpectedVersion != 1 || version != 2 {
		t.Fatalf("exact replay after commit failed: exit=%d out=%s stderr=%s lastExpectedVersion=%d version=%d", exit, out, stderr, lastExpectedVersion, version)
	}
	event = decodeEvent(t, []byte(out))
	if event.Data["configurationVersion"] != float64(2) || event.Data["openLookupEnabled"] != true || event.Data["operationId"] != generatedOpID {
		t.Fatalf("unexpected replay output: %+v", event)
	}

	// 6. Replaying with the same operation ID but changed setting returns IDENTITY_CONFLICT with operation metadata.
	exit, out, _ = runLookup("identity", "lookup", "disable", "--expected-version", "1", "--env", "sandbox")
	event = decodeEvent(t, []byte(out))
	if exit != exitFailure || event.Code != "IDENTITY_CONFLICT" || event.Data["operationId"] != generatedOpID {
		t.Fatalf("expected IDENTITY_CONFLICT on mutated replay: exit=%d event=%+v", exit, event)
	}

	// 7. Production change without --yes requires explicit consent.
	opEnv = ""
	exit, out, _ = runLookup("identity", "lookup", "disable", "--env", "production")
	event = decodeEvent(t, []byte(out))
	if exit != exitUsage || event.Code != "CONFIRMATION_REQUIRED" || !strings.Contains(event.Next, "--yes") {
		t.Fatalf("expected production confirmation refusal: exit=%d event=%+v", exit, event)
	}

	// 8. Production disable with --yes succeeds.
	exit, out, stderr = runLookup("identity", "lookup", "disable", "--yes", "--env", "production")
	if exit != 0 || stderr != "" || openLookup || version != 3 {
		t.Fatalf("lookup disable in production failed: exit=%d out=%s stderr=%s version=%d", exit, out, stderr, version)
	}

	// 9. Device-owned refusal propagates IDENTITY_CHANGE_REFUSED cleanly.
	deviceOwned = true
	exit, out, _ = runLookup("identity", "lookup", "enable", "--env", "sandbox")
	event = decodeEvent(t, []byte(out))
	if exit != exitFailure || event.Code != "IDENTITY_CHANGE_REFUSED" {
		t.Fatalf("expected IDENTITY_CHANGE_REFUSED: exit=%d event=%+v", exit, event)
	}
}
