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
	openLookup := false
	version := 1
	deviceOwned := false
	var lastOperationID string
	var lastAction string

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
			if action == "lookup-read" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"configurationVersion": version,
					"setting":              map[string]any{"openLookupEnabled": openLookup},
					"precondition": map[string]any{
						"publishableKey":     "pk_" + env + "_sample",
						"recoveryGeneration": 1,
						"scope": map[string]any{
							"environmentId":   "project_sample_" + env,
							"environmentKind": env,
							"projectId":       "project_sample",
							"protocolProfile": "signal",
							"relayScopeId":    "aaaaaaaaaaaaaaaaaaaaaa",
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
				if deviceOwned && body.Setting.OpenLookupEnabled {
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"code":    "IDENTITY_CHANGE_REFUSED",
						"message": "This identity change is not available. Keep any original attempt.",
					})
					return
				}
				version = body.ExpectedConfigurationVersion + 1
				openLookup = body.Setting.OpenLookupEnabled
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

	// 1. Show reads current setting.
	exit, out, stderr := runLookup("identity", "lookup", "show", "--env", "sandbox")
	if exit != 0 || stderr != "" {
		t.Fatalf("lookup show failed: exit=%d out=%s stderr=%s", exit, out, stderr)
	}
	event := decodeEvent(t, []byte(out))
	if event.Command != "identity lookup show" || event.Data["openLookupEnabled"] != false || lastAction != "lookup-read" {
		t.Fatalf("unexpected lookup show output: %+v", event)
	}

	// 2. Dry-run plans without mutating.
	exit, out, stderr = runLookup("identity", "lookup", "enable", "--dry-run", "--env", "sandbox")
	if exit != 0 || stderr != "" || openLookup {
		t.Fatalf("lookup enable dry-run failed: exit=%d out=%s stderr=%s", exit, out, stderr)
	}
	event = decodeEvent(t, []byte(out))
	if event.Data["status"] != "planned" || event.Data["openLookupEnabled"] != true {
		t.Fatalf("unexpected dry-run output: %+v", event)
	}

	// 3. Enable in sandbox with explicit OPEN_E2EE_OPERATION_ID succeeds.
	opEnv = "lookup_op_0001"
	exit, out, stderr = runLookup("identity", "lookup", "enable", "--env", "sandbox")
	if exit != 0 || stderr != "" || !openLookup || lastOperationID != "lookup_op_0001" {
		t.Fatalf("lookup enable failed: exit=%d out=%s stderr=%s op=%s", exit, out, stderr, lastOperationID)
	}
	event = decodeEvent(t, []byte(out))
	if event.Command != "identity lookup enable" || event.Data["openLookupEnabled"] != true || event.Data["operationId"] != "lookup_op_0001" {
		t.Fatalf("unexpected enable output: %+v", event)
	}

	// 4. Production change without --yes requires explicit consent.
	opEnv = ""
	exit, out, _ = runLookup("identity", "lookup", "disable", "--env", "production")
	event = decodeEvent(t, []byte(out))
	if exit != exitUsage || event.Code != "CONFIRMATION_REQUIRED" || !strings.Contains(event.Next, "--yes") {
		t.Fatalf("expected production confirmation refusal: exit=%d event=%+v", exit, event)
	}

	// 5. Production disable with --yes succeeds.
	exit, out, stderr = runLookup("identity", "lookup", "disable", "--yes", "--env", "production")
	if exit != 0 || stderr != "" || openLookup {
		t.Fatalf("lookup disable in production failed: exit=%d out=%s stderr=%s", exit, out, stderr)
	}

	// 6. Device-owned refusal propagates IDENTITY_CHANGE_REFUSED cleanly.
	deviceOwned = true
	exit, out, _ = runLookup("identity", "lookup", "enable", "--env", "sandbox")
	event = decodeEvent(t, []byte(out))
	if exit != exitFailure || event.Code != "IDENTITY_CHANGE_REFUSED" {
		t.Fatalf("expected IDENTITY_CHANGE_REFUSED: exit=%d event=%+v", exit, event)
	}
}
