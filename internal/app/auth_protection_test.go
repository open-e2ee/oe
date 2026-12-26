package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
	keyring "github.com/zalando/go-keyring"
)

const (
	workersControlURL = "https://console-stage-workers.open-e2ee.dev/api/cli"
	stagingControlURL = "https://stage.console.open-e2ee.dev/api/cli"
	vercelControlURL  = "https://console-candidate.vercel.app/api/cli"
	customControlURL  = "https://console.example/api/cli"
	accessID          = "0123456789abcdef.access"
	accessSecret      = "ACCESS_SECRET_CANARY"
)

func TestExpiredSessionRetainsProtectionForNextLogin(t *testing.T) {
	t.Setenv("OPEN_E2EE_ACCESS_TOKEN", "")
	// Exercise the credential encoding and validation without the OS keychain.
	keyring.MockInit()
	for _, bypass := range []string{"stored-bypass", ""} {
		t.Run("bypass="+bypass, func(t *testing.T) {
			server := newConsole(t, "accepted", true)
			server.protectionBypass = new(bypass)
			server.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/user_management/authenticate" {
					if err := r.ParseForm(); err != nil {
						t.Error(err)
					}
					if r.PostForm.Get("grant_type") == "refresh_token" {
						server.answer(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
						return
					}
				}
				server.serve(w, r)
			})
			store := credential.Keychain{}
			profile, _ := credential.Profile(server.controlURL())
			if err := store.Set(profile, credential.Credential{
				AccessToken: "expired", RefreshToken: "expired-refresh", ExpiresAt: "2000-01-01T00:00:00Z",
				ProtectionBypass: bypass, Scopes: []string{"project:read"},
			}); err != nil {
				t.Fatal(err)
			}
			other := "https://other.example"
			if err := store.Set(other, credential.Credential{AccessToken: "other-token", ProtectionBypass: "other-bypass"}); err != nil {
				t.Fatal(err)
			}
			deps := server.dependencies(store, environment(nil))
			exit, stdout, _ := run(t, deps, "--control-url", server.controlURL(), "--agent=yes", "auth", "status")
			if result := decodeEvent(t, []byte(stdout)); exit != 4 || result.Code != "SESSION_EXPIRED" {
				t.Fatalf("expired session: exit=%d %s", exit, stdout)
			}
			stored, err := store.Get(profile)
			if bypass == "" {
				if !errors.Is(err, credential.ErrNotFound) {
					t.Errorf("empty origin was not removed: %v", err)
				}
			} else if err != nil || stored.ProtectionBypass != bypass || stored.AccessToken != "" || stored.RefreshToken != "" || stored.ExpiresAt != "" || len(stored.Scopes) != 0 {
				t.Errorf("expired session cleanup did not retain only protection: %v", err)
			}
			if _, err := credential.Resolve(store, profile, environment(nil)); !errors.Is(err, credential.ErrNotFound) {
				t.Errorf("expired session still resolves: %v", err)
			}
			// A new invocation must recover the bypass from storage before its
			// first configuration request, then store a new session with it.
			exit, stdout, stderr := run(t, server.dependencies(store, environment(nil)), "--control-url", server.controlURL(), "--agent=yes", "auth", "login")
			if exit != 0 {
				t.Fatalf("next login: exit=%d %s", exit, stdout)
			}
			if strings.Contains(stdout+stderr, "stored-bypass") || strings.Contains(stdout+stderr, "expired-refresh") {
				t.Fatal("output exposed a credential")
			}
			stored, err = store.Get(profile)
			if err != nil || stored.RefreshToken != "refresh" || stored.ProtectionBypass != bypass {
				t.Fatal("new login did not retain protection with the new session")
			}
			exit, _, _ = run(t, server.dependencies(store, environment(nil)), "--control-url", server.controlURL(), "auth", "logout")
			if _, err := store.Get(profile); exit != 0 || !errors.Is(err, credential.ErrNotFound) {
				t.Fatal("intentional logout did not remove the whole origin")
			}
			if value, err := store.Get(other); err != nil || value.AccessToken != "other-token" || value.ProtectionBypass != "other-bypass" {
				t.Fatal("another origin changed")
			}
		})
	}
}

func TestDeploymentProtectionDoesNotSendLoginBackToLogin(t *testing.T) {
	t.Setenv("OPEN_E2EE_ACCESS_TOKEN", "")
	for _, test := range []struct {
		name string
		body map[string]any
	}{
		{"legacy", map[string]any{"error": "Protected by Vercel Authentication"}},
		{"structured envelope", map[string]any{
			"error":   map[string]any{"code": "401", "message": "Protected deployment"},
			"message": "Protected by Vercel Authentication",
			"access":  "vendor-access-instruction",
			"mcp":     "vendor-mcp-instruction",
			"protection": map[string]any{
				"vercel_auth_enabled": true, "password_enabled": false, "auto_vercel_auth_redirect": true,
				"vercel_auth_callback": "https://vercel.com/sso-api?nonce=vendor-callback-nonce",
			},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := newConsole(t, "accepted", true)
			server.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/cli/v1/auth/configuration" {
					t.Error("login passed the deployment protection boundary")
				}
				server.answer(w, http.StatusUnauthorized, test.body)
			})
			exit, stdout, stderr := run(t, server.dependencies(credential.NewMemory(), environment(nil)), "--control-url", server.controlURL(), "--agent=yes", "auth", "login")
			result := decodeEvent(t, []byte(stdout))
			if exit != 5 || result.Code != "DEPLOYMENT_PROTECTION_REQUIRED" || result.Next != "" || !strings.Contains(result.Error, "OPEN_E2EE_PROTECTION_BYPASS") {
				t.Fatalf("deployment protection gave no actionable diagnosis: exit=%d %s", exit, stdout)
			}
			for _, private := range []string{"vendor-access-instruction", "vendor-mcp-instruction", "vendor-callback-nonce", "Protected deployment"} {
				if strings.Contains(stdout+stderr, private) {
					t.Fatal("deployment protection reflected the vendor envelope")
				}
			}
		})
	}
}

type edge struct {
	*console
	sent   []string
	leaked bool
	answer map[string]http.HandlerFunc
}

func newEdge(t *testing.T) *edge {
	e := &edge{console: newConsole(t, "accepted", true), answer: map[string]http.HandlerFunc{}}
	e.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimSuffix(strings.ToLower(r.Host), ":443")
		creds := r.Header.Get("x-vercel-protection-bypass") + "|" + r.Header.Get("CF-Access-Client-Id") + "|" + r.Header.Get("CF-Access-Client-Secret")
		e.sent = append(e.sent, host+" "+creds)
		if host == "redirected.example" || host == "api.workos.com" && creds != "||" {
			e.leaked = true
		}
		if answer := e.answer[r.URL.Path]; answer != nil {
			answer(w, r)
			return
		}
		if r.URL.Path == "/api/cli/v1/auth/configuration" {
			e.console.answer(w, http.StatusOK, map[string]any{
				"schemaVersion": 1, "clientId": "client_cli_test",
				"deviceAuthorizationEndpoint": "https://api.workos.com/user_management/authorize/device",
				"tokenEndpoint":               "https://api.workos.com/user_management/authenticate",
			})
			return
		}
		e.serve(w, r)
	})
	return e
}

func (e *edge) RoundTrip(request *http.Request) (*http.Response, error) {
	direct := request.Clone(request.Context())
	direct.Host = request.URL.Host
	direct.URL.Scheme, direct.URL.Host = "http", strings.TrimPrefix(e.server.URL, "http://")
	return http.DefaultTransport.RoundTrip(direct)
}

func (e *edge) run(store credential.Store, controlURL string, env map[string]string, deps Dependencies, args ...string) (int, event) {
	e.t.Helper()
	e.sent = nil
	api, err := control.New(controlURL, &http.Client{Transport: e})
	if err != nil {
		e.t.Fatal(err)
	}
	deps.API, deps.Store, deps.Getenv = api, store, environment(env)
	deps.Sleep = e.dependencies(store, nil).Sleep
	exit, stdout, stderr := run(e.t, deps, append([]string{"--json", "--agent=yes", "--control-url", controlURL}, args...)...)
	for _, secret := range []string{accessID, accessSecret, "stored-bypass", "env-bypass"} {
		if strings.Contains(stdout+stderr, secret) {
			e.t.Fatalf("%v showed a provider secret", args)
		}
	}
	events := decodeEvents(e.t, stdout)
	return exit, events[len(events)-1]
}

func storeAt(t *testing.T, store credential.Store, controlURL string, value credential.Credential) {
	t.Helper()
	profile, err := credential.Profile(controlURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(profile, value); err != nil {
		t.Fatal(err)
	}
}

func storedAt(t *testing.T, store credential.Store, controlURL string) credential.Credential {
	t.Helper()
	profile, _ := credential.Profile(controlURL)
	value, _ := store.Get(profile)
	return value
}

func TestStoredAccessPairNeverSentAsVercelBypass(t *testing.T) {
	const pair = accessID + ":" + accessSecret
	access := map[string]string{"OPEN_E2EE_ACCESS_SERVICE_TOKEN": pair}
	for _, test := range []struct {
		name, target string
		env          map[string]string
	}{
		{"custom", customControlURL, nil},
		{"custom with env bypass", customControlURL, map[string]string{"OPEN_E2EE_PROTECTION_BYPASS": "env-bypass"}},
		{"vercel", vercelControlURL, nil},
		{"staging", stagingControlURL, nil},
		{"staging with Access token", stagingControlURL, access},
		{"workers", workersControlURL, access},
		{"production", defaultControlURL, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, store := newEdge(t), credential.NewMemory()
			session := credential.Credential{
				AccessToken: sessionToken(), RefreshToken: "refresh", ExpiresAt: "2099-01-01T00:00:00Z", ProtectionBypass: pair,
			}
			storeAt(t, store, test.target, session)
			exit, result := server.run(store, test.target, test.env, Dependencies{}, "auth", "status")
			if exit != exitUsage || result.Code != "USAGE_ERROR" || !strings.Contains(result.Error, "oe auth logout") || len(server.sent) != 0 {
				t.Fatalf("exit=%d code=%q error=%q requests=%d; want refusal before first request", exit, result.Code, result.Error, len(server.sent))
			}
			if got := storedAt(t, store, test.target); got.AccessToken != session.AccessToken || got.RefreshToken != session.RefreshToken {
				t.Fatal("refused selection modified session")
			}
		})
	}
}

// providerSwitch is one edge and one store that holds an expired session with
// a Vercel bypass for each control URL.
type providerSwitch struct {
	*edge
	store         credential.Store
	directory     string
	identityCheck []string
}

var providerTargets = []string{defaultControlURL, stagingControlURL, workersControlURL, vercelControlURL}

func newProviderSwitch(t *testing.T) *providerSwitch {
	t.Helper()
	server := newEdge(t)
	server.organizations = twoOrganizations()
	server.routes.HandleFunc("GET /api/cli/v1/projects/identity-check", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"slug":"identity-check","writer":"config","sandbox":{"state":"active"}}`)
	})
	server.routes.HandleFunc("POST /api/cli/v1/projects/identity-check/identity/check", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"state":"not_applicable","profileMode":"device-owned","reason":"device_owned_identity","environment":"sandbox","configuration":"draft","installedConfiguration":"unverified","deviceAdmission":"unverified","memberBinding":"unverified","encryptedExchange":"unverified","lifecycle":"unverified"}`)
	})
	directory, identityProfile, _ := identityFixture(t, `{"mode":"device-owned"}`)
	p := &providerSwitch{
		edge: server, store: credential.NewMemory(), directory: directory,
		identityCheck: []string{"--env", "sandbox", "identity", "check", "--profile", identityProfile},
	}
	for _, target := range providerTargets {
		storeAt(t, p.store, target, credential.Credential{
			AccessToken: sessionToken(), RefreshToken: "old-refresh", ExpiresAt: "2000-01-01T00:00:00Z", ProtectionBypass: "stored-bypass",
		})
	}
	return p
}

// succeed runs one command and requires credentials, written as
// "vercel|access ID|access secret", on each request to the control URL.
func (p *providerSwitch) succeed(t *testing.T, target string, env map[string]string, credentials string, args ...string) {
	t.Helper()
	if exit, result := p.run(p.store, target, env, Dependencies{WorkingDir: p.directory}, args...); exit != 0 {
		t.Fatalf("%v: exit=%d %s %s", args, exit, result.Code, result.Error)
	}
	host, controlRequests := strings.Split(target, "/")[2], 0
	for _, sent := range p.sent {
		if got, ok := strings.CutPrefix(sent, host+" "); ok {
			controlRequests++
			if got != credentials {
				t.Errorf("%v sent %q to the control URL; want %q", args, got, credentials)
			}
		}
	}
	if controlRequests == 0 {
		t.Errorf("%v sent no control request", args)
	}
}

func TestProviderSwitchRefusalsAndIsolation(t *testing.T) {
	const pair = accessID + ":" + accessSecret
	t.Setenv("OPEN_E2EE_ACCESS_TOKEN", "")
	access := map[string]string{"OPEN_E2EE_ACCESS_SERVICE_TOKEN": pair}
	bypass := map[string]string{"OPEN_E2EE_PROTECTION_BYPASS": "env-bypass"}
	const accessHeaders = "|" + accessID + "|" + accessSecret
	status, login, orgSwitch := []string{"auth", "status"}, []string{"auth", "login"}, []string{"org", "switch", "org_beta"}

	for _, test := range []struct {
		name, target string
		env          map[string]string
		args         []string
		credentials  string
		wantStored   string
	}{
		{"vercel refresh keeps the stored bypass", vercelControlURL, nil, status, "stored-bypass||", "stored-bypass"},
		{"production refresh drops the bypass", defaultControlURL, bypass, status, "||", ""},
		{"production login drops the bypass", defaultControlURL, bypass, login, "||", ""},
		{"workers refresh uses Access only", workersControlURL, access, status, accessHeaders, ""},
		{"workers org switch uses Access only", workersControlURL, access, orgSwitch, accessHeaders, ""},
		{"workers login uses Access only", workersControlURL, access, login, accessHeaders, ""},
		{"staging refresh on Vercel keeps the stored bypass", stagingControlURL, nil, status, "stored-bypass||", "stored-bypass"},
		{"staging org switch on Vercel keeps the stored bypass", stagingControlURL, nil, orgSwitch, "stored-bypass||", "stored-bypass"},
		{"staging login on Vercel keeps the stored bypass", stagingControlURL, nil, login, "stored-bypass||", "stored-bypass"},
		{"staging login on Vercel stores the env bypass", stagingControlURL, bypass, login, "env-bypass||", "env-bypass"},
		{"staging refresh on Access keeps the stored bypass", stagingControlURL, access, status, accessHeaders, "stored-bypass"},
		{"staging org switch on Access keeps the stored bypass", stagingControlURL, access, orgSwitch, accessHeaders, "stored-bypass"},
		{"staging login on Access keeps the stored bypass", stagingControlURL, access, login, accessHeaders, "stored-bypass"},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := newProviderSwitch(t)
			p.succeed(t, test.target, test.env, test.credentials, test.args...)
			if p.leaked {
				t.Error("WorkOS received a provider credential")
			}
			for _, target := range providerTargets {
				got := storedAt(t, p.store, target)
				if encoded, _ := json.Marshal(got); strings.Contains(string(encoded), accessSecret) || strings.Contains(string(encoded), accessID) {
					t.Errorf("%s persisted the Access service token", target)
				}
				if target != test.target {
					if got.ProtectionBypass != "stored-bypass" || got.RefreshToken != "old-refresh" {
						t.Errorf("the run changed the profile of %s", target)
					}
				} else if got.ProtectionBypass != test.wantStored || got.AccessToken == "" || got.RefreshToken == "old-refresh" {
					t.Errorf("bypass=%q refreshed=%v; want bypass %q and a new session", got.ProtectionBypass, got.RefreshToken != "old-refresh", test.wantStored)
				}
			}
		})
	}

	t.Run("workers identity check uses Access only", func(t *testing.T) {
		p := newProviderSwitch(t)
		p.succeed(t, workersControlURL, access, accessHeaders, p.identityCheck...)
	})
	t.Run("staging works through the cutover and the rollback", func(t *testing.T) {
		p := newProviderSwitch(t)
		p.succeed(t, stagingControlURL, nil, "stored-bypass||", status...)
		p.succeed(t, stagingControlURL, access, accessHeaders, status...)
		p.succeed(t, stagingControlURL, access, accessHeaders, login...)
		p.succeed(t, stagingControlURL, nil, "stored-bypass||", status...)
	})
	t.Run("production login drops the bypass of a profile without a session", func(t *testing.T) {
		p := newProviderSwitch(t)
		storeAt(t, p.store, defaultControlURL, credential.Credential{ProtectionBypass: "stored-bypass"})
		p.succeed(t, defaultControlURL, nil, "||", login...)
		if got := storedAt(t, p.store, defaultControlURL); got.ProtectionBypass != "" || got.AccessToken == "" {
			t.Errorf("bypass=%q; want a session without a bypass", got.ProtectionBypass)
		}
	})
	for _, name := range []string{"OPEN_E2EE_PROTECTION_BYPASS", "OE_PROTECTION_BYPASS"} {
		t.Run("staging refuses the Access token with "+name, func(t *testing.T) {
			p := newProviderSwitch(t)
			exit, result := p.run(p.store, stagingControlURL, map[string]string{"OPEN_E2EE_ACCESS_SERVICE_TOKEN": pair, name: "env-bypass"}, Dependencies{}, status...)
			if exit != exitUsage || result.Code != "USAGE_ERROR" || len(p.sent) != 0 ||
				!strings.Contains(result.Error, "OPEN_E2EE_ACCESS_SERVICE_TOKEN") || !strings.Contains(result.Error, "OPEN_E2EE_PROTECTION_BYPASS") {
				t.Errorf("exit=%d code=%q error=%q requests=%d; want a refusal that names both variables", exit, result.Code, result.Error, len(p.sent))
			}
		})
	}
	t.Run("app.Run keeps the process environment", func(t *testing.T) {
		t.Setenv("OPEN_E2EE_ACCESS_SERVICE_TOKEN", pair)
		if exit := Run(context.Background(), []string{"version"}, Dependencies{Out: io.Discard, Err: io.Discard, Store: credential.NewMemory()}); exit != 0 || os.Getenv("OPEN_E2EE_ACCESS_SERVICE_TOKEN") != pair {
			t.Error("app.Run mutated process environment")
		}
	})
}

func TestProviderRefusalsNameTheRemedy(t *testing.T) {
	const (
		pair            = accessID + ":" + accessSecret
		session         = "/api/cli/v1/auth/session"
		identityPath    = "/api/cli/v1/projects/identity-check/identity"
		accessVariable  = "OPEN_E2EE_ACCESS_SERVICE_TOKEN"
		bypassVariable  = "OPEN_E2EE_PROTECTION_BYPASS"
		protectedCode   = "DEPLOYMENT_PROTECTION_REQUIRED"
		accessForbidden = `{"message":"Forbidden","status_code":403}`
	)
	t.Setenv("OPEN_E2EE_ACCESS_TOKEN", "")
	access := map[string]string{accessVariable: pair}
	reply := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); io.WriteString(w, body) }
	}
	accessRedirect := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://redirected.example/cdn-cgi/access/login", http.StatusTemporaryRedirect)
	}
	otherRedirect := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://redirected.example/", http.StatusTemporaryRedirect)
	}
	status, login := []string{"auth", "status"}, []string{"auth", "login"}
	identityCurrent := []string{"--env", "sandbox", "identity", "current"}
	onlyAccess, both := []string{accessVariable}, []string{accessVariable, bypassVariable}
	for _, test := range []struct {
		name, target string
		env          map[string]string
		path         string
		answer       http.HandlerFunc
		args         []string
		exit         int
		code         string
		remedy       []string
	}{
		{"workers codeless 401", workersControlURL, access, session, reply(401, "<html>"), status, exitPersonAction, protectedCode, onlyAccess},
		{"workers codeless 403", workersControlURL, access, session, reply(403, accessForbidden), status, exitPersonAction, protectedCode, onlyAccess},
		{"workers Access redirect", workersControlURL, access, session, accessRedirect, status, exitPersonAction, protectedCode, onlyAccess},
		{"workers console 401", workersControlURL, access, session, reply(401, `{"code":"INVALID_SESSION","message":"Run oe auth login again."}`), status, exitAuthentication, "INVALID_SESSION", nil},
		{"workers console 403", workersControlURL, access, session, reply(403, `{"code":"ADMINISTRATOR_REQUIRED","message":"Denied."}`), status, exitFailure, "ADMINISTRATOR_REQUIRED", nil},
		{"workers other redirect", workersControlURL, access, session, otherRedirect, status, exitFailure, "CONTROL_REDIRECT_REFUSED", nil},
		{"workers org list", workersControlURL, access, "/api/cli/v1/organizations", accessRedirect, []string{"org", "list"}, exitPersonAction, protectedCode, onlyAccess},
		{"workers identity check", workersControlURL, access, identityPath + "/check", accessRedirect, nil, exitPersonAction, protectedCode, onlyAccess},
		{"workers identity redirect", workersControlURL, access, identityPath, accessRedirect, identityCurrent, exitPersonAction, protectedCode, onlyAccess},
		{"workers identity codeless 403", workersControlURL, access, identityPath, reply(403, accessForbidden), identityCurrent, exitPersonAction, protectedCode, onlyAccess},
		{"workers identity console 403", workersControlURL, access, identityPath, reply(403, `{"code":"IDENTITY_CONTROL_DENIED","message":"Denied."}`), identityCurrent, exitFailure, "IDENTITY_CONTROL_DENIED", nil},
		{"workers identity session", workersControlURL, access, session, accessRedirect, identityCurrent, exitPersonAction, protectedCode, onlyAccess},
		{"workers login configuration", workersControlURL, access, "/api/cli/v1/auth/configuration", accessRedirect, login, exitPersonAction, protectedCode, onlyAccess},
		{"workers WorkOS device redirect", workersControlURL, access, "/user_management/authorize/device", accessRedirect, login, exitFailure, "COMMAND_FAILED", nil},
		// A refresh that a redirect answers has an uncertain result.
		{"workers WorkOS refresh redirect", workersControlURL, access, "/user_management/authenticate", accessRedirect, []string{"org", "switch", "org_example"}, exitAuthentication, "SESSION_EXPIRED", nil},
		{"staging Access redirect with the Access token", stagingControlURL, access, session, accessRedirect, status, exitPersonAction, protectedCode, both},
		{"staging Access 403 with the Access token", stagingControlURL, access, session, reply(403, accessForbidden), status, exitPersonAction, protectedCode, both},
		{"staging Vercel 401 with the Access token", stagingControlURL, access, session, reply(401, `{"error":"Protected by Vercel Authentication"}`), status, exitPersonAction, protectedCode, both},
		{"staging Access redirect with the stored bypass", stagingControlURL, nil, session, accessRedirect, status, exitPersonAction, protectedCode, both},
		{"staging codeless 403 with the stored bypass", stagingControlURL, nil, session, reply(403, accessForbidden), status, exitPersonAction, protectedCode, both},
		{"staging WAF HTML 403 with the stored bypass", stagingControlURL, nil, session, reply(403, "<html><body>Blocked</body></html>"), status, exitPersonAction, protectedCode, both},
		{"staging codeless 401 with the stored bypass", stagingControlURL, nil, session, reply(401, "<html>"), status, exitPersonAction, protectedCode, both},
		{"staging console 401 with the stored bypass", stagingControlURL, nil, session, reply(401, `{"code":"INVALID_SESSION","message":"Run oe auth login again."}`), status, exitAuthentication, "INVALID_SESSION", nil},
		{"staging console 403 with the stored bypass", stagingControlURL, nil, session, reply(403, `{"code":"ADMINISTRATOR_REQUIRED","message":"Denied."}`), status, exitFailure, "ADMINISTRATOR_REQUIRED", nil},
		{"staging Vercel 401 with the stored bypass", stagingControlURL, nil, session, reply(401, `{"error":"Protected by Vercel Authentication"}`), status, exitPersonAction, protectedCode, both},
		{"staging other redirect", stagingControlURL, nil, session, otherRedirect, status, exitFailure, "CONTROL_REDIRECT_REFUSED", nil},
		{"vercel Access-like redirect", vercelControlURL, nil, session, accessRedirect, status, exitFailure, "CONTROL_REDIRECT_REFUSED", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := newProviderSwitch(t)
			p.answer[test.path] = test.answer
			args := test.args
			if args == nil {
				args = p.identityCheck
			}
			exit, result := p.run(p.store, test.target, test.env, Dependencies{WorkingDir: p.directory}, args...)
			if exit != test.exit || result.Code != test.code {
				t.Errorf("exit=%d code=%q; want exit=%d code=%q", exit, result.Code, test.exit, test.code)
			}
			if test.remedy != nil && result.Next != "" {
				t.Errorf("next=%q; no oe command can open the deployment", result.Next)
			}
			for _, variable := range []string{accessVariable, bypassVariable} {
				if want := slices.Contains(test.remedy, variable); strings.Contains(result.Error, variable) != want {
					t.Errorf("error=%q; want it to name %s: %v", result.Error, variable, want)
				}
			}
			if p.leaked {
				t.Error("redirect target or WorkOS received a provider credential")
			}
		})
	}
}

// Without the Access token, a refusal that carries no console code still comes
// from the provider on staging. Production has no provider to blame.
func TestCodelessRefusalsWithoutTheAccessToken(t *testing.T) {
	const (
		session      = "/api/cli/v1/auth/session"
		identityPath = "/api/cli/v1/projects/identity-check/identity"
		protected    = "DEPLOYMENT_PROTECTION_REQUIRED"
		accessJSON   = `{"message":"Forbidden","status_code":403}`
		wafHTML      = "<!DOCTYPE html><html><body>Sorry, you have been blocked</body></html>"
	)
	t.Setenv("OPEN_E2EE_ACCESS_TOKEN", "")
	status, identityCurrent := []string{"auth", "status"}, []string{"--env", "sandbox", "identity", "current"}
	for _, test := range []struct {
		name, target, path string
		args               []string
		status             int
		body               string
		exit               int
		code               string
	}{
		{"staging Access 403", stagingControlURL, session, status, 403, accessJSON, exitPersonAction, protected},
		{"staging WAF 403", stagingControlURL, session, status, 403, wafHTML, exitPersonAction, protected},
		{"staging empty 401", stagingControlURL, session, status, 401, "", exitPersonAction, protected},
		{"staging Access redirect", stagingControlURL, session, status, 302, "", exitPersonAction, protected},
		{"staging console 401", stagingControlURL, session, status, 401, `{"code":"AUTHENTICATION_REQUIRED","message":"Denied."}`, exitAuthentication, "AUTHENTICATION_REQUIRED"},
		{"staging console 403", stagingControlURL, session, status, 403, `{"code":"FORBIDDEN","message":"Denied."}`, exitFailure, "FORBIDDEN"},
		{"staging identity Access 403", stagingControlURL, identityPath, identityCurrent, 403, accessJSON, exitPersonAction, protected},
		{"staging identity WAF 403", stagingControlURL, identityPath, identityCurrent, 403, wafHTML, exitPersonAction, protected},
		{"staging identity empty 401", stagingControlURL, identityPath, identityCurrent, 401, "", exitPersonAction, protected},
		{"staging identity Access redirect", stagingControlURL, identityPath, identityCurrent, 302, "", exitPersonAction, protected},
		{"staging identity console 403", stagingControlURL, identityPath, identityCurrent, 403, `{"code":"IDENTITY_CONTROL_DENIED","message":"Denied."}`, exitFailure, "IDENTITY_CONTROL_DENIED"},
		{"production WAF 403", defaultControlURL, session, status, 403, wafHTML, exitFailure, "CONTROL_ERROR"},
		{"production empty 401", defaultControlURL, session, status, 401, "", exitAuthentication, "AUTHENTICATION_REQUIRED"},
		{"production Access redirect", defaultControlURL, session, status, 302, "", exitFailure, "CONTROL_REDIRECT_REFUSED"},
	} {
		for _, stored := range []string{"stored-bypass", ""} {
			t.Run(test.name+"/bypass="+stored, func(t *testing.T) {
				p := newProviderSwitch(t)
				storeAt(t, p.store, test.target, credential.Credential{
					AccessToken: sessionToken(), RefreshToken: "refresh", ExpiresAt: "2099-01-01T00:00:00Z", ProtectionBypass: stored,
				})
				p.answer[test.path] = func(w http.ResponseWriter, _ *http.Request) {
					if test.status == http.StatusFound {
						w.Header().Set("Location", "https://redirected.example/cdn-cgi/access/login")
					}
					w.WriteHeader(test.status)
					io.WriteString(w, test.body)
				}
				exit, result := p.run(p.store, test.target, nil, Dependencies{WorkingDir: p.directory}, test.args...)
				if exit != test.exit || result.Code != test.code {
					t.Errorf("exit=%d code=%q; want exit=%d code=%q", exit, result.Code, test.exit, test.code)
				}
				if test.code == protected && (result.Next != "" || !strings.Contains(result.Error, "OPEN_E2EE_ACCESS_SERVICE_TOKEN")) {
					t.Errorf("next=%q error=%q; want no next command and a remedy that names the Access token", result.Next, result.Error)
				}
				if p.leaked {
					t.Error("oe followed the redirect or sent a provider credential to WorkOS")
				}
			})
		}
	}
}

type countingStore struct {
	credential.Store
	gets int
}

func (s *countingStore) Get(profile string) (credential.Credential, error) {
	s.gets++
	return s.Store.Get(profile)
}

func TestLocalCommandsAndLazyKeystoreReads(t *testing.T) {
	const pair = accessID + ":" + accessSecret
	for _, args := range [][]string{{"version"}, {"help"}, {"agent", "setup"}, {"auth", "logout"}, {"notifications", "apple-filtering-request"}} {
		store := &countingStore{Store: credential.NewMemory()}
		if exit, _, _ := run(t, Dependencies{
			Store: store, WorkingDir: t.TempDir(),
			Getenv: environment(map[string]string{"OPEN_E2EE_ACCESS_SERVICE_TOKEN": pair}),
		}, append([]string{"--json", "--control-url", customControlURL}, args...)...); exit != 0 || store.gets != 0 {
			t.Errorf("local %v: exit=%d gets=%d; want 0, 0", args, exit, store.gets)
		}
	}
	server := newEdge(t)
	for _, test := range []struct {
		name, target string
		env          map[string]string
	}{
		{"prod env token", defaultControlURL, map[string]string{"OPEN_E2EE_ACCESS_TOKEN": sessionToken()}},
		{"workers env token", workersControlURL, map[string]string{"OPEN_E2EE_ACCESS_TOKEN": sessionToken(), "OPEN_E2EE_ACCESS_SERVICE_TOKEN": pair}},
		{"staging env token+Access", stagingControlURL, map[string]string{"OPEN_E2EE_ACCESS_TOKEN": sessionToken(), "OPEN_E2EE_ACCESS_SERVICE_TOKEN": pair}},
		{"staging env token+bypass", stagingControlURL, map[string]string{"OPEN_E2EE_ACCESS_TOKEN": sessionToken(), "OPEN_E2EE_PROTECTION_BYPASS": "env-bypass"}},
	} {
		store := &countingStore{Store: credential.NewMemory()}
		if exit, result := server.run(store, test.target, test.env, Dependencies{}, "auth", "status"); exit != 0 || store.gets != 0 {
			t.Errorf("%s: exit=%d gets=%d code=%q", test.name, exit, store.gets, result.Code)
		}
	}
}
