package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
)

// terminals are runs of oe in separate directories that share one credential
// store. Each run gets its own fake API, so a test decides what another
// terminal does while a request is open.
type terminals struct {
	t       *testing.T
	store   *credential.Memory
	profile string
}

func newTerminals(t *testing.T) *terminals {
	t.Helper()
	profile, err := credential.Profile(defaultControlURL)
	if err != nil {
		t.Fatal(err)
	}
	return &terminals{t: t, store: credential.NewMemory(), profile: profile}
}

// expiring stores a session of org_alpha that the next command refreshes.
func (s *terminals) expiring(lifetime time.Duration) {
	s.t.Helper()
	if err := s.store.Set(s.profile, credential.Credential{
		AccessToken: sessionTokenIn("org_alpha"), RefreshToken: "refresh-old", ProtectionBypass: "bypass-old",
		ExpiresAt: time.Now().Add(lifetime).UTC().Format(time.RFC3339),
	}); err != nil {
		s.t.Fatal(err)
	}
}

// stored is the credential without its source, and is empty after a logout.
func (s *terminals) stored() credential.Credential {
	s.t.Helper()
	value, err := s.store.Get(s.profile)
	if err != nil && !errors.Is(err, credential.ErrNotFound) {
		s.t.Fatal(err)
	}
	value.Source = ""
	return value
}

func (s *terminals) run(api *fakeAPI, env map[string]string, args ...string) (int, event) {
	s.t.Helper()
	exit, stdout, _ := run(s.t, Dependencies{
		API: api, Store: s.store, Getenv: environment(env),
		Interactive: func() bool { return false },
		Sleep:       func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
	}, append([]string{"--json"}, args...)...)
	documents := decodeEvents(s.t, stdout)
	return exit, documents[len(documents)-1]
}

func (s *terminals) logout() {
	s.t.Helper()
	if exit, result := s.run(&fakeAPI{}, nil, "auth", "logout"); exit != 0 {
		s.t.Errorf("logout: exit=%d %#v", exit, result)
	}
}

// login approves a device at once and stores a session of org_beta with a
// new protection bypass.
func (s *terminals) login() {
	s.t.Helper()
	env := map[string]string{"OPEN_E2EE_PROTECTION_BYPASS": "bypass-new"}
	if exit, result := s.run(loginAPI("org_beta", "refresh-login", func() {}), env, "auth", "login"); exit != 0 {
		s.t.Errorf("login: exit=%d %#v", exit, result)
	}
}

func (s *terminals) switchTo(organization string, during func()) (int, event) {
	s.t.Helper()
	return s.run(switchAPI(organization, during), nil, "org", "switch", organization)
}

func token(organization, refresh string) control.Token {
	return control.Token{
		AccessToken: sessionTokenIn(organization), RefreshToken: refresh,
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
}

func sessionOfToken(_ context.Context, request control.CredentialRequest) (control.Session, error) {
	organization := credential.ClaimsOf(request.AccessToken).Organization
	return control.Session{
		SchemaVersion: 1, User: control.SessionUser{ID: "user_example", Email: "jane@example.com"},
		Organization: control.SessionOrganization{ID: organization, Name: organization},
	}, nil
}

// loginAPI runs during while the person approves the device.
func loginAPI(organization, refresh string, during func()) *fakeAPI {
	api := deviceLogin()
	api.session = sessionOfToken
	api.pollAuthorization = func(context.Context, control.Authorization) (control.Token, error) {
		during()
		return token(organization, refresh), nil
	}
	return api
}

// switchAPI runs during while the refresh of the switch is open.
func switchAPI(organization string, during func()) *fakeAPI {
	return &fakeAPI{
		session: sessionOfToken,
		listOrganizations: func(context.Context, control.CredentialRequest) (control.OrganizationList, error) {
			return control.OrganizationList{SchemaVersion: 1, Current: "org_alpha", Organizations: []control.Organization{
				{ID: "org_alpha", Name: "Alpha"}, {ID: organization, Name: organization},
			}}, nil
		},
		refreshAuthorization: func(context.Context, string, string) (control.Token, error) {
			during()
			return token(organization, "refresh-switch"), nil
		},
	}
}

// A refresh, a refused refresh and a switch each end after another terminal
// changed the session. The change stays, and the command uses no session.
func TestLateRefreshKeepsTheSessionOfAnotherTerminal(t *testing.T) {
	changes := map[string]func(*terminals){
		"logout":           (*terminals).logout,
		"login":            (*terminals).login,
		"logout and login": func(s *terminals) { s.logout(); s.login() },
	}
	for change, apply := range changes {
		for _, late := range []string{"refresh", "refused refresh", "failed refresh", "switch"} {
			t.Run(late+" after "+change, func(t *testing.T) {
				shared := newTerminals(t)
				shared.expiring(30 * time.Second)
				var want credential.Credential
				during := func() {
					apply(shared)
					want = shared.stored()
				}
				var exit int
				var result event
				if late == "switch" {
					shared.expiring(time.Hour)
					exit, result = shared.switchTo("org_gamma", during)
				} else {
					exit, result = shared.run(&fakeAPI{
						refreshAuthorization: func(context.Context, string, string) (control.Token, error) {
							during()
							switch late {
							case "refused refresh":
								return control.Token{}, control.ErrSessionExpired
							case "failed refresh":
								return control.Token{}, errors.New("temporary WorkOS failure")
							}
							return token("org_alpha", "refresh-late"), nil
						},
						listProjects: func(context.Context, control.CredentialRequest) ([]control.ProjectSummary, error) {
							t.Error("the command continued after its session was replaced")
							return nil, nil
						},
					}, nil, "project", "list")
				}
				if got := shared.stored(); !reflect.DeepEqual(got, want) {
					t.Errorf("the late reply replaced the stored session: %+v, want %+v", got, want)
				}
				if exit != exitFailure || result.Code != "SESSION_CHANGED" || result.Next != "oe auth status" {
					t.Errorf("the late reply gave exit=%d %#v", exit, result)
				}
			})
		}
	}
}

// A person can approve a device long after the login started. The login must
// not undo a logout, a newer login or a switch that ended first.
func TestLateLoginKeepsTheChangeOfAnotherTerminal(t *testing.T) {
	for _, test := range []struct {
		name    string
		session bool
		during  func(*terminals)
		stores  bool
	}{
		{name: "logout with no session", during: (*terminals).logout},
		{name: "login and logout with no session", during: func(s *terminals) { s.login(); s.logout() }},
		{name: "login with no session", during: (*terminals).login},
		{name: "logout", session: true, during: (*terminals).logout},
		{name: "logout and login", session: true, during: func(s *terminals) { s.logout(); s.login() }},
		{name: "login", session: true, during: (*terminals).login},
		{name: "switch", session: true, during: func(s *terminals) {
			if exit, result := s.switchTo("org_beta", func() {}); exit != 0 {
				s.t.Errorf("switch: exit=%d %#v", exit, result)
			}
		}},
		{name: "refresh of the same session", session: true, stores: true, during: func(s *terminals) {
			s.expiring(30 * time.Second)
			if exit, result := s.run(&fakeAPI{
				refreshAuthorization: func(context.Context, string, string) (control.Token, error) {
					return token("org_alpha", "refresh-rotated"), nil
				},
				listProjects: func(context.Context, control.CredentialRequest) ([]control.ProjectSummary, error) { return nil, nil },
			}, nil, "project", "list"); exit != 0 {
				s.t.Errorf("refresh: exit=%d %#v", exit, result)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			shared := newTerminals(t)
			if test.session {
				shared.expiring(time.Hour)
			}
			var want credential.Credential
			exit, result := shared.run(loginAPI("org_late", "refresh-late", func() {
				test.during(shared)
				want = shared.stored()
			}), nil, "auth", "login")
			got := shared.stored()
			if test.stores {
				if exit != 0 || got.RefreshToken != "refresh-late" || got.ProtectionBypass != "bypass-old" {
					t.Fatalf("the login did not replace its own session: exit=%d %#v stored=%+v", exit, result, got)
				}
				return
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("the late login replaced the stored session: %+v, want %+v", got, want)
			}
			if exit != exitFailure || result.Code != "SESSION_CHANGED" {
				t.Errorf("the late login gave exit=%d %#v", exit, result)
			}
		})
	}
}

// notifyingStore calls read after each read of the session.
type notifyingStore struct {
	credential.Store
	read func()
}

func (s notifyingStore) Get(profile string) (credential.Credential, error) {
	value, err := s.Store.Get(profile)
	s.read()
	return value, err
}

// A command that needs a refresh while a switch is open waits for it. It then
// stops, because the session is no longer the one that it started with. A
// cancelled command stops its wait.
func TestRefreshWaitsForAnOpenSwitch(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancelled=%t", cancelled), func(t *testing.T) {
			shared := newTerminals(t)
			shared.expiring(time.Hour)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			waiting := make(chan struct{})
			finish := make(chan struct{})
			reads := 0
			var stdout strings.Builder
			second := make(chan int, 1)
			start := func() {
				second <- Run(ctx, []string{"--json", "project", "list"}, Dependencies{
					API: &fakeAPI{
						refreshAuthorization: func(context.Context, string, string) (control.Token, error) {
							t.Error("two commands sent the same refresh token")
							return control.Token{}, control.ErrSessionExpired
						},
						listProjects: func(context.Context, control.CredentialRequest) ([]control.ProjectSummary, error) {
							t.Error("the command continued with another session")
							return nil, nil
						},
					},
					// The first read is the protection bypass, and the second is
					// the session that the command then refreshes.
					Store: notifyingStore{Store: shared.store, read: func() {
						if reads++; reads == 2 {
							close(waiting)
						}
					}},
					Getenv: environment(nil), WorkingDir: t.TempDir(), Out: &stdout, Err: &strings.Builder{},
					Now: func() time.Time { return time.Now().Add(time.Hour) },
				})
			}
			first := make(chan int, 1)
			go func() {
				exit, _ := shared.switchTo("org_beta", func() {
					go start()
					<-waiting
					if cancelled {
						cancel()
						<-finish
					}
				})
				first <- exit
			}()
			if cancelled {
				select {
				case exit := <-second:
					if exit == 0 {
						t.Errorf("a cancelled wait succeeded: %s", stdout.String())
					}
				case <-time.After(10 * time.Second):
					t.Error("the cancelled command still waits for the switch")
				}
				close(finish)
			} else if exit := <-second; exit != exitFailure || !strings.Contains(stdout.String(), `"code":"SESSION_CHANGED"`) {
				t.Errorf("the waiting command gave exit=%d %s", exit, stdout.String())
			}
			if exit := <-first; exit != 0 {
				t.Errorf("the switch gave exit=%d", exit)
			}
			if got := shared.stored(); got.RefreshToken != "refresh-switch" {
				t.Errorf("the switch did not stay stored: %+v", got)
			}
		})
	}
}

// A purchase wait refreshes its session again. It must not read or change the
// project with a session that another terminal stored.
func TestUpgradeWaitStopsWhenTheSessionChanges(t *testing.T) {
	console := newUpgradeConsole(t)
	dependencies := console.dependencies(nil)
	shared := newTerminals(t)
	dependencies.Store = shared.store
	now := time.Now()
	if err := shared.store.Set(shared.profile, credential.Credential{
		AccessToken: "test-token", RefreshToken: "refresh-old", ExpiresAt: now.Add(2 * time.Minute).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	dependencies.Now = func() time.Time { return now }
	dependencies.Sleep = func(context.Context, time.Duration) error {
		shared.login()
		now = now.Add(90 * time.Second)
		return nil
	}
	exit, stdout, _ := run(t, dependencies, "--json", "project", "upgrade", upgradeSlug, "--plan", upgradeTarget, "--confirm-charge", "53.90usd")
	if result := decodeEvent(t, []byte(stdout)); exit != exitFailure || result.Code != "SESSION_CHANGED" || result.Next != "oe auth status" {
		t.Fatalf("the wait used the session of another terminal: exit=%d %s", exit, stdout)
	}
}

// sessionServerVariable makes the test binary run as one oe process of
// TestTwoProcessesSendOneRefreshToken.
const sessionServerVariable = "OE_TEST_SESSION_SERVER"

// Two processes in two directories find the same expired session. Only one
// sends the refresh token, and both continue with its new session.
func TestTwoProcessesSendOneRefreshToken(t *testing.T) {
	if server := os.Getenv(sessionServerVariable); server != "" {
		os.Exit(runSessionProcess(server))
	}
	shared := newTerminals(t)
	shared.expiring(-time.Minute)
	var mu sync.Mutex
	reads := map[string]int{}
	var sent []string
	both := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /session/{process}", func(w http.ResponseWriter, r *http.Request) {
		value, err := shared.store.Get(shared.profile)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		mu.Lock()
		process := r.PathValue("process")
		reads[process]++
		if reads[process] == 2 && len(reads) == 2 && reads["one"] >= 2 && reads["two"] >= 2 {
			close(both)
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(value)
	})
	mux.HandleFunc("PUT /session/{process}", func(_ http.ResponseWriter, r *http.Request) {
		var value credential.Credential
		if err := json.NewDecoder(r.Body).Decode(&value); err != nil {
			t.Error(err)
		}
		_ = shared.store.Set(shared.profile, value)
	})
	mux.HandleFunc("DELETE /session/{process}", func(http.ResponseWriter, *http.Request) {
		_ = shared.store.Delete(shared.profile)
	})
	// Each refresh waits until both processes hold the expired session. The
	// service accepts a refresh token once.
	mux.HandleFunc("POST /refresh/{token}", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-both:
		case <-time.After(20 * time.Second):
			t.Error("the second process did not read the session")
		}
		mu.Lock()
		defer mu.Unlock()
		used := slices.Contains(sent, r.PathValue("token"))
		sent = append(sent, r.PathValue("token"))
		if used {
			http.Error(w, "invalid_grant", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(token("org_alpha", "refresh-rotated"))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	outputs := make(chan string, 2)
	for _, process := range []string{"one", "two"} {
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTwoProcessesSendOneRefreshToken$")
		command.Dir = t.TempDir()
		command.Env = append(os.Environ(), sessionServerVariable+"="+server.URL, "OE_TEST_SESSION_PROCESS="+process)
		go func() {
			output, err := command.CombinedOutput()
			if err != nil {
				outputs <- fmt.Sprintf("%s: %v %s", process, err, output)
				return
			}
			outputs <- ""
		}()
	}
	for range 2 {
		if failure := <-outputs; failure != "" {
			t.Error(failure)
		}
	}
	if !slices.Equal(sent, []string{"refresh-old"}) {
		t.Errorf("the processes sent the refresh tokens %q", sent)
	}
	if got := shared.stored(); got.RefreshToken != "refresh-rotated" || got.ProtectionBypass != "bypass-old" {
		t.Errorf("the stored session is %+v", got)
	}
}

// runSessionProcess is oe project list in a child process whose store and
// refresh are on server.
func runSessionProcess(server string) int {
	return Run(context.Background(), []string{"--json", "--agent=no", "project", "list"}, Dependencies{
		Store:  serverStore(server + "/session/" + os.Getenv("OE_TEST_SESSION_PROCESS")),
		Getenv: func(string) string { return "" },
		API: &fakeAPI{
			refreshAuthorization: func(ctx context.Context, refreshToken, _ string) (control.Token, error) {
				request, err := http.NewRequestWithContext(ctx, http.MethodPost, server+"/refresh/"+refreshToken, nil)
				if err != nil {
					return control.Token{}, err
				}
				response, err := http.DefaultClient.Do(request)
				if err != nil {
					return control.Token{}, err
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusOK {
					return control.Token{}, control.ErrSessionExpired
				}
				var value control.Token
				return value, json.NewDecoder(response.Body).Decode(&value)
			},
			listProjects: func(context.Context, control.CredentialRequest) ([]control.ProjectSummary, error) { return nil, nil },
		},
	})
}

// serverStore is a credential store at one URL.
type serverStore string

func (s serverStore) Get(string) (credential.Credential, error) {
	response, err := http.Get(string(s))
	if err != nil {
		return credential.Credential{}, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return credential.Credential{}, credential.ErrNotFound
	}
	var value credential.Credential
	err = json.NewDecoder(response.Body).Decode(&value)
	value.Source = "keychain"
	return value, err
}

func (s serverStore) Set(_ string, value credential.Credential) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return s.send(http.MethodPut, string(body))
}

func (s serverStore) Delete(string) error { return s.send(http.MethodDelete, "") }

func (s serverStore) send(method, body string) error {
	request, err := http.NewRequest(method, string(s), strings.NewReader(body))
	if err != nil {
		return err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	return response.Body.Close()
}

// A session that needs no refresh, and a token from the environment, use no
// file. The store and the network see one read and one request.
func TestValidSessionWritesNothing(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"stored": nil, "environment": {"OPEN_E2EE_ACCESS_TOKEN": "ci-token"},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			for _, variable := range []string{"HOME", "XDG_CONFIG_HOME", "APPDATA", "LOCALAPPDATA"} {
				t.Setenv(variable, home)
			}
			shared := newTerminals(t)
			shared.expiring(time.Hour)
			before := shared.stored()
			exit, result := shared.run(&fakeAPI{
				listProjects: func(context.Context, control.CredentialRequest) ([]control.ProjectSummary, error) { return nil, nil },
			}, env, "project", "list")
			if exit != 0 {
				t.Fatalf("project list: exit=%d %#v", exit, result)
			}
			if after := shared.stored(); !reflect.DeepEqual(after, before) {
				t.Errorf("the command changed the stored session to %+v", after)
			}
			requireNoLocalState(t, home)
		})
	}
}
