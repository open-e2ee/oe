package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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

func TestSwitchWithAnUnusableLockDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(home, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"HOME", "APPDATA", "XDG_CONFIG_HOME", "LOCALAPPDATA"} {
		t.Setenv(key, home)
	}
	f := newOrgFixture(t)
	before := f.stored(t)
	exit, out, _ := run(t, f.dependencies(), "--json", "org", "switch", "org_beta")
	if exit != exitFailure || decodeEvent(t, []byte(out)).Code != "SESSION_LOCK_FAILED" || !reflect.DeepEqual(before, f.stored(t)) {
		t.Errorf("switch did not report a lock failure and preserve the session: %d %s", exit, out)
	}
}

func TestRefreshCannotRedirectACommand(t *testing.T) {
	s := newTerminals(t)
	s.expiring(30 * time.Second)
	exit, result := s.run(&fakeAPI{
		refreshAuthorization: func(context.Context, string, string) (control.Token, error) {
			return token("org_beta", "refresh-changed"), nil
		},
		listProjects: func(context.Context, control.CredentialRequest) ([]control.ProjectSummary, error) {
			t.Error("the command used a different Organization")
			return nil, nil
		},
	}, nil, "project", "list")
	if exit != exitFailure || result.Code != "SESSION_CHANGED" || result.Next != "oe auth status" {
		t.Errorf("missing session change: exit=%d %s", exit, result.Code)
	}
	if s.stored().RefreshToken == "refresh-old" {
		t.Error("the spent refresh token is still stored")
	}
}

// A refresh, a refused refresh and a switch each end after another terminal
// changed the session. The change stays, and the command uses no session.
func TestLateRefreshKeepsTheSessionOfAnotherTerminal(t *testing.T) {
	changes := map[string]func(*terminals){
		"logout": (*terminals).logout,
		"login":  (*terminals).login,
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
			read := sync.OnceFunc(func() { close(waiting) })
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
					Store:  shared.store,
					Getenv: environment(nil), WorkingDir: t.TempDir(), Out: &stdout, Err: &strings.Builder{},
					// The command asks for the time to judge the session that it read.
					Now: func() time.Time { read(); return time.Now().Add(time.Hour) },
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

// sessionFileVariable makes the test binary run as one oe process of
// TestTwoProcessesSendOneRefreshToken. It names the shared credential file.
const sessionFileVariable = "OE_TEST_SESSION_FILE"

// Two processes in two directories find the same expired session. Only one
// sends the refresh token, and both continue with its new session.
func TestTwoProcessesSendOneRefreshToken(t *testing.T) {
	if file := os.Getenv(sessionFileVariable); file != "" {
		os.Exit(runSessionProcess(fileStore(file)))
	}
	shared := newTerminals(t)
	shared.expiring(-time.Minute)
	store := fileStore(filepath.Join(t.TempDir(), "session.json"))
	if err := store.Set(shared.profile, shared.stored()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	var commands [2]*exec.Cmd
	var inputs [2]io.WriteCloser
	var outputs [2]*bufio.Reader
	for i := range commands {
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTwoProcessesSendOneRefreshToken$")
		command.Dir, command.Stderr = t.TempDir(), t.Output()
		command.Env = append(os.Environ(), sessionFileVariable+"="+string(store))
		input, inputErr := command.StdinPipe()
		output, outputErr := command.StdoutPipe()
		if err := errors.Join(inputErr, outputErr, command.Start()); err != nil {
			t.Fatal(err)
		}
		commands[i], inputs[i], outputs[i] = command, input, bufio.NewReader(output)
	}
	expect := func(i int, steps ...string) {
		t.Helper()
		for _, step := range steps {
			if line, err := outputs[i].ReadString('\n'); line != step+"\n" {
				t.Errorf("process %d reported %q, want %q: %v", i, line, step, err)
			}
		}
	}
	expect(0, "read")
	expect(1, "read")
	_, _ = fmt.Fprintln(inputs[0])
	expect(0, "refreshing", "sent refresh-old")
	// The refresh of the first process stays open until the second one goes on.
	_, _ = fmt.Fprintln(inputs[1])
	expect(1, "refreshing")
	var rest [2]string
	for i, command := range commands {
		_ = inputs[i].Close()
		output, readErr := io.ReadAll(outputs[i])
		if err := errors.Join(readErr, command.Wait()); err != nil {
			t.Errorf("process %d failed: %v", i, err)
		}
		rest[i] = string(output)
	}
	got, err := store.Get(shared.profile)
	if err != nil || got.RefreshToken != "refresh-rotated" || got.ProtectionBypass != "bypass-old" {
		t.Errorf("the refreshed session is not stored: %v", err)
	}
	if used := "used " + got.AccessToken + "\n"; rest != [2]string{used, used} {
		t.Errorf("the processes ended with %q, want %q from each", rest, used)
	}
}

// runSessionProcess is oe project list in a child process. It reports each step
// on standard output, and waits for standard input after "read" and "sent".
func runSessionProcess(store fileStore) int {
	input := bufio.NewReader(os.Stdin)
	pause := func(step string) {
		fmt.Println(step)
		_, _ = input.ReadString('\n')
	}
	// The command asks for the time to judge the session that it read.
	read := sync.OnceFunc(func() { pause("read"); fmt.Println("refreshing") })
	return Run(context.Background(), []string{"--json", "--agent=no", "project", "list"}, Dependencies{
		Store: store, Getenv: environment(nil), Out: os.Stderr,
		Now: func() time.Time { read(); return time.Now() },
		API: &fakeAPI{
			refreshAuthorization: func(_ context.Context, refreshToken, _ string) (control.Token, error) {
				pause("sent " + refreshToken)
				value := token("org_alpha", "refresh-rotated")
				value.AccessToken += fmt.Sprint(os.Getpid())
				return value, nil
			},
			listProjects: func(_ context.Context, request control.CredentialRequest) ([]control.ProjectSummary, error) {
				fmt.Println("used " + request.AccessToken)
				return nil, nil
			},
		},
	})
}

// fileStore is a credential store in one file that processes share.
type fileStore string

func (s fileStore) Get(string) (credential.Credential, error) {
	value := credential.Credential{Source: "keychain"}
	data, err := os.ReadFile(string(s))
	if err == nil {
		err = json.Unmarshal(data, &value)
	}
	return value, err
}

func (s fileStore) Set(_ string, value credential.Credential) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(string(s), data, 0o600)
}

func (s fileStore) Delete(string) error { return os.Remove(string(s)) }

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
