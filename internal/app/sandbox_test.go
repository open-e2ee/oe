package app

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
	"github.com/open-e2ee/oe/internal/envvar"
)

// resetConsole serves project reads by the organization of the session, and
// records each Sandbox reset that reaches it.
type resetConsole struct {
	dependencies Dependencies
	projects     map[string]string // "ORG/SLUG" to a project read
	reads        int
	// An aborted connection provides no response to synchronize the handler and the test.
	mu    sync.Mutex
	posts []sentReset
	reply http.HandlerFunc
}

func (c *resetConsole) resets() []sentReset {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.posts)
}

func (c *resetConsole) respondWith(reply http.HandlerFunc) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reply = reply
}

type sentReset struct {
	project, key string
	body         map[string]any
}

func resetAnswer(handle string) string {
	return `{"projectSlug":"chat","billingProjectHandle":"` + handle + `","environment":"sandbox","previousPublishableKey":"pk_sandbox_old","previousScopeId":"scope_old","publishableKey":"pk_sandbox_new","signalRelayScopeId":"scope_new","connectionUrl":"` + otherURL + `"}`
}

func answerWith(status int, body string) http.HandlerFunc {
	return func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(status)
		io.WriteString(response, body)
	}
}

// startResetConsole binds a new directory to chat of org_acme. org_other has
// a project with the same slug.
func startResetConsole(t *testing.T) *resetConsole {
	t.Helper()
	console := &resetConsole{
		projects: map[string]string{
			"org_acme/chat":  targetBody("chat", acmeHandle, firstSandbox, acmeURL),
			"org_acme/side":  targetBody("side", otherHandle, thirdSandbox, otherURL),
			"org_other/chat": targetBody("chat", otherHandle, secondSandbox, otherURL),
		},
		reply: answerWith(http.StatusOK, resetAnswer(acmeHandle)),
	}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		slug, reset := strings.CutSuffix(strings.TrimPrefix(request.URL.Path, "/v1/projects/"), "/sandbox/reset")
		organization := credential.ClaimsOf(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")).Organization
		if reset && request.Method == http.MethodPost {
			sent := sentReset{project: organization + "/" + slug, key: request.Header.Get("Idempotency-Key")}
			if err := json.NewDecoder(request.Body).Decode(&sent.body); err != nil {
				t.Errorf("the reset body does not decode: %v", err)
			}
			console.mu.Lock()
			console.posts = append(console.posts, sent)
			reply := console.reply
			console.mu.Unlock()
			reply(response, request)
			return
		}
		console.reads++
		if body, ok := console.projects[organization+"/"+slug]; ok {
			io.WriteString(response, body)
			return
		}
		answerWith(http.StatusNotFound, `{"code":"PROJECT_NOT_FOUND","message":"not found"}`)(response, request)
	}))
	t.Cleanup(server.Close)
	api, err := control.New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	console.dependencies = Dependencies{
		API: api, Store: credential.NewMemory(), WorkingDir: initializedProject(t, "chat"), Getenv: environment(nil), In: strings.NewReader(""),
	}
	console.signIn(t, "org_acme")
	console.bind(t, acmeHandle, firstSandbox)
	return console
}

func (c *resetConsole) signIn(t *testing.T, organization string) {
	t.Helper()
	profile, err := credential.Profile(defaultControlURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.dependencies.Store.Set(profile, credential.Credential{AccessToken: sessionTokenIn(organization), Scopes: []string{"project:write"}}); err != nil {
		t.Fatal(err)
	}
}

func (c *resetConsole) bind(t *testing.T, handle, sandbox string) {
	t.Helper()
	var project control.Project
	if err := json.Unmarshal([]byte(targetBody("chat", handle, sandbox, acmeURL)), &project); err != nil {
		t.Fatal(err)
	}
	bindTo(t, c.dependencies.WorkingDir, project)
}

func (c *resetConsole) reset(t *testing.T, dependencies Dependencies, args ...string) (int, event) {
	t.Helper()
	exit, stdout, _ := run(t, dependencies, append([]string{"--json", "project", "reset-sandbox"}, args...)...)
	return exit, decodeEvent(t, []byte(stdout))
}

// repeat runs the retry command that a failed reset printed, as a shell does.
func (c *resetConsole) repeat(t *testing.T, dependencies Dependencies, command string) (int, event) {
	t.Helper()
	assignment, arguments, found := strings.Cut(command, " oe project reset-sandbox ")
	name, id, assigned := strings.Cut(assignment, "=")
	if !found || !assigned || name != envvar.OperationID.Current {
		t.Fatalf("%q is not a retry command", command)
	}
	dependencies.Getenv = environment(map[string]string{name: id})
	return c.reset(t, dependencies, strings.Fields(arguments)...)
}

// requireReset checks that the last reset names the project and the Sandbox,
// and repeats one operation ID in the header and the body.
func (c *resetConsole) requireReset(t *testing.T, project, handle, sandbox string) {
	t.Helper()
	resets := c.resets()
	if len(resets) == 0 {
		t.Fatal("no reset reached the Console")
	}
	sent := resets[len(resets)-1]
	want := map[string]any{"confirmed": true, "operationId": sent.key, "expectedProjectHandle": handle, "expectedEnvironmentVersion": sandbox}
	if sent.project != project || sent.key == "" || !reflect.DeepEqual(sent.body, want) {
		t.Fatalf("the reset of %s sent %v with key %q, want %s with %v", sent.project, sent.body, sent.key, project, want)
	}
}

func TestSandboxResetRefusesEveryTargetButTheLinkedOne(t *testing.T) {
	const (
		required   = "TARGET_CONFIRMATION_REQUIRED"
		unverified = "TARGET_UNVERIFIED"
		preview    = "oe link chat --dry-run"
	)
	linked := [][]string{{}, {"chat"}, {"--yes"}, {"chat", "--yes"}, {"--dry-run"}}
	oldServer := `{"slug":"chat","writer":"config","sandbox":{"relayUrl":"` + acmeURL + `","revision":"1"}}`
	for _, test := range []struct {
		name, code, next string
		change           func(*testing.T, *resetConsole)
		commands         [][]string
	}{
		{"the same slug in another organization", required, preview, func(t *testing.T, c *resetConsole) { c.signIn(t, "org_other") }, linked},
		{"a Sandbox that another reset replaced", required, preview, func(_ *testing.T, c *resetConsole) {
			c.projects["org_acme/chat"] = targetBody("chat", acmeHandle, secondSandbox, otherURL)
		}, linked},
		{"a config with no target", required, preview, func(t *testing.T, c *resetConsole) {
			c.dependencies.WorkingDir = initializedProject(t, "chat")
		}, [][]string{{}, {"chat"}, {"--yes"}, {"chat", "--yes"}}},
		{"another project than the linked one", required, "oe link side --dry-run", func(*testing.T, *resetConsole) {}, [][]string{{"side"}, {"side", "--yes"}, {"side", "--dry-run"}}},
		{"a directory with no config", required, preview, func(t *testing.T, c *resetConsole) { c.dependencies.WorkingDir = t.TempDir() }, [][]string{{"chat"}, {"chat", "--yes"}, {"chat", "--dry-run"}}},
		{"a server that names no target", unverified, "", func(_ *testing.T, c *resetConsole) { c.projects["org_acme/chat"] = oldServer }, linked},
		{"a server that names no target for a config with none", unverified, "", func(t *testing.T, c *resetConsole) {
			c.projects["org_acme/chat"] = oldServer
			c.dependencies.WorkingDir = initializedProject(t, "chat")
		}, linked},
		{"a read that names another project", unverified, "", func(_ *testing.T, c *resetConsole) {
			c.projects["org_acme/chat"] = targetBody("side", acmeHandle, firstSandbox, acmeURL)
		}, linked},
	} {
		t.Run(test.name, func(t *testing.T) {
			console := startResetConsole(t)
			test.change(t, console)
			before := snapshot(t, console.dependencies.WorkingDir)
			for _, args := range test.commands {
				person := console.dependencies
				person.Interactive, person.In = terminal, strings.NewReader("y\n")
				exit, result := console.reset(t, person, args...)
				if exit == 0 || result.Code != test.code || result.Next != test.next {
					t.Errorf("reset-sandbox %v gave exit=%d code=%q next=%q error=%q, want %s with next %q", args, exit, result.Code, result.Next, result.Error, test.code, test.next)
				}
			}
			if len(console.resets()) != 0 || snapshot(t, console.dependencies.WorkingDir) != before {
				t.Fatalf("a refused run sent %v or changed a file", console.resets())
			}
		})
	}
}

func TestSandboxResetNeedsConsentToTheNamedTarget(t *testing.T) {
	console := startResetConsole(t)
	person := console.dependencies
	person.Interactive, person.In = terminal, strings.NewReader("n\n")
	agent := console.dependencies
	agent.Interactive, agent.Getenv = terminal, environment(map[string]string{"CLAUDECODE": "1"})
	for _, test := range []struct {
		name         string
		dependencies Dependencies
		args         []string
		exit         int
		code         string
	}{
		{"dry run", console.dependencies, []string{"--dry-run"}, 0, ""},
		{"no terminal", console.dependencies, nil, exitPersonAction, "CONFIRMATION_REQUIRED"},
		{"agent with a terminal", agent, []string{"chat"}, exitPersonAction, "CONFIRMATION_REQUIRED"},
		{"declined", person, nil, exitPersonAction, "CANCELED"},
		{"Production", console.dependencies, []string{"--env", "production", "--yes"}, exitUsage, "USAGE_ERROR"},
	} {
		exit, stdout, stderr := run(t, test.dependencies, append([]string{"--json", "project", "reset-sandbox"}, test.args...)...)
		result := decodeEvent(t, []byte(stdout))
		if exit != test.exit || result.Code != test.code {
			t.Errorf("%s gave exit=%d %#v", test.name, exit, result)
		}
		if shown := result.Message + result.Error + stderr; test.exit != exitUsage {
			for _, name := range []string{"org_acme", acmeHandle, firstSandbox} {
				if !strings.Contains(shown, name) {
					t.Errorf("%s does not name %s: %s", test.name, name, shown)
				}
			}
		}
	}
	unbound := console.dependencies
	unbound.WorkingDir = initializedProject(t, "chat")
	if exit, result := console.reset(t, unbound, "--dry-run"); exit != 0 || result.Next != "oe link chat --dry-run" || !strings.Contains(result.Message, firstSandbox) {
		t.Errorf("an unbound dry run gave exit=%d %#v", exit, result)
	}
	if len(console.resets()) != 0 {
		t.Fatalf("a run without consent sent %v", console.resets())
	}
}

// relinkOnAnswer moves the config and the project to a newer Sandbox while
// the person answers the prompt.
type relinkOnAnswer struct {
	io.Reader
	relink func()
}

func (r *relinkOnAnswer) Read(buffer []byte) (int, error) {
	r.relink()
	return r.Reader.Read(buffer)
}

func TestSandboxResetSendsTheTargetThatThePersonConfirmed(t *testing.T) {
	console := startResetConsole(t)
	person := console.dependencies
	person.Interactive = terminal
	person.In = &relinkOnAnswer{strings.NewReader("y\n"), func() {
		console.projects["org_acme/chat"] = targetBody("chat", acmeHandle, secondSandbox, otherURL)
		console.bind(t, acmeHandle, secondSandbox)
	}}
	exit, result := console.reset(t, person)
	want := map[string]any{
		"project": "chat", "environment": "sandbox", "publishableKey": "pk_sandbox_new", "signalRelayScopeId": "scope_new",
		"previousPublishableKey": "pk_sandbox_old", "previousSignalRelayScopeId": "scope_old", "connectionUrl": otherURL, "next": "oe link chat --dry-run",
	}
	if exit != 0 || result.Next != want["next"] || !maps.Equal(result.Data, want) {
		t.Fatalf("the confirmed reset gave exit=%d %#v", exit, result)
	}
	console.requireReset(t, "org_acme/chat", acmeHandle, firstSandbox)
	if len(console.resets()) != 1 || console.reads != 1 {
		t.Fatalf("one reset sent %d requests after %d reads", len(console.resets()), console.reads)
	}
}

// Relay can remove or replace the Sandbox before an answer is lost. The
// printed command must still name the first Sandbox after a relink.
func TestSandboxResetRetryRepeatsTheFirstRequest(t *testing.T) {
	for name, lost := range map[string]http.HandlerFunc{
		"unavailable":            answerWith(http.StatusServiceUnavailable, `{"code":"AUTHORITY_UNAVAILABLE","message":"try later"}`),
		"server error":           answerWith(http.StatusInternalServerError, `{"message":"failed"}`),
		"lost connection":        func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"cut answer":             answerWith(http.StatusOK, `{"projectSlug":"chat","publishableKey":`),
		"another project":        answerWith(http.StatusOK, resetAnswer(otherHandle)),
		"missing previous scope": answerWith(http.StatusOK, strings.ReplaceAll(resetAnswer(acmeHandle), "scope_old", "")),
	} {
		t.Run(name, func(t *testing.T) {
			console := startResetConsole(t)
			console.respondWith(lost)
			exit, failure := console.reset(t, console.dependencies, "--yes")
			if exit == 0 || len(console.resets()) == 0 {
				t.Fatalf("the lost reset gave exit=%d after %d requests", exit, len(console.resets()))
			}
			console.requireReset(t, "org_acme/chat", acmeHandle, firstSandbox)
			first := console.resets()[0]
			if failure.Data["operationId"] != first.key || failure.Data["retry"] != failure.Next {
				t.Fatalf("the failure does not keep operation %s: %#v", first.key, failure)
			}

			console.bind(t, acmeHandle, secondSandbox)
			unlinked := console.dependencies
			unlinked.WorkingDir = t.TempDir()
			console.projects["org_acme/chat"] = targetBody("chat", acmeHandle, secondSandbox, otherURL)
			if exit, again := console.repeat(t, console.dependencies, failure.Next); exit == 0 || again.Next != failure.Next {
				t.Fatalf("after relinking, a second lost answer gave exit=%d next=%q, want %q", exit, again.Next, failure.Next)
			}
			delete(console.projects, "org_acme/chat")
			console.respondWith(answerWith(http.StatusOK, resetAnswer(acmeHandle)))
			if exit, result := console.repeat(t, unlinked, failure.Next); exit != 0 || result.Data["publishableKey"] != "pk_sandbox_new" {
				t.Fatalf("the retry gave exit=%d %#v", exit, result)
			}
			resets := console.resets()
			if len(resets) < 3 || slices.ContainsFunc(resets, func(sent sentReset) bool { return !reflect.DeepEqual(sent, first) }) || console.reads != 1 {
				t.Fatalf("the retries sent %v after %d reads, want only %v", resets, console.reads, first)
			}
		})
	}
}

// An operation ID with no original target would take the target of a later
// link, so it sends nothing.
func TestSandboxResetRetryNeedsItsWholeOriginalRequest(t *testing.T) {
	console := startResetConsole(t)
	original := acmeHandle + ":" + firstSandbox
	for _, test := range []struct {
		id   string
		args []string
	}{
		{"oe_sbx_reset_first", []string{"chat", "--yes"}},
		{"oe_sbx_reset_first", []string{"--yes"}},
		{"", []string{"chat", "--retry-target", original, "--yes"}},
		{"bad!id", []string{"chat", "--retry-target", original, "--yes"}},
		{"oe_sbx_reset_first", []string{"--retry-target", original, "--yes"}},
		{"oe_sbx_reset_first", []string{"chat", "--retry-target", original}},
		{"oe_sbx_reset_first", []string{"chat", "--retry-target", original, "--yes", "--dry-run"}},
		{"oe_sbx_reset_first", []string{"chat", "--retry-target", "", "--yes"}},
		{"oe_sbx_reset_first", []string{"chat", "--retry-target", acmeHandle, "--yes"}},
		{"oe_sbx_reset_first", []string{"chat", "--retry-target", firstSandbox + ":" + acmeHandle, "--yes"}},
	} {
		dependencies := console.dependencies
		dependencies.Getenv = environment(map[string]string{envvar.OperationID.Current: test.id})
		if exit, result := console.reset(t, dependencies, test.args...); exit != exitUsage || result.Code != "USAGE_ERROR" {
			t.Errorf("%s with %v gave exit=%d %#v", test.id, test.args, exit, result)
		}
	}
	if len(console.resets()) != 0 || console.reads != 0 {
		t.Fatalf("an incomplete retry sent %v after %d reads", console.resets(), console.reads)
	}
}

func TestSandboxResetRefusalNamesTheNextStep(t *testing.T) {
	for _, test := range []struct {
		code, next string
		status     int
		retry      bool // the text gives the retry command
	}{
		{"PLAN_STALE", "oe link chat --dry-run", http.StatusConflict, false},
		{"CONTROL_CONFLICT", "oe link chat --dry-run", http.StatusConflict, false},
		{"INVALID_SESSION", "oe auth login", http.StatusUnauthorized, true},
	} {
		console := startResetConsole(t)
		console.respondWith(answerWith(test.status, fmt.Sprintf(`{"code":%q,"message":"refused"}`, test.code)))
		exit, result := console.reset(t, console.dependencies, "--yes")
		console.requireReset(t, "org_acme/chat", acmeHandle, firstSandbox)
		resets := console.resets()
		retry := fmt.Sprintf("OPEN_E2EE_OPERATION_ID=%s oe project reset-sandbox chat --retry-target %s:%s --yes", resets[0].key, acmeHandle, firstSandbox)
		if test.status == http.StatusConflict && !strings.Contains(result.Error, "may already have applied") {
			t.Errorf("%s claims a definite outcome after a possible lost reply: %s", test.code, result.Error)
		}
		if exit == 0 || len(resets) != 1 || result.Code != test.code || result.Next != test.next || result.Data["retry"] != retry || strings.Contains(result.Error, retry) != test.retry {
			t.Errorf("%s gave exit=%d after %d requests: %#v", test.code, exit, len(resets), result)
		}
	}
}
