package app

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/open-e2ee/oe/internal/config"
	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
	"github.com/open-e2ee/oe/internal/envfile"
)

const (
	acmeHandle     = "project_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0"
	otherHandle    = "project_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB0"
	firstSandbox   = "envver_111111111111111111111111111111111111111111A"
	secondSandbox  = "envver_222222222222222222222222222222222222222222A"
	thirdSandbox   = "envver_333333333333333333333333333333333333333333A"
	liveProduction = "envver_PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPA"
	acmeURL        = "https://sandbox.relay.open-e2ee.dev/signal/v1/connection/pk_sandbox_acme"
	otherURL       = "https://sandbox.relay.open-e2ee.dev/signal/v1/connection/pk_sandbox_other"
)

// targetBody is a project read of a Console that sends the target, with an
// inactive Production.
func targetBody(slug, handle, version, url string) string {
	return fmt.Sprintf(`{"slug":%q,"writer":"config","projectHandle":%q,
		"sandbox":{"attachmentRetentionSeconds":86400,"deliveryTtlSeconds":86400,"relayReceipts":true,"relayUrl":%q,"revision":"1","environmentVersion":%q},
		"production":{"state":"available","blockedBy":null,"canActivate":true,"cardOnFile":false}}`, slug, handle, url, version)
}

// targetConsole serves project reads by the organization of the session, so
// two organizations can hold one slug. projects maps "ORG/SLUG" to a body.
type targetConsole struct {
	dependencies Dependencies
	projects     map[string]string
	requested    []string
	onRead       func()
}

func startTargetConsole(t *testing.T, directory string, projects map[string]string) *targetConsole {
	t.Helper()
	console := &targetConsole{projects: projects, onRead: func() {}}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		console.requested = append(console.requested, request.Method)
		console.onRead()
		organization := credential.ClaimsOf(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")).Organization
		body, ok := console.projects[organization+"/"+strings.TrimPrefix(request.URL.Path, "/v1/projects/")]
		if !ok {
			response.WriteHeader(http.StatusNotFound)
			body = `{"code":"PROJECT_NOT_FOUND","message":"not found"}`
		}
		io.WriteString(response, body)
	}))
	t.Cleanup(server.Close)
	api, err := control.New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	console.dependencies = Dependencies{API: api, Store: credential.NewMemory(), WorkingDir: directory, Getenv: environment(nil)}
	console.signIn(t, "org_acme")
	return console
}

func (c *targetConsole) signIn(t *testing.T, organization string) {
	t.Helper()
	profile, err := credential.Profile(defaultControlURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.dependencies.Store.Set(profile, credential.Credential{AccessToken: sessionTokenIn(organization), Scopes: []string{"project:read"}}); err != nil {
		t.Fatal(err)
	}
}

func (c *targetConsole) link(t *testing.T, args ...string) (int, event) {
	t.Helper()
	exit, stdout, _ := run(t, c.dependencies, append([]string{"--json", "link"}, args...)...)
	return exit, decodeEvent(t, []byte(stdout))
}

// refuse checks that each command stops with code and next, and that it
// changes no file.
func (c *targetConsole) refuse(t *testing.T, code, next string, commands ...[]string) {
	t.Helper()
	before := snapshot(t, c.dependencies.WorkingDir)
	for _, args := range commands {
		exit, result := c.link(t, args...)
		if exit == 0 || result.Code != code || result.Next != next {
			t.Fatalf("oe link %v gave exit=%d code=%q next=%q error=%q, want %s with next %q", args, exit, result.Code, result.Next, result.Error, code, next)
		}
		if after := snapshot(t, c.dependencies.WorkingDir); after != before {
			t.Fatalf("oe link %v changed the files:\n%s\nfrom:\n%s", args, after, before)
		}
	}
}

// confirm runs the dry run of slug and then the command that it names.
func (c *targetConsole) confirm(t *testing.T, slug string) {
	t.Helper()
	if exit, result := c.link(t, c.confirmation(t, slug)...); exit != 0 || result.Data["changed"] != true {
		t.Fatalf("the confirmed link gave exit=%d %#v", exit, result)
	}
}

// confirmation is the arguments of the command that the dry run of slug
// names. The dry run changes no file.
func (c *targetConsole) confirmation(t *testing.T, slug string) []string {
	t.Helper()
	before := snapshot(t, c.dependencies.WorkingDir)
	exit, preview := c.link(t, slug, "--dry-run")
	arguments, found := strings.CutPrefix(preview.Next, "oe link ")
	if exit != 0 || !found || !strings.HasPrefix(arguments, slug+" --confirm-target target_") || preview.Data["dryRun"] != true {
		t.Fatalf("oe link %s --dry-run gave exit=%d next=%q %#v", slug, exit, preview.Next, preview)
	}
	if after := snapshot(t, c.dependencies.WorkingDir); after != before {
		t.Fatalf("the dry run changed the files:\n%s", after)
	}
	return strings.Fields(arguments)
}

// snapshot is the name and contents of each file in directory.
func snapshot(t *testing.T, directory string) string {
	t.Helper()
	var files strings.Builder
	for _, name := range entries(t, directory) {
		fmt.Fprintf(&files, "== %s\n%s", name, mustRead(t, filepath.Join(directory, name)))
	}
	return files.String()
}

// requireTarget checks the target of the config and the Sandbox connection.
// An empty handle is a config with no target.
func requireTarget(t *testing.T, directory, handle, sandbox, url string) {
	t.Helper()
	value, err := config.Load(filepath.Join(directory, config.Filename))
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case handle == "" && value.Target != nil:
		t.Fatalf("the config is bound to %#v", value.Target)
	case handle != "" && (value.Target == nil || string(value.Target.ProjectHandle) != handle || string(value.Target.SandboxVersion) != sandbox || value.Target.ProductionVersion != nil):
		t.Fatalf("the config is bound to %#v, want %s and %s", value.Target, handle, sandbox)
	}
	if connection, err := envfile.Read(filepath.Join(directory, ".env.local"), envfile.Default.Variable); err != nil || connection != url {
		t.Fatalf(".env.local holds %q (%v), want %q", connection, err, url)
	}
}

func TestLinkNeverMovesABoundDirectoryToAnotherTargetWithoutItsConfirmation(t *testing.T) {
	directory := t.TempDir()
	console := startTargetConsole(t, directory, map[string]string{
		"org_acme/chat":  targetBody("chat", acmeHandle, firstSandbox, acmeURL),
		"org_other/chat": targetBody("chat", otherHandle, secondSandbox, otherURL),
		"org_acme/side":  targetBody("side", otherHandle, thirdSandbox, otherURL),
	})
	if exit, result := console.link(t, "chat"); exit != 0 {
		t.Fatalf("the first link gave exit=%d %#v", exit, result)
	}
	requireTarget(t, directory, acmeHandle, firstSandbox, acmeURL)
	path := filepath.Join(directory, config.Filename)
	noted := strings.Replace(string(mustRead(t, path)), "project: \"chat\",", "project: \"chat\", // the team app", 1)
	if err := os.WriteFile(path, []byte(noted), 0o644); err != nil {
		t.Fatal(err)
	}

	const required = "TARGET_CONFIRMATION_REQUIRED"
	unconfirmed := [][]string{{}, {"--yes"}, {"chat"}, {"chat", "--yes"}}
	console.refuse(t, required, "oe link side --dry-run", []string{"side"}, []string{"side", "--yes"})
	console.signIn(t, "org_other")
	console.refuse(t, required, "oe link chat --dry-run", unconfirmed...)
	console.refuse(t, required, "oe link chat --dry-run --env-var CHAT_URL", []string{"--yes", "--env-var", "CHAT_URL"})

	// A person's yes at the prompt is not a confirmation of the target.
	before := snapshot(t, directory)
	person := console.dependencies
	person.Interactive, person.In = terminal, strings.NewReader("y\ny\n")
	if exit, _, stderr := run(t, person, "--agent", "no", "link", "chat"); exit == 0 || snapshot(t, directory) != before {
		t.Fatalf("a prompt moved the directory: exit=%d %s", exit, stderr)
	}

	exit, preview := console.link(t, "--dry-run")
	if exit != 0 || !strings.HasPrefix(preview.Next, "oe link chat --confirm-target ") ||
		!strings.Contains(preview.Message, acmeHandle) || !strings.Contains(preview.Message, otherHandle) {
		t.Fatalf("the implicit dry run did not explain the change: %#v", preview)
	}
	organization, _ := preview.Data["organization"].(map[string]any)
	target, _ := preview.Data["target"].(map[string]any)
	current, _ := target["current"].(map[string]any)
	requested, _ := target["requested"].(map[string]any)
	if organization["id"] != "org_other" || preview.Data["project"] != "chat" || preview.Data["environments"] == nil ||
		current["projectHandle"] != acmeHandle || requested["projectHandle"] != otherHandle || requested["sandboxVersion"] != secondSandbox {
		t.Fatalf("the dry run does not name both targets: %#v", preview.Data)
	}

	// A reset after the dry run makes its confirmation stale.
	stale := console.confirmation(t, "chat")
	console.projects["org_other/chat"] = targetBody("chat", otherHandle, thirdSandbox, otherURL)
	console.refuse(t, "TARGET_CONFIRMATION_STALE", "oe link chat --dry-run", stale, append(slices.Clone(stale), "--yes"))
	console.refuse(t, "USAGE_ERROR", "oe help link", stale[1:])

	console.confirm(t, "chat")
	requireTarget(t, directory, otherHandle, thirdSandbox, otherURL)
	if after := string(mustRead(t, path)); after != strings.NewReplacer(acmeHandle, otherHandle, firstSandbox, thirdSandbox).Replace(noted) {
		t.Fatalf("the relink changed more than the target:\n%s", after)
	}

	// The committed target serves a fresh checkout that has no env file.
	if err := os.Remove(filepath.Join(directory, ".env.local")); err != nil {
		t.Fatal(err)
	}
	if exit, preview := console.link(t, "chat", "--dry-run"); exit != 0 || preview.Next != "oe link chat" {
		t.Fatalf("a fresh checkout needs the refresh command: exit=%d next=%q", exit, preview.Next)
	}
	if exit, result := console.link(t); exit != 0 {
		t.Fatalf("oe link of the bound checkout gave exit=%d %#v", exit, result)
	}
	requireTarget(t, directory, otherHandle, thirdSandbox, otherURL)

	// An activation of Production is another target too.
	console.projects["org_other/chat"] = strings.Replace(console.projects["org_other/chat"], `"production":{"state":"available"`,
		`"production":{"state":"active","attachmentRetentionSeconds":86400,"deliveryTtlSeconds":86400,"relayReceipts":true,"relayUrl":"`+linkProductionURL+`","revision":"1","environmentVersion":"`+liveProduction+`"`, 1)
	console.refuse(t, required, "oe link chat --dry-run", unconfirmed...)

	if slices.ContainsFunc(console.requested, func(method string) bool { return method != http.MethodGet }) {
		t.Fatalf("oe link sent %q", console.requested)
	}
}

func TestLinkOfABoundDirectoryStopsWhenTheServerNamesNoTarget(t *testing.T) {
	directory := t.TempDir()
	console := startTargetConsole(t, directory, map[string]string{"org_acme/chat": targetBody("chat", acmeHandle, firstSandbox, acmeURL)})
	if exit, result := console.link(t, "chat"); exit != 0 {
		t.Fatalf("the first link gave exit=%d %#v", exit, result)
	}
	confirm := []string{"chat", "--confirm-target", "target_old"}
	for _, slug := range []string{"chat", "sandbox-chat"} {
		console.projects["org_acme/"+slug] = strings.Replace(sandboxOnlyProject, "sandbox-chat", slug, 1)
	}
	console.refuse(t, "TARGET_UNVERIFIED", "", nil, []string{"--yes"}, []string{"chat", "--dry-run"}, []string{"sandbox-chat", "--yes"}, confirm)

	// A read that names another project is no proof of the target.
	console.projects["org_acme/chat"] = targetBody("side", acmeHandle, firstSandbox, acmeURL)
	console.refuse(t, "TARGET_UNVERIFIED", "", []string{"chat"})
}

func TestLinkBindsAnExistingDirectoryOnlyOnConfirmation(t *testing.T) {
	directory := initializedProject(t, "chat")
	source := string(mustRead(t, filepath.Join(directory, config.Filename)))
	console := startTargetConsole(t, directory, map[string]string{
		"org_acme/chat":  targetBody("chat", acmeHandle, firstSandbox, acmeURL),
		"org_other/chat": targetBody("chat", otherHandle, secondSandbox, otherURL),
		"org_acme/side":  targetBody("side", otherHandle, secondSandbox, otherURL),
		"org_acme/bare":  `{"slug":"bare","writer":"config","projectHandle":"` + otherHandle + `","production":{"state":"inactive"}}`,
	})

	// A slug alone cannot prove that a fresh checkout belongs to this organization.
	const required = "TARGET_CONFIRMATION_REQUIRED"
	console.refuse(t, required, "oe link side --dry-run", []string{"side", "--yes"})
	console.refuse(t, "TARGET_UNVERIFIED", "", []string{"bare", "--yes"})
	console.signIn(t, "org_other")
	console.refuse(t, required, "oe link chat --dry-run", nil, []string{"--yes"}, []string{"chat", "--yes"})
	console.refuse(t, required, "oe link chat --dry-run --env-var CHAT_URL", []string{"--yes", "--env-var", "CHAT_URL"})
	console.signIn(t, "org_acme")

	console.confirm(t, "chat")
	requireTarget(t, directory, acmeHandle, firstSandbox, acmeURL)
	bound := string(mustRead(t, filepath.Join(directory, config.Filename)))
	if start := strings.Index(bound, "  target: {"); start < 0 || bound[:start]+bound[start+strings.Index(bound[start:], "  },\n")+len("  },\n"):] != source {
		t.Fatalf("the first binding changed more than the target:\n%s", bound)
	}
}

func TestLinkOfAV2ConfigNamesTheConversion(t *testing.T) {
	directory := initializedProject(t, "chat")
	path := filepath.Join(directory, config.Filename)
	source := strings.NewReplacer("signalRelayReceipts", "relayReceipts", "signalRelay", "relay").Replace(string(mustRead(t, path)))
	if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	console := startTargetConsole(t, directory, map[string]string{
		"org_acme/chat": targetBody("chat", acmeHandle, firstSandbox, acmeURL),
		"org_acme/side": targetBody("side", otherHandle, secondSandbox, otherURL),
	})
	console.refuse(t, "CONFIG_CONVERSION_REQUIRED", "oe link chat --dry-run", nil, []string{"chat", "--confirm-target", "target_any"})
	console.refuse(t, "CONFIG_CONVERSION_REQUIRED", "oe link side --dry-run", []string{"side", "--yes"})
	exit, preview := console.link(t, "chat", "--dry-run")
	if exit != 0 || preview.Next != "" || !strings.Contains(preview.Message, "relay to signalRelay") ||
		!strings.Contains(preview.Message, "relayReceipts to signalRelayReceipts") {
		t.Fatalf("missing conversion advice: exit=%d %#v", exit, preview)
	}
}

func TestLinkChecksExistingEnvironmentFilesBeforeCreatingConfig(t *testing.T) {
	directory := t.TempDir()
	console := startTargetConsole(t, directory, map[string]string{"org_acme/chat": targetBody("chat", acmeHandle, firstSandbox, acmeURL)})
	if err := writeSignalProtocolRelayEnvironment(directory, ".env.local", envfile.Default, otherURL, noWarning(t)); err != nil {
		t.Fatal(err)
	}
	console.refuse(t, "TARGET_CONFIRMATION_REQUIRED", "oe link chat --dry-run", []string{"chat", "--yes"})
	console.confirm(t, "chat")
	requireTarget(t, directory, acmeHandle, firstSandbox, acmeURL)
}

func TestLinkDoesNotShadowAnUnreadableParentTarget(t *testing.T) {
	parent := t.TempDir()
	if err := os.Symlink("missing.ts", filepath.Join(parent, config.Filename)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	child := filepath.Join(parent, "client")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	console := startTargetConsole(t, child, map[string]string{"org_acme/chat": targetBody("chat", acmeHandle, firstSandbox, acmeURL)})
	exit, _ := console.link(t, "chat", "--yes")
	if exit == 0 || len(console.requested) != 0 || len(entries(t, child)) != 0 {
		t.Fatalf("link with an unreadable parent: exit=%d requests=%v files=%v", exit, console.requested, entries(t, child))
	}
}

func TestLinkStopsWhenTheConfigChangesDuringTheRun(t *testing.T) {
	directory := initializedProject(t, "chat")
	path := filepath.Join(directory, config.Filename)
	console := startTargetConsole(t, directory, map[string]string{"org_acme/chat": targetBody("chat", acmeHandle, firstSandbox, acmeURL)})
	confirmation := console.confirmation(t, "chat")
	changed := string(mustRead(t, path)) + "// another writer\n"
	console.onRead = func() {
		if err := os.WriteFile(path, []byte(changed), 0o644); err != nil {
			t.Error(err)
		}
	}
	exit, result := console.link(t, confirmation...)
	if exit == 0 || result.Code != "CONFIG_CHANGED" || result.Next != "oe link chat --dry-run" {
		t.Fatalf("oe link gave exit=%d %#v", exit, result)
	}
	if string(mustRead(t, path)) != changed {
		t.Fatal("oe link replaced the config of another writer")
	}
	if _, err := os.Stat(filepath.Join(directory, ".env.local")); !os.IsNotExist(err) {
		t.Fatalf("oe link wrote .env.local: %v", err)
	}

	console.onRead = func() {}
	console.refuse(t, "TARGET_CONFIRMATION_STALE", "oe link chat --dry-run", confirmation)
}

func TestLinkKeepsProductionWhenActivationFinishesDuringTheRead(t *testing.T) {
	dir := t.TempDir()
	console := startTargetConsole(t, dir, map[string]string{"org_acme/chat": targetBody("chat", acmeHandle, firstSandbox, acmeURL)})
	if exit, result := console.link(t, "chat"); exit != 0 {
		t.Fatal(result)
	}
	console.onRead = func() {
		if err := writeSignalProtocolRelayEnvironment(dir, environmentFiles["production"], envfile.Default, linkProductionURL, func(string) {}); err != nil {
			t.Error(err)
		}
	}
	exit, result := console.link(t, "--yes")
	value, _, err := envfile.ReadConnection(filepath.Join(dir, environmentFiles["production"]), envfile.Default)
	if err != nil || value != linkProductionURL || exit == 0 || result.Next != linkChat {
		t.Fatalf("activation preserved=%t error=%v exit=%d next=%q", value == linkProductionURL, err, exit, result.Next)
	}
}

func TestNewProtectsAnExistingConnectionWithoutAConfig(t *testing.T) {
	server := startNewControl(t, func(int, map[string]any) (int, string) {
		return http.StatusConflict, `{"code":"PROJECT_EXISTS"}`
	})
	store := credential.NewMemory()
	storeSession(t, store, sessionToken())
	for _, file := range environmentFiles {
		directory := emptyDirectory(t, "chat")
		path := filepath.Join(directory, file)
		if err := os.WriteFile(path, []byte("OPEN_E2EE_SIGNAL_RELAY_URL="+otherURL+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		before := mustRead(t, path)
		dependencies := Dependencies{API: server.api, Store: store, WorkingDir: directory, Getenv: environment(nil)}
		exit, stdout, _ := run(t, dependencies, "--json", "new")
		result := decodeEvent(t, []byte(stdout))
		calls, _, _ := server.calls()
		if exit != exitUsage || result.Code != "ALREADY_SET_UP" || result.Next != "oe link chat --dry-run" || len(calls) != 0 || !slices.Equal(before, mustRead(t, path)) {
			t.Fatalf("%s: exit=%d code=%s next=%q creates=%d", file, exit, result.Code, result.Next, len(calls))
		}
	}
}

func TestNewBindsTheVerifiedSandboxWithoutAProjectRead(t *testing.T) {
	bound := func(int, map[string]any) (int, string) {
		return http.StatusOK, fmt.Sprintf(`{"created":true,"project":"chat","projectHandle":%q,"writer":"config","revision":"1","environment":"sandbox","environmentVersion":%q,"sandboxRelayUrl":%q}`,
			acmeHandle, firstSandbox, acmeURL)
	}
	server := startNewControl(t, bound)
	server.mux.HandleFunc("GET /v1/projects/chat", func(w http.ResponseWriter, _ *http.Request) {
		t.Error("a write-only credential must not read the project")
		w.WriteHeader(http.StatusForbidden)
	})
	store := credential.NewMemory()
	storeSession(t, store, sessionToken())
	directory := emptyDirectory(t, "chat")
	dependencies := Dependencies{API: server.api, Store: store, WorkingDir: directory, Getenv: environment(nil)}
	exit, stdout, _ := run(t, dependencies, "--json", "new")
	if exit != 0 || decodeEvent(t, []byte(stdout)).Data["target"] == nil {
		t.Fatalf("oe new gave exit=%d %s", exit, stdout)
	}
	requireTarget(t, directory, acmeHandle, firstSandbox, acmeURL)
}
