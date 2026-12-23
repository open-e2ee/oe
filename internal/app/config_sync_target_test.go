package app

import (
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/open-e2ee/oe/internal/binding"
	"github.com/open-e2ee/oe/internal/config"
	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
)

var staleTarget = &control.APIError{Status: http.StatusConflict, Code: "PLAN_STALE", Message: "The managed Relay deployment target does not match. Read the project, then plan again."}

const linkChat = "oe link chat --dry-run"

// targetPush is a console that names the target of project chat, and a
// directory that is not bound to it.
func targetPush(t *testing.T) (*pushConsole, Dependencies) {
	t.Helper()
	console := newPushConsole(t, "chat")
	console.project.ProjectHandle = acmeHandle
	console.project.Sandbox.EnvironmentVersion = firstSandbox
	console.project.Sandbox.DeliveryRetentionSeconds, console.project.Sandbox.AttachmentRetentionSeconds = 3*day, 3*day
	dependencies := pushDependencies(t, console, initializedProject(t, "chat"))
	profile, err := credential.Profile(defaultControlURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := dependencies.Store.Set(profile, credential.Credential{AccessToken: sessionTokenIn("org_acme"), Scopes: []string{"project:read", "deploy:write"}}); err != nil {
		t.Fatal(err)
	}
	return console, dependencies
}

func (c *pushConsole) liveProduction() {
	c.activeProduction(day)
	c.project.Production.EnvironmentVersion = liveProduction
}

// bindTo writes the current target of project into the config of directory.
func bindTo(t *testing.T, directory string, project control.Project) {
	t.Helper()
	if err := config.Edit(filepath.Join(directory, config.Filename), config.Change{Path: []string{"target"}, Value: project.Target()}); err != nil {
		t.Fatal(err)
	}
}

func expectedPair(version binding.EnvironmentVersion) *control.ExpectedTarget {
	target := &control.ExpectedTarget{ProjectHandle: acmeHandle}
	if version != "" {
		target.EnvironmentVersion = &version
	}
	return target
}

func (c *pushConsole) requirePair(t *testing.T, environment string, version binding.EnvironmentVersion) {
	t.Helper()
	want := expectedPair(version)
	if planned, deployed := c.planned[environment].ExpectedTarget, c.deployed[environment].ExpectedTarget; !reflect.DeepEqual(planned, want) || !reflect.DeepEqual(deployed, want) {
		t.Fatalf("%s planned %#v and deployed %#v, want %#v", environment, planned, deployed, want)
	}
}

func TestBoundPushPlansEachEnvironmentBeforeItDeploysAndReadsNothing(t *testing.T) {
	console, dependencies := targetPush(t)
	console.liveProduction()
	bindTo(t, dependencies.WorkingDir, console.project)
	exit, stdout, _ := run(t, dependencies, "--json", "config", "push", "--yes")
	result := decodeEvent(t, []byte(stdout))
	if exit != 0 || pushStatus(t, result, "sandbox") != "applied" || pushStatus(t, result, "production") != "applied" {
		t.Fatalf("the push gave exit=%d %s", exit, stdout)
	}
	if want := []string{"plan sandbox", "plan production", "deploy sandbox", "deploy production"}; !slices.Equal(console.calls, want) || console.reads != 0 {
		t.Fatalf("the push called %v with %d project read(s), want %v with none", console.calls, console.reads, want)
	}
	console.requirePair(t, "sandbox", firstSandbox)
	console.requirePair(t, "production", liveProduction)
	if organization, _ := result.Data["organization"].(map[string]any); organization["id"] != "org_acme" || result.Data["project"] != "chat" || !strings.Contains(stdout, acmeHandle) {
		t.Fatalf("the result does not name its target: %s", stdout)
	}
}

// A directory never syncs with a target that it is not bound to. The refusal
// comes before every effect, and --yes does not change it.
func TestPushAndPullRefuseAnotherTarget(t *testing.T) {
	for _, test := range []struct {
		name, code string
		change     func(*pushConsole)
		plans      []string
	}{
		{"the slug in another organization", "TARGET_CONFIRMATION_REQUIRED", func(c *pushConsole) { c.project.ProjectHandle = otherHandle }, []string{"plan sandbox"}},
		{"a Sandbox reset", "TARGET_CONFIRMATION_REQUIRED", func(c *pushConsole) { c.project.Sandbox.EnvironmentVersion = secondSandbox }, []string{"plan sandbox"}},
		{"another Production", "TARGET_CONFIRMATION_REQUIRED", func(c *pushConsole) { c.project.Production.EnvironmentVersion = thirdSandbox }, []string{"plan sandbox", "plan production"}},
		{"a console that names no target", "TARGET_UNVERIFIED", func(c *pushConsole) {
			c.project.ProjectHandle, c.project.Sandbox.EnvironmentVersion, c.project.Production.EnvironmentVersion = "", "", ""
		}, []string{"plan sandbox"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			console, dependencies := targetPush(t)
			console.liveProduction()
			bindTo(t, dependencies.WorkingDir, console.project)
			test.change(console)
			next := linkChat
			if test.code == "TARGET_UNVERIFIED" {
				next = ""
			}
			before := snapshot(t, dependencies.WorkingDir)
			for _, args := range [][]string{{"push"}, {"push", "--yes"}, {"push", "--dry-run"}, {"pull"}, {"pull", "--yes"}, {"pull", "--dry-run"}} {
				console.calls, console.reads = nil, 0
				exit, stdout, _ := run(t, dependencies, append([]string{"--json", "config"}, args...)...)
				refusal := decodeEvent(t, []byte(stdout))
				if exit == 0 || refusal.Code != test.code || refusal.Next != next {
					t.Fatalf("%v gave exit=%d %s", args, exit, stdout)
				}
				plans := test.plans
				if args[0] == "pull" {
					plans = nil
				}
				if !slices.Equal(console.calls, plans) || console.reads != 1 {
					t.Fatalf("%v called %v with %d project read(s), want %v with 1", args, console.calls, console.reads, plans)
				}
				if after := snapshot(t, dependencies.WorkingDir); after != before {
					t.Fatalf("%v changed the files:\n%s", args, after)
				}
			}
		})
	}
}

// Each environment has its own version, so a run that leaves an environment
// out does not depend on it.
func TestSyncChecksOnlyTheVersionsOfItsEnvironments(t *testing.T) {
	console, dependencies := targetPush(t)
	bindTo(t, dependencies.WorkingDir, console.project)
	console.liveProduction()
	for _, args := range [][]string{{"pull", "--yes"}, {"push", "--yes"}} {
		if exit, stdout, _ := run(t, dependencies, append([]string{"--json", "--env", "sandbox", "config"}, args...)...); exit != 0 {
			t.Fatalf("%v gave exit=%d %s", args, exit, stdout)
		}
	}
	exit, stdout, _ := run(t, dependencies, "--json", "--env", "production", "config", "push", "--yes")
	if refusal := decodeEvent(t, []byte(stdout)); exit != exitUsage || refusal.Code != "TARGET_CONFIRMATION_REQUIRED" {
		t.Fatalf("a Production that activated since the link gave exit=%d %s", exit, stdout)
	}
}

func TestUnboundDirectoryOnlyPreviewsWhenTheConsoleNamesTheTarget(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		console, dependencies := targetPush(t)
		code, text := "TARGET_CONFIRMATION_REQUIRED", "not bound"
		if v2 {
			code, text = "CONFIG_CONVERSION_REQUIRED", "relay to signalRelay"
			path := filepath.Join(dependencies.WorkingDir, config.Filename)
			source := strings.NewReplacer("signalRelayReceipts", "relayReceipts", "signalRelay", "relay").Replace(string(mustRead(t, path)))
			if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		before := snapshot(t, dependencies.WorkingDir)
		for _, args := range [][]string{{"push"}, {"push", "--yes"}, {"pull"}, {"pull", "--yes"}} {
			exit, stdout, _ := run(t, dependencies, append([]string{"--json", "config"}, args...)...)
			refusal := decodeEvent(t, []byte(stdout))
			if exit != exitUsage || refusal.Code != code || refusal.Next != linkChat || !strings.Contains(refusal.Error, text) {
				t.Fatalf("v2=%v %v gave exit=%d %s", v2, args, exit, stdout)
			}
		}
		if len(console.calls) != 0 {
			t.Fatalf("v2=%v an unbound write called %v", v2, console.calls)
		}
		for _, command := range []string{"push", "pull"} {
			exit, stdout, _ := run(t, dependencies, "--json", "config", command, "--dry-run")
			if preview := decodeEvent(t, []byte(stdout)); exit != 0 || preview.Next != linkChat || !strings.Contains(preview.Message, text) {
				t.Fatalf("v2=%v %s --dry-run gave exit=%d %s", v2, command, exit, stdout)
			}
		}
		if want := expectedPair(firstSandbox); !reflect.DeepEqual(console.planned["sandbox"].ExpectedTarget, want) || !reflect.DeepEqual(console.planned["production"].ExpectedTarget, expectedPair("")) {
			t.Fatalf("v2=%v the preview planned %#v", v2, console.planned)
		}
		if after := snapshot(t, dependencies.WorkingDir); len(console.deployed) != 0 || after != before {
			t.Fatalf("v2=%v an unbound run deployed %v or changed the files:\n%s", v2, console.deployed, after)
		}
	}
}

// The console answers PLAN_STALE to a target that changed after its plan and
// to the retry of a deploy that applied, so the outcome stays open.
func TestBoundPushKeepsTheOutcomeOfAStaleDeployOpen(t *testing.T) {
	console, dependencies := targetPush(t)
	console.liveProduction()
	bindTo(t, dependencies.WorkingDir, console.project)
	console.fail["deploy production"] = staleTarget
	exit, stdout, _ := run(t, dependencies, "--json", "config", "push", "--yes")
	result := decodeEvent(t, []byte(stdout))
	if exit != exitFailure || result.Code != "PLAN_STALE" || result.Next != "oe config push --dry-run" || pushStatus(t, result, "sandbox") != "applied" || pushStatus(t, result, "production") != "failed" {
		t.Fatalf("the push gave exit=%d %s", exit, stdout)
	}
	if !strings.Contains(result.Error, "may have applied") || strings.Contains(strings.ToLower(result.Error), "nothing") {
		t.Fatalf("the refusal claims an outcome: %q", result.Error)
	}
	if _, err := os.Stat(filepath.Join(dependencies.WorkingDir, ".env.production.local")); !os.IsNotExist(err) {
		t.Fatalf("the push wrote the Production connection: %v", err)
	}
}

func TestFailedPushPreviewNeverSuggestsADeploy(t *testing.T) {
	console, dependencies := targetPush(t)
	bindTo(t, dependencies.WorkingDir, console.project)
	console.fail["plan sandbox"] = &control.APIError{Status: http.StatusServiceUnavailable, Code: "UNAVAILABLE"}
	exit, stdout, _ := run(t, dependencies, "--json", "config", "push", "--dry-run", "--yes", "--env", "sandbox")
	result := decodeEvent(t, []byte(stdout))
	if exit != exitTemporary || result.Next != "oe config push --env sandbox --dry-run" {
		t.Fatalf("exit=%d code=%s next=%q", exit, result.Code, result.Next)
	}
}

func TestBoundPushDoesNotRepeatConsentAfterALostResponse(t *testing.T) {
	console, dependencies := targetPush(t)
	console.liveProduction()
	bindTo(t, dependencies.WorkingDir, console.project)
	console.fail["deploy production"] = &control.APIError{Status: http.StatusGatewayTimeout, Code: "CONTROL_TIMEOUT", Message: "Timed out"}
	exit, stdout, _ := run(t, dependencies, "--json", "config", "push", "--yes", "--env", "production")
	result := decodeEvent(t, []byte(stdout))
	if exit != exitTemporary || result.Code != "CONTROL_TIMEOUT" || result.Next != "oe config push --env production --dry-run" || !strings.Contains(result.Error, "may have applied") {
		t.Fatalf("exit=%d code=%s next=%q error=%q", exit, result.Code, result.Next, result.Error)
	}
}

func TestBoundFirstActivationSendsNullAndLeavesTheTargetToLink(t *testing.T) {
	console, dependencies := targetPush(t)
	bindTo(t, dependencies.WorkingDir, console.project)
	path := filepath.Join(dependencies.WorkingDir, config.Filename)
	before := string(mustRead(t, path))

	console.blockProduction(control.BlockedByBillingPermission)
	exit, stdout, _ := run(t, dependencies, "--json", "--env", "production", "config", "push", "--yes")
	if refusal := decodeEvent(t, []byte(stdout)); exit != exitPersonAction || refusal.Code != "BILLING_PERMISSION_REQUIRED" || len(console.deployed) != 0 {
		t.Fatalf("a blocked activation gave exit=%d %s", exit, stdout)
	}

	console.blockProduction("")
	console.calls, console.reads = nil, 0
	exit, stdout, _ = run(t, dependencies, "--json", "config", "push", "--yes")
	result := decodeEvent(t, []byte(stdout))
	if exit != 0 || environmentResult(t, result, "production")["activated"] != true || result.Next != linkChat || !strings.Contains(result.Message, linkChat) {
		t.Fatalf("the activation gave exit=%d %s", exit, stdout)
	}
	console.requirePair(t, "production", "")
	if len(console.calls) != 4 || console.reads != 1 {
		t.Fatalf("the activation called %v with %d project read(s)", console.calls, console.reads)
	}
	if after := string(mustRead(t, path)); after != before {
		t.Fatalf("the activation changed the config:\n%s", after)
	}
}

func TestBoundActivationKeepsItsReceiptWhenTheConnectionCannotBeWritten(t *testing.T) {
	console, deps := targetPush(t)
	bindTo(t, deps.WorkingDir, console.project)
	console.blockProduction("")
	console.onRead = func() {
		if err := os.Mkdir(filepath.Join(deps.WorkingDir, environmentFiles["production"]), 0700); err != nil {
			t.Fatal(err)
		}
	}
	exit, stdout, _ := run(t, deps, "--json", "--env", "production", "config", "push", "--yes")
	result := decodeEvent(t, []byte(stdout))
	receipt := environmentResult(t, result, "production")
	if exit != exitFailure || result.Code != "SIGNAL_RELAY_CONNECTION_WRITE_FAILED" || receipt["status"] != "applied" || receipt["activated"] != true ||
		receipt["revision"] != console.project.Production.Revision || result.Next != linkChat {
		t.Fatalf("activation with no writable connection: exit=%d %s", exit, stdout)
	}
}

func TestBoundPullWritesThePolicyOfItsTarget(t *testing.T) {
	console, dependencies := targetPush(t)
	console.liveProduction()
	bindTo(t, dependencies.WorkingDir, console.project)
	exit, stdout, _ := run(t, dependencies, "--json", "config", "pull", "--yes")
	value := mustLoad(t, filepath.Join(dependencies.WorkingDir, config.Filename))
	if exit != 0 || console.reads != 1 || value.Environments.Sandbox.SignalProtocolRelay.DeliveryRetention != "3d" || !value.Target.Equal(console.project.Target()) || !strings.Contains(stdout, acmeHandle) {
		t.Fatalf("the pull gave exit=%d after %d read(s) %s\n%#v", exit, console.reads, stdout, value)
	}
}

// oe link can bind the directory to another target while a run waits for the
// lock, so a run acts only on the file that it read.
func TestSyncStopsWhenTheConfigChangesDuringTheRun(t *testing.T) {
	for _, command := range []string{"push", "pull"} {
		console := newPushConsole(t, "chat")
		dependencies := pushDependencies(t, console, initializedProject(t, "chat"))
		path := filepath.Join(dependencies.WorkingDir, config.Filename)
		changed := string(mustRead(t, path)) + "// another writer\n"
		console.onRead = func() {
			if err := os.WriteFile(path, []byte(changed), 0o644); err != nil {
				t.Error(err)
			}
		}
		exit, stdout, _ := run(t, dependencies, "--json", "config", command, "--yes")
		if refusal := decodeEvent(t, []byte(stdout)); exit != exitFailure || refusal.Code != "CONFIG_CHANGED" || refusal.Next != "oe config "+command+" --dry-run" {
			t.Fatalf("%s gave exit=%d %s", command, exit, stdout)
		}
		if string(mustRead(t, path)) != changed || len(console.calls) != 0 {
			t.Fatalf("%s acted on a config that it did not read: %v", command, console.calls)
		}
	}
}

// Each identity read has its own project read, and the push adds none.
func TestBoundPushThatDeclaresIdentityAddsNoProjectRead(t *testing.T) {
	f := publicIdentityTestFixture(t, publicFirebaseWire)
	f.project.ProjectHandle, f.project.Sandbox.EnvironmentVersion, f.project.Production.EnvironmentVersion = acmeHandle, firstSandbox, liveProduction
	bindTo(t, filepath.Dir(f.path), f.project)
	exit, stdout, stderr := f.run(t, "config", "push", "--dry-run")
	if exit != 0 || f.count("/v1/projects/sample") != 2 || f.count("/v1/projects/sample/deploys/plan") != 2 || f.count("current") != 2 {
		t.Fatalf("the preview gave exit=%d after %d project read(s) and %d plan(s): %s %s", exit, f.count("/v1/projects/sample"), f.count("/v1/projects/sample/deploys/plan"), stdout, stderr)
	}
}

func TestUnboundIdentityStopsBeforeConsentOrPrivateInput(t *testing.T) {
	for _, command := range [][]string{
		{"identity", "select"},
		{"identity", "lifecycle", "suspend", "--target-stdin"},
		{"identity", "lifecycle", "suspend", "--target-stdin", "--dry-run"},
		{"identity", "lifecycle", "target", "--target-stdin"},
		{"identity", "operation", "status", "--kind", "lifecycle", "--target-stdin"},
	} {
		t.Run(strings.Join(command, "-"), func(t *testing.T) {
			f := publicIdentityTestFixture(t, publicFirebaseWire)
			f.project.ProjectHandle, f.project.Sandbox.EnvironmentVersion, f.project.Production.EnvironmentVersion = acmeHandle, firstSandbox, liveProduction
			f.dependencies.In = unreadable{t}
			exit, out, _ := f.run(t, command...)
			result := decodeEvent(t, []byte(out))
			if exit != exitUsage || result.Code != "TARGET_CONFIRMATION_REQUIRED" || result.Next != "oe link sample --dry-run" || f.count("current") != 0 {
				t.Fatalf("%v: exit=%d code=%s next=%q", command, exit, result.Code, result.Next)
			}
			f.requireNoMutation(t)
		})
	}
}

func TestIdentityRechecksTheTargetBeforeApplying(t *testing.T) {
	for _, command := range [][]string{{"identity", "select"}, {"config", "push"}, {"config", "pull", "--identity"}} {
		t.Run(strings.Join(command, "-"), func(t *testing.T) {
			f := publicIdentityTestFixture(t, publicFirebaseWire)
			f.project.ProjectHandle, f.project.Sandbox.EnvironmentVersion, f.project.Production.EnvironmentVersion = acmeHandle, firstSandbox, liveProduction
			bindTo(t, filepath.Dir(f.path), f.project)
			before := mustRead(t, f.path)
			f.hook = func(action string, _ *http.Request) {
				if action == "/v1/projects/sample" && f.count(action) == 2 {
					f.project.Sandbox.EnvironmentVersion = secondSandbox
				}
			}
			exit, stdout, _ := f.run(t, append(command, "--yes", "--env", "sandbox")...)
			result := decodeEvent(t, []byte(stdout))
			if exit == 0 || result.Code != "TARGET_CONFIRMATION_REQUIRED" || result.Next != "oe link sample --dry-run" ||
				!slices.Equal(before, mustRead(t, f.path)) || f.count("/v1/deploys") != 0 {
				t.Fatalf("exit=%d code=%s next=%q project reads=%d", exit, result.Code, result.Next, f.count("/v1/projects/sample"))
			}
			f.requireNoMutation(t)
		})
	}
}
