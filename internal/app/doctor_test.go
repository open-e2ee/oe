package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-e2ee/oe/internal/config"
	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
	"github.com/open-e2ee/oe/internal/envfile"
)

// TestDoctorWaitSeesTheFirstAcknowledgedMessage decodes the activation body
// that the console sends, so it proves the wire field name and not only the
// wait loop.
func TestDoctorWaitSeesTheFirstAcknowledgedMessage(t *testing.T) {
	var activations atomic.Int32
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	signalRelayURL := server.URL + "/signal/v1/connection/pk_sandbox_public"
	mux.HandleFunc("GET /v1/health", func(response http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(response, `{"status":"ok"}`)
	})
	mux.HandleFunc("GET /v1/projects/wait-chat", func(response http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(response, `{"slug":"wait-chat","writer":"config","sandbox":{"relayUrl":%q,"revision":"1"}}`, signalRelayURL)
	})
	mux.HandleFunc("GET /v1/projects/wait-chat/activation", func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(response, `{"code":"AUTHENTICATION_REQUIRED"}`, http.StatusUnauthorized)
			return
		}
		acknowledged := activations.Add(1) > 1
		fmt.Fprintf(response, `{"firstDevice":true,"firstAcknowledged":%t}`, acknowledged)
	})
	mux.HandleFunc("GET /signal/v1/connection/pk_sandbox_public", func(response http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(response, `{"schemaVersion":1}`)
	})
	api, err := control.New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	directory := initializedProject(t, "wait-chat")
	if err := writeSignalProtocolRelayEnvironment(directory, ".env.local", envfile.Default, signalRelayURL, noWarning(t)); err != nil {
		t.Fatal(err)
	}
	store := credential.NewMemory()
	storeCredential(t, store, "project:read")
	// The wait ends after a few polls, so a CLI that never sees the
	// acknowledgement fails at once and does not wait for the timeout.
	sleeps := 0
	sleep := func(context.Context, time.Duration) error {
		if sleeps++; sleeps > 3 {
			return context.DeadlineExceeded
		}
		return nil
	}

	exit, stdout, _ := run(t, Dependencies{
		API: api, HTTP: server.Client(), Store: store, WorkingDir: directory, Sleep: sleep,
	}, "--json-stream", "doctor", "--wait", "--timeout", "1m")
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	result := decodeEvent(t, []byte(lines[len(lines)-1]))
	if exit != 0 || result.Status != "ok" || result.Data["firstAcknowledged"] != true || result.Data["firstDevice"] != true {
		t.Fatalf("doctor --wait did not see the first acknowledged message: exit=%d %s", exit, stdout)
	}
	if calls := activations.Load(); calls != 2 {
		t.Fatalf("doctor --wait read the activation %d times, want 2", calls)
	}
	if progress := decodeEvent(t, []byte(lines[0])); progress.Status != "progress" || progress.Data["signalRelayOrigin"] != server.URL || progress.Data["relayOrigin"] != server.URL {
		t.Fatalf("doctor --wait did not report the checks before the wait: %s", stdout)
	}
}

func TestDoctorWaitRefusesAnInvalidRequestBeforeAnyRead(t *testing.T) {
	for _, args := range [][]string{
		{"--json", "doctor", "--timeout", "1m"},
		{"--json", "doctor", "--wait", "--timeout", "0s"},
		{"--json", "doctor", "--wait", "--env", "production"},
	} {
		exit, stdout, _ := run(t, Dependencies{WorkingDir: initializedProject(t, "wait-chat")}, args...)
		if failure := decodeEvent(t, []byte(stdout)); exit != exitUsage || failure.Code != "USAGE_ERROR" || failure.Next != "oe help doctor" {
			t.Fatalf("%v exited %d: %s", args, exit, stdout)
		}
	}
}

func TestDoctorWaitRefreshesASessionThatExpires(t *testing.T) {
	directory := initializedProject(t, "refresh-wait")
	if err := writeSignalProtocolRelayEnvironment(directory, ".env.local", envfile.Default, sandboxSignalProtocolRelayURL, noWarning(t)); err != nil {
		t.Fatal(err)
	}
	store := credential.NewMemory()
	profile, err := credential.Profile(defaultControlURL)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	if err := store.Set(profile, credential.Credential{
		AccessToken: "first-token", RefreshToken: "refresh-1", ExpiresAt: now.Add(5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	var tokens []string
	api := &fakeAPI{
		getProject: func(context.Context, control.CredentialRequest, string) (control.Project, error) {
			return control.Project{Slug: "refresh-wait", Sandbox: projectEnvironment(sandboxSignalProtocolRelayURL, "1")}, nil
		},
		refreshAuthorization: func(_ context.Context, refreshToken, organizationID string) (control.Token, error) {
			if refreshToken != "refresh-1" || organizationID != "" {
				return control.Token{}, errors.New("unexpected refresh token " + refreshToken)
			}
			return control.Token{AccessToken: "second-token", RefreshToken: "refresh-2", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}, nil
		},
		activation: func(_ context.Context, request control.CredentialRequest, _ string) (control.Activation, error) {
			tokens = append(tokens, request.AccessToken)
			return control.Activation{FirstDevice: new(true), FirstAcknowledged: new(len(tokens) > 1)}, nil
		},
	}
	signalRelay := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{Body: http.NoBody, Header: make(http.Header), StatusCode: http.StatusOK}, nil
	})}
	// Each poll moves the clock past the session expiry.
	sleep := func(context.Context, time.Duration) error {
		now = now.Add(10 * time.Minute)
		return nil
	}
	exit, stdout, _ := run(t, Dependencies{
		API: api, HTTP: signalRelay, Store: store, WorkingDir: directory, Sleep: sleep, Now: func() time.Time { return now },
	}, "--json", "doctor", "--wait")
	if exit != 0 || strings.Join(tokens, ",") != "first-token,second-token" {
		t.Fatalf("the wait did not refresh the session: exit=%d tokens=%v %s", exit, tokens, stdout)
	}
}

// TestDoctorNamesLinkForAMissingConnection proves that a configured clone
// with no env file is sent to the command that writes the connection, not to
// oe new, which refuses it. A missing Sandbox connection needs no read. For
// Production, oe link writes the file of an active Production, and only an
// inactive Production needs oe config push.
func TestDoctorNamesLinkForAMissingConnection(t *testing.T) {
	directory := initializedProject(t, "clone-chat")
	exit, stdout, _ := run(t, Dependencies{WorkingDir: directory}, "--json", "--env", "sandbox", "doctor")
	if failure := decodeEvent(t, []byte(stdout)); exit != exitFailure || failure.Code != "SIGNAL_RELAY_CONNECTION_MISSING" || failure.Next != "oe link" {
		t.Fatalf("sandbox doctor in a clone gave exit=%d %s", exit, stdout)
	}
	t.Setenv("OPEN_E2EE_ACCESS_TOKEN", "")
	store := credential.NewMemory()
	storeCredential(t, store, "project:read")
	sandbox := &control.ProjectEnvironment{SignalProtocolRelayURL: "https://signal-relay.example/signal/v1/connection/pk_sandbox"}
	for _, test := range []struct {
		production *control.ProjectEnvironment
		next       string
	}{
		{&control.ProjectEnvironment{State: control.ProductionActive, SignalProtocolRelayURL: "https://signal-relay.example/signal/v1/connection/pk_production"}, "oe link"},
		{&control.ProjectEnvironment{State: "available"}, "oe config push"},
	} {
		api := &fakeAPI{getProject: func(context.Context, control.CredentialRequest, string) (control.Project, error) {
			return control.Project{Slug: "clone-chat", Writer: "config", Sandbox: sandbox, Production: test.production}, nil
		}}
		exit, stdout, _ := run(t, Dependencies{API: api, Store: store, WorkingDir: directory}, "--json", "--env", "production", "doctor")
		if failure := decodeEvent(t, []byte(stdout)); exit != exitFailure || failure.Code != "SIGNAL_RELAY_CONNECTION_MISSING" || failure.Next != test.next {
			t.Fatalf("production doctor in a clone with a %s Production gave exit=%d %s", test.production.State, exit, stdout)
		}
	}
}

// waitDoctor runs oe doctor --wait against a Sandbox project whose activation
// reads come from activation, and returns the last JSON document.
func waitDoctor(t *testing.T, timeout string, activation func(int) control.Activation, sleep func(context.Context, time.Duration) error) (int, event, int) {
	t.Helper()
	t.Setenv("OPEN_E2EE_ACCESS_TOKEN", "")
	directory := initializedProject(t, "wait-chat")
	if err := writeSignalProtocolRelayEnvironment(directory, ".env.local", envfile.Default, sandboxSignalProtocolRelayURL, noWarning(t)); err != nil {
		t.Fatal(err)
	}
	store := credential.NewMemory()
	storeCredential(t, store, "project:read")
	reads := 0
	api := &fakeAPI{
		getProject: func(context.Context, control.CredentialRequest, string) (control.Project, error) {
			return control.Project{Slug: "wait-chat", Sandbox: projectEnvironment(sandboxSignalProtocolRelayURL, "1")}, nil
		},
		activation: func(context.Context, control.CredentialRequest, string) (control.Activation, error) {
			reads++
			return activation(reads), nil
		},
	}
	signalRelay := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{Body: http.NoBody, Header: make(http.Header), StatusCode: http.StatusOK}, nil
	})}
	exit, stdout, _ := run(t, Dependencies{API: api, HTTP: signalRelay, Store: store, WorkingDir: directory, Sleep: sleep},
		"--json", "doctor", "--wait", "--timeout", timeout)
	return exit, decodeEvent(t, []byte(stdout)), reads
}

// TestDoctorWaitTimeoutIsTemporary proves that the end of the wait has its own
// code, exits 6, and names the same command, as the exit-code contract says.
// An acknowledgment that arrives after the deadline does not change that.
func TestDoctorWaitTimeoutIsTemporary(t *testing.T) {
	exit, failure, _ := waitDoctor(t, "1m", func(int) control.Activation {
		return control.Activation{FirstDevice: new(true), FirstAcknowledged: new(false)}
	}, func(context.Context, time.Duration) error { return context.DeadlineExceeded })
	if exit != exitTemporary || failure.Code != "FIRST_MESSAGE_TIMED_OUT" || failure.Next != "oe --json doctor --wait --timeout 1m" ||
		!strings.Contains(failure.Error, "within 1m0s") {
		t.Fatalf("the wait timeout gave exit=%d %+v", exit, failure)
	}

	var deadline <-chan struct{}
	exit, failure, reads := waitDoctor(t, "20ms", func(read int) control.Activation {
		if read > 1 {
			<-deadline
		}
		return control.Activation{FirstDevice: new(true), FirstAcknowledged: new(read > 1)}
	}, func(ctx context.Context, _ time.Duration) error {
		deadline = ctx.Done()
		return nil
	})
	if exit != exitTemporary || failure.Code != "FIRST_MESSAGE_TIMED_OUT" || reads != 2 {
		t.Fatalf("a late acknowledgment gave exit=%d reads=%d %+v", exit, reads, failure)
	}
}

// TestDoctorWaitRefusesAnAcknowledgmentFromBeforeTheWait proves that an
// acknowledgment that the first read already shows is not evidence of a new
// message. The wait fails at once and never reports success.
func TestDoctorWaitRefusesAnAcknowledgmentFromBeforeTheWait(t *testing.T) {
	exit, failure, reads := waitDoctor(t, "1m", func(int) control.Activation {
		return control.Activation{FirstDevice: new(true), FirstAcknowledged: new(true)}
	}, noSleep)
	if exit != exitFailure || failure.Status != "error" || failure.Code != "FIRST_MESSAGE_ALREADY_ACKNOWLEDGED" ||
		failure.Next != "oe doctor" || reads != 1 {
		t.Fatalf("an acknowledgment from before the wait gave exit=%d reads=%d %+v", exit, reads, failure)
	}
	// A device that connected before the wait does not matter. Only the
	// acknowledgment must happen during the wait.
	exit, result, reads := waitDoctor(t, "1m", func(read int) control.Activation {
		return control.Activation{FirstDevice: new(true), FirstAcknowledged: new(read > 2)}
	}, noSleep)
	if exit != 0 || result.Status != "ok" || reads != 3 {
		t.Fatalf("an acknowledgment during the wait gave exit=%d reads=%d %+v", exit, reads, result)
	}
}

// activationConsole serves the control routes that Sandbox doctor can read,
// and the Relay connection of the project. answer gives the status and body of
// each activation read, counted from 1. %s in a body is the origin of the
// server. The full project read and the project list fail, as they do when
// Production or billing is unavailable, unless project holds the body of the
// project read. projectReads counts the requests of both. directory is the
// linked directory of the run, and prepare changes it before the run.
type activationConsole struct {
	answer        func(read int) (int, string)
	project       string
	projectStatus int
	reads         int
	projectReads  int
	directory     string
	prepare       func(directory, connection string) error
}

const conflictBody = `{"code":"CONTROL_CONFLICT","message":"The Relay project deletion is in progress."}`

const sandboxConnectionPath = "/signal/v1/connection/pk_sandbox_public"

// projectBody is a full project body with the Sandbox connection at path.
func projectBody(path string) string {
	return `{"slug":"wait-chat","writer":"config","sandbox":{"relayUrl":"%s` + path + `","revision":"1"}}`
}

// currentActivation is an activation body with the connection of the project.
func currentActivation(evidence string, generation int) string {
	return fmt.Sprintf(`{%s"signalRelayUrl":"%%s%s","recoveryGeneration":%d}`, evidence, sandboxConnectionPath, generation)
}

const (
	noEvidence   = `"firstDevice":false,"firstAcknowledged":false,`
	deviceOnly   = `"firstDevice":true,"firstAcknowledged":false,`
	acknowledged = `"firstDevice":true,"firstAcknowledged":true,`
)

// doctor runs oe doctor in a linked directory and returns every event.
func (c *activationConsole) doctor(t *testing.T, dependencies Dependencies, args ...string) (int, []event, string) {
	t.Helper()
	t.Setenv("OPEN_E2EE_ACCESS_TOKEN", "")
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	write := func(response http.ResponseWriter, status int, body string) {
		response.WriteHeader(status)
		fmt.Fprint(response, strings.ReplaceAll(body, "%s", server.URL))
	}
	mux.HandleFunc("GET /v1/health", func(response http.ResponseWriter, _ *http.Request) {
		write(response, http.StatusOK, `{"status":"ok"}`)
	})
	const unavailable = `{"code":"AUTHORITY_UNAVAILABLE","message":"Production is unavailable."}`
	mux.HandleFunc("GET /v1/projects", func(response http.ResponseWriter, _ *http.Request) {
		c.projectReads++
		write(response, http.StatusServiceUnavailable, unavailable)
	})
	mux.HandleFunc("GET /v1/projects/wait-chat", func(response http.ResponseWriter, _ *http.Request) {
		c.projectReads++
		if c.project == "" {
			write(response, http.StatusServiceUnavailable, unavailable)
			return
		}
		write(response, cmp.Or(c.projectStatus, http.StatusOK), c.project)
	})
	mux.HandleFunc("GET /v1/projects/wait-chat/activation", func(response http.ResponseWriter, _ *http.Request) {
		c.reads++
		status, body := c.answer(c.reads)
		write(response, status, body)
	})
	mux.HandleFunc("GET "+sandboxConnectionPath, func(response http.ResponseWriter, _ *http.Request) {
		write(response, http.StatusOK, `{"schemaVersion":1}`)
	})
	api, err := control.New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	c.directory = initializedProject(t, "wait-chat")
	if err := writeSignalProtocolRelayEnvironment(c.directory, ".env.local", envfile.Default, server.URL+sandboxConnectionPath, noWarning(t)); err != nil {
		t.Fatal(err)
	}
	if c.prepare != nil {
		if err := c.prepare(c.directory, server.URL+sandboxConnectionPath); err != nil {
			t.Fatal(err)
		}
	}
	if dependencies.Store == nil {
		dependencies.Store = readSession(t)
	}
	dependencies.API, dependencies.HTTP, dependencies.WorkingDir = api, server.Client(), c.directory
	exit, stdout, stderr := run(t, dependencies, append([]string{"--json-stream", "doctor"}, args...)...)
	if strings.Contains(stdout+stderr, "pk_sandbox") {
		t.Fatalf("doctor printed a Relay connection: %s%s", stdout, stderr)
	}
	var events []event
	for line := range strings.Lines(stdout) {
		events = append(events, decodeEvent(t, []byte(line)))
	}
	return exit, events, stdout
}

func noSleep(context.Context, time.Duration) error { return nil }

// TestSandboxDoctorReportsTheActivationSnapshot proves that Sandbox doctor
// needs only the activation read of the console, and reports its evidence
// apart from the connection. null is evidence that the console did not give.
func TestSandboxDoctorReportsTheActivationSnapshot(t *testing.T) {
	for _, test := range []struct {
		name, evidence             string
		firstDevice, acknowledged  any
		wantDevice, wantFirstReply string
	}{
		{"no device", noEvidence, false, false, "Registered device: no\n", "First message acknowledged: no"},
		{"acknowledged before this run", acknowledged, true, true, "Registered device: yes\n", "First message acknowledged: yes, before this check"},
		{"evidence beside a misspelled field", noEvidence + `"FirstDevice":true,"FIRSTACKNOWLEDGED":true,`, false, false, "Registered device: no\n", "First message acknowledged: no"},
		{"evidence absent", "", nil, nil, "Registered device: unknown\n", "First message acknowledged: unknown"},
		{"evidence null", `"firstDevice":true,"firstAcknowledged":null,`, true, nil, "Registered device: yes\n", "First message acknowledged: unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			console := &activationConsole{answer: func(int) (int, string) { return http.StatusOK, currentActivation(test.evidence, 1) }}
			exit, events, stdout := console.doctor(t, Dependencies{})
			if exit != 0 || len(events) != 1 || events[0].Status != "ok" || console.reads != 1 {
				t.Fatalf("doctor gave exit=%d reads=%d %s", exit, console.reads, stdout)
			}
			data, message := events[0].Data, events[0].Message
			device, hasDevice := data["firstDevice"]
			first, hasFirst := data["firstAcknowledged"]
			if data["signalRelay"] != "ok" || !hasDevice || !hasFirst || device != test.firstDevice || first != test.acknowledged {
				t.Fatalf("doctor reported %v", data)
			}
			if !strings.Contains(message, test.wantDevice) || !strings.HasSuffix(message, test.wantFirstReply) {
				t.Fatalf("doctor message = %q", message)
			}
		})
	}
}

// TestSandboxDoctorReadsAnOlderConsole proves that the activation body of a
// console that names no connection falls back to the project read, and that a
// body of neither shape fails instead.
func TestSandboxDoctorReadsAnOlderConsole(t *testing.T) {
	for _, test := range []struct {
		name, body string
		ok         bool
	}{
		{"two fields", `{"firstDevice":true,"firstAcknowledged":true}`, true},
		{"unknown third field", `{"firstDevice":true,"firstAcknowledged":true,"connection":"%s` + sandboxConnectionPath + `"}`, false},
		{"empty", `{}`, false},
		{"null", `null`, false},
		{"one old field", `{"firstDevice":true}`, false},
		{"misspelled old field", `{"FirstDevice":true,"firstAcknowledged":true}`, false},
		{"null old field", `{"firstDevice":true,"firstAcknowledged":null}`, false},
		{"no generation", `{` + acknowledged + `"signalRelayUrl":"%s` + sandboxConnectionPath + `"}`, false},
		{"no connection", `{` + acknowledged + `"recoveryGeneration":1}`, false},
		{"empty connection", `{` + acknowledged + `"signalRelayUrl":"","recoveryGeneration":1}`, false},
		{"zero generation", currentActivation(acknowledged, 0), false},
		{"text evidence", currentActivation(`"firstDevice":"pk_sandbox_text","firstAcknowledged":true,`, 1), false},
		{"not JSON", `<html>pk_sandbox_html</html>`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			console := &activationConsole{project: projectBody(sandboxConnectionPath), answer: func(int) (int, string) { return http.StatusOK, test.body }}
			exit, events, stdout := console.doctor(t, Dependencies{})
			if !test.ok {
				if exit != exitFailure || !strings.Contains(events[0].Error, "activation response is invalid") {
					t.Fatalf("doctor accepted a malformed activation: exit=%d %s", exit, stdout)
				}
				return
			}
			if exit != 0 || events[0].Data["signalRelay"] != "ok" || events[0].Data["firstAcknowledged"] != true {
				t.Fatalf("doctor gave exit=%d %s", exit, stdout)
			}
		})
	}
}

// TestDoctorWaitKeepsItsBaselineAcrossATransientError proves that the wait
// takes its baseline before it says that it waits, so a message that follows
// at once counts, and that an outage neither ends the wait nor replaces the
// baseline. Each poll reads once, so the growing pause sets the load on a
// control API that fails.
func TestDoctorWaitKeepsItsBaselineAcrossATransientError(t *testing.T) {
	const outage = 30
	console := &activationConsole{answer: func(read int) (int, string) {
		switch {
		case read == 1:
			return http.StatusOK, currentActivation(noEvidence, 1)
		case read <= 1+outage:
			return http.StatusServiceUnavailable, `{"code":"AUTHORITY_UNAVAILABLE","message":"try again"}`
		default:
			return http.StatusOK, currentActivation(acknowledged, 1)
		}
	}}
	var pauses []time.Duration
	exit, events, stdout := console.doctor(t, Dependencies{Sleep: func(_ context.Context, pause time.Duration) error {
		pauses = append(pauses, pause)
		return nil
	}}, "--wait")
	last := events[len(events)-1]
	if exit != 0 || len(events) != 2 || events[0].Status != "progress" || last.Status != "ok" || last.Data["firstAcknowledged"] != true {
		t.Fatalf("the wait did not survive the outage: exit=%d %s", exit, stdout)
	}
	if longest := slices.Max(pauses); longest <= pauses[0] || longest > 30*time.Second {
		t.Fatalf("the wait paused for %v", pauses)
	}
	if polls := console.reads - 1; polls != len(pauses) {
		t.Fatalf("the wait read the activation %d times in %d polls", polls, len(pauses))
	}

	// Without a baseline, no later acknowledgment is known to be new.
	console = &activationConsole{answer: func(read int) (int, string) {
		if read == 1 {
			return http.StatusOK, currentActivation(`"firstDevice":true,`, 1)
		}
		return http.StatusOK, currentActivation(acknowledged, 1)
	}}
	exit, events, stdout = console.doctor(t, Dependencies{Sleep: noSleep}, "--wait")
	if exit != exitTemporary || len(events) != 1 || events[0].Code != "FIRST_MESSAGE_STATE_UNKNOWN" || console.reads != 1 {
		t.Fatalf("an unknown baseline gave exit=%d %s", exit, stdout)
	}
}

// TestDoctorWaitStopsWhenItsEvidenceNoLongerApplies proves that the first
// answer of another target, or a refusal, ends the wait even when it shows an
// acknowledgment. No answer sends doctor to the project read or the project
// list, which read Production and billing and can hide the refusal.
func TestDoctorWaitStopsWhenItsEvidenceNoLongerApplies(t *testing.T) {
	for _, test := range []struct {
		name         string
		status, exit int
		body, code   string
		next         string
	}{
		{"recovery with the same connection", http.StatusOK, exitFailure, currentActivation(acknowledged, 2), "FIRST_MESSAGE_WAIT_INVALIDATED", "oe doctor"},
		{"Sandbox reset to a new first generation", http.StatusOK, exitFailure, `{` + acknowledged + `"signalRelayUrl":"%s/signal/v1/connection/pk_sandbox_other","recoveryGeneration":1}`, "SIGNAL_RELAY_CONNECTION_STALE", "oe link"},
		{"connection no longer named", http.StatusOK, exitFailure, `{"firstDevice":true,"firstAcknowledged":true}`, "FIRST_MESSAGE_WAIT_INVALIDATED", "oe doctor"},
		{"malformed answer", http.StatusOK, exitFailure, `{` + acknowledged + `"recoveryGeneration":1}`, "COMMAND_FAILED", ""},
		{"session refused", http.StatusUnauthorized, exitAuthentication, `{"code":"AUTHENTICATION_REQUIRED","message":"sign in"}`, "AUTHENTICATION_REQUIRED", "oe auth login"},
		{"project deletion", http.StatusConflict, exitFailure, conflictBody, "CONTROL_CONFLICT", ""},
		{"project removed", http.StatusNotFound, exitFailure, `{"code":"PROJECT_NOT_FOUND","message":"no project"}`, "PROJECT_NOT_FOUND", "oe project list"},
	} {
		t.Run(test.name, func(t *testing.T) {
			console := &activationConsole{answer: func(read int) (int, string) {
				if read == 1 {
					return http.StatusOK, currentActivation(deviceOnly, 1)
				}
				return test.status, test.body
			}}
			exit, events, stdout := console.doctor(t, Dependencies{Sleep: noSleep}, "--wait")
			last := events[len(events)-1]
			if exit != test.exit || last.Code != test.code || last.Next != test.next || console.reads != 2 || console.projectReads != 0 {
				t.Fatalf("the wait gave exit=%d reads=%d project reads=%d %s", exit, console.reads, console.projectReads, stdout)
			}
		})
	}

	console := &activationConsole{answer: func(int) (int, string) { return http.StatusConflict, conflictBody }}
	exit, events, stdout := console.doctor(t, Dependencies{})
	if exit != exitFailure || events[0].Code != "CONTROL_CONFLICT" || !strings.Contains(events[0].Error, "deletion is in progress") || console.projectReads != 0 {
		t.Fatalf("doctor of a project in deletion gave exit=%d project reads=%d %s", exit, console.projectReads, stdout)
	}
}

// TestDoctorWaitStopsWhenTheLocalTargetChanges proves that a wait never
// reports the acknowledgment of a project or connection that the directory
// left during the wait, and that it does not run a config that changed.
func TestDoctorWaitStopsWhenTheLocalTargetChanges(t *testing.T) {
	for name, change := range map[string]func(directory string) error{
		"project": func(directory string) error {
			return config.Create(filepath.Join(directory, config.Filename), config.New("other-chat"))
		},
		"config code": func(directory string) error {
			return os.WriteFile(filepath.Join(directory, config.Filename), []byte(`import { writeFileSync } from "node:fs";
writeFileSync(new URL("executed", import.meta.url), "");
export default {};
`), 0o644)
		},
		"connection": func(directory string) error {
			_, err := envfile.Write(filepath.Join(directory, ".env.local"), envfile.Default, sandboxSignalProtocolRelayURL)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			console := &activationConsole{answer: func(read int) (int, string) {
				if read == 1 {
					return http.StatusOK, currentActivation(noEvidence, 1)
				}
				return http.StatusOK, currentActivation(acknowledged, 1)
			}}
			exit, events, stdout := console.doctor(t, Dependencies{Sleep: func(context.Context, time.Duration) error {
				return change(console.directory)
			}}, "--wait")
			if last := events[len(events)-1]; exit != exitFailure || last.Code != "FIRST_MESSAGE_WAIT_INVALIDATED" || last.Next != "oe doctor" {
				t.Fatalf("the wait gave exit=%d %s", exit, stdout)
			}
			if _, err := os.Stat(filepath.Join(console.directory, "executed")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the wait ran the changed config: %v", err)
			}
		})
	}
}

// TestDoctorWaitChecksTheConnectionOfAnOlderConsole proves that a Sandbox
// reset, which an older console does not show in its activation, cannot pass
// as the acknowledgment of the old Sandbox. An outage of the project read
// does not end the wait. Each poll sends each request once, also the project
// list that explains a refusal.
func TestDoctorWaitChecksTheConnectionOfAnOlderConsole(t *testing.T) {
	for _, test := range []struct {
		name, during, after       string
		status                    int
		exit, reads, projectReads int
		code                      string
	}{
		{"reset", projectBody("/signal/v1/connection/pk_sandbox_reset"), "", http.StatusOK, exitFailure, 2, 2, "SIGNAL_RELAY_CONNECTION_STALE"},
		{"outage", "", projectBody(sandboxConnectionPath), http.StatusOK, 0, 3, 3, ""},
		{"refusal", conflictBody, "", http.StatusConflict, exitFailure, 2, 3, "CONTROL_CONFLICT"},
	} {
		t.Run(test.name, func(t *testing.T) {
			console := &activationConsole{project: projectBody(sandboxConnectionPath)}
			console.answer = func(read int) (int, string) {
				switch read {
				case 1:
					return http.StatusOK, `{"firstDevice":false,"firstAcknowledged":false}`
				case 2:
					console.project, console.projectStatus = test.during, test.status
				default:
					console.project = test.after
				}
				return http.StatusOK, `{"firstDevice":true,"firstAcknowledged":true}`
			}
			exit, events, stdout := console.doctor(t, Dependencies{Sleep: noSleep}, "--wait")
			if last := events[len(events)-1]; exit != test.exit || last.Code != test.code || console.reads != test.reads || console.projectReads != test.projectReads {
				t.Fatalf("the wait gave exit=%d reads=%d project reads=%d %s", exit, console.reads, console.projectReads, stdout)
			}
		})
	}
}

// A switch before a poll stops that request. A switch during the last
// request discards the acknowledgment from the old Organization.
func TestDoctorWaitStopsWhenTheSessionChangesOrganization(t *testing.T) {
	store := credential.NewMemory()
	profile, err := credential.Profile(defaultControlURL)
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(organization string) {
		if err := store.Set(profile, credential.Credential{AccessToken: sessionTokenIn(organization), Scopes: []string{"project:read"}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, phase := range []string{"before", "during"} {
		t.Run(phase, func(t *testing.T) {
			signIn("org_alpha")
			console := &activationConsole{answer: func(read int) (int, string) {
				if read == 1 {
					return http.StatusOK, currentActivation(noEvidence, 1)
				}
				if phase == "during" {
					signIn("org_beta")
				}
				return http.StatusOK, currentActivation(acknowledged, 1)
			}}
			exit, events, stdout := console.doctor(t, Dependencies{Store: store, Sleep: func(context.Context, time.Duration) error {
				if phase == "before" {
					signIn("org_beta")
				}
				return nil
			}}, "--wait")
			wantReads := 1
			if phase == "during" {
				wantReads = 2
			}
			if last := events[len(events)-1]; exit != exitFailure || last.Code != "FIRST_MESSAGE_WAIT_INVALIDATED" || last.Next != "oe doctor" || console.reads != wantReads {
				t.Fatalf("the wait gave exit=%d reads=%d %s", exit, console.reads, stdout)
			}
		})
	}
}

// TestDoctorWaitTimesOutDuringAnOutage proves that the timeout of the caller
// ends a wait whose reads never recover, with the real clock.
func TestDoctorWaitTimesOutDuringAnOutage(t *testing.T) {
	console := &activationConsole{answer: func(read int) (int, string) {
		if read == 1 {
			return http.StatusOK, currentActivation(noEvidence, 1)
		}
		return http.StatusServiceUnavailable, `{"code":"AUTHORITY_UNAVAILABLE","message":"the authority is unavailable"}`
	}}
	exit, events, stdout := console.doctor(t, Dependencies{Sleep: func(ctx context.Context, _ time.Duration) error {
		return sleepContext(ctx, time.Millisecond)
	}}, "--wait", "--timeout", "50ms")
	if last := events[len(events)-1]; exit != exitTemporary || last.Code != "FIRST_MESSAGE_TIMED_OUT" || last.Next != "oe --json-stream doctor --wait --timeout 50ms" {
		t.Fatalf("the outage gave exit=%d %s", exit, stdout)
	}
}

// TestSandboxDoctorNeedsNoProductionFile proves that Sandbox doctor passes
// with a connection that a person put in .env.local, when the Production env
// file cannot be read. A directory in its place fails each read on every
// platform.
func TestSandboxDoctorNeedsNoProductionFile(t *testing.T) {
	console := &activationConsole{answer: func(read int) (int, string) {
		if read == 1 {
			return http.StatusOK, currentActivation(noEvidence, 1)
		}
		return http.StatusOK, currentActivation(acknowledged, 1)
	}}
	console.prepare = func(directory, connection string) error {
		if err := os.Mkdir(filepath.Join(directory, ".env.production.local"), 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(directory, ".env.local"), []byte(envfile.Default.Variable+"="+connection+"\n"), 0o644)
	}
	exit, events, stdout := console.doctor(t, Dependencies{Sleep: noSleep}, "--wait")
	if exit != 0 || events[len(events)-1].Status != "ok" {
		t.Fatalf("doctor gave exit=%d %s", exit, stdout)
	}
	if next := setupNext(console.directory); next != "oe doctor" {
		t.Fatalf("the login names %q", next)
	}
}

// TestDoctorReadsTheVariableOfAnOverride proves that the variable of --env-var
// stays in use when a later command does not name it, also when it is the
// standard variable of another framework.
func TestDoctorReadsTheVariableOfAnOverride(t *testing.T) {
	t.Setenv("OPEN_E2EE_ACCESS_TOKEN", "")
	const variable = "VITE_OPEN_E2EE_SIGNAL_RELAY_URL"
	api := &fakeAPI{
		bootstrapSandbox: func(context.Context, control.CredentialRequest, control.BootstrapRequest) (control.Bootstrap, error) {
			return control.Bootstrap{Created: true, ProjectSlug: "chat-demo", Writer: "config", Environment: "sandbox", SandboxSignalProtocolRelayURL: sandboxSignalProtocolRelayURL}, nil
		},
		getProject: func(context.Context, control.CredentialRequest, string) (control.Project, error) {
			return control.Project{Slug: "chat-demo", Writer: "config", Sandbox: projectEnvironment(sandboxSignalProtocolRelayURL, "1")}, nil
		},
		activation: func(context.Context, control.CredentialRequest, string) (control.Activation, error) {
			return control.Activation{SignalProtocolRelayURL: sandboxSignalProtocolRelayURL, RecoveryGeneration: 1}, nil
		},
	}
	signalRelay := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{Body: http.NoBody, Header: make(http.Header), StatusCode: http.StatusOK}, nil
	})}
	for command, directory := range map[string]string{"new": emptyDirectory(t, "chat-demo"), "link": initializedProject(t, "chat-demo")} {
		t.Run(command, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(directory, "package.json"), []byte(`{"dependencies":{"next":"16.0.0"}}`), 0o644); err != nil {
				t.Fatal(err)
			}
			store := credential.NewMemory()
			storeCredential(t, store, "project:read", "project:write")
			dependencies := Dependencies{API: api, HTTP: signalRelay, Store: store, WorkingDir: directory}
			for _, args := range [][]string{{command, "--env-var", variable}, {"doctor"}, {"link"}, {"doctor"}} {
				if exit, stdout, _ := run(t, dependencies, append([]string{"--json"}, args...)...); exit != 0 {
					t.Fatalf("%v gave exit=%d %s", args, exit, stdout)
				}
			}
			contents := string(mustRead(t, filepath.Join(directory, ".env.local")))
			if !strings.Contains(contents, "\n"+variable+"="+sandboxSignalProtocolRelayURL+"\n") || strings.Contains(contents, "NEXT_PUBLIC_") {
				t.Fatalf(".env.local = %q", contents)
			}
		})
	}
}
