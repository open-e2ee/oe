package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/open-e2ee/oe/internal/config"
	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
	"github.com/open-e2ee/oe/internal/envfile"
)

func (r *runner) doctor(ctx context.Context, args []string) error {
	flags := newFlags("doctor")
	wait := flags.Bool("wait", false, "wait for the first acknowledged message")
	timeout := flags.Duration("timeout", 30*time.Minute, "first acknowledgement timeout")
	if err := parseFlags(flags, "doctor", args); err != nil {
		return err
	}
	timeoutSet := false
	flags.Visit(func(set *flag.Flag) { timeoutSet = timeoutSet || set.Name == "timeout" })
	switch {
	case timeoutSet && !*wait:
		return usageError("doctor", "--timeout needs --wait")
	case *timeout <= 0:
		return usageError("doctor", "--timeout must be positive")
	case *wait && r.environment != "sandbox":
		// The control API reports activation for Sandbox only.
		return usageError("doctor", "--wait needs --env sandbox")
	}
	// The relay and relayOrigin keys are deprecated copies of signalRelay and
	// signalRelayOrigin. v7.0.0 removes them.
	checks := map[string]any{"config": "ok", "control": "ok", "credential": "ok", "signalRelay": "ok", "relay": "ok", "telemetry": "disabled"}
	// The wait compares the config file with the one of the checks, so its
	// bytes come from before the evaluation. loadConfig reports a failure.
	var target localTarget
	if *wait {
		target, _ = r.localTarget()
	}
	path, value, err := r.loadConfig()
	if err != nil {
		return fmt.Errorf("doctor found a problem: %w", err)
	}
	if value.Format == config.FormatV2 {
		r.warn(configFormatWarning)
	}
	connection, err := detectConnection(filepath.Dir(path), r.environment)
	if err != nil {
		return fmt.Errorf("doctor found a problem: %w", err)
	}
	environmentFile := environmentFiles[r.environment]
	local, deprecated, err := envfile.ReadConnection(filepath.Join(filepath.Dir(path), environmentFile), connection)
	if err != nil {
		return fmt.Errorf("doctor found a problem: %w", err)
	}
	if deprecated {
		r.warn(envfile.DeprecationWarning(environmentFile, connection, true))
	}
	// The config sets up the directory, so oe new refuses it. oe link writes
	// the env file of each active environment, and every project has an
	// active Sandbox, so a missing Sandbox connection needs no read.
	if local == "" && r.environment == "sandbox" {
		return connectionMissing(r.environment, environmentFile, "oe link")
	}
	if err := r.api.Health(ctx); err != nil {
		return fmt.Errorf("doctor found a problem: control API: %w", err)
	}
	access, err := r.access(ctx, "project:read", false)
	if err != nil {
		return fmt.Errorf("doctor found a problem: credential: %w", err)
	}
	// Sandbox needs only its own snapshot, so a Production or billing outage
	// does not stop its checks. A console that is older than the snapshot names
	// no connection in it, and then the project read gives the connection.
	var activation control.Activation
	if r.environment == "sandbox" {
		if activation, err = r.getActivation(ctx, control.CredentialRequest{AccessToken: access.AccessToken}, value.Project); err != nil {
			return fmt.Errorf("doctor found a problem: project authority: %w", err)
		}
		checks["firstDevice"] = activation.FirstDevice
		checks["firstAcknowledged"] = activation.FirstAcknowledged
	}
	var project control.Project
	expected := activation.SignalProtocolRelayURL
	if expected == "" {
		if project, err = r.getProject(ctx, access, value.Project); err != nil {
			return fmt.Errorf("doctor found a problem: project authority: %w", err)
		}
		if environment := environmentOf(project, r.environment); environment != nil {
			expected = environment.SignalProtocolRelayURL
		}
	}
	if local == "" {
		// oe link writes the env file of an active Production. The step that
		// activates Production depends on the config and the writer mode.
		if expected == "" {
			next, step := r.productionActivation(value.Project, project.Writer)
			failure := connectionMissing(r.environment, environmentFile, next)
			failure.message += "; " + step
			return failure
		}
		return connectionMissing(r.environment, environmentFile, "oe link")
	}
	if expected == "" {
		return r.environmentNotActive(value.Project, project.Writer, r.environment)
	}
	if expected != local {
		return connectionStale(r.environment)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, local, nil)
	if err != nil {
		return fmt.Errorf("doctor found a problem: the OpenE2EE Signal Protocol Relay connection is invalid")
	}
	request.Header.Set("Accept", "application/json")
	response, err := r.http.Do(request)
	if err != nil {
		return fmt.Errorf("doctor found a problem: the OpenE2EE Signal Protocol Relay connection is unreachable")
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("doctor found a problem: the OpenE2EE Signal Protocol Relay connection returned status %d", response.StatusCode)
	}
	origin, _ := url.Parse(local)
	checks["project"] = value.Project
	checks["environment"] = r.environment
	checks["configurationSource"] = environmentFile
	checks["signalRelayOrigin"] = origin.Scheme + "://" + origin.Host
	checks["relayOrigin"] = checks["signalRelayOrigin"]
	if !*wait {
		message := "All checks passed. CLI telemetry is disabled."
		if r.environment == "sandbox" {
			message += evidenceText(activation)
		}
		return r.out.Success("doctor", message, checks)
	}
	switch {
	case activation.FirstAcknowledged == nil:
		return &problem{
			code: "FIRST_MESSAGE_STATE_UNKNOWN", exit: exitTemporary,
			data: map[string]any{"project": value.Project, "firstDevice": activation.FirstDevice, "firstAcknowledged": nil},
			message: "the control API does not know if a managed message was acknowledged before this wait, " +
				"so a later acknowledgment would not prove a new message",
		}
	case *activation.FirstAcknowledged:
		return &problem{
			code: "FIRST_MESSAGE_ALREADY_ACKNOWLEDGED", exit: exitFailure, next: "oe doctor",
			data: map[string]any{"project": value.Project, "firstDevice": activation.FirstDevice, "firstAcknowledged": true},
			message: fmt.Sprintf("the first managed message of project %s was acknowledged before this wait started, "+
				"and the control API reports only that first acknowledgment, so oe doctor --wait cannot see a new message; "+
				"run oe doctor to check the OpenE2EE Signal Protocol Relay connection", value.Project),
		}
	}
	_ = r.out.Progress("doctor", "All checks passed. Waiting for the first acknowledged message.", checks)
	target.connection = local
	if err := r.waitForFirstMessage(ctx, access, value.Project, target, activation, *timeout); err != nil {
		return err
	}
	checks["firstDevice"] = true
	checks["firstAcknowledged"] = true
	return r.out.Success("doctor", "All checks passed, and the first managed message was acknowledged.", checks)
}

// configFormatWarning tells a project whose config file uses the deprecated
// relay key to rename it.
const configFormatWarning = "warning: " + config.Filename + " uses the deprecated relay and relayReceipts keys; " +
	"rename them to signalRelay and signalRelayReceipts. oe " + config.FormatV2RemovalRelease + " stops reading the old keys."

// The doctor codes of oe 5 stay in data.legacyCode until oe v7.0.0, so a
// script that switches on an old code has the upgrade window to move to the
// new code.
const (
	legacyConnectionStale   = "RELAY_CONNECTION_STALE"
	legacyConnectionMissing = "RELAY_CONNECTION_MISSING"
)

// connectionStale is a doctor run whose env file has a Relay connection for
// environment that is not the connection of the project.
func connectionStale(environment string) *problem {
	return &problem{
		code: "SIGNAL_RELAY_CONNECTION_STALE", exit: exitFailure, next: "oe link",
		message: fmt.Sprintf("doctor found a problem: the local %s OpenE2EE Signal Protocol Relay connection is stale or belongs to another project", environment),
		data:    map[string]any{"legacyCode": legacyConnectionStale},
	}
}

// connectionMissing is a doctor run whose env file has no Relay connection
// for environment. next is the command that writes the connection.
func connectionMissing(environment, environmentFile, next string) *problem {
	return &problem{
		code: "SIGNAL_RELAY_CONNECTION_MISSING", exit: exitFailure, next: next,
		message: fmt.Sprintf("doctor found a problem: the %s OpenE2EE Signal Protocol Relay connection is not in %s", environment, environmentFile),
		data:    map[string]any{"legacyCode": legacyConnectionMissing},
	}
}

// evidenceText shows what the console knows about the use of the Sandbox. The
// evidence is history, so it is apart from the connection checks.
func evidenceText(activation control.Activation) string {
	figure := func(value *bool, yes string) string {
		switch {
		case value == nil:
			return "unknown"
		case *value:
			return yes
		}
		return "no"
	}
	return "\nRegistered device: " + figure(activation.FirstDevice, "yes") +
		"\nFirst message acknowledged: " + figure(activation.FirstAcknowledged, "yes, before this check")
}

// localTarget is what the directory of the run connects to: the config file
// with its contents, and the Sandbox connection of the app.
type localTarget struct {
	path, config, connection string
}

// localTarget reads the target from the files. It does not evaluate the
// config, because a config that changed is code that no person ran yet.
func (r *runner) localTarget() (localTarget, error) {
	path, err := config.Find(r.directory)
	if err != nil {
		return localTarget{}, err
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return localTarget{}, err
	}
	directory := filepath.Dir(path)
	variable, err := envfile.DetectSandbox(directory)
	if err != nil {
		return localTarget{}, err
	}
	connection, _, err := envfile.ReadConnection(filepath.Join(directory, environmentFiles["sandbox"]), variable)
	return localTarget{path: path, config: string(contents), connection: connection}, err
}

// waitForFirstMessage polls the Sandbox activation of project until a device
// connected and a managed message was acknowledged. target and baseline are
// the local files and the snapshot of the checks, and baseline shows no
// acknowledgment. The control API gives no time for an acknowledgment, so only
// one that is absent from baseline is new.
//
// A transient failure keeps baseline and polls again later. A refusal ends the
// wait. So does a change of the organization, the local files, the connection,
// or the recovery generation, because an acknowledgment is then not about the
// Sandbox of baseline. A reset replaces the connection, and its generation can
// start at 1 again. A recovery keeps the connection and changes the
// generation. Each poll sends each request once, so pollDelay sets the load on
// a control API that fails. Each poll resolves the session again, which sees
// oe org switch in another terminal and refreshes a session that expires.
func (r *runner) waitForFirstMessage(ctx context.Context, access credential.Credential, project string, target localTarget, baseline control.Activation, timeout time.Duration) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	organization := credential.ClaimsOf(access.AccessToken).Organization
	poll := func() (control.Activation, error) {
		// The wait accepts a new session of the same organization.
		r.session = credential.Credential{}
		current, err := r.access(waitCtx, "", false)
		if err != nil {
			return control.Activation{}, err
		}
		if credential.ClaimsOf(current.AccessToken).Organization != organization {
			return control.Activation{}, waitInvalidated("the session moved to another organization")
		}
		request := control.CredentialRequest{AccessToken: current.AccessToken, SingleAttempt: true}
		state, err := r.getActivation(waitCtx, request, project)
		if err != nil {
			return control.Activation{}, err
		}
		// An older console names no connection in its activation, so only the
		// project read shows that a reset replaced the Sandbox.
		if baseline.SignalProtocolRelayURL == "" && state.SignalProtocolRelayURL == "" && hasFirstMessage(state) {
			latest, err := r.readFullProject(waitCtx, request, project)
			if err != nil {
				return control.Activation{}, err
			}
			if latest.Sandbox == nil || latest.Sandbox.SignalProtocolRelayURL != target.connection {
				return control.Activation{}, connectionStale("sandbox")
			}
		}
		if latest, err := r.localTarget(); err != nil || latest != target {
			return control.Activation{}, waitInvalidated("the local project config or its Sandbox connection changed")
		}
		return state, nil
	}
	failures := 0
	var failure error
	for {
		if err := r.sleep(waitCtx, pollDelay(failures)); err != nil {
			return firstMessageTimeout(ctx, waitCtx, timeout, err, failure)
		}
		state, err := poll()
		switch {
		case err != nil && waitCtx.Err() != nil:
			return firstMessageTimeout(ctx, waitCtx, timeout, err, failure)
		case control.IsTransient(err), errors.Is(err, credential.ErrSessionChanged), errors.Is(err, credential.ErrSessionBusy):
			// After a session change, the next poll reads the new session.
			failures++
			failure = err
			continue
		case err != nil:
			return err
		case state.SignalProtocolRelayURL != "" && baseline.SignalProtocolRelayURL != "" && state.SignalProtocolRelayURL != baseline.SignalProtocolRelayURL:
			return connectionStale("sandbox")
		case state.SignalProtocolRelayURL != baseline.SignalProtocolRelayURL:
			return waitInvalidated("the control API changed its activation contract")
		case state.RecoveryGeneration != baseline.RecoveryGeneration:
			return waitInvalidated("the Sandbox was recovered to a new generation")
		case hasFirstMessage(state):
			// The request ran with the earlier session. Check only local state
			// before reporting success, without refreshing or calling the API.
			profile, err := credential.Profile(r.controlURL)
			if err != nil {
				return err
			}
			latest, err := credential.Resolve(r.store, profile, r.getenv)
			if err != nil || credential.ClaimsOf(latest.AccessToken).Organization != organization {
				return waitInvalidated("the session changed while checking the acknowledgment")
			}
			if err := waitCtx.Err(); err != nil {
				return firstMessageTimeout(ctx, waitCtx, timeout, err, nil)
			}
			return nil
		}
		failures, failure = 0, nil
	}
}

// hasFirstMessage reports whether a device connected and a managed message was
// acknowledged.
func hasFirstMessage(state control.Activation) bool {
	return state.FirstDevice != nil && *state.FirstDevice && state.FirstAcknowledged != nil && *state.FirstAcknowledged
}

const (
	pollInterval    = 2 * time.Second
	maximumPollWait = 30 * time.Second
)

// pollDelay is the pause before the next poll. After consecutive failures it
// grows to maximumPollWait, and its random half spreads the polls of many
// waits that the same outage hit.
func pollDelay(failures int) time.Duration {
	if failures == 0 {
		return pollInterval
	}
	ceiling := min(pollInterval<<min(failures, 4), maximumPollWait)
	return ceiling/2 + rand.N(ceiling/2)
}

// waitInvalidated ends a wait whose baseline is about another target. A new
// run of the checks takes a new baseline.
func waitInvalidated(reason string) *problem {
	return &problem{
		code: "FIRST_MESSAGE_WAIT_INVALIDATED", exit: exitFailure, next: "oe doctor",
		message: reason + " during the wait, so an acknowledgment would not prove the message that this wait expects",
	}
}

// firstMessageTimeout gives the end of the wait its own code. The wait ends
// when waitCtx reaches its deadline while the run itself goes on. That
// failure is temporary, so classify names the same command as next. Any other
// failure stays as it is. lastFailure is the failure of the last poll, if it
// failed: the caller then knows that a message can have arrived unseen.
func firstMessageTimeout(ctx, waitCtx context.Context, timeout time.Duration, err, lastFailure error) error {
	if ctx.Err() != nil || !(errors.Is(err, context.DeadlineExceeded) || errors.Is(waitCtx.Err(), context.DeadlineExceeded)) {
		return err
	}
	message := fmt.Sprintf("no managed message was acknowledged within %s; send a message from the app, then run the command again", timeout)
	if lastFailure != nil {
		message = fmt.Sprintf("no acknowledgment was seen within %s, and the last read of the activation failed (%v); run the command again", timeout, lastFailure)
	}
	return &problem{code: "FIRST_MESSAGE_TIMED_OUT", exit: exitTemporary, cause: err, message: message}
}
