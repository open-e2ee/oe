package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"strings"

	"github.com/open-e2ee/oe/internal/binding"
	"github.com/open-e2ee/oe/internal/config"
	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/envvar"
)

var validSandboxResetOperationID = regexp.MustCompile(`^[A-Za-z0-9_-]{8,96}$`)

// projectResetSandbox resets the Sandbox that the config of the directory
// names. The request names that Sandbox too, so the server refuses it when
// another reset came first. A repeat of a lost reset names the first target
// itself and reads neither the config nor the project, because both can name
// a newer Sandbox by then.
func (r *runner) projectResetSandbox(ctx context.Context, args []string) error {
	flags := newFlags("project reset-sandbox")
	yes := flags.Bool("yes", false, "")
	dryRun := flags.Bool("dry-run", false, "")
	var expected *control.ExpectedTarget
	flags.Func("retry-target", "", func(value string) (err error) {
		expected, err = parseSandboxResetTarget(value)
		return err
	})
	positional, err := parseMixedArguments(flags, "project", args)
	if err != nil {
		return err
	}
	if len(positional) > 1 {
		return usageError("project", "project reset-sandbox takes at most one project slug")
	}
	if r.environment != "sandbox" {
		return usageError("project", "project reset-sandbox is available only in Sandbox; use --env sandbox")
	}
	operationID, suppliedOperationID, err := sandboxResetOperationID(r.getenv)
	if err != nil {
		return usageError("project", err.Error())
	}
	retry := expected != nil
	var value config.Config
	switch {
	case retry && (!suppliedOperationID || len(positional) == 0 || !*yes || *dryRun):
		return usageError("project", fmt.Sprintf("--retry-target repeats one reset: it needs PROJECT, --yes, and %s, and takes no --dry-run. Use the retry command that the reset printed", envvar.OperationID.Current))
	case retry:
		value.Project = positional[0]
	case suppliedOperationID:
		return usageError("project", fmt.Sprintf("%s repeats a reset only with the --retry-target of that reset. Use the retry command that the reset printed, or unset %[1]s to start a new reset", envvar.OperationID.Current))
	default:
		if value, err = r.sandboxResetConfig(positional); err != nil {
			return err
		}
	}
	slug := value.Project
	access, err := r.access(ctx, "project:write", false)
	if err != nil {
		return err
	}
	if !retry {
		_, scope, err := r.syncTarget(ctx, access, value, []string{"sandbox"}, *dryRun)
		if err != nil {
			return err
		}
		if scope.requested == nil {
			return scope.targetMismatch()
		}
		if *dryRun {
			notice, next := previewNotice(scope)
			text := fmt.Sprintf("Dry run: would reset Sandbox for %s, permanently delete Sandbox accounts and queued messages, rotate its Sandbox connection URL, and leave Production untouched.%s", slug, notice)
			data := sandboxResetData(scope)
			data["dryRun"] = true
			return r.out.SuccessNext("project reset-sandbox", text, next, data)
		}
		if !*yes {
			if err := r.confirmSandboxReset(scope); err != nil {
				return err
			}
		}
		expected = expectedTarget(value.Target, "sandbox")
	}
	result, err := r.api.ResetSandbox(ctx, control.CredentialRequest{
		AccessToken: access.AccessToken,
		OperationID: operationID,
	}, slug, control.SandboxResetRequest{
		Confirmed:      true,
		OperationID:    operationID,
		ExpectedTarget: expected,
	})
	if err != nil {
		return sandboxResetFailure(err, slug, operationID, expected)
	}
	next := linkCommand(result.ProjectSlug, "", "--dry-run")
	text := fmt.Sprintf(
		"Reset Sandbox for %s.\nNew Sandbox connection: %s\nNew Relay scope ID: %s\nCheck the link preview and follow its instructions to refresh .env.local. Then select the new Sandbox identity source.",
		result.ProjectSlug,
		result.ConnectionURL,
		result.SignalProtocolRelayScopeID,
	)
	return r.out.SuccessNext("project reset-sandbox", text, next, map[string]any{
		"project":                    result.ProjectSlug,
		"environment":                result.Environment,
		"publishableKey":             result.PublishableKey,
		"signalRelayScopeId":         result.SignalProtocolRelayScopeID,
		"previousPublishableKey":     result.PreviousPublishableKey,
		"previousSignalRelayScopeId": result.PreviousSignalRelayScopeID,
		"connectionUrl":              result.ConnectionURL,
		"next":                       next,
	})
}

// sandboxResetConfig reads the config of the directory. A project that the
// directory is not linked to is refused before a request.
func (r *runner) sandboxResetConfig(positional []string) (config.Config, error) {
	_, value, err := r.loadConfig()
	if len(positional) == 0 || err == nil && positional[0] == value.Project {
		return value, err
	}
	slug, linked := positional[0], "linked to project "+value.Project
	if err != nil {
		if missing, ok := errors.AsType[*problem](err); !ok || missing.code != "CONFIG_NOT_FOUND" {
			return config.Config{}, err
		}
		linked = "not linked to a project"
	}
	preview := linkCommand(slug, "", "--dry-run")
	return config.Config{}, &problem{
		code: "TARGET_CONFIRMATION_REQUIRED", exit: exitUsage, next: preview,
		message: fmt.Sprintf("This directory is %s, so oe did not reset Sandbox for %s. Run the reset in the directory that is linked to %[2]s, or run %[3]s to review the target and link a directory. --yes does not confirm another target.", linked, slug, preview),
		data:    map[string]any{"project": slug, "environment": "sandbox"},
	}
}

// confirmSandboxReset asks a person to accept the loss of the named Sandbox.
func (r *runner) confirmSandboxReset(scope linkRequest) error {
	next := commandLine([]string{"project", "reset-sandbox", scope.slug, "--yes"})
	if r.underAgent || !r.interactive() {
		return &problem{
			code: "CONFIRMATION_REQUIRED", exit: exitPersonAction, next: next, data: sandboxResetData(scope),
			message: fmt.Sprintf("Resetting Sandbox for %s permanently deletes all Sandbox accounts, devices, and queued messages and rotates the Sandbox connection URL. Re-run with --yes to confirm.", scope.describe()),
		}
	}
	fmt.Fprintf(r.errOut, "Reset Sandbox for %s? This permanently deletes Sandbox accounts, devices, and messages and rotates the Sandbox connection URL. Production stays untouched. [y/N]: ", scope.describe())
	line, err := bufio.NewReader(r.in).ReadString('\n')
	if answer := strings.ToLower(strings.TrimSpace(line)); err != nil || answer != "y" && answer != "yes" {
		return &problem{code: "CANCELED", exit: exitPersonAction, next: next, message: "Sandbox reset canceled."}
	}
	return nil
}

func sandboxResetData(scope linkRequest) map[string]any {
	data := scope.data()
	data["environment"] = "sandbox"
	return data
}

// parseSandboxResetTarget reads the HANDLE:VERSION that a retry command names.
func parseSandboxResetTarget(value string) (*control.ExpectedTarget, error) {
	handle, version, _ := strings.Cut(value, ":")
	target := binding.Target{ProjectHandle: binding.ProjectHandle(handle), SandboxVersion: binding.EnvironmentVersion(version)}
	if !target.ProjectHandle.Valid() || !target.SandboxVersion.Valid() {
		return nil, errors.New("use the retry command that the reset printed")
	}
	return expectedTarget(&target, "sandbox"), nil
}

func sandboxResetOperationID(getenv func(string) string) (string, bool, error) {
	if supplied := strings.TrimSpace(getenv(envvar.OperationID.Current)); supplied != "" {
		if !validSandboxResetOperationID.MatchString(supplied) {
			return "", false, fmt.Errorf("%s must be 8 to 96 ASCII letters, digits, hyphens, or underscores", envvar.OperationID.Current)
		}
		return supplied, true, nil
	}
	var bytes [16]byte
	_, _ = rand.Read(bytes[:])
	return "oe_sbx_reset_" + hex.EncodeToString(bytes[:]), false, nil
}

// sandboxResetFailure gives the failure of a reset that oe sent. The answer
// can be lost after the reset applied, so data always holds the one command
// that repeats it: the same operation ID with the same target.
func sandboxResetFailure(err error, slug, operationID string, target *control.ExpectedTarget) error {
	retry := envvar.OperationID.Current + "=" + operationID + " " + commandLine([]string{
		"project", "reset-sandbox", slug, "--retry-target", string(target.ProjectHandle) + ":" + string(*target.EnvironmentVersion), "--yes",
	})
	failure := classify(err, retry, "sandbox")
	refusal, refused := errors.AsType[*control.APIError](err)
	switch {
	case failure.code == "PLAN_STALE" || failure.code == "CONTROL_CONFLICT":
		failure.next = linkCommand(slug, "", "--dry-run")
		failure.message += fmt.Sprintf(". The server refused to reset the Sandbox that this directory or retry names. Run %s to review the current target. A server that cannot check the target also refuses, and oe never resets without that check", failure.next)
	case !refused || failure.exit == exitTemporary || refusal.Status >= http.StatusInternalServerError:
		failure.next = retry
		failure.message += ". This reset may have applied. Run the retry command to get its result; it cannot reset a newer Sandbox: " + retry
	default:
		failure.message += ". After you fix this, repeat the same reset with: " + retry
	}
	data := map[string]any{"project": slug, "environment": "sandbox", "operationId": operationID}
	maps.Copy(data, failure.data)
	data["retry"] = retry
	failure.data = data
	return failure
}
