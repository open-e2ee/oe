package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/envvar"
)

var validSandboxResetOperationID = regexp.MustCompile(`^[A-Za-z0-9_-]{8,96}$`)

func (r *runner) projectResetSandbox(ctx context.Context, args []string) error {
	flags := newFlags("project reset-sandbox")
	yes := flags.Bool("yes", false, "")
	dryRun := flags.Bool("dry-run", false, "")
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
	slug := ""
	if len(positional) == 1 {
		slug = positional[0]
	} else {
		_, value, err := r.loadConfig()
		if err != nil {
			return err
		}
		slug = value.Project
	}
	operationID, suppliedOperationID, err := sandboxResetOperationID(r.getenv)
	if err != nil {
		return usageError("project", err.Error())
	}
	access, err := r.access(ctx, "project:write", false)
	if err != nil {
		return err
	}
	project, err := r.getProject(ctx, access, slug)
	if err != nil {
		return err
	}
	if project.Slug != slug {
		return &problem{
			code:    "PROJECT_MISMATCH",
			exit:    exitFailure,
			message: fmt.Sprintf("control API returned project %q when %q was requested; refusing to reset Sandbox", project.Slug, slug),
			data:    map[string]any{"requestedProject": slug, "returnedProject": project.Slug},
		}
	}
	environment := environmentOf(project, "sandbox")
	// An interrupted reset can temporarily omit Sandbox after Relay clears the
	// old directory binding; allow confirmed retries carrying an explicit
	// operation ID to reach the reset endpoint directly.
	if (environment == nil || environment.SignalProtocolRelayURL == "") && !(suppliedOperationID && *yes && !*dryRun) {
		return r.environmentNotActive(slug, project.Writer, "sandbox")
	}
	if *dryRun {
		text := fmt.Sprintf("Dry run: would reset Sandbox for %s, permanently delete Sandbox accounts and queued messages, rotate its Sandbox connection URL, and leave Production untouched.", slug)
		return r.out.Success("project reset-sandbox", text, map[string]any{
			"dryRun":      true,
			"project":     slug,
			"environment": "sandbox",
		})
	}
	if !*yes {
		if r.underAgent || !r.interactive() {
			return &problem{
				code:    "CONFIRMATION_REQUIRED",
				exit:    exitPersonAction,
				next:    "oe project reset-sandbox " + slug + " --yes",
				message: "Resetting Sandbox permanently deletes all Sandbox accounts, devices, and queued messages and rotates the Sandbox connection URL. Re-run with --yes to confirm.",
				data:    map[string]any{"project": slug, "environment": "sandbox"},
			}
		}
		fmt.Fprintf(r.errOut, "Reset Sandbox for %s? This permanently deletes Sandbox accounts, devices, and messages and rotates the Sandbox connection URL. Production stays untouched. [y/N]: ", slug)
		line, readErr := bufio.NewReader(r.in).ReadString('\n')
		if readErr != nil || !strings.EqualFold(strings.TrimSpace(line), "y") && !strings.EqualFold(strings.TrimSpace(line), "yes") {
			return &problem{
				code:    "CANCELED",
				exit:    exitPersonAction,
				next:    "oe project reset-sandbox " + slug + " --yes",
				message: "Sandbox reset canceled.",
			}
		}
	}
	result, err := r.api.ResetSandbox(ctx, control.CredentialRequest{
		AccessToken: access.AccessToken,
		OperationID: operationID,
	}, slug, control.SandboxResetRequest{
		Confirmed:   true,
		OperationID: operationID,
	})
	if err != nil {
		return sandboxResetRetryProblem(err, slug, operationID)
	}
	next := linkCommand(result.ProjectSlug, "")
	if project.ProjectHandle != "" {
		next = linkCommand(result.ProjectSlug, "", "--dry-run")
	}
	text := fmt.Sprintf(
		"Reset Sandbox for %s.\nNew Sandbox connection: %s\nNew Relay scope ID: %s\nRun `%s` and follow the link instructions to refresh .env.local. Then select the new Sandbox identity source.",
		result.ProjectSlug,
		result.ConnectionURL,
		result.SignalProtocolRelayScopeID,
		next,
	)
	return r.out.Success("project reset-sandbox", text, map[string]any{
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

func sandboxResetRetryProblem(err error, slug, operationID string) error {
	classified := classify(err, "oe project reset-sandbox "+slug+" --yes", "sandbox")
	if classified.exit != exitTemporary && classified.code != "COMMAND_FAILED" {
		return err
	}
	retryCommand := fmt.Sprintf("%s=%s oe project reset-sandbox %s --yes", envvar.OperationID.Current, operationID, slug)
	data := map[string]any{
		"project":     slug,
		"environment": "sandbox",
		"operationId": operationID,
	}
	for key, value := range classified.data {
		data[key] = value
	}
	return &problem{
		code:    classified.code,
		exit:    classified.exit,
		next:    retryCommand,
		message: fmt.Sprintf("%s Reuse operation ID %s to retry safely without resetting Sandbox twice.", classified.message, operationID),
		data:    data,
	}
}
