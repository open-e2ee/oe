package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/envvar"
)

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
	access, err := r.access(ctx, "project:write", false)
	if err != nil {
		return err
	}
	project, err := r.getProject(ctx, access, slug)
	if err != nil {
		return err
	}
	environment := environmentOf(project, "sandbox")
	if environment == nil || environment.SignalProtocolRelayURL == "" {
		return r.environmentNotActive(project.Slug, project.Writer, "sandbox")
	}
	if *dryRun {
		text := fmt.Sprintf("Dry run: would reset Sandbox for %s, permanently delete Sandbox accounts and queued messages, rotate its Sandbox connection URL, and leave Production untouched.", project.Slug)
		return r.out.Success("project reset-sandbox", text, map[string]any{
			"dryRun":      true,
			"project":     project.Slug,
			"environment": "sandbox",
		})
	}
	if !*yes {
		if r.underAgent || !r.interactive() {
			return &problem{
				code:    "CONFIRMATION_REQUIRED",
				exit:    exitPersonAction,
				next:    "oe project reset-sandbox " + project.Slug + " --yes",
				message: "Resetting Sandbox permanently deletes all Sandbox accounts, devices, and queued messages and rotates the Sandbox connection URL. Re-run with --yes to confirm.",
				data:    map[string]any{"project": project.Slug, "environment": "sandbox"},
			}
		}
		fmt.Fprintf(r.errOut, "Reset Sandbox for %s? This permanently deletes Sandbox accounts, devices, and messages and rotates the Sandbox connection URL. Production stays untouched. [y/N]: ", project.Slug)
		line, readErr := bufio.NewReader(r.in).ReadString('\n')
		if readErr != nil || !strings.EqualFold(strings.TrimSpace(line), "y") && !strings.EqualFold(strings.TrimSpace(line), "yes") {
			return &problem{
				code:    "CANCELED",
				exit:    exitPersonAction,
				next:    "oe project reset-sandbox " + project.Slug + " --yes",
				message: "Sandbox reset canceled.",
			}
		}
	}
	operationID := sandboxResetOperationID(r.getenv)
	result, err := r.api.ResetSandbox(ctx, control.CredentialRequest{
		AccessToken: access.AccessToken,
		OperationID: operationID,
	}, project.Slug, control.SandboxResetRequest{
		Confirmed:   true,
		OperationID: operationID,
	})
	if err != nil {
		return err
	}
	text := fmt.Sprintf(
		"Reset Sandbox for %s.\nNew Sandbox connection: %s\nNew Relay scope ID: %s\nRun `oe link` to refresh your local .env.local file, then select your new Sandbox identity source.",
		result.ProjectSlug,
		result.ConnectionURL,
		result.SignalProtocolRelayScopeID,
	)
	return r.out.Success("project reset-sandbox", text, map[string]any{
		"project":                    result.ProjectSlug,
		"environment":                result.Environment,
		"publishableKey":             result.PublishableKey,
		"signalRelayScopeId":         result.SignalProtocolRelayScopeID,
		"previousPublishableKey":     result.PreviousPublishableKey,
		"previousSignalRelayScopeId": result.PreviousSignalRelayScopeID,
		"connectionUrl":              result.ConnectionURL,
		"next":                       "oe link",
	})
}

func sandboxResetOperationID(getenv func(string) string) string {
	if supplied := strings.TrimSpace(getenv(envvar.OperationID.Current)); supplied != "" {
		return supplied
	}
	var bytes [16]byte
	_, _ = rand.Read(bytes[:])
	return "oe_sbx_reset_" + hex.EncodeToString(bytes[:])
}
