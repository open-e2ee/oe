package app

import (
	"context"
	"fmt"

	"github.com/open-e2ee/oe/internal/binding"
	"github.com/open-e2ee/oe/internal/config"
	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
)

// conversionSteps say how a file in the config-v2.json form becomes one that
// can hold a target.
const conversionSteps = "To bind this directory, rename relay to signalRelay and relayReceipts to signalRelayReceipts in " + config.Filename

// readTarget reads project and its target. The target is nil only when the
// server predates it. A read that names another project, or a project with no
// active Sandbox, proves nothing.
func (r *runner) readTarget(ctx context.Context, access credential.Credential, slug string) (control.Project, *binding.Target, error) {
	project, err := r.getProject(ctx, access, slug)
	if err != nil {
		return control.Project{}, nil, err
	}
	target := project.Target()
	if project.ProjectHandle != "" && (target == nil || project.Slug != slug) {
		return control.Project{}, nil, &problem{
			code: "TARGET_UNVERIFIED", exit: exitFailure,
			message: fmt.Sprintf("the server did not name project %s with an active Sandbox, so oe cannot verify the target; nothing was changed", slug),
		}
	}
	return project, target, nil
}

func linkCommand(slug, variable string, flags ...string) string {
	args := append([]string{"link", slug}, flags...)
	if variable != "" {
		args = append(args, "--env-var", variable)
	}
	return commandLine(args)
}

// linkRequest is what decides whether oe link can bind a directory to the
// target of a project read.
type linkRequest struct {
	organization string
	slug         string
	found        bool // the directory has a config, which is value
	value        config.Config
	requested    *binding.Target
	existingEnv  bool   // there are env files but no config
	token        string // confirmation for this config and the requested target
	confirmation string
	dryRun       bool
	preview      string // the dry run that names the confirmation
}

// bind reports whether the run binds the directory to the requested target.
// A directory that has a config moves only with the confirmation of that
// target: --yes and a prompt never move it. A refusal comes before every
// write.
func (l linkRequest) bind() (bool, error) {
	current := l.value.Target
	refuse := func(code, message string) (bool, error) {
		return false, &problem{code: code, exit: exitUsage, next: l.preview, message: message, data: l.data()}
	}
	switch {
	case l.requested == nil && (current != nil || l.confirmation != ""):
		return false, l.targetMismatch()
	case l.requested == nil:
		return false, nil
	case l.found && l.value.Format == config.FormatV2:
		if l.dryRun && l.confirmation == "" && l.slug == l.value.Project {
			return false, nil
		}
		return refuse("CONFIG_CONVERSION_REQUIRED", fmt.Sprintf("%s cannot hold a target yet. %s, then run %s.", config.Filename, conversionSteps, l.preview))
	case l.confirmation != "" && l.confirmation != l.token:
		return refuse("TARGET_CONFIRMATION_STALE", "The local config or the requested target changed. Review the link again with "+l.preview+".")
	case l.slug == l.value.Project && l.requested.Equal(current):
		return false, nil
	case !l.found && !l.existingEnv, l.confirmation != "", l.dryRun:
		return true, nil
	}
	return false, l.targetMismatch()
}

// A sync checks only its selected environments. It can never grant consent
// to link a different target, even during a dry run.
func (l linkRequest) targetMismatch() *problem {
	if l.requested == nil {
		return &problem{
			code: "TARGET_UNVERIFIED", exit: exitFailure, data: l.data(),
			message: fmt.Sprintf("the server does not name the target of project %s, so oe cannot verify it; nothing was changed", l.slug),
		}
	}
	return &problem{
		code: "TARGET_CONFIRMATION_REQUIRED", exit: exitUsage, next: l.preview, data: l.data(),
		message: fmt.Sprintf("Review %s before linking this directory. Run %s. --yes cannot confirm the target.", l.describe(), l.preview),
	}
}

// describe names the requested target for a person.
func (l linkRequest) describe() string {
	organization := "the signed-in organization"
	if l.organization != "" {
		organization = "organization " + l.organization
	}
	return fmt.Sprintf("project %s in %s (%s)", l.slug, organization, describeTarget(l.requested))
}

func describeTarget(t *binding.Target) string {
	if t == nil {
		return "unbound"
	}
	production := "not active"
	if t.ProductionVersion != nil {
		production = string(*t.ProductionVersion)
	}
	return fmt.Sprintf("%s, Sandbox %s, Production %s", t.ProjectHandle, t.SandboxVersion, production)
}

func (l linkRequest) data() map[string]any {
	data := map[string]any{"project": l.slug, "target": map[string]any{"current": l.value.Target, "requested": l.requested}}
	if l.organization != "" {
		data["organization"] = map[string]any{"id": l.organization}
	}
	if l.found {
		data["config"], data["linkedProject"] = config.Filename, l.value.Project
	}
	return data
}
