package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
)

// maxSlugLength is the longest project slug that the control API accepts.
const maxSlugLength = 63

// reportURL is the page where a person reports a defect of oe or of the
// service that it reads.
const reportURL = "https://github.com/open-e2ee/oe/issues"

// validSlug reports whether value is a project slug: lowercase letters,
// digits, and single hyphens, at most maxSlugLength long.
func validSlug(value string) bool {
	return value != "" && slug(value) == value && len(value) <= maxSlugLength
}

// readProject reads project with a session that can read projects.
func (r *runner) readProject(ctx context.Context, project string) (control.Project, error) {
	access, err := r.access(ctx, "project:read", false)
	if err != nil {
		return control.Project{}, err
	}
	return r.getProject(ctx, access, project)
}

// getProject reads project with the refusals of readNamedProject.
func (r *runner) getProject(ctx context.Context, access credential.Credential, project string) (control.Project, error) {
	return readNamedProject(ctx, r, access, project, r.api.GetProject)
}

// getActivation reads the Sandbox snapshot of project with the refusals of
// readNamedProject. It needs no Production or billing read.
func (r *runner) getActivation(ctx context.Context, access credential.Credential, project string) (control.Activation, error) {
	return readNamedProject(ctx, r, access, project, r.api.Activation)
}

// once is read without the immediate retries of the control client.
func once[T any](read func(context.Context, control.CredentialRequest, string) (T, error)) func(context.Context, control.CredentialRequest, string) (T, error) {
	return func(ctx context.Context, request control.CredentialRequest, project string) (T, error) {
		request.SingleAttempt = true
		return read(ctx, request, project)
	}
}

// readNamedProject calls read for project and gives each failure to find the
// project a code and the command that lists the projects. A value that is not
// a slug fails before the read with PROJECT_INVALID. The control API refuses
// a project that the session cannot read with PROJECT_NOT_FOUND. It refuses a
// slug that it cannot read for another reason with CONTROL_CONFLICT, so the
// project list tells the two cases apart: a project that is not in the list
// is not found. The control API also uses CONTROL_CONFLICT for a project that
// it is deleting or that cannot take a request yet, and the code does not
// tell those apart from a record that the service holds in an inconsistent
// state. So a listed project that the read refuses keeps its code, its
// message says to report the refusal only when a retry gets it again, and its
// action names the page where a person reports it. No oe command repairs such
// a record.
func readNamedProject[T any](
	ctx context.Context, r *runner, access credential.Credential, project string,
	read func(context.Context, control.CredentialRequest, string) (T, error),
) (T, error) {
	var none T
	if !validSlug(project) {
		return none, &problem{
			code: "PROJECT_INVALID", exit: exitUsage, next: "oe project list", data: map[string]any{"project": project},
			message: fmt.Sprintf("%q is not a project slug; a slug has at most %d lowercase letters, digits, and single hyphens", project, maxSlugLength),
		}
	}
	request := control.CredentialRequest{AccessToken: access.AccessToken}
	value, err := read(ctx, request, project)
	refusal, ok := errors.AsType[*control.APIError](err)
	if !ok || (refusal.Code != "PROJECT_NOT_FOUND" && refusal.Code != "CONTROL_CONFLICT") {
		return value, err
	}
	// A person with more than one organization may have the project in
	// another one. A failed session read leaves the message as it is.
	notFound := func() error {
		failure := &problem{
			code: "PROJECT_NOT_FOUND", exit: exitFailure, next: "oe project list", cause: err, data: map[string]any{"project": project},
			message: fmt.Sprintf("project %s was not found, or this account has no access to it", project),
		}
		if identity, sessionErr := r.api.Session(ctx, request); sessionErr == nil && identity.OrganizationCount > 1 {
			failure.message += ", or it belongs to another organization; run oe org list"
		}
		return failure
	}
	if refusal.Code == "PROJECT_NOT_FOUND" {
		return none, notFound()
	}
	projects, listErr := r.api.ListProjects(ctx, request)
	if listErr != nil {
		return none, err
	}
	for _, listed := range projects {
		if listed.Slug == project {
			return none, &problem{
				code: refusal.Code, exit: exitFailure, cause: err,
				actionURL: reportURL, actionReason: "report",
				data: map[string]any{"project": project, "listed": true},
				message: fmt.Sprintf("project %s is in the project list, but the control API refused to read it (%s); "+
					"when a retry gets the same refusal, the service holds an inconsistent record of the project that no oe command repairs, "+
					"so report the project slug and this error at %s", project, strings.TrimSuffix(refusal.Message, "."), reportURL),
			}
		}
	}
	return none, notFound()
}
