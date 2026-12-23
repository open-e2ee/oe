package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/open-e2ee/oe/internal/binding"
	"github.com/open-e2ee/oe/internal/config"
	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
	"github.com/open-e2ee/oe/internal/envfile"
	"github.com/open-e2ee/oe/internal/envvar"
	"github.com/open-e2ee/oe/internal/output"
	"github.com/open-e2ee/oe/internal/projectlock"
)

// signalRelayFields are the fields of a Relay policy, in the order of the file.
var signalRelayFields = []string{"deliveryRetention", "attachmentRetention", "signalRelayReceipts"}

// A person's push waits this long for a card, and reads the project at this
// interval while it waits.
const (
	cardWait     = 30 * time.Minute
	cardInterval = 5 * time.Second
)

// activationChange is the plan change that activates Production.
const activationChange = "production.activation"

func (r *runner) config(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageError("config", "name a config command: push or pull")
	}
	switch args[0] {
	case "push":
		return r.configPush(ctx, args[1:])
	case "pull":
		return r.configPull(ctx, args[1:])
	default:
		return usageError("config", fmt.Sprintf("unknown config command %q", args[0]))
	}
}

// loadConfigSource loads the config and gives the bytes that a write compares
// with the file under the lock. The bytes come first, so a change between the
// two reads stops the write.
func (r *runner) loadConfigSource() (path string, value config.Config, source []byte, err error) {
	path, err = r.configPath()
	if err != nil {
		return
	}
	source, err = os.ReadFile(path)
	if err != nil {
		return
	}
	path, value, err = loadConfigAt(path)
	return path, value, source, err
}

// lockConfig locks the project of the config at path. oe link can bind the
// directory to another target while this run waits, so the lock holds only for
// the file that the run read.
func lockConfig(ctx context.Context, path string, source []byte, command string) (*projectlock.Lock, error) {
	lock, err := lockProject(ctx, filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	latest, err := os.ReadFile(path)
	if err == nil && !bytes.Equal(latest, source) {
		err = &problem{
			code: "CONFIG_CHANGED", exit: exitFailure, next: command + " --dry-run",
			message: config.Filename + " changed while " + command + " ran; nothing was changed",
		}
	}
	if err != nil {
		lock.Release()
		return nil, err
	}
	return lock, nil
}

// expectedTarget is the part of target that a request for environment names.
// It is nil when target is nil.
func expectedTarget(target *binding.Target, environment string) *control.ExpectedTarget {
	if target == nil {
		return nil
	}
	if environment == "production" {
		return &control.ExpectedTarget{ProjectHandle: target.ProjectHandle, EnvironmentVersion: target.ProductionVersion}
	}
	return &control.ExpectedTarget{ProjectHandle: target.ProjectHandle, EnvironmentVersion: &target.SandboxVersion}
}

// syncScope is the target of a config sync, with the target of the config as
// the requested one.
func syncScope(access credential.Credential, value config.Config) linkRequest {
	return linkRequest{
		organization: credential.ClaimsOf(access.AccessToken).Organization, slug: value.Project, found: true, value: value,
		requested: value.Target, preview: linkCommand(value.Project, "", "--dry-run"),
	}
}

// syncTarget reads the project of the config and refuses a run whose
// environments have another target than the config names. A directory with no
// target can only preview a sync with a server that names one. When neither
// side names a target, the requested target is nil and the sync stays unbound.
// Every caller runs it before the first effect, so a refusal changes nothing.
func (r *runner) syncTarget(ctx context.Context, access credential.Credential, value config.Config, environments []string, dryRun bool) (control.Project, linkRequest, error) {
	scope := syncScope(access, value)
	project, requested, err := r.readTarget(ctx, access, value.Project)
	if err != nil {
		return control.Project{}, scope, err
	}
	scope.requested = requested
	matches := !slices.ContainsFunc(environments, func(environment string) bool {
		return !value.Target.Matches(requested, environment)
	})
	switch {
	case matches, value.Target == nil && dryRun:
		return project, scope, nil
	case value.Target != nil:
		return control.Project{}, scope, scope.targetMismatch()
	}
	refusal := &problem{
		code: "TARGET_CONFIRMATION_REQUIRED", exit: exitUsage, next: scope.preview, data: scope.data(),
		message: fmt.Sprintf("the server names %s; nothing was changed.%s --yes does not bind it.", scope.describe(), unboundNotice(scope)),
	}
	if value.Format == config.FormatV2 {
		refusal.code = "CONFIG_CONVERSION_REQUIRED"
	}
	return control.Project{}, scope, refusal
}

// unboundNotice says how to bind the directory of scope.
func unboundNotice(scope linkRequest) string {
	if scope.value.Format == config.FormatV2 {
		return " This directory is not bound to its project. " + conversionSteps + ", then run " + scope.preview + "."
	}
	return " This directory is not bound to its project. Run " + scope.preview + " to review the target and bind it."
}

// previewNotice names the target of a dry run, and gives the command that
// binds a directory that has no target. An unbound sync has neither.
func previewNotice(scope linkRequest) (text, next string) {
	if scope.requested == nil {
		return "", ""
	}
	text = " The target is " + scope.describe() + "."
	if scope.value.Target == nil {
		return text + unboundNotice(scope), scope.preview
	}
	return text, ""
}

// configPull writes the Relay policy of each active environment into
// open-e2ee.config.ts with the fewest changes. An addition needs no consent,
// and a replaced value needs --yes or a person's answer. When a changed value
// is computed in the file, the pull writes nothing and returns every edit
// that a person must make.
func (r *runner) configPull(ctx context.Context, args []string) error {
	flags := newFlags("config pull")
	includeIdentity := flags.Bool("identity", false, "also add public identity to active environment sections")
	yes := flags.Bool("yes", false, "replace values without a prompt")
	dryRun := flags.Bool("dry-run", false, "show the changes and write nothing")
	if err := parseFlags(flags, "config", args); err != nil {
		return err
	}
	path, value, source, err := r.loadConfigSource()
	if err != nil {
		return err
	}
	access, err := r.access(ctx, "project:read", false)
	if err != nil {
		return err
	}
	project, scope, err := r.syncTarget(ctx, access, value, r.shownEnvironments(), *dryRun)
	if err != nil {
		return err
	}
	plan, err := planPull(value, project, r.shownEnvironments())
	if err != nil {
		return err
	}
	notice, bind := "", ""
	if scope.requested != nil {
		plan.scope = scope.data()
	}
	if *dryRun {
		notice, bind = previewNotice(scope)
	}
	command := func(yes bool) string {
		line := "oe config pull"
		if yes {
			line += " --yes"
		}
		if *includeIdentity {
			line += " --identity"
		}
		if r.environmentSelected {
			line += " --env " + r.environment
		}
		return line
	}
	if err := r.planIdentityPull(ctx, value, &plan, *includeIdentity); err != nil {
		return err
	}
	if len(plan.changes) == 0 {
		return r.out.SuccessNext("config pull", config.Filename+" matches the console."+notice, bind, plan.data("", false))
	}
	if err := config.CheckEdit(path, plan.changes...); err != nil {
		failure, ok := errors.AsType[*config.Error](err)
		if !*dryRun || !ok || failure.Code != "CONFIG_EDIT_REQUIRED" {
			return err
		}
		data := plan.data("planned", false)
		data["edits"] = failure.Data["edits"]
		return r.out.SuccessNext("config pull", plan.text("A pull needs these changes, and a person must make some of them:")+"\n"+failure.Message+notice, bind, data)
	}
	if *dryRun {
		text := plan.text("A pull makes these changes:")
		if notice != "" {
			text += "\n" + strings.TrimSpace(notice)
		}
		return r.out.SuccessNext("config pull", text, bind, plan.data("planned", false))
	}
	if plan.replaced > 0 && !*yes {
		next := command(true)
		if access.Source == "environment" || r.mode != output.Text || !r.canPrompt() {
			return &problem{
				code: "CONFIRMATION_REQUIRED", exit: exitUsage, next: next,
				message: fmt.Sprintf("a pull that replaces %d value(s) needs --yes when no person can answer a prompt; review the changes, then run %s", plan.replaced, next),
				data:    plan.data("planned", false),
			}
		}
		fmt.Fprintln(r.errOut, plan.text("A pull makes these changes:"))
		approved, err := askConfirmation(r.in, r.errOut, fmt.Sprintf("Replace %d value(s) in %s?", plan.replaced, config.Filename))
		if err != nil {
			return err
		}
		if !approved {
			return &problem{code: "PULL_CANCELLED", message: "config pull cancelled", exit: exitFailure}
		}
	}
	lock, err := lockConfig(ctx, path, source, command(false))
	if err != nil {
		return err
	}
	defer lock.Release()
	if err := config.Edit(path, plan.changes...); err != nil {
		return err
	}
	return r.out.Success("config pull", plan.text("Pulled the Relay policy into "+config.Filename+":"), plan.data("applied", true))
}

// pullPlan is the changes that a pull makes to open-e2ee.config.ts.
type pullPlan struct {
	names        []string
	environments map[string]*pulledEnvironment
	changes      []config.Change
	// replaced counts the changes that replace a value that the file gives.
	replaced int
	// scope names the target of the pull in the result. It is nil when the
	// pull is unbound.
	scope map[string]any
}

type pulledEnvironment struct {
	Status  string       `json:"status"`
	Reason  string       `json:"reason,omitempty"`
	Changes []pullChange `json:"changes,omitempty"`
}

// pullChange is one value that a pull writes. From is the value that the file
// gives now, and a change that adds a section or an override has none.
type pullChange struct {
	Path   string `json:"path"`
	Action string `json:"action"`
	From   any    `json:"from,omitempty"`
	To     any    `json:"to"`
}

// planPull compares the Relay policy of each named environment with the
// file. A value that the shared policy already gives stays shared, and a
// different value becomes an override in the environment section. The shared
// policy never changes. An inactive environment keeps its section. Each change
// path uses the config-v3.json names, and each displayed path uses the key
// names of the file.
func planPull(value config.Config, project control.Project, names []string) (pullPlan, error) {
	plan := pullPlan{names: names, environments: map[string]*pulledEnvironment{}}
	for _, name := range names {
		remote := environmentOf(project, name)
		if remote == nil || remote.SignalProtocolRelayURL == "" {
			plan.environments[name] = &pulledEnvironment{Status: "skipped", Reason: "inactive"}
			continue
		}
		delivery, err := config.Retention(remote.DeliveryRetentionSeconds)
		if err != nil {
			return pullPlan{}, fmt.Errorf("the %s delivery retention: %w", name, err)
		}
		attachment, err := config.Retention(remote.AttachmentRetentionSeconds)
		if err != nil {
			return pullPlan{}, fmt.Errorf("the %s attachment retention: %w", name, err)
		}
		if remote.SignalProtocolRelayReceipts == nil {
			return pullPlan{}, fmt.Errorf("control API returned no signalRelayReceipts for the %s environment", name)
		}
		server := policyFields(config.SignalProtocolRelayPolicy{
			DeliveryRetention: delivery, AttachmentRetention: attachment, SignalProtocolRelayReceipts: *remote.SignalProtocolRelayReceipts,
		})
		entry := &pulledEnvironment{Status: "unchanged"}
		plan.environments[name] = entry
		section := "environments." + name
		if name == "production" && value.Environments.Production == nil {
			// The file has no section for the environment, so each value that
			// the shared policy does not give is added as an override.
			shared := policyFields(value.SignalProtocolRelay)
			for _, field := range signalRelayFields {
				if server[field] == shared[field] {
					continue
				}
				path := []string{"environments", name, "signalRelay", field}
				entry.Changes = append(entry.Changes, pullChange{Path: value.Format.Path(path...), Action: "add", To: server[field]})
				plan.changes = append(plan.changes, config.Change{Path: path, Value: server[field]})
			}
			if len(entry.Changes) == 0 {
				entry.Changes = []pullChange{{Path: section, Action: "add", To: map[string]any{}}}
				plan.changes = append(plan.changes, config.Change{Path: []string{"environments", name}, Value: map[string]any{}})
			}
			continue
		}
		current, err := value.SignalProtocolRelayPolicyFor(name)
		if err != nil {
			return pullPlan{}, err
		}
		// A new override replaces the shared value that the environment
		// takes now, so it is a replacement too.
		effective := policyFields(current)
		for _, field := range signalRelayFields {
			if server[field] == effective[field] {
				continue
			}
			path := []string{"environments", name, "signalRelay", field}
			entry.Changes = append(entry.Changes, pullChange{Path: value.Format.Path(path...), Action: "replace", From: effective[field], To: server[field]})
			plan.changes = append(plan.changes, config.Change{Path: path, Value: server[field]})
			plan.replaced++
		}
	}
	return plan, nil
}

func policyFields(policy config.SignalProtocolRelayPolicy) map[string]any {
	return map[string]any{
		"deliveryRetention":   policy.DeliveryRetention,
		"attachmentRetention": policy.AttachmentRetention,
		"signalRelayReceipts": policy.SignalProtocolRelayReceipts,
	}
}

// data gives each environment with changes the status, and keeps the status
// of the others.
func (p pullPlan) data(status string, changed bool) map[string]any {
	environments := map[string]any{}
	for name, entry := range p.environments {
		result := *entry
		if len(result.Changes) > 0 {
			result.Status = status
		}
		environments[name] = result
	}
	data := map[string]any{"changed": changed, "environments": environments}
	maps.Copy(data, p.scope)
	return data
}

// text lists the changes under heading, one per line.
func (p pullPlan) text(heading string) string {
	var text strings.Builder
	text.WriteString(heading)
	for _, name := range p.names {
		writeChanges(&text, p.environments[name].Changes)
	}
	return text.String()
}

// writeChanges writes each change on its own line.
func writeChanges(text *strings.Builder, changes []pullChange) {
	for _, change := range changes {
		to, _ := json.Marshal(change.To)
		if change.Action == "add" {
			fmt.Fprintf(text, "\n  add %s: %s", change.Path, to)
			continue
		}
		from, _ := json.Marshal(change.From)
		fmt.Fprintf(text, "\n  replace %s: %s -> %s", change.Path, from, to)
	}
}

// pushEntry is the result of oe config push for one environment. failure is
// set when the environment did not apply, and the run takes the code of the
// first such environment.
type pushEntry struct {
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`
	// Changes is empty, not nil, in an entry without changes. An identity
	// entry has no changes of its own: Retention holds them.
	Changes    []control.Change `json:"changes,omitzero"`
	Revision   string           `json:"revision,omitempty"`
	Activation string           `json:"activation,omitempty"`
	Activated  bool             `json:"activated,omitempty"`
	BlockedBy  string           `json:"blockedBy,omitempty"`
	Reason     string           `json:"reason,omitempty"`
	// Retention and Identity are the two outcomes of an environment whose
	// section declares identity.
	Retention *pushEntry     `json:"retention,omitempty"`
	Identity  map[string]any `json:"identity,omitempty"`
	failure   *problem
}

func (entry *pushEntry) stop(status string, failure *problem) *pushEntry {
	entry.Status, entry.Code, entry.failure = status, failure.code, failure
	return entry
}

// pusher holds one run of oe config push.
type pusher struct {
	r          *runner
	yes        bool
	dryRun     bool
	value      config.Config
	directory  string
	connection envfile.Connection
	access     credential.Credential
	// project is the project read. A bound push has no read before its plans,
	// so it takes the state of Production from the target of the config.
	project control.Project
	// scope holds the target that each plan and deploy names in
	// scope.requested, which is nil when neither side names one.
	scope linkRequest
	// plans holds the plan of each environment that prepare made.
	plans    map[string]control.Plan
	policies map[string]control.SignalProtocolRelayPolicyRequest
	// identity holds the identity options when the config declares identity
	// for an environment of the run, and is nil otherwise.
	identity *identityCommandOptions
	// wrote is true when the run wrote the Production connection file.
	wrote bool
	// activated is true when the run activated a Production that the target of
	// the config names as not active.
	activated bool
}

// configPush applies the environment sections of the config: Sandbox, then
// Production when the file has its section. --env narrows the sections, and
// OPEN_E2EE_ENV does not. A Production change needs --yes or a person's consent. A
// Sandbox failure skips Production, so a policy never reaches Production when
// it did not apply to Sandbox. A section that declares identity applies its
// retention policy and then its identity.
//
// A bound directory sends its target with each plan and deploy, and the server
// compares it, so the push needs no project read. It plans every environment
// before the first effect. A project read decides for an unbound directory.
func (r *runner) configPush(ctx context.Context, args []string) error {
	flags := newFlags("config push")
	yes := flags.Bool("yes", false, "consent to the Production changes")
	dryRun := flags.Bool("dry-run", false, "report the plan and change nothing")
	if err := parseFlags(flags, "config", args); err != nil {
		return err
	}
	path, value, source, err := r.loadConfigSource()
	if err != nil {
		return err
	}
	environments := []string{"sandbox"}
	if value.Environments.Production != nil {
		environments = append(environments, "production")
	}
	if r.environmentSelected {
		environments = []string{r.environment}
	}
	var identityOptions *identityCommandOptions
	if configManagesIdentity(value, environments) {
		identityOptions = &identityCommandOptions{yes: *yes, dryRun: *dryRun}
		// One run can send an identity operation to each environment, so one
		// key cannot repeat it. The identity commands take OPEN_E2EE_OPERATION_ID.
		if r.getenv(envvar.OperationID.Current) != "" {
			return identityCommandProblem("IDENTITY_OPERATION_CONFLICT", "A config push that declares identity takes no OPEN_E2EE_OPERATION_ID. Read an identity operation by its operation ID.", "oe identity operation status --kind selection --env "+r.environment, exitUsage)
		}
	}
	policies := map[string]control.SignalProtocolRelayPolicyRequest{}
	for _, environment := range environments {
		if policies[environment], err = controlPolicy(value, environment); err != nil {
			return err
		}
	}
	directory := filepath.Dir(path)
	// environments ends with Production when the push writes its env file.
	connection, err := detectConnection(directory, environments[len(environments)-1])
	if err != nil {
		return err
	}
	permission := "deploy:write"
	if *dryRun {
		permission = "project:read"
	}
	access, err := r.access(ctx, permission, false)
	if err != nil {
		return err
	}
	scope := syncScope(access, value)
	project := boundProject(value)
	if value.Target == nil {
		if project, scope, err = r.syncTarget(ctx, access, value, environments, *dryRun); err != nil {
			return err
		}
	}
	if project.Writer != "config" {
		if identityOptions != nil {
			return identityCommandProblem("CONSOLE_WRITER", "The Console owns this project's desired policy.", "oe project show", exitFailure)
		}
		return &problem{
			code: "CONSOLE_WRITER", exit: exitFailure,
			message: "project " + project.Slug + " is console-first; change its policy in the console, because oe config push changes nothing",
		}
	}
	push := &pusher{
		r: r, yes: *yes, dryRun: *dryRun, value: value, directory: directory, connection: connection,
		access: access, project: project, scope: scope, plans: map[string]control.Plan{}, policies: policies, identity: identityOptions,
	}
	entries, first := push.prepare(ctx, environments)
	// The lock writes files, so it comes after the last refusal of the target.
	if first == "" && !*dryRun {
		lock, err := lockConfig(ctx, path, source, push.command(false))
		if err != nil {
			return err
		}
		defer lock.Release()
	}
	return push.run(ctx, environments, entries, first)
}

// boundProject is what the config of a bound directory says about its project.
// The server refuses the plan of an environment when this is out of date.
func boundProject(value config.Config) control.Project {
	project := control.Project{Slug: value.Project, Writer: "config"}
	if value.Target != nil && value.Target.ProductionVersion != nil {
		project.Production = &control.ProjectEnvironment{State: control.ProductionActive, EnvironmentVersion: *value.Target.ProductionVersion}
	}
	return project
}

// prepare plans each environment of a push that names a target, so that no
// environment changes when the target of another one is refused. It returns the
// first environment with no plan, and its entry.
func (p *pusher) prepare(ctx context.Context, environments []string) (map[string]*pushEntry, string) {
	entries := map[string]*pushEntry{}
	if p.scope.requested == nil {
		return entries, ""
	}
	for _, environment := range environments {
		plan, err := p.plan(ctx, environment)
		if refusal, ok := errors.AsType[*control.APIError](err); ok && (refusal.Code == "PLAN_STALE" || refusal.Code == "CONTROL_CONFLICT") {
			// A server that predates the target refuses its keys with
			// CONTROL_CONFLICT. One read names the targets of both sides.
			_, _, found := p.r.syncTarget(ctx, p.access, p.value, environments, p.dryRun)
			if _, ok := errors.AsType[*problem](found); ok {
				err = found
			}
		}
		if err == nil && environment == "production" && activates(plan) && p.project.Production == nil {
			// The config does not hold the gates of an activation.
			var project control.Project
			if project, _, err = p.r.syncTarget(ctx, p.access, p.value, environments, p.dryRun); err == nil {
				p.project = project
			}
		}
		if err != nil {
			entry := &pushEntry{Changes: []control.Change{}}
			entries[environment] = entry.stop("failed", classify(err, p.command(p.yes), environment))
			return entries, environment
		}
		p.plans[environment] = plan
	}
	return entries, ""
}

// activates reports whether a Production plan activates Production.
func activates(plan control.Plan) bool {
	return slices.ContainsFunc(plan.Changes, func(change control.Change) bool { return change.Path == activationChange })
}

// run applies each environment. prepare can give first, the environment that
// has no plan, and then the run applies none.
func (p *pusher) run(ctx context.Context, environments []string, entries map[string]*pushEntry, first string) error {
	order := slices.Clone(environments)
	for _, environment := range environments {
		if entries[environment] != nil {
			continue
		}
		if first != "" {
			reason := "sandbox_not_applied"
			if first == "production" {
				reason = "production_not_planned"
			}
			entries[environment] = &pushEntry{Status: "skipped", Reason: reason, Changes: []control.Change{}}
			continue
		}
		entries[environment] = p.section(ctx, environment)
		if entries[environment].failure != nil {
			first = environment
		}
	}
	// A push never deactivates Production. An active Production with no
	// section in the file stays as it is.
	if !p.r.environmentSelected && !slices.Contains(environments, "production") &&
		p.project.Production != nil && p.project.Production.State == control.ProductionActive {
		entries["production"] = &pushEntry{Status: "skipped", Reason: "not_in_file", Changes: []control.Change{}}
		order = append(order, "production")
	}
	return p.report(order, entries, first)
}

func (p *pusher) environment(ctx context.Context, environment string) *pushEntry {
	entry := &pushEntry{Changes: []control.Change{}}
	plan, err := p.plan(ctx, environment)
	if err != nil {
		return entry.stop("failed", classify(err, p.command(p.yes), environment))
	}
	if plan.Changes != nil {
		entry.Changes = plan.Changes
	}
	activation := environment == "production" && activates(plan)
	blockedBy := ""
	if environment == "production" && p.project.Production != nil {
		blockedBy = p.project.Production.BlockedBy
	}
	if p.dryRun {
		entry.Status = "unchanged"
		if len(plan.Changes) > 0 {
			entry.Status = "planned"
		}
		if activation {
			entry.Activation, entry.BlockedBy = "free", blockedBy
		}
		return entry
	}
	if len(plan.Changes) == 0 {
		entry.Status = "unchanged"
		return entry
	}
	if environment == "production" {
		if blocked, err := p.consent(ctx, plan, activation, blockedBy); err != nil {
			return entry.stop("failed", classify(err, p.command(p.yes), environment))
		} else if blocked != nil {
			return entry.stop("blocked", blocked)
		}
	}
	return p.apply(ctx, plan, environment, entry)
}

func (p *pusher) plan(ctx context.Context, environment string) (control.Plan, error) {
	if plan, ok := p.plans[environment]; ok {
		return plan, nil
	}
	operation, err := operationID(p.r.getenv)
	if err != nil {
		return control.Plan{}, err
	}
	request := control.CredentialRequest{AccessToken: p.access.AccessToken, OperationID: operation}
	plan, err := readNamedProject(ctx, p.r, request, p.value.Project, func(ctx context.Context, request control.CredentialRequest, project string) (control.Plan, error) {
		return p.r.api.Plan(ctx, request, control.PlanRequest{
			Environment: environment, Policy: p.policies[environment], ProjectSlug: project, Writer: "config",
			ExpectedTarget: expectedTarget(p.scope.requested, environment),
		})
	})
	if err != nil {
		return control.Plan{}, err
	}
	// The server compares the target of a bound plan, and the push has no
	// project revision to compare.
	check := validatePlan
	if p.scope.requested != nil {
		check = validatePlanScope
	}
	if err := check(plan, p.project, environment); err != nil {
		return control.Plan{}, err
	}
	return plan, nil
}

// consent decides whether a Production change may go ahead. It returns the
// problem that blocks the change, or an error when a read fails. An activation
// checks the gates in the order that the console checks them. The card comes
// before the Free limit of the payment method, because that check reads the
// saved payment method, so a person can add a card and then get
// FREE_PAYMENT_METHOD_LIMIT. A person waits on the card page and then answers
// the prompt. Any other caller needs --yes.
func (p *pusher) consent(ctx context.Context, plan control.Plan, activation bool, blockedBy string) (*problem, error) {
	if activation {
		if blocked, err := p.gate(ctx, blockedBy); blocked != nil || err != nil {
			return blocked, err
		}
	}
	// Text mode keeps the wait and the prompt out of a JSON document.
	person := p.access.Source != "environment" && p.r.canPrompt() && p.r.mode == output.Text
	prompt := !p.yes
	if prompt && !person {
		return &problem{
			code: "CONFIRMATION_REQUIRED", exit: exitUsage, next: p.command(true),
			message: changeText(plan.Changes, activation) + " need --yes when no person can answer" + freeSlotText(activation),
		}, nil
	}
	if activation && blockedBy == control.BlockedByCard {
		if plan.BillingSetupURL == "" {
			return nil, errors.New("control API returned no card setup URL for a Production activation")
		}
		if !person {
			return p.cardRequired(plan.BillingSetupURL, "the activation needs a card on the organization"), nil
		}
		if blocked, err := p.waitForCard(ctx, plan.BillingSetupURL); blocked != nil || err != nil {
			return blocked, err
		}
	}
	if prompt {
		if p.scope.requested != nil {
			fmt.Fprintln(p.r.errOut, "The target is "+p.scope.describe()+".")
		}
		question := fmt.Sprintf("Apply %s to Production?", changeText(plan.Changes, false))
		if activation {
			question = fmt.Sprintf("Activate Production on the Free plan, which uses one of the two Free Production projects of the organization, and apply %s?", changeText(plan.Changes, false))
		}
		approved, err := askConfirmation(p.r.in, p.r.errOut, question)
		if err != nil {
			return nil, err
		}
		if !approved {
			return &problem{code: "PUSH_CANCELLED", message: "the Production push was cancelled", exit: exitFailure}, nil
		}
	}
	return nil, nil
}

// gate gives the problem of a Production gate other than the card.
func (p *pusher) gate(ctx context.Context, blockedBy string) (*problem, error) {
	switch blockedBy {
	case control.BlockedByBillingPermission:
		return &problem{
			code: "BILLING_PERMISSION_REQUIRED", exit: exitPersonAction,
			message: "a Production activation needs the billing permission of the organization; a billing administrator must run oe config push, or grant this account the billing permission",
		}, nil
	case control.BlockedByTerms:
		terms, err := p.r.api.Terms(ctx, control.CredentialRequest{AccessToken: p.access.AccessToken})
		if err != nil {
			return nil, err
		}
		blocked := &problem{
			code: "TERMS_REQUIRED", exit: exitPersonAction,
			message: "the organization must accept the OpenE2EE terms before Production can activate",
			data: map[string]any{
				"canAccept": terms.CanAccept, "documents": termsDocuments(terms.Documents),
				"retry": p.command(p.yes),
			},
		}
		if terms.CanAccept {
			blocked.next = "oe auth login --accept-terms"
		} else {
			blocked.message += "; an administrator must accept them, in the console or with oe auth login --accept-terms"
		}
		return blocked, nil
	case control.BlockedByFreeProjectLimit:
		upgrade := p.upgradeNext(ctx)
		message := "the organization already has two Free Production projects; change a plan at " + p.consoleURL() + ", then run " + p.command(p.yes) + " again"
		if upgrade != "" {
			message = "the organization already has two Free Production projects; buy a paid plan with " + upgrade + ", or change a plan at " + p.consoleURL()
		}
		return &problem{code: "FREE_PROJECT_LIMIT", exit: exitPersonAction, next: upgrade, message: message}, nil
	case control.BlockedByFreePaymentMethodLimit:
		billing := p.billingURL()
		choose := "Choose a paid plan at " + p.consoleURL()
		upgrade := p.upgradeNext(ctx)
		if upgrade != "" {
			choose = "Buy a paid plan with " + upgrade
		}
		return &problem{
			code: "FREE_PAYMENT_METHOD_LIMIT", exit: exitPersonAction, next: cmp.Or(upgrade, p.command(p.yes)),
			actionURL: billing, actionReason: "billing",
			message: "the default payment method of the organization already backs two Free Production projects. " + choose +
				", or save another default payment method at " + billing + ", then run " + p.command(p.yes) + " again",
		}, nil
	}
	return nil, nil
}

// upgradeNext is the oe project upgrade command for the first paid plan that
// the project can buy. It is empty when the plans read fails or names no plan.
func (p *pusher) upgradeNext(ctx context.Context) string {
	plans, err := p.r.api.ProjectPlans(ctx, control.CredentialRequest{AccessToken: p.access.AccessToken}, p.value.Project)
	if err != nil || plans.BlockedBy != "" || len(plans.Plans) == 0 {
		return ""
	}
	return commandLine([]string{"project", "upgrade", p.value.Project, "--plan", plans.Plans[0].ID})
}

// applyFailure classifies a refused apply. A Free limit refusal of Production
// names the oe project upgrade command as next when the project can buy a
// paid plan.
func (p *pusher) applyFailure(ctx context.Context, err error, environment string) *problem {
	failure := classify(err, p.command(p.yes), environment)
	if environment == "production" && (failure.code == "FREE_PROJECT_LIMIT" || failure.code == "FREE_PAYMENT_METHOD_LIMIT") {
		if upgrade := p.upgradeNext(ctx); upgrade != "" {
			failure.next = upgrade
		}
	}
	return failure
}

// waitForCard opens the card page for a person and reads the project until
// the card is on file. It then checks the gates again.
func (p *pusher) waitForCard(ctx context.Context, setupURL string) (*problem, error) {
	_ = p.r.out.Pending("config push",
		"Production needs a card on the organization. Opening "+setupURL+" to add a card. Waiting for the card... (press Ctrl-C to stop)",
		output.Action{Kind: "browser", URL: setupURL, Reason: "card"}, nil)
	_ = p.r.openURL(setupURL)
	waitCtx, cancel := context.WithTimeout(ctx, cardWait)
	defer cancel()
	for {
		if err := p.r.sleep(waitCtx, cardInterval); err != nil {
			return p.cardRequired(setupURL, "no card was on file before the wait ended"), nil
		}
		project, err := p.r.api.GetProject(waitCtx, control.CredentialRequest{AccessToken: p.access.AccessToken}, p.value.Project)
		if err != nil {
			return nil, err
		}
		if project.Production != nil && project.Production.BlockedBy != control.BlockedByCard {
			_ = p.r.out.Progress("config push", "Card found.", nil)
			return p.gate(ctx, project.Production.BlockedBy)
		}
	}
}

func (p *pusher) cardRequired(setupURL, reason string) *problem {
	return &problem{
		code: "CARD_REQUIRED", exit: exitPersonAction, next: p.command(true),
		actionURL: setupURL, actionReason: "card",
		message: reason + "; add one at " + setupURL + ", then run " + p.command(true),
	}
}

func (p *pusher) deploy(ctx context.Context, plan control.Plan, environment string) (control.Deployment, error) {
	operation, err := operationID(p.r.getenv)
	if err != nil {
		return control.Deployment{}, err
	}
	deployment, err := p.r.api.Deploy(ctx, control.CredentialRequest{AccessToken: p.access.AccessToken, OperationID: operation}, control.DeployRequest{
		Environment: environment, ExpectedRevision: plan.ExpectedRevision, PlanID: plan.ID,
		Policy: p.policies[environment], ProjectSlug: p.value.Project, Writer: "config",
		ExpectedTarget: expectedTarget(p.scope.requested, environment),
	})
	if err != nil {
		// A lost answer can also return as PLAN_STALE on the client's
		// retry. A new invocation would plan again, so never carry --yes
		// over to it. Both policy and identity pushes deploy here.
		if p.scope.requested != nil {
			preview := p.command(false) + " --dry-run"
			failure := classify(err, preview, environment)
			refusal, ok := errors.AsType[*control.APIError](err)
			if !ok || failure.code == "PLAN_STALE" || failure.exit == exitTemporary || refusal.Status >= 500 {
				failure.next = preview
				failure.message = "this deploy may have applied, so run " + preview + " to read the state"
				return control.Deployment{}, failure
			}
		}
		return control.Deployment{}, err
	}
	return deployment, nil
}

// Keep the server receipt even if the local connection cannot be refreshed.
func (p *pusher) apply(ctx context.Context, plan control.Plan, environment string, entry *pushEntry) *pushEntry {
	deployment, err := p.deploy(ctx, plan, environment)
	if err != nil {
		return entry.stop("failed", p.applyFailure(ctx, err, environment))
	}
	entry.Status, entry.Revision = "applied", deployment.Revision
	if environment == "production" {
		entry.Activated = activates(plan)
		p.activated = entry.Activated && p.scope.requested != nil
		if deployment.SignalProtocolRelayURL == "" {
			err = errors.New("the deployment did not include a Production connection")
		} else {
			err = writeSignalProtocolRelayEnvironment(p.directory, environmentFiles[environment], p.connection, deployment.SignalProtocolRelayURL, p.r.warn)
		}
		if err != nil {
			return entry.stop("applied", &problem{
				code: "SIGNAL_RELAY_CONNECTION_WRITE_FAILED", exit: exitFailure, next: p.scope.preview, cause: err,
				message: "The deployment applied, but oe could not refresh .env.production.local. Check the file and preview the link",
			})
		}
		p.wrote = true
	}
	return entry
}

// report writes the result of every environment in data.environments. A run
// in which an environment did not apply fails with the code, the exit, and
// the next of the first such environment.
func (p *pusher) report(order []string, entries map[string]*pushEntry, first string) error {
	summaries := make([]string, 0, len(order))
	for _, environment := range order {
		summaries = append(summaries, entrySummary(environment, entries[environment]))
	}
	summary := strings.Join(summaries, " ")
	data := map[string]any{"environments": entries}
	if p.scope.requested != nil {
		maps.Copy(data, p.scope.data())
	}
	if p.activated {
		summary += " The activation gave Production a version, so " + config.Filename + " names an old target. Run " + p.scope.preview + " to review the new target and bind it."
	}
	if first != "" {
		failure := entries[first].failure
		maps.Copy(data, failure.data)
		next := failure.next
		if p.activated {
			next = p.scope.preview
		}
		return &problem{
			code: failure.code, message: summary, next: next, exit: failure.exit, data: data,
			cause: failure, actionURL: failure.actionURL, actionReason: failure.actionReason,
		}
	}
	if p.dryRun {
		notice, next := previewNotice(p.scope)
		return p.r.out.SuccessNext("config push", "Dry run. Nothing changed. "+summary+notice, next, data)
	}
	next := ""
	if p.wrote {
		data["connection"] = map[string]any{"file": environmentFiles["production"], "variable": p.connection.Variable}
		summary += " Wrote " + environmentFiles["production"] + ": " + p.connection.Variable + "."
		next = "oe doctor --env production"
	}
	if p.activated {
		next = p.scope.preview
	}
	return p.r.out.SuccessNext("config push", summary, next, data)
}

func entrySummary(environment string, entry *pushEntry) string {
	name := "Sandbox"
	if environment == "production" {
		name = "Production"
	}
	switch {
	case entry.failure != nil:
		return name + ": " + strings.TrimSuffix(entry.failure.message, ".") + "."
	case entry.Activated:
		return "Production is active on the Free plan."
	case entry.Reason == "not_in_file":
		return "Production: not changed, because " + config.Filename + " has no Production section."
	case entry.Reason == "sandbox_not_applied":
		return name + ": skipped, because Sandbox did not apply."
	case entry.Reason == "production_not_planned":
		return name + ": skipped, because Production has no plan."
	case entry.Identity != nil && entry.Identity["operation"] != nil:
		return name + ": " + entry.Status + ". The identity command receipt is settled. Current service readiness remains unverified."
	case entry.Activation != "":
		return name + ": " + entry.Status + ", with a Free plan activation."
	default:
		return name + ": " + entry.Status + "."
	}
}

// changeText names the changes of a plan, such as "activation and 2 policy
// change(s)". The activation change is not a policy change.
func changeText(changes []control.Change, activation bool) string {
	policy := 0
	for _, change := range changes {
		if change.Path != activationChange {
			policy++
		}
	}
	if activation {
		return fmt.Sprintf("activation and %d policy change(s)", policy)
	}
	return fmt.Sprintf("%d policy change(s)", policy)
}

func freeSlotText(activation bool) string {
	if !activation {
		return ""
	}
	return "; the activation uses one of the two Free Production projects of the organization"
}

// A retry of a preview must never authorize a deployment.
func (p *pusher) command(yes bool) string {
	line := "oe config push"
	if p.r.environmentSelected {
		line += " --env " + p.r.environment
	}
	if p.dryRun {
		line += " --dry-run"
	} else if yes {
		line += " --yes"
	}
	return line
}

// consoleURL is the console page of the signal-relay projects, on the host
// of the control API.
func (p *pusher) consoleURL() string {
	parsed, err := url.Parse(p.r.controlURL)
	if err != nil {
		return "the console"
	}
	return parsed.Scheme + "://" + parsed.Host + "/signal-relay"
}

// billingURL is the billing page of the organization, on the host of the
// control API.
func (p *pusher) billingURL() string {
	parsed, err := url.Parse(p.r.controlURL)
	if err != nil {
		return "the console"
	}
	return parsed.Scheme + "://" + parsed.Host + "/billing"
}

// validatePlan checks that plan is for environment of project as the project
// read gives it.
func validatePlan(plan control.Plan, project control.Project, environment string) error {
	if err := validatePlanScope(plan, project, environment); err != nil {
		return err
	}
	// An environment that is not active has no revision, and its plan
	// expects revision 0.
	expectedRevision := "0"
	if selected := environmentOf(project, environment); selected != nil && selected.Revision != "" {
		expectedRevision = selected.Revision
	}
	if plan.ExpectedRevision != expectedRevision {
		return errors.New("control API returned a plan for a stale project revision")
	}
	return nil
}

func validatePlanScope(plan control.Plan, project control.Project, environment string) error {
	if plan.ID == "" {
		return errors.New("control API returned a plan without an ID")
	}
	if plan.Environment != environment {
		return errors.New("control API returned a plan for a different environment")
	}
	if plan.ProjectSlug != project.Slug {
		return errors.New("control API returned a plan for a different project")
	}
	return nil
}
