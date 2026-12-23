package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strconv"

	"github.com/open-e2ee/oe/internal/identity"
)

func (r *runner) identityLookupCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return identityInputProblem("oe identity lookup requires show, enable, or disable.")
	}
	switch args[0] {
	case "show":
		if len(args) != 1 {
			return identityInputProblem("oe identity lookup show accepts no additional arguments.")
		}
		return r.identityLookupShowCommand(ctx)
	case "enable":
		return r.identityLookupSetCommand(ctx, "enable", true, args[1:])
	case "disable":
		return r.identityLookupSetCommand(ctx, "disable", false, args[1:])
	default:
		return identityInputProblem("oe identity lookup requires show, enable, or disable.")
	}
}

func (r *runner) identityLookupShowCommand(ctx context.Context) error {
	_, configuration, err := r.identityConfiguration()
	if err != nil {
		return err
	}
	address, err := r.identityContext(ctx, configuration, true)
	if err != nil {
		return err
	}
	state, err := address.transport.LookupRead(ctx, address.credential)
	if err != nil {
		return err
	}
	status := "disabled"
	if state.Setting.OpenLookupEnabled {
		status = "enabled"
	}
	return r.out.Success("identity lookup show", fmt.Sprintf("Open member lookup is %s in %s.", status, r.environment), map[string]any{
		"environment":          r.environment,
		"configurationVersion": state.ConfigurationVersion,
		"openLookupEnabled":    state.Setting.OpenLookupEnabled,
	})
}

func identityLookupMutationFailure(err error, verb, environment string, operationID identity.SelectionOperationID, expectedVersion identity.SafeInteger) error {
	failure := identityPublicFailure(err)
	value, ok := errors.AsType[*problem](failure)
	if !ok {
		return failure
	}
	out := *value
	data := map[string]any{}
	for key, item := range value.data {
		data[key] = item
	}
	data["environment"] = environment
	data["operationId"] = string(operationID)
	data["expectedConfigurationVersion"] = expectedVersion
	out.data = data

	switch out.code {
	case "IDENTITY_UNAVAILABLE", "IDENTITY_RESULT_INVALID", "AUTHORITY_UNAVAILABLE", "IDENTITY_RESPONSE_TOO_LARGE":
		repeat := commandLine([]string{
			"identity", "lookup", verb,
			"--expected-version", strconv.FormatUint(uint64(expectedVersion), 10),
			"--env", environment,
		})
		out.message = fmt.Sprintf(
			"The member lookup update outcome is uncertain. Read current state with oe identity lookup show --env %s, or repeat the exact command with: OPEN_E2EE_OPERATION_ID=%s %s",
			environment,
			string(operationID),
			repeat,
		)
		out.next = "oe identity lookup show --env " + environment
	default:
		if out.next == "oe help identity" {
			out.next = "oe identity lookup show --env " + environment
		}
	}
	return &out
}

func (r *runner) identityLookupSetCommand(ctx context.Context, verb string, enabled bool, args []string) error {
	options := identityCommandOptions{}
	flags := newFlags("identity lookup " + verb)
	options.flags(flags, true)
	expectedVersionFlag := flags.Uint64("expected-version", 0, "expected configuration version for replay or optimistic concurrency")
	if parseFlags(flags, "identity", args) != nil {
		return identityFlagFailure(flags)
	}
	hasExpectedVersion := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "expected-version" {
			hasExpectedVersion = true
		}
	})
	if hasExpectedVersion && (*expectedVersionFlag < 1 || *expectedVersionFlag >= identity.MaximumSafeInteger) {
		return identityInputProblem("--expected-version must be a positive safe integer.")
	}
	operationID, err := r.identityMutationOperationID(identity.SelectionApplyAction, "")
	if err != nil {
		return err
	}
	_, configuration, err := r.identityConfiguration()
	if err != nil {
		return err
	}
	address, err := r.identityContext(ctx, configuration, options.dryRun)
	if err != nil {
		return err
	}
	state, err := address.transport.LookupRead(ctx, address.credential)
	if err != nil {
		return err
	}
	expectedVersion := state.ConfigurationVersion
	if hasExpectedVersion {
		expectedVersion = identity.SafeInteger(*expectedVersionFlag)
	}
	changes := []pullChange{{
		Path:   r.environment + ".identity.openLookupEnabled",
		Action: "replace",
		From:   state.Setting.OpenLookupEnabled,
		To:     enabled,
	}}
	commandName := "identity lookup " + verb
	if options.dryRun {
		return r.out.Success(commandName, "Dry run. Open member lookup was not changed.", map[string]any{
			"status":                       "planned",
			"environment":                  r.environment,
			"configurationVersion":         state.ConfigurationVersion,
			"expectedConfigurationVersion": expectedVersion,
			"openLookupEnabled":            enabled,
			"changes":                      changes,
		})
	}
	cmdArgs := []string{"identity", "lookup", verb}
	if hasExpectedVersion {
		cmdArgs = append(cmdArgs, "--expected-version", strconv.FormatUint(uint64(expectedVersion), 10))
	}
	cmdArgs = append(cmdArgs, "--env", r.environment)
	command := commandLine(cmdArgs)
	if err := r.approveIdentity(command, changes, options); err != nil {
		return err
	}
	result, err := address.transport.LookupSet(ctx, address.credential, identity.MemberLookupCommand{
		OperationID:                  operationID,
		ExpectedConfigurationVersion: expectedVersion,
		Setting:                      identity.MemberLookupSetting{OpenLookupEnabled: enabled},
		Precondition:                 state.Precondition,
	})
	if err != nil {
		return identityLookupMutationFailure(err, verb, r.environment, operationID, expectedVersion)
	}
	message := fmt.Sprintf("Open member lookup disabled in %s.", r.environment)
	if result.Setting.OpenLookupEnabled {
		message = fmt.Sprintf("Open member lookup enabled in %s. Authenticated devices can resolve up to 200 subjects per rolling hour.", r.environment)
	}
	return r.out.Success(commandName, message, map[string]any{
		"environment":          r.environment,
		"configurationVersion": result.ConfigurationVersion,
		"openLookupEnabled":    result.Setting.OpenLookupEnabled,
		"operationId":          string(operationID),
	})
}
