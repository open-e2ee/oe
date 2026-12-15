package app

import (
	"context"
	"fmt"

	"github.com/open-e2ee/oe/internal/identity"
)

func (r *runner) identityLookupCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return identityInputFailure()
	}
	switch args[0] {
	case "show":
		if len(args) != 1 {
			return identityInputFailure()
		}
		return r.identityLookupShowCommand(ctx)
	case "enable":
		return r.identityLookupSetCommand(ctx, "enable", true, args[1:])
	case "disable":
		return r.identityLookupSetCommand(ctx, "disable", false, args[1:])
	default:
		return identityInputFailure()
	}
}

func (r *runner) identityLookupShowCommand(ctx context.Context) error {
	_, configuration, err := r.identityConfiguration()
	if err != nil {
		return err
	}
	address, err := r.identityContext(ctx, configuration.Project)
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

func (r *runner) identityLookupSetCommand(ctx context.Context, verb string, enabled bool, args []string) error {
	options := identityCommandOptions{}
	flags := newFlags("identity lookup " + verb)
	options.flags(flags, true)
	if parseFlags(flags, "identity", args) != nil {
		return identityInputFailure()
	}
	operationID, err := r.identityMutationOperationID(identity.SelectionApplyAction, "")
	if err != nil {
		return err
	}
	_, configuration, err := r.identityConfiguration()
	if err != nil {
		return err
	}
	address, err := r.identityContext(ctx, configuration.Project)
	if err != nil {
		return err
	}
	state, err := address.transport.LookupRead(ctx, address.credential)
	if err != nil {
		return err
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
			"status":               "planned",
			"environment":          r.environment,
			"configurationVersion": state.ConfigurationVersion,
			"openLookupEnabled":    enabled,
			"changes":              changes,
		})
	}
	command := commandLine([]string{"identity", "lookup", verb, "--env", r.environment})
	if err := r.approveIdentity(command, changes, options); err != nil {
		return err
	}
	result, err := address.transport.LookupSet(ctx, address.credential, identity.MemberLookupCommand{
		OperationID:                  operationID,
		ExpectedConfigurationVersion: state.ConfigurationVersion,
		Setting:                      identity.MemberLookupSetting{OpenLookupEnabled: enabled},
		Precondition:                 state.Precondition,
	})
	if err != nil {
		return err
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
