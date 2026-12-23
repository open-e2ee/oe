package app

import (
	"context"
	"encoding/json"
	"io"

	"github.com/open-e2ee/oe/internal/identity"
)

func readIdentityTarget(reader io.Reader) (identity.LifecycleInputTarget, error) {
	var value identity.LifecycleInputTarget
	if reader == nil {
		return value, identityInputProblem("Supply a lifecycle target JSON object on stdin.")
	}
	data, err := io.ReadAll(io.LimitReader(reader, 100001))
	if err != nil || len(data) > 100000 || json.Unmarshal(data, &value) != nil {
		return identity.LifecycleInputTarget{}, identityInputProblem("Could not parse lifecycle target JSON from stdin (must be valid JSON within 100,000 bytes).")
	}
	return value, nil
}

func (r *runner) identityLifecycleCommand(ctx context.Context, args []string) error {
	action := args[0]
	if action != "target" && action != "suspend" && action != "activate" {
		return identityInputProblem("oe identity lifecycle requires target, suspend, or activate.")
	}
	options := identityCommandOptions{}
	flags := newFlags("identity lifecycle " + action)
	targetStdin := flags.Bool("target-stdin", false, "read one private lifecycle target from stdin")
	if action != "target" {
		options.flags(flags, true)
	}
	if parseFlags(flags, "identity", args[1:]) != nil {
		return identityFlagFailure(flags)
	}
	if !*targetStdin {
		return identityInputProblem("oe identity lifecycle " + action + " requires --target-stdin.")
	}
	if action != "target" {
		if err := r.identityLifecycleOperationIDRefusal(); err != nil {
			return err
		}
	}
	_, configuration, err := r.identityConfiguration()
	if err != nil {
		return err
	}
	// Even a preview sends the private target to the selected project.
	address, current, err := r.readIdentityCurrent(ctx, configuration, identity.Lifecycle, false)
	if err != nil {
		return err
	}
	// Authority precedes private stdin. The input remains transient.
	target, err := readIdentityTarget(r.in)
	if err != nil {
		return err
	}
	observation, err := address.transport.LifecycleTarget(ctx, address.credential, target)
	if err != nil {
		return err
	}
	if observation.Validate() != nil || !observation.Scope.Equal(current.Precondition.Scope) || observation.Target.Kind != target.Kind {
		return errIdentityExecution
	}
	if action == "target" || options.dryRun {
		data := map[string]any{"environment": r.environment, "targetKind": observation.Target.Kind,
			"observedVersion": observation.ObservedVersion, "observedState": observation.ObservedState,
			"applicationKind": observation.Application.Kind(), "serviceReadiness": "unverified"}
		if bound, err := observation.Application.Bound(); err == nil {
			data["effectiveAccountState"] = bound.EffectiveState
		}
		if options.dryRun {
			data["status"] = "planned"
		}
		return r.out.Success("identity lifecycle "+action, "The target was observed. No lifecycle operation was prepared or applied.", data)
	}
	// The target stays private, so the consent shows no change.
	command := commandLine([]string{"identity", "lifecycle", action, "--target-stdin", "--env", r.environment})
	if err := r.approveIdentity(command, nil, options); err != nil {
		return err
	}
	state := "suspended"
	if action == "activate" {
		state = "active"
	}
	result, err := r.executeIdentity(ctx, identityExecutionInput{Config: configuration, Action: identity.LifecycleApplyAction,
		LifecycleTarget: &target, LifecycleState: state, Approved: &current, ApprovedTarget: &observation, Consent: true})
	if err != nil {
		return identityExecutionFailure(err, r.environment)
	}
	return r.outputIdentityExecution("identity lifecycle "+action, identity.Lifecycle, result, "")
}
