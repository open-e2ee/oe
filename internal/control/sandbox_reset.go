package control

import (
	"context"
	"errors"
	"net/http"
)

// SandboxResetRequest names the Sandbox to reset and the operation that a
// retry repeats. Both are required, so a server that cannot check the target
// refuses the request.
type SandboxResetRequest struct {
	Confirmed   bool   `json:"confirmed"`
	OperationID string `json:"operationId"`
	*ExpectedTarget
}

type SandboxResetResult struct {
	ProjectSlug                string `json:"projectSlug"`
	BillingProjectHandle       string `json:"billingProjectHandle"`
	Environment                string `json:"environment"`
	PreviousPublishableKey     string `json:"previousPublishableKey"`
	PreviousSignalRelayScopeID string `json:"previousScopeId"`
	PublishableKey             string `json:"publishableKey"`
	SignalProtocolRelayScopeID string `json:"signalRelayScopeId"`
	ConnectionURL              string `json:"connectionUrl"`
}

var ErrSandboxResetInvalid = errors.New("the Sandbox reset response is invalid")

func (c *Client) ResetSandbox(ctx context.Context, credential CredentialRequest, project string, request SandboxResetRequest) (SandboxResetResult, error) {
	if !request.Confirmed {
		return SandboxResetResult{}, errors.New("sandbox reset requires confirmation")
	}
	if request.OperationID == "" || request.ExpectedTarget == nil {
		return SandboxResetResult{}, errors.New("sandbox reset requires an operation ID and an expected target; oe sent nothing")
	}
	if err := request.ExpectedTarget.validate("sandbox"); err != nil {
		return SandboxResetResult{}, err
	}
	var result SandboxResetResult
	if err := c.do(ctx, http.MethodPost, projectPath(project, "sandbox/reset"), credential, request, &result); err != nil {
		return SandboxResetResult{}, err
	}
	if result.ProjectSlug != project || result.BillingProjectHandle != string(request.ProjectHandle) || result.Environment != "sandbox" ||
		result.PreviousPublishableKey == "" || result.PreviousSignalRelayScopeID == "" ||
		result.PublishableKey == "" || result.SignalProtocolRelayScopeID == "" || result.ConnectionURL == "" {
		return SandboxResetResult{}, ErrSandboxResetInvalid
	}
	return result, nil
}
