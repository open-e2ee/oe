package control

import (
	"context"
	"errors"
	"net/http"
)

type SandboxResetRequest struct {
	Confirmed   bool   `json:"confirmed"`
	OperationID string `json:"operationId,omitempty"`
}

type SandboxResetResult struct {
	ProjectSlug                string `json:"projectSlug"`
	BillingProjectHandle       string `json:"billingProjectHandle"`
	Environment                string `json:"environment"`
	PreviousPublishableKey     string `json:"previousPublishableKey"`
	PreviousSignalRelayScopeID string `json:"previousSignalRelayScopeId"`
	PublishableKey             string `json:"publishableKey"`
	SignalProtocolRelayScopeID string `json:"signalRelayScopeId"`
	ConnectionURL              string `json:"connectionUrl"`
}

var ErrSandboxResetInvalid = errors.New("the Sandbox reset response is invalid")

func (c *Client) ResetSandbox(ctx context.Context, credential CredentialRequest, project string, request SandboxResetRequest) (SandboxResetResult, error) {
	if !request.Confirmed {
		return SandboxResetResult{}, errors.New("sandbox reset requires confirmation")
	}
	var result SandboxResetResult
	if err := c.do(ctx, http.MethodPost, projectPath(project, "sandbox/reset"), credential, request, &result); err != nil {
		return SandboxResetResult{}, err
	}
	if result.ProjectSlug != project || result.Environment != "sandbox" || result.PublishableKey == "" || result.SignalProtocolRelayScopeID == "" || result.ConnectionURL == "" {
		return SandboxResetResult{}, ErrSandboxResetInvalid
	}
	return result, nil
}
