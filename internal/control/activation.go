package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// Activation is one snapshot of the Sandbox of a project. Nil evidence is
// unknown, and it is never a no. The current console gives both values, and nil
// keeps an absent or null one from passing as a no. A reset replaces
// SignalProtocolRelayURL, and RecoveryGeneration can start at 1 again. A
// recovery keeps the URL and changes RecoveryGeneration. So evidence belongs to
// the URL and the generation together. A console that is older than the
// snapshot gives the evidence only. Then SignalProtocolRelayURL is "" and
// RecoveryGeneration is 0.
type Activation struct {
	FirstDevice            *bool
	FirstAcknowledged      *bool
	SignalProtocolRelayURL string
	RecoveryGeneration     int64
}

// ErrActivation is an activation response that is not valid JSON, or that has
// neither the snapshot fields nor the exact fields of an older console. It
// holds no value of the response, because the response names a connection.
var ErrActivation = errors.New("the activation response is invalid")

// Activation reads the Sandbox snapshot of project. A malformed response
// gives ErrActivation.
func (c *Client) Activation(ctx context.Context, credential CredentialRequest, project string) (Activation, error) {
	var raw json.RawMessage
	err := c.do(ctx, http.MethodGet, projectPath(project, "activation"), credential, nil, &raw)
	if _, malformed := errors.AsType[*json.SyntaxError](err); malformed || (errors.Is(err, errDecodeResponse) && errors.Is(err, io.EOF)) {
		return Activation{}, ErrActivation
	}
	if err != nil {
		return Activation{}, err
	}
	return parseActivation(raw)
}

func parseActivation(raw []byte) (Activation, error) {
	// The raw fields tell an absent field from a null one.
	var wire struct {
		FirstDevice            *bool           `json:"firstDevice"`
		FirstAcknowledged      *bool           `json:"firstAcknowledged"`
		SignalProtocolRelayURL json.RawMessage `json:"signalRelayUrl"`
		RecoveryGeneration     json.RawMessage `json:"recoveryGeneration"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return Activation{}, ErrActivation
	}
	result := Activation{FirstDevice: wire.FirstDevice, FirstAcknowledged: wire.FirstAcknowledged}
	if wire.SignalProtocolRelayURL == nil && wire.RecoveryGeneration == nil {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || len(fields) != 2 || result.FirstDevice == nil || result.FirstAcknowledged == nil {
			return Activation{}, ErrActivation
		}
		return result, nil
	}
	if json.Unmarshal(wire.SignalProtocolRelayURL, &result.SignalProtocolRelayURL) != nil || result.SignalProtocolRelayURL == "" ||
		json.Unmarshal(wire.RecoveryGeneration, &result.RecoveryGeneration) != nil || result.RecoveryGeneration < 1 {
		return Activation{}, ErrActivation
	}
	return result, nil
}
