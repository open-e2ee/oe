package identity

import (
	"encoding/json"
	"testing"
)

func TestMemberLookupJSONStrictness(t *testing.T) {
	validState := `{"configurationVersion":2,"setting":{"openLookupEnabled":true},"precondition":{"publishableKey":"pk_sandbox_1","recoveryGeneration":1,"scope":{"environmentId":"proj_sandbox","environmentKind":"sandbox","projectId":"proj","protocolProfile":"signal","relayScopeId":"aaaaaaaaaaaaaaaaaaaaaa"}}}`
	var state MemberLookupState
	if err := json.Unmarshal([]byte(validState), &state); err != nil {
		t.Fatalf("valid state failed: %v", err)
	}
	if state.ConfigurationVersion != 2 || !state.Setting.OpenLookupEnabled {
		t.Fatalf("unexpected decoded state: %+v", state)
	}
	for _, bad := range []string{
		`{"configurationVersion":0,"setting":{"openLookupEnabled":true},"precondition":{"publishableKey":"pk_sandbox_1","recoveryGeneration":1,"scope":{"environmentId":"proj_sandbox","environmentKind":"sandbox","projectId":"proj","protocolProfile":"signal","relayScopeId":"aaaaaaaaaaaaaaaaaaaaaa"}}}`,
		`{"configurationVersion":2,"setting":{"openLookupEnabled":true,"extra":1},"precondition":{"publishableKey":"pk_sandbox_1","recoveryGeneration":1,"scope":{"environmentId":"proj_sandbox","environmentKind":"sandbox","projectId":"proj","protocolProfile":"signal","relayScopeId":"aaaaaaaaaaaaaaaaaaaaaa"}}}`,
		`{"configurationVersion":2,"setting":{"openLookupEnabled":"yes"},"precondition":{"publishableKey":"pk_sandbox_1","recoveryGeneration":1,"scope":{"environmentId":"proj_sandbox","environmentKind":"sandbox","projectId":"proj","protocolProfile":"signal","relayScopeId":"aaaaaaaaaaaaaaaaaaaaaa"}}}`,
	} {
		var invalid MemberLookupState
		if err := json.Unmarshal([]byte(bad), &invalid); err == nil {
			t.Fatalf("expected invalid state to fail: %s", bad)
		}
	}

	var result MemberLookupResult
	if err := json.Unmarshal([]byte(`{"configurationVersion":3,"setting":{"openLookupEnabled":false}}`), &result); err != nil {
		t.Fatalf("valid result failed: %v", err)
	}
	if result.ConfigurationVersion != 3 || result.Setting.OpenLookupEnabled {
		t.Fatalf("unexpected decoded result: %+v", result)
	}
	var badResult MemberLookupResult
	if err := json.Unmarshal([]byte(`{"configurationVersion":3,"setting":{"openLookupEnabled":false},"extra":true}`), &badResult); err == nil {
		t.Fatal("expected unknown field in result to fail")
	}
}
