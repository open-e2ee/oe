package identity

// MemberLookupSetting is the opt-in open member lookup setting of one Relay environment.
type MemberLookupSetting struct {
	OpenLookupEnabled bool `json:"openLookupEnabled"`
}

func (MemberLookupSetting) Validate() error { return nil }

func (v MemberLookupSetting) MarshalJSON() ([]byte, error) {
	type wire MemberLookupSetting
	return encodeChecked(wire(v), v.Validate)
}

func (v *MemberLookupSetting) UnmarshalJSON(data []byte) error {
	type wire MemberLookupSetting
	var raw wire
	if decodeClosed(data, &raw) != nil {
		return ErrIdentityValue
	}
	*v = MemberLookupSetting(raw)
	return nil
}

// MemberLookupState is the current open member lookup configuration and its verified precondition.
type MemberLookupState struct {
	ConfigurationVersion SafeInteger         `json:"configurationVersion"`
	Setting              MemberLookupSetting `json:"setting"`
	Precondition         Precondition        `json:"precondition"`
}

func (v MemberLookupState) Validate() error {
	if !positive(v.ConfigurationVersion) || v.Setting.Validate() != nil || v.Precondition.Validate() != nil {
		return ErrIdentityValue
	}
	return nil
}

func (v MemberLookupState) MarshalJSON() ([]byte, error) {
	type wire MemberLookupState
	return encodeChecked(wire(v), v.Validate)
}

func (v *MemberLookupState) UnmarshalJSON(data []byte) error {
	type wire MemberLookupState
	var raw wire
	if decodeClosed(data, &raw) != nil {
		return ErrIdentityValue
	}
	value := MemberLookupState(raw)
	if value.Validate() != nil {
		return ErrIdentityValue
	}
	*v = value
	return nil
}

// MemberLookupCommand updates one environment's opt-in open member lookup setting.
type MemberLookupCommand struct {
	OperationID                  SelectionOperationID `json:"operationId"`
	ExpectedConfigurationVersion SafeInteger          `json:"expectedConfigurationVersion"`
	Setting                      MemberLookupSetting  `json:"setting"`
	Precondition                 Precondition         `json:"precondition"`
}

func (v MemberLookupCommand) Validate() error {
	if v.OperationID.Validate() != nil || !positive(v.ExpectedConfigurationVersion) || v.Setting.Validate() != nil || v.Precondition.Validate() != nil {
		return ErrIdentityValue
	}
	return nil
}

func (v MemberLookupCommand) MarshalJSON() ([]byte, error) {
	type wire MemberLookupCommand
	return encodeChecked(wire(v), v.Validate)
}

// MemberLookupResult is the confirmed result of updating open member lookup.
type MemberLookupResult struct {
	ConfigurationVersion SafeInteger         `json:"configurationVersion"`
	Setting              MemberLookupSetting `json:"setting"`
}

func (v MemberLookupResult) Validate() error {
	if !positive(v.ConfigurationVersion) || v.Setting.Validate() != nil {
		return ErrIdentityValue
	}
	return nil
}

func (v MemberLookupResult) MarshalJSON() ([]byte, error) {
	type wire MemberLookupResult
	return encodeChecked(wire(v), v.Validate)
}

func (v *MemberLookupResult) UnmarshalJSON(data []byte) error {
	type wire MemberLookupResult
	var raw wire
	if decodeClosed(data, &raw) != nil {
		return ErrIdentityValue
	}
	value := MemberLookupResult(raw)
	if value.Validate() != nil {
		return ErrIdentityValue
	}
	*v = value
	return nil
}
