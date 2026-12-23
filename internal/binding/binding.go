// Package binding owns the two identifiers that tie a local project to the
// project that the Console holds. A slug is only a display name: two
// organizations can use the same one. A guarded write names both identifiers.
//
// The empty value means unbound. A JSON field that is present always holds a
// complete identifier, so an empty string, null, or any other value fails to
// decode.
package binding

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
)

// ProjectHandle is the stable identifier of one project in one organization.
type ProjectHandle string

// EnvironmentVersion is the opaque version of one active environment. A
// Sandbox reset or a recovery changes it, and a policy revision does not. It
// is never a policy revision.
type EnvironmentVersion string

var (
	projectHandle      = regexp.MustCompile(`^project_[A-Za-z0-9_-]{43}$`)
	environmentVersion = regexp.MustCompile(`^envver_[A-Za-z0-9_-]{43}$`)
)

func (h ProjectHandle) Valid() bool { return projectHandle.MatchString(string(h)) }

func (v EnvironmentVersion) Valid() bool { return environmentVersion.MatchString(string(v)) }

// TargetVersion is the version of the Target form.
const TargetVersion = 1

// Target names the environments of one project that a directory is bound to.
// The config file holds it, so a fresh checkout has it too. Every field comes
// from one project read. ProductionVersion is nil only when Production is not
// active.
type Target struct {
	Version           int                 `json:"version"`
	ProjectHandle     ProjectHandle       `json:"projectHandle"`
	SandboxVersion    EnvironmentVersion  `json:"sandboxVersion"`
	ProductionVersion *EnvironmentVersion `json:"productionVersion"`
}

// Matches compares the requested environment. A Sandbox reset does not
// invalidate a Production-only command, and vice versa.
func (t *Target) Matches(other *Target, environment string) bool {
	if t == nil || other == nil {
		return t == other
	}
	if t.ProjectHandle != other.ProjectHandle || t.Version != other.Version {
		return false
	}
	switch environment {
	case "sandbox":
		return t.SandboxVersion == other.SandboxVersion
	case "production":
		a, b := t.ProductionVersion, other.ProductionVersion
		return a == b || a != nil && b != nil && *a == *b
	}
	return false
}

// Equal checks a whole project before link updates both environment files.
func (t *Target) Equal(other *Target) bool {
	return t.Matches(other, "sandbox") && t.Matches(other, "production")
}

// Confirmation binds a review to the public project, its environments, the
// variable the CLI will write and the config file that the person reviewed.
// It grants no access.
func (t Target) Confirmation(source []byte, variable string) string {
	encoded, _ := json.Marshal([]any{t, variable, sha256.Sum256(source)})
	sum := sha256.Sum256(encoded)
	return "target_" + base64.RawURLEncoding.EncodeToString(sum[:])
}

func (h *ProjectHandle) UnmarshalJSON(data []byte) error {
	value, err := decode(data, projectHandle, "the project handle is malformed")
	*h = ProjectHandle(value)
	return err
}

func (v *EnvironmentVersion) UnmarshalJSON(data []byte) error {
	value, err := decode(data, environmentVersion, "the environment version is malformed")
	*v = EnvironmentVersion(value)
	return err
}

func decode(data []byte, format *regexp.Regexp, message string) (string, error) {
	var value string
	if err := json.Unmarshal(data, &value); err != nil || !format.MatchString(value) {
		return "", errors.New(message)
	}
	return value, nil
}
