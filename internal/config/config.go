// Package config owns open-e2ee.config.ts, the public service policy of a
// project. The file is TypeScript, so node evaluates it: Load runs the loader
// script that the binary embeds and validates the JSON that it prints against
// schema/config-v3.json, or against schema/config-v2.json when the file uses
// the deprecated relay key. Edit changes the source text with the splicer
// script, which parses the file and never evaluates it.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/open-e2ee/oe/internal/binding"
	"github.com/open-e2ee/oe/internal/identity"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

const Filename = "open-e2ee.config.ts"

// ErrNotFound distinguishes an unconfigured directory from a failed lookup.
var ErrNotFound = errors.New(Filename + " was not found")

// Config is the value of the config file in the config-v3.json form. Load
// gives a file in the config-v2.json form the same value, and Format records
// the form of the file.
//
// Project is the slug, a display name that two organizations can share. Target
// names the project itself. It is nil in a file that is not bound, and a file
// in the config-v2.json form is never bound.
type Config struct {
	Product             string                    `json:"product"`
	Project             string                    `json:"project"`
	Target              *binding.Target           `json:"target,omitempty"`
	SignalProtocolRelay SignalProtocolRelayPolicy `json:"signalRelay"`
	Environments        Environments              `json:"environments"`
	Format              Format                    `json:"-"`
}

// SignalProtocolRelayPolicy is the shared Relay policy. Each environment takes it unless
// its own signalRelay section overrides a field. SignalProtocolRelayReceipts turns Relay delivery
// receipts on or off. It is true when the file leaves it out.
type SignalProtocolRelayPolicy struct {
	DeliveryRetention           string `json:"deliveryRetention"`
	AttachmentRetention         string `json:"attachmentRetention"`
	SignalProtocolRelayReceipts bool   `json:"signalRelayReceipts"`
}

// Environments holds the Sandbox section and, once the project deploys to
// production, the Production section.
type Environments struct {
	Sandbox    Environment  `json:"sandbox"`
	Production *Environment `json:"production,omitempty"`
}

type Environment struct {
	Identity            *identity.SelectionTarget    `json:"identity,omitempty"`
	SignalProtocolRelay *SignalProtocolRelayOverride `json:"signalRelay,omitempty"`
}

// SignalProtocolRelayOverride holds the fields of the shared policy that one environment
// changes.
type SignalProtocolRelayOverride struct {
	DeliveryRetention           string `json:"deliveryRetention,omitempty"`
	AttachmentRetention         string `json:"attachmentRetention,omitempty"`
	SignalProtocolRelayReceipts *bool  `json:"signalRelayReceipts,omitempty"`
}

// Error is a config failure with a stable code. Data holds the field errors
// of a value that is not valid, or the edits that a person must make.
type Error struct {
	Code    string
	Message string
	Data    map[string]any
}

func (e *Error) Error() string { return e.Message }

// FieldError is one schema or policy error, at the dotted path of the
// property.
type FieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// ManualEdit is a change that Edit cannot make, because the file computes
// the value.
type ManualEdit struct {
	File              string `json:"file"`
	Path              string `json:"path"`
	CurrentExpression string `json:"currentExpression"`
	NewValue          any    `json:"newValue"`
}

// Change sets the value at a property path. A map value merges into the
// section at the path, and a missing section is added. The path and the value
// use the config-v3.json names. Edit writes them with the names of the file.
type Change struct {
	Path  []string `json:"path"`
	Value any      `json:"value"`
}

// SignalProtocolRelayPolicyFor merges the environment's override into the shared policy,
// field by field.
func (c Config) SignalProtocolRelayPolicyFor(environment string) (SignalProtocolRelayPolicy, error) {
	var selected *Environment
	switch environment {
	case "sandbox":
		selected = &c.Environments.Sandbox
	case "production":
		selected = c.Environments.Production
	default:
		return SignalProtocolRelayPolicy{}, fmt.Errorf("unsupported environment %q", environment)
	}
	if selected == nil {
		return SignalProtocolRelayPolicy{}, fmt.Errorf("%s has no environments.production section", Filename)
	}
	policy := c.SignalProtocolRelay
	if selected.SignalProtocolRelay != nil {
		if selected.SignalProtocolRelay.DeliveryRetention != "" {
			policy.DeliveryRetention = selected.SignalProtocolRelay.DeliveryRetention
		}
		if selected.SignalProtocolRelay.AttachmentRetention != "" {
			policy.AttachmentRetention = selected.SignalProtocolRelay.AttachmentRetention
		}
		if selected.SignalProtocolRelay.SignalProtocolRelayReceipts != nil {
			policy.SignalProtocolRelayReceipts = *selected.SignalProtocolRelay.SignalProtocolRelayReceipts
		}
	}
	return policy, nil
}

var retentionSeconds = map[string]int{
	"1h": 3_600, "6h": 21_600, "12h": 43_200, "1d": 86_400,
	"3d": 259_200, "7d": 604_800, "14d": 1_209_600,
	"30d": 2_592_000,
}

func RetentionSeconds(value string) (int, error) {
	seconds := retentionSeconds[value]
	if seconds == 0 {
		return 0, errors.New("must be one of 1h, 6h, 12h, 1d, 3d, 7d, 14d, or 30d")
	}
	return seconds, nil
}

// Retention returns the retention value that is seconds long.
func Retention(seconds int) (string, error) {
	for value, length := range retentionSeconds {
		if length == seconds {
			return value, nil
		}
	}
	return "", fmt.Errorf("%d seconds is not a retention of 1h, 6h, 12h, 1d, 3d, 7d, 14d, or 30d", seconds)
}

// New returns the default config of project, with a Sandbox section and an
// empty Production section.
func New(project string) Config {
	return Config{
		Product: "signal-relay",
		Project: project,
		SignalProtocolRelay: SignalProtocolRelayPolicy{
			DeliveryRetention:           "30d",
			AttachmentRetention:         "30d",
			SignalProtocolRelayReceipts: true,
		},
		Environments: Environments{
			Sandbox:    Environment{SignalProtocolRelay: &SignalProtocolRelayOverride{DeliveryRetention: "1d", AttachmentRetention: "1d"}},
			Production: &Environment{},
		},
	}
}

func Find(start string) (string, error) {
	abs, err := filepath.Abs(start)
	if err != nil {
		return "", err
	}
	for {
		candidate := filepath.Join(abs, Filename)
		// A dangling link is still a config entry. Its read must fail before
		// a command can bind the directory to a different project.
		if _, err := os.Lstat(candidate); err == nil {
			return candidate, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return "", ErrNotFound
		}
		abs = parent
	}
}

// Load evaluates the config file with node and validates its default export.
func Load(path string) (Config, error) {
	value, err := evaluate(path)
	if err != nil {
		return Config{}, err
	}
	return validate(value)
}

// Create writes value as the config file at path, and replaces any file
// there. It needs no node.
func Create(path string, value Config) error {
	contents, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var generic any
	if err := json.Unmarshal(contents, &generic); err != nil {
		return err
	}
	if _, err := validate(generic); err != nil {
		return err
	}
	var source strings.Builder
	source.WriteString("// Public service policy. Do not put secrets in this file.\n")
	source.WriteString("import { defineConfig } from \"@open-e2ee/oe/config\";\n\n")
	source.WriteString("export default defineConfig(")
	writeSource(&source, generic, "")
	source.WriteString(");\n")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return replace(path, []byte(source.String()), 0o644)
}

// writeSource writes value as a TypeScript literal, with each property on its
// own line. The order is the order of the Config fields.
func writeSource(source *strings.Builder, value any, indent string) {
	object, ok := value.(map[string]any)
	if !ok {
		encoded, _ := json.Marshal(value)
		source.Write(encoded)
		return
	}
	if len(object) == 0 {
		source.WriteString("{}")
		return
	}
	source.WriteString("{\n")
	for _, key := range sourceOrder(object) {
		source.WriteString(indent + "  " + key + ": ")
		writeSource(source, object[key], indent+"  ")
		source.WriteString(",\n")
	}
	source.WriteString(indent + "}")
}

func sourceOrder(object map[string]any) []string {
	order := []string{
		"product", "project", "target", "signalRelay", "environments", "sandbox", "production",
		"version", "projectHandle", "sandboxVersion", "productionVersion",
		"deliveryRetention", "attachmentRetention", "signalRelayReceipts", "identity",
		"mode", "provider", "algorithms", "issuer", "audience", "subjectClaim",
		"authorizedParties", "allowMissingAuthorizedParty", "keys",
		"kid", "kty", "crv", "x", "y", "alg", "use", "key_ops", "ext",
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b string) int {
		return slices.Index(order, a) - slices.Index(order, b)
	})
	return keys
}

// Edit applies changes to the config file. It replaces only the literals
// that change and adds each missing section, and it keeps every other byte.
// When a change reaches a value that the file computes, Edit writes nothing
// and returns CONFIG_EDIT_REQUIRED with every such edit. The new file must
// load to the current value with the changes applied, or Edit writes nothing.
func Edit(path string, changes ...Change) error {
	edit, err := splice(path, changes)
	if err != nil || edit == nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".open-e2ee.config-*.ts")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := writeFile(temporary, []byte(edit.source), info.Mode().Perm()); err != nil {
		return err
	}
	edited, err := evaluate(temporaryName)
	if err != nil {
		return err
	}
	if _, err := validate(edited); err != nil {
		return err
	}
	want := edit.current
	for _, change := range edit.changes {
		want = apply(want, change.Path, change.Value)
	}
	if !reflect.DeepEqual(edited, normalize(want)) {
		return fmt.Errorf("the edit of %s changed more than the named values; the file is unchanged", Filename)
	}
	return os.Rename(temporaryName, path)
}

// Apply returns value with changes applied, as Edit applies them to the file.
func Apply(value Config, changes ...Change) (Config, error) {
	current := normalize(value)
	for _, change := range changes {
		current = apply(current, change.Path, normalize(change.Value))
	}
	encoded, err := json.Marshal(current)
	if err != nil {
		return Config{}, err
	}
	var result Config
	if err := json.Unmarshal(encoded, &result); err != nil {
		return Config{}, err
	}
	result.Format = value.Format
	return result, nil
}

// CheckEdit returns the error that Edit returns for changes before it writes:
// CONFIG_EDIT_REQUIRED when a change reaches a value that the file computes.
// It writes nothing.
func CheckEdit(path string, changes ...Change) error {
	_, err := splice(path, changes)
	return err
}

// splicedSource is the new text of the config file, the value that the file
// evaluates to now, and the changes that the new text makes.
type splicedSource struct {
	source  string
	current any
	changes []Change
}

// splice returns the new text of the config file with the changes that it
// does not hold yet, or nil when it holds every change.
func splice(path string, changes []Change) (*splicedSource, error) {
	current, err := evaluate(path)
	if err != nil {
		return nil, err
	}
	format, err := formatOf(current)
	if err != nil {
		return nil, err
	}
	var pending []Change
	for _, change := range changes {
		change = format.fileChange(change)
		if !holds(current, change.Path, change.Value) {
			pending = append(pending, change)
		}
	}
	if len(pending) == 0 {
		return nil, nil
	}
	source, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	request, err := json.Marshal(map[string]any{"source": string(source), "changes": pending})
	if err != nil {
		return nil, err
	}
	output, err := runScript(filepath.Dir(path), "config-splice.mjs", request)
	if err != nil {
		return nil, err
	}
	var result struct {
		Source *string      `json:"source"`
		Edits  []ManualEdit `json:"edits"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		return nil, fmt.Errorf("read the edit of %s: %w", Filename, err)
	}
	if len(result.Edits) > 0 {
		steps := make([]string, len(result.Edits))
		for index := range result.Edits {
			edit := &result.Edits[index]
			edit.File = path
			newValue, _ := json.Marshal(edit.NewValue)
			steps[index] = fmt.Sprintf("set %s from %s to %s", edit.Path, edit.CurrentExpression, newValue)
		}
		return nil, &Error{
			Code: "CONFIG_EDIT_REQUIRED",
			Message: fmt.Sprintf("%s computes values that oe cannot change; %s",
				path, strings.Join(steps, "; ")),
			Data: map[string]any{"edits": result.Edits},
		}
	}
	if result.Source == nil {
		return nil, fmt.Errorf("the edit of %s returned no source", Filename)
	}
	return &splicedSource{source: *result.Source, current: current, changes: pending}, nil
}

// holds reports whether current already has value at path. A map value holds
// when each of its fields holds.
func holds(current any, path []string, value any) bool {
	for _, key := range path {
		object, ok := current.(map[string]any)
		if !ok {
			return false
		}
		if current, ok = object[key]; !ok {
			return false
		}
	}
	if fields, ok := value.(map[string]any); ok {
		for key, field := range fields {
			if !holds(current, []string{key}, field) {
				return false
			}
		}
		_, isObject := current.(map[string]any)
		return isObject
	}
	return reflect.DeepEqual(current, value)
}

// apply returns current with value set at path. A map value merges into the
// map that is there.
func apply(current any, path []string, value any) any {
	object, _ := current.(map[string]any)
	if len(path) == 0 {
		fields, ok := value.(map[string]any)
		if !ok || object == nil {
			return value
		}
		for key, field := range fields {
			object = apply(object, []string{key}, field).(map[string]any)
		}
		return object
	}
	result := make(map[string]any, len(object)+1)
	for key, field := range object {
		result[key] = field
	}
	result[path[0]] = apply(result[path[0]], path[1:], value)
	return result
}

// normalize returns value as encoding/json decodes it, so values compare with
// reflect.DeepEqual.
func normalize(value any) any {
	encoded, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var result any
	if err := json.Unmarshal(encoded, &result); err != nil {
		return value
	}
	return result
}

func replace(path string, contents []byte, mode os.FileMode) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".open-e2ee-*.tmp")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := writeFile(temporary, contents, mode); err != nil {
		return err
	}
	return os.Rename(temporaryName, path)
}

// writeFile writes contents to a new temporary file, syncs it, and closes it.
func writeFile(file *os.File, contents []byte, mode os.FileMode) error {
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(contents); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
