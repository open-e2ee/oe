package app

import (
	"fmt"
	"slices"
	"strings"

	"github.com/open-e2ee/oe/internal/output"
)

// commandSpec is one entry of the public command surface. Help text, the JSON
// help document, and usage errors all read this table, so they cannot drift.
type commandSpec struct {
	Name    string   `json:"name"`
	Summary string   `json:"summary"`
	Usage   []string `json:"usage"`
}

type globalFlagSpec struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
}

type exitCodeSpec struct {
	Code    int    `json:"code"`
	Meaning string `json:"meaning"`
}

type variableSpec struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
}

const (
	exitFailure        = 1
	exitUsage          = 2
	exitAuthentication = 4
	exitPersonAction   = 5
	exitTemporary      = 6
)

const identityLifecycleHelp = "For normal key rotation, add the new public key while keeping the old key. " +
	"Start signing with the new key. Remove the old key after its assertions expire, including clock tolerance. " +
	"Key removal does not revoke existing device credentials. Registered devices can still renew with a device proof.\n\n" +
	"Suspension refuses registration, linking, renewal, recovery and identified requests. It keeps account data and devices. " +
	"Stop issuing assertions for suspended members in your application. " +
	"Use oe identity lifecycle activate for a new change, subject to current authority guards. " +
	"Use oe identity operation resume --operation-id ID to continue the same lifecycle change. Permanently revoked devices stay revoked.\n\n" +
	"Previously issued anonymous capabilities, attachment URLs, sender certificates and group tokens keep their independent expiry and policy. " +
	"OpenE2EE Signal Protocol Relay cannot recall downloaded or decrypted content. Provider sign-in cannot recover a lost device-owned account key. " +
	"See https://docs.open-e2ee.dev/signal-relay/identity for the key rotation, member lookup, and account lifecycle procedures."

var commandSurface = []commandSpec{
	{"new", "Create a project and its Sandbox environment, then write open-e2ee.config.ts, the OpenE2EE Signal Protocol Relay connection in .env.local, and the @open-e2ee/oe devDependency.", []string{
		"oe new [signal-relay] [--project SLUG] [--name NAME] [--env-var NAME] [--dry-run]",
	}},
	{"auth", "Log in with a browser and store the session in the OS keychain, then accept the OpenE2EE terms for the organization. --organization ORG puts the session in that organization. Without it, a person at a terminal who belongs to more than one organization chooses one. In an app directory with no config, a person at a terminal then creates a project, links one, or skips. Show the session and its organizations, or remove the session.", []string{
		"oe auth login [--accept-terms] [--organization ORG] [--timeout DURATION]",
		"oe auth status",
		"oe auth logout",
	}},
	{"org", "Show the organization of the current session, list the organizations of the account, or move the stored session to another organization. ORG is an ID or a unique name. Without ORG, a person at a terminal chooses one. A session from OPEN_E2EE_ACCESS_TOKEN or an agent session cannot switch.", []string{
		"oe org show",
		"oe org list",
		"oe org switch [ORG]",
	}},
	{"doctor", "Check the config, session, project, and OpenE2EE Signal Protocol Relay connection of the selected environment. With --wait, then wait for the first acknowledged Sandbox message.", []string{
		"oe doctor [--env sandbox|production] [--wait] [--timeout DURATION]",
	}},
	{"identity", "Check a public draft identity profile. External ES256 checks send a fresh registration assertion from stdin to the authenticated Console verifier. The assertion is transient. Device-owned checks use no assertion. Results are historical and do not verify installed configuration, device admission, member binding, exchange or lifecycle. Current and dry-run read installed authority. Lookup show, enable, and disable manage opt-in open member lookup. The server holds each selection, keys rotation and lifecycle operation. Status reads an operation by its ID, or the current operation without one. Lifecycle status without an ID needs --target-stdin. Production changes need explicit consent.\n\n" + identityLifecycleHelp, []string{
		"oe identity check --profile PATH [--assertion-stdin] [--env sandbox|production]",
		"oe identity current [--env sandbox|production]",
		"oe identity select [--dry-run] [--yes] [--env sandbox|production]",
		"oe identity keys rotate --keys PATH [--dry-run] [--yes] [--env sandbox|production]",
		"oe identity lookup show [--env sandbox|production]",
		"oe identity lookup enable [--expected-version N] [--dry-run] [--yes] [--env sandbox|production]",
		"oe identity lookup disable [--expected-version N] [--dry-run] [--yes] [--env sandbox|production]",
		"oe identity lifecycle target --target-stdin [--env sandbox|production]",
		"oe identity lifecycle suspend --target-stdin [--dry-run] [--yes] [--env sandbox|production]",
		"oe identity lifecycle activate --target-stdin [--dry-run] [--yes] [--env sandbox|production]",
		"oe identity operation status --kind selection|keys-only|lifecycle [--operation-id ID] [--target-stdin] [--env sandbox|production]",
		"oe identity operation resume --kind lifecycle --operation-id ID [--yes] [--env sandbox|production]",
		"oe identity operation cancel --kind selection|keys-only --operation-id ID [--yes] [--env sandbox|production]",
	}},
	{"link", "Connect this directory to an existing OpenE2EE Signal Protocol Relay project and refresh the local connection files. Without PROJECT, use the linked project or select one. Run oe link PROJECT --dry-run to review a new target. Only --confirm-target can approve a target change in a configured directory.", []string{
		"oe link [PROJECT] [--env-var NAME] [--yes] [--confirm-target TARGET] [--dry-run]",
	}},
	{"project", "Show the linked OpenE2EE Signal Protocol Relay project, list the projects of the organization of the session, show usage and Sandbox account capacity, print a Relay connection URL, buy a paid plan, or reset Sandbox. upgrade --dry-run quotes the plan and buys nothing. A person buys after one prompt, or with --confirm-charge set to the quote total in major units. Under an agent or with OPEN_E2EE_ACCESS_TOKEN, upgrade never buys: it names the Console page where a person buys, and --wait waits for the plan change. reset-sandbox permanently deletes Sandbox accounts, devices, and queued messages, rotates the Sandbox connection URL, and clears Sandbox history so you can configure a new identity source without affecting Production. It resets only the Sandbox that the config of this directory names, and --yes confirms no other target. --retry-target repeats a reset whose answer was lost: use the command that the reset printed.", []string{
		"oe project list",
		"oe project show [PROJECT] [--env sandbox|production]",
		"oe project usage [PROJECT] [--env sandbox|production]",
		"oe project capacity [PROJECT] [--env sandbox]",
		"oe project connection [PROJECT] [--env sandbox|production]",
		"oe project upgrade [PROJECT] --plan PLAN [--dry-run] [--quote TOKEN] [--yes] [--confirm-charge AMOUNT] [--wait] [--timeout DURATION]",
		"oe project reset-sandbox [PROJECT] [--yes] [--dry-run] [--retry-target TARGET]",
	}},
	{"config", "Push Sandbox and then Production when configured, or pull each active environment’s Relay policy into open-e2ee.config.ts. Use --dry-run to check the target and changes. A Production change or a replaced value needs --yes or a prompt. Review a changed target with oe link PROJECT --dry-run. Identity fields apply only to their environment. Pull --identity includes them. Activate Production before previewing its identity.", []string{
		"oe config push [--env sandbox|production] [--yes] [--dry-run]",
		"oe config pull [--identity] [--env sandbox|production] [--yes] [--dry-run]",
	}},
	{"notifications", "Stage and verify best-effort iOS notification profiles.", []string{
		"oe notifications status [--env sandbox|production]",
		"oe notifications setup ios [--profile background-only|visible-alert] [--env sandbox|production]",
		"oe notifications add-nse [--env sandbox|production]",
		"oe notifications verify ios [--app-bundle PATH] [--env sandbox|production]",
		"oe notifications apple-filtering-request",
	}},
	{"agent", "Install the OpenE2EE skills for coding agents: write .agents/skills/<name> and link .claude/skills/<name> to it, or write a copy when a link fails. The project scope uses the directory of open-e2ee.config.ts, else the working directory, and --scope user uses the home directory. --check reports each skill as current, missing, or changed, and writes nothing.", []string{
		"oe agent setup [--scope project|user] [--check]",
	}},
	{"version", "Print the CLI version.", []string{
		"oe version",
	}},
	{"help", "Show all commands, or the usage of one command.", []string{
		"oe help [COMMAND]",
	}},
}

var globalFlagSurface = []globalFlagSpec{
	{"--json", "Write one JSON document to stdout for the result, for success and for failure. oe auth login writes one pending event before it, while a person approves the device."},
	{"--json-stream", "Write newline-delimited JSON progress events, then one final event, to stdout."},
	{"--agent yes|no|auto", "Say whether a coding agent runs oe. The default, auto, reads the environment variables that coding agents set. Under an agent, the default output is JSON, and oe never prompts and never opens a browser. --agent no restores text output."},
	{"--env sandbox|production", "Select the environment. -e is the short form. Without it, doctor, identity, project, and notifications read OPEN_E2EE_ENV, then use sandbox. config pull reads each active environment, and config push applies each section of the config; --env narrows either to one."},
	{"--control-url URL", "Use another control API. It must use HTTPS except on loopback."},
	{"-h, --help", "Show help."},
	{"--version", "Print the CLI version."},
}

// aliasesByCommand names the human-friendly forms by their command path.
var aliasesByCommand = map[string][]string{
	"auth status":          {"oe auth"},
	"org show":             {"oe org", "oe org view"},
	"org list":             {"oe orgs", "oe organizations"},
	"project show":         {"oe project", "oe app", "oe project view [PROJECT]", "oe app show [PROJECT]", "oe app view [PROJECT]"},
	"project list":         {"oe projects", "oe apps", "oe app list", "oe projects list", "oe apps list"},
	"project usage":        {"oe app usage [PROJECT]"},
	"project connection":   {"oe app connection [PROJECT]"},
	"notifications status": {"oe notifications"},
	"agent setup":          {"oe agent", "oe agent status"},
}

// normalizeCommand maps read-only shortcuts and alternate names to the
// command that owns their behavior and JSON command path.
func normalizeCommand(command string, args []string) (string, []string) {
	switch command {
	case "app":
		command = "project"
	case "projects", "apps":
		command = "project"
		if len(args) == 0 || args[0] != "list" {
			args = append([]string{"list"}, args...)
		}
	case "orgs", "organizations":
		command, args = "org", append([]string{"list"}, args...)
	}
	switch command {
	case "project":
		if len(args) == 0 {
			args = []string{"show"}
		} else if args[0] == "view" {
			args[0] = "show"
		}
	case "auth":
		if len(args) == 0 {
			args = []string{"status"}
		}
	case "org":
		if len(args) == 0 {
			args = []string{"show"}
		} else if args[0] == "view" {
			args[0] = "show"
		}
	case "notifications":
		if len(args) == 0 {
			args = []string{"status"}
		}
	case "agent":
		if len(args) == 0 {
			args = []string{"setup", "--check"}
		} else if args[0] == "status" {
			args = append([]string{"setup", "--check"}, args[1:]...)
		}
	}
	return command, args
}

func commandAliases(spec commandSpec) []string {
	var aliases []string
	for _, usage := range spec.Usage {
		aliases = append(aliases, aliasesByCommand[commandPath(usage)]...)
	}
	return aliases
}

var exitCodeSurface = []exitCodeSpec{
	{0, "The command succeeded."},
	{exitFailure, "The command failed. The error and its code tell why."},
	{exitUsage, "The command line is invalid or a required input is missing."},
	{exitAuthentication, "Authentication is required. Run next, which is oe auth login, with --organization ORG after a failed switch. ACCESS_TOKEN_INVALID has no next: set OPEN_E2EE_ACCESS_TOKEN to a new token, or unset it and run oe auth login."},
	{exitPersonAction, "A person must act before the command can continue. The error tells what to do. When action.url is present, it is the page that the person opens."},
	{exitTemporary, "The failure is temporary. Run next later. Identity next reads the same server operation by its operation ID and never creates a replacement."},
}

var variableSurface = []variableSpec{
	{"OPEN_E2EE_ACCESS_TOKEN", "A scoped CI credential. It takes precedence over the stored session, and oe auth login never replaces it. The CLI keeps it in memory and never stores it."},
	{"OPEN_E2EE_ACCESS_TOKEN_SCOPES", "The scopes of OPEN_E2EE_ACCESS_TOKEN, separated by commas or spaces."},
	{"OPEN_E2EE_PROTECTION_BYPASS", "A Vercel protection bypass secret for the control URL. Login stores it with that session. It takes precedence over the stored bypass and never appears in output. The production control URL ignores it."},
	{"OPEN_E2EE_ACCESS_SERVICE_TOKEN", "A Cloudflare Access service token as ID:SECRET, for https://stage.console.open-e2ee.dev/api/cli and https://console-stage-workers.open-e2ee.dev/api/cli only. The CLI keeps it in memory and never stores it. Do not set it together with OPEN_E2EE_PROTECTION_BYPASS."},
	{"OPEN_E2EE_ENV", "The environment of doctor, identity, project, and notifications when --env is not given: sandbox or production. new and config ignore it."},
	{"OPEN_E2EE_OPERATION_ID", "The idempotency key for each remote mutation of one run. Set it only to repeat the same command."},
}

// commandPath gives the words of usage that name the command: the words
// after oe and before the first argument or flag, such as "project show" or
// "notifications setup ios".
func commandPath(usage string) string {
	var words []string
	for _, word := range strings.Fields(strings.TrimPrefix(usage, "oe ")) {
		if strings.HasPrefix(word, "[") || strings.HasPrefix(word, "-") || strings.ToLower(word) != word {
			break
		}
		words = append(words, word)
	}
	return strings.Join(words, " ")
}

// envelopeCommand is the command that the output of a run names: the longest
// command path of the surface that the command and its arguments start with,
// else the command. Every success of a command names the same path.
func envelopeCommand(command string, args []string) string {
	words := append([]string{command}, args...)
	result, length := command, 1
	for _, spec := range commandSurface {
		for _, usage := range spec.Usage {
			path := strings.Fields(commandPath(usage))
			if len(path) > length && len(path) <= len(words) && slices.Equal(path, words[:len(path)]) {
				result, length = strings.Join(path, " "), len(path)
			}
		}
	}
	return result
}

func lookupCommand(name string) (commandSpec, bool) {
	for _, spec := range commandSurface {
		if spec.Name == name {
			return spec, true
		}
	}
	return commandSpec{}, false
}

func (r *runner) help() error {
	if r.out.Mode() == output.Text {
		return r.out.Success("help", r.humanRootHelp(), map[string]any{
			"commands": commandSurface, "aliases": aliasesByCommand,
			"globalFlags": globalFlagSurface, "exitCodes": exitCodeSurface,
			"environmentVariables": variableSurface,
		})
	}
	var text strings.Builder
	text.WriteString("oe manages OpenE2EE Signal Protocol Relay projects from a repository.\n\n")
	text.WriteString("Usage: oe <command> [arguments] [global flags]\n\nCommands:\n")
	for _, spec := range commandSurface {
		fmt.Fprintf(&text, "  %-14s %s\n", spec.Name, spec.Summary)
		if aliases := commandAliases(spec); len(aliases) > 0 {
			fmt.Fprintf(&text, "      Also: %s\n", strings.Join(aliases, ", "))
		}
	}
	text.WriteString("\nGlobal flags (before or after the command):\n")
	for _, flag := range globalFlagSurface {
		fmt.Fprintf(&text, "  %s\n      %s\n", flag.Name, flag.Summary)
	}
	text.WriteString("\nExit codes:\n")
	for _, exit := range exitCodeSurface {
		fmt.Fprintf(&text, "  %d  %s\n", exit.Code, exit.Meaning)
	}
	text.WriteString("\nEnvironment variables:\n")
	for _, variable := range variableSurface {
		fmt.Fprintf(&text, "  %s\n      %s\n", variable.Name, variable.Summary)
	}
	text.WriteString("\nRun oe help <command> for one command. Run oe help --json for this surface as JSON.")
	message := text.String()
	if r.out.Mode() != output.Text {
		message = "The data field describes every command. Run oe help <command> for one command."
	}
	return r.out.Success("help", message, map[string]any{
		"commands":             commandSurface,
		"aliases":              aliasesByCommand,
		"globalFlags":          globalFlagSurface,
		"exitCodes":            exitCodeSurface,
		"environmentVariables": variableSurface,
	})
}

func (r *runner) commandHelp(name string) error {
	switch name {
	case "app", "apps", "projects":
		name = "project"
	case "orgs", "organizations":
		name = "org"
	}
	spec, ok := lookupCommand(name)
	if !ok {
		return unknownCommand(name)
	}
	message := spec.Summary
	if r.out.Mode() == output.Text {
		message += "\n\nUsage:\n  " + strings.Join(spec.Usage, "\n  ")
		if aliases := commandAliases(spec); len(aliases) > 0 {
			message += "\n\nAlso: " + strings.Join(aliases, ", ")
		}
	}
	data := map[string]any{"name": spec.Name, "summary": spec.Summary, "usage": spec.Usage}
	if aliases := commandAliases(spec); len(aliases) > 0 {
		data["aliases"] = aliases
	}
	return r.out.Success(spec.Name, message, data)
}
