package app

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/open-e2ee/oe/internal/agent"
	"github.com/open-e2ee/oe/internal/config"
	"github.com/open-e2ee/oe/internal/control"
	"github.com/open-e2ee/oe/internal/credential"
	"github.com/open-e2ee/oe/internal/envfile"
	"github.com/open-e2ee/oe/internal/envvar"
	"github.com/open-e2ee/oe/internal/output"
	"github.com/open-e2ee/oe/internal/projectlock"
)

const defaultControlURL = "https://console.open-e2ee.dev/api/cli"

type Dependencies struct {
	API        control.API
	Identities control.IdentityFactory
	Store      credential.Store
	HTTP       *http.Client
	In         io.Reader
	Out        io.Writer
	Err        io.Writer
	OpenURL    func(string) error
	Sleep      func(context.Context, time.Duration) error
	Now        func() time.Time
	Getenv     func(string) string
	// Interactive reports whether In is a terminal. The default reads In. A
	// person can answer a prompt only when it is true and no agent runs the
	// CLI.
	Interactive func() bool
	WorkingDir  string
	// Symlink makes the .claude/skills link of oe agent setup. The default is
	// os.Symlink.
	Symlink func(oldname, newname string) error
}

type runner struct {
	api         control.API
	identities  control.IdentityFactory
	http        *http.Client
	store       credential.Store
	sessions    *credential.Sessions
	in          io.Reader
	interactive func() bool
	out         *output.Writer
	plainOut    io.Writer
	errOut      io.Writer
	openURL     func(string) error
	sleep       func(context.Context, time.Duration) error
	now         func() time.Time
	getenv      func(string) string
	symlink     func(oldname, newname string) error
	directory   string
	controlURL  string
	environment string
	// environmentSelected is true when --env or OPEN_E2EE_ENV names the environment.
	environmentSelected bool
	environmentExplicit bool
	mode                output.Mode
	// underAgent is true when a coding agent runs the CLI. Then the CLI never
	// prompts and never opens a browser.
	underAgent    bool
	agentExplicit bool
	// harness is the agent that the environment names. It is zero when no
	// variable names one, or when --agent no overrides the detection.
	harness agent.Harness
	// credentialSource is the source of the credential that access resolved,
	// such as environment for OPEN_E2EE_ACCESS_TOKEN. It is empty before access.
	credentialSource string
	// session is the stored session that the run uses. It is empty before
	// access. A login or a switch of the run replaces it, and a refresh renews it.
	session    credential.Credential
	protection control.Protection
}

func Run(ctx context.Context, args []string, dependencies Dependencies) int {
	if dependencies.Out == nil {
		dependencies.Out = os.Stdout
	}
	if dependencies.Err == nil {
		dependencies.Err = os.Stderr
	}
	if dependencies.Getenv == nil {
		dependencies.Getenv = os.Getenv
	}
	// Every reader of a customer variable gets the deprecated name as a
	// fallback, with one warning for each variable.
	errOut := dependencies.Err
	dependencies.Getenv = envvar.Reader(dependencies.Getenv, func(name envvar.Name) {
		fmt.Fprintln(errOut, name.Warning())
	})
	global, command, commandArgs, err := parseGlobal(args)
	command, commandArgs = normalizeCommand(command, commandArgs)
	harness, underAgent := agent.Resolve(global.agent, dependencies.Getenv)
	if underAgent && !global.modeExplicit {
		global.mode = output.JSON
	}
	writer := output.New(global.mode, dependencies.Out, dependencies.Err)
	if err != nil {
		if issue, ok := errors.AsType[*problem](err); ok && issue.code == "USAGE_ERROR" {
			err = usageError(command, issue.message)
		}
		return fail(writer, cmp.Or(envelopeCommand(command, commandArgs), "oe"), args, global.environment, err)
	}
	if command == "" {
		command = "help"
	}
	if dependencies.In == nil {
		dependencies.In = os.Stdin
	}
	if dependencies.Interactive == nil {
		in := dependencies.In
		dependencies.Interactive = func() bool { return isTerminal(in) }
	}
	if dependencies.Store == nil {
		dependencies.Store = credential.Keychain{}
	}
	if dependencies.OpenURL == nil {
		dependencies.OpenURL = defaultOpenURL
	}
	if dependencies.Sleep == nil {
		dependencies.Sleep = sleepContext
	}
	if dependencies.Now == nil {
		dependencies.Now = time.Now
	}
	if dependencies.HTTP == nil {
		dependencies.HTTP = &http.Client{Timeout: 20 * time.Second}
	}
	if dependencies.Symlink == nil {
		dependencies.Symlink = os.Symlink
	}
	if dependencies.WorkingDir == "" {
		dependencies.WorkingDir, err = os.Getwd()
		if err != nil {
			return fail(writer, command, args, global.environment, fmt.Errorf("determine working directory: %w", err))
		}
	}
	environmentExplicit := global.environmentSelected
	if !global.environmentSelected {
		global.environment, global.environmentSelected, err = defaultEnvironment(command, dependencies.Getenv)
		if err != nil {
			return fail(writer, command, args, global.environment, err)
		}
	}
	if err := validateControlURL(global.controlURL); err != nil {
		return fail(writer, command, args, global.environment, usageError(command, err.Error()))
	}
	api := dependencies.API
	if api == nil {
		api, err = control.New(global.controlURL, dependencies.HTTP)
		if err != nil {
			return fail(writer, command, args, global.environment, usageError(command, err.Error()))
		}
	}
	if client, ok := api.(*control.Client); ok {
		client.SetCLIVersion(Version)
	}
	identities := dependencies.Identities
	if identities == nil {
		if actual, ok := api.(*control.Client); ok {
			identities = actual
		}
	}
	// One buffered reader serves every prompt of the run, so a prompt that
	// follows another reads the next line and not the buffer of the first.
	r := &runner{
		api: api, identities: identities, http: dependencies.HTTP, store: dependencies.Store, sessions: credential.NewSessions(dependencies.Store), in: bufio.NewReader(dependencies.In),
		interactive: dependencies.Interactive, out: writer, plainOut: dependencies.Out, errOut: dependencies.Err,
		openURL: dependencies.OpenURL, sleep: dependencies.Sleep, now: dependencies.Now,
		getenv: dependencies.Getenv, symlink: dependencies.Symlink, directory: dependencies.WorkingDir,
		controlURL: global.controlURL, environment: global.environment,
		environmentSelected: global.environmentSelected, mode: global.mode,
		environmentExplicit: environmentExplicit,
		underAgent:          underAgent,
		agentExplicit:       global.agent == agent.Yes,
		harness:             harness,
	}
	if err := r.execute(ctx, command, commandArgs); err != nil {
		if r.credentialSource == "environment" {
			err = environmentTokenFailure(err, commandLine(args), r.environment)
		}
		return fail(writer, envelopeCommand(command, commandArgs), args, r.environment, err)
	}
	return 0
}

// fail writes one failure and returns the exit status of its code. args is
// the command line of the run, which a temporary failure names as next.
// environment is the environment of the run, which some codes need for next.
func fail(writer *output.Writer, command string, args []string, environment string, err error) int {
	failure := classify(err, commandLine(args), environment)
	if !failure.reported {
		_ = writer.Failure(command, failure.output())
	}
	return failure.exit
}

func (r *runner) execute(ctx context.Context, command string, args []string) error {
	if containsHelp(args) {
		if r.out.Mode() == output.Text {
			return r.humanCommandHelp(command, args)
		}
		return r.commandHelp(command)
	}
	switch command {
	case "help":
		if len(args) > 1 {
			return usageError("help", "help takes at most one command")
		}
		if len(args) == 1 {
			if r.out.Mode() == output.Text {
				return r.humanTopicHelp(args[0])
			}
			return r.commandHelp(args[0])
		}
		return r.help()
	case "version":
		if len(args) != 0 {
			return usageError("version", "version takes no arguments")
		}
		return r.out.Success("version", Version, map[string]any{"version": Version})
	case "init", "setup", "create", "sandbox":
		return r.retired(command)
	case "plan", "deploy", "diff":
		return &problem{
			code: "USAGE_ERROR", exit: exitUsage, next: "oe config push --dry-run",
			message: "oe " + command + " was replaced by oe config push; oe config push --dry-run shows the changes",
		}
	default:
		if _, known := lookupCommand(command); !known {
			return unknownCommand(command)
		}
		return r.executeCommandTree(ctx, command, args)
	}
}

// runCanonical keeps each command's existing local parser and domain handler.
// Cobra selects the command path before this boundary.
func (r *runner) runCanonical(ctx context.Context, command string, args []string) error {
	local := command == "agent" ||
		command == "auth" && len(args) > 0 && args[0] == "logout" ||
		command == "notifications" && len(args) > 0 && args[0] == "apple-filtering-request"
	if !local {
		if err := r.prepareProtection(); err != nil {
			return usageError(command, err.Error())
		}
	}
	switch command {
	case "new":
		return r.new(ctx, args)
	case "auth":
		return r.auth(ctx, args)
	case "config":
		return r.config(ctx, args)
	case "doctor":
		return r.doctor(ctx, args)
	case "identity":
		return r.identity(ctx, args)
	case "link":
		return r.link(ctx, args)
	case "project":
		return r.project(ctx, args)
	case "org":
		return r.org(ctx, args)
	case "notifications":
		return r.notifications(ctx, args)
	case "agent":
		return r.agent(args)
	default:
		return unknownCommand(command)
	}
}

// interactiveLogin runs the device flow and stores the session. announce shows
// the person the verification URL and the code before the CLI polls. A logout,
// another login or a switch that ends during the wait stays in effect, and the
// login then stores nothing.
func (r *runner) interactiveLogin(ctx context.Context, timeout time.Duration, announce func(control.Authorization)) (credential.Credential, error) {
	profile, err := credential.Profile(r.controlURL)
	if err != nil {
		return credential.Credential{}, err
	}
	login, err := r.sessions.BeginLogin(ctx, profile)
	if err != nil {
		return credential.Credential{}, sessionFailure(err)
	}
	authorization, err := r.api.StartAuthorization(ctx, control.AuthorizationRequest{})
	if err != nil {
		return credential.Credential{}, err
	}
	if authorization.DeviceCode == "" || authorization.VerificationURL == "" || authorization.UserCode == "" {
		return credential.Credential{}, errors.New("control API returned an incomplete browser authorization")
	}
	announce(authorization)
	// The prompt is already visible, so a browser that cannot open is not a
	// failure. An agent or a script hands the visible URL to a person.
	if r.canPrompt() {
		_ = r.openURL(authorization.VerificationURL)
	}
	interval := time.Duration(authorization.IntervalSeconds) * time.Second
	if interval < time.Second {
		interval = 2 * time.Second
	}
	authorizationLifetime := time.Duration(authorization.ExpiresInSeconds) * time.Second
	if authorizationLifetime > 0 && authorizationLifetime < timeout {
		timeout = authorizationLifetime
	}
	loginCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		token, err := r.api.PollAuthorization(loginCtx, authorization)
		if err != nil {
			return credential.Credential{}, loginFailure(ctx, loginCtx, timeout, err)
		}
		if !token.Pending {
			if token.AccessToken == "" {
				return credential.Credential{}, errors.New("browser authorization completed without a credential")
			}
			value := credential.Credential{
				AccessToken: token.AccessToken, ExpiresAt: token.ExpiresAt,
				RefreshToken: token.RefreshToken,
			}
			if r.protection.Source == "environment" {
				value.ProtectionBypass = r.protection.Bypass
			}
			value, err = r.sessions.CommitLogin(ctx, profile, login, value)
			if err != nil {
				return credential.Credential{}, sessionFailure(err)
			}
			r.session = value
			return value, nil
		}
		if token.RetryAfterSeconds > 0 {
			interval = time.Duration(token.RetryAfterSeconds) * time.Second
		}
		if err := r.sleep(loginCtx, interval); err != nil {
			return credential.Credential{}, loginFailure(ctx, loginCtx, timeout, fmt.Errorf("login did not complete: %w", err))
		}
	}
}

// loginFailure gives a device flow that no person approved in time the code
// LOGIN_TIMED_OUT. The login timeout or the end of the device code ends the
// wait, so the failure is temporary: the same command starts a new login.
// When ctx ended, or the poll failed for another reason, err stays as it is.
func loginFailure(ctx, loginCtx context.Context, timeout time.Duration, err error) error {
	expired := errors.Is(err, control.ErrAuthorizationExpired)
	if !expired && (ctx.Err() != nil || !errors.Is(loginCtx.Err(), context.DeadlineExceeded)) {
		return err
	}
	return &problem{
		code: "LOGIN_TIMED_OUT", exit: exitTemporary, cause: err,
		message: fmt.Sprintf("no person approved the device within %s; run the command again, then approve the new code in the browser", timeout),
	}
}

// announceProgress shows the device flow of an automatic login as progress,
// so JSON mode keeps stdout for the one final document of the command.
func (r *runner) announceProgress(authorization control.Authorization) {
	prompt := loginPrompt(authorization)
	data := map[string]any{"verificationUrl": authorization.VerificationURL, "userCode": authorization.UserCode}
	if authorization.BareVerificationURL != "" {
		data["bareVerificationUrl"] = authorization.BareVerificationURL
	}
	_ = r.out.Progress("auth login", prompt, data)
	if r.mode == output.JSON {
		// The person who approves the login reads the prompt on stderr.
		fmt.Fprintln(r.errOut, prompt)
	}
}

// loginPrompt matches the verification page: a URL that carries the code opens a
// page that asks the person to confirm the code it shows; a bare URL opens a
// page that asks the person to type it. With both, a second line gives the bare
// URL for a person who approves on another device (RFC 8628 section 3.3.1).
func loginPrompt(authorization control.Authorization) string {
	if !authorization.CodeInURL {
		return fmt.Sprintf("Open %s and enter the code %s.", authorization.VerificationURL, authorization.UserCode)
	}
	prompt := fmt.Sprintf("Open %s and confirm that it shows the code %s.", authorization.VerificationURL, authorization.UserCode)
	if bare := authorization.BareVerificationURL; bare != "" && bare != authorization.VerificationURL {
		prompt += fmt.Sprintf("\nOn another device, go to %s and enter %s.", bare, authorization.UserCode)
	}
	return prompt
}

func controlPolicy(value config.Config, environment string) (control.SignalProtocolRelayPolicyRequest, error) {
	if environment == "production" && value.Environments.Production == nil {
		return control.SignalProtocolRelayPolicyRequest{}, &problem{
			code: "USAGE_ERROR", exit: exitUsage,
			message: config.Filename + " has no Production section; add production: {} under environments to opt in to Production",
		}
	}
	policy, err := value.SignalProtocolRelayPolicyFor(environment)
	if err != nil {
		return control.SignalProtocolRelayPolicyRequest{}, err
	}
	attachment, err := config.RetentionSeconds(policy.AttachmentRetention)
	if err != nil {
		return control.SignalProtocolRelayPolicyRequest{}, err
	}
	delivery, err := config.RetentionSeconds(policy.DeliveryRetention)
	if err != nil {
		return control.SignalProtocolRelayPolicyRequest{}, err
	}
	return control.SignalProtocolRelayPolicyRequest{
		AttachmentRetentionSeconds:  attachment,
		DeliveryRetentionSeconds:    delivery,
		SignalProtocolRelayReceipts: policy.SignalProtocolRelayReceipts,
	}, nil
}

// access resolves and refreshes the session, and checks its local scope. An
// empty scope checks none; the control API checks the token either way. A run
// uses one session: when another command stored a different one since the first
// access, the failure is SESSION_CHANGED.
func (r *runner) access(ctx context.Context, scope string, loginWhenMissing bool) (credential.Credential, error) {
	profile, err := credential.Profile(r.controlURL)
	if err != nil {
		return credential.Credential{}, err
	}
	value, err := credential.Resolve(r.store, profile, r.getenv)
	if errors.Is(err, credential.ErrNotFound) && r.session.AccessToken != "" {
		return credential.Credential{}, sessionFailure(credential.ErrSessionChanged)
	}
	if errors.Is(err, credential.ErrNotFound) && loginWhenMissing {
		value, err = r.interactiveLogin(ctx, 5*time.Minute, r.announceProgress)
	}
	if errors.Is(err, credential.ErrNotFound) {
		return credential.Credential{}, loginRequired("AUTHENTICATION_REQUIRED", "no session is stored for "+profile+"; run oe auth login, or set OPEN_E2EE_ACCESS_TOKEN", err)
	}
	if err != nil {
		return credential.Credential{}, err
	}
	r.credentialSource = value.Source
	if client, ok := r.api.(*control.Client); ok {
		client.SetCredentialSource(value.Source)
	}
	if value.Source != "environment" {
		if r.session.AccessToken != "" && !credential.SameSession(r.session, value) {
			return credential.Credential{}, sessionFailure(credential.ErrSessionChanged)
		}
		if value.RefreshToken != "" && credentialNeedsRefresh(value, r.now()) {
			if value, err = r.refreshSession(ctx, profile, value); err != nil {
				return credential.Credential{}, err
			}
		}
		r.session = value
	}
	if scope == "" {
		return value, nil
	}
	if err := credential.RequireScope(value, scope); err != nil {
		return credential.Credential{}, &problem{code: "SCOPE_REQUIRED", message: err.Error(), exit: exitFailure, cause: err}
	}
	return value, nil
}

// refreshSession renews value, or returns the session that another command
// renewed first. Only a failed exchange with a verified, still valid
// session can fall back to the current access token.
func (r *runner) refreshSession(ctx context.Context, profile string, value credential.Credential) (credential.Credential, error) {
	var refreshErr error
	refreshed, err := r.sessions.Rotate(ctx, profile, value, func(current credential.Credential) (credential.Credential, error) {
		if current.RefreshToken == "" || !credentialNeedsRefresh(current, r.now()) {
			return current, nil
		}
		var token control.Token
		token, refreshErr = r.api.RefreshAuthorization(ctx, current.RefreshToken, "")
		if errors.Is(refreshErr, control.ErrSessionExpired) || errors.Is(refreshErr, control.ErrRefreshUncertain) {
			return credential.Credential{}, fmt.Errorf("%w: %w", credential.ErrSessionEnded, refreshErr)
		}
		return credential.Credential{
			AccessToken: token.AccessToken, ExpiresAt: token.ExpiresAt, RefreshToken: token.RefreshToken,
		}, refreshErr
	})
	switch {
	case err == nil:
		return refreshed, nil
	case errors.Is(err, credential.ErrNotFound):
		return credential.Credential{}, loginRequired("AUTHENTICATION_REQUIRED", "another oe command removed the session for "+profile+"; run oe auth login", err)
	case errors.Is(err, credential.ErrSessionEnded):
		return credential.Credential{}, loginRequired("SESSION_EXPIRED", "oe could not renew the saved WorkOS session. Run oe auth login again", err)
	case errors.Is(err, credential.ErrSessionChanged):
		return credential.Credential{}, sessionFailure(err)
	}
	if refreshed.AccessToken != "" && ctx.Err() == nil && credentialIsCurrentlyValid(refreshed, r.now()) {
		return refreshed, nil
	}
	if refreshErr != nil {
		return credential.Credential{}, fmt.Errorf("refresh the WorkOS session: %w", err)
	}
	return credential.Credential{}, sessionFailure(err)
}

func credentialNeedsRefresh(value credential.Credential, now time.Time) bool {
	expiresAt, err := time.Parse(time.RFC3339, value.ExpiresAt)
	return err != nil || !expiresAt.After(now.Add(time.Minute))
}

func credentialIsCurrentlyValid(value credential.Credential, now time.Time) bool {
	expiresAt, err := time.Parse(time.RFC3339, value.ExpiresAt)
	return err == nil && expiresAt.After(now)
}

func (r *runner) loadConfig() (string, config.Config, error) {
	path, err := r.configPath()
	if err != nil {
		return "", config.Config{}, err
	}
	return loadConfigAt(path)
}

func (r *runner) configPath() (string, error) {
	path, err := config.Find(r.directory)
	if errors.Is(err, config.ErrNotFound) {
		return "", &problem{
			code: "CONFIG_NOT_FOUND", exit: exitFailure, next: "oe new", cause: err,
			message: err.Error() + " in " + r.directory + " or a parent directory",
		}
	}
	return path, err
}

func loadConfigAt(path string) (string, config.Config, error) {
	value, err := config.Load(path)
	if _, ok := errors.AsType[*config.Error](err); ok {
		return "", config.Config{}, err
	}
	if err != nil {
		return "", config.Config{}, &problem{code: "CONFIG_INVALID", message: err.Error(), exit: exitFailure, cause: err}
	}
	return path, value, nil
}

type globalOptions struct {
	mode                output.Mode
	modeExplicit        bool
	agent               agent.Mode
	controlURL          string
	environment         string
	environmentSelected bool
}

// parseGlobal reads the global flags before or after the command, up to a
// "--" terminator. The first other word is the command, and the remaining
// arguments go to the command in their order. A failure still returns the
// output mode, so the caller can report the failure in that mode.
func parseGlobal(args []string) (globalOptions, string, []string, error) {
	options := globalOptions{mode: output.Text, agent: agent.Auto, controlURL: defaultControlURL}
	command := ""
	var rest []string
	var failure error
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument == "--" {
			remaining := args[index+1:]
			if command == "" && len(remaining) > 0 {
				command, remaining = remaining[0], remaining[1:]
			}
			rest = append(rest, remaining...)
			break
		}
		name, value, inline := strings.Cut(argument, "=")
		switch {
		case argument == "--json":
			options.mode, options.modeExplicit = output.JSON, true
		case argument == "--json-stream":
			options.mode, options.modeExplicit = output.JSONStream, true
		case name == "--control-url" || name == "--env" || name == "-e" || name == "--agent":
			if !inline {
				if index+1 == len(args) {
					failure = cmp.Or(failure, usageError(command, name+" needs a value"))
					continue
				}
				index++
				value = args[index]
			}
			switch name {
			case "--control-url":
				options.controlURL = value
			case "--agent":
				options.agent = agent.Mode(value)
			default:
				options.environment = value
				options.environmentSelected = true
			}
		case command != "":
			rest = append(rest, argument)
		case argument == "-h" || argument == "--help":
			command = "help"
		case argument == "--version":
			command = "version"
		case strings.HasPrefix(argument, "-"):
			failure = cmp.Or(failure, usageError("", fmt.Sprintf("unknown global flag %q", argument)))
		default:
			command = argument
		}
	}
	if failure == nil && options.environmentSelected && options.environment != "sandbox" && options.environment != "production" {
		failure = usageError(command, "--env must be sandbox or production")
	}
	if !options.agent.Valid() {
		failure = cmp.Or(failure, usageError(command, "--agent must be yes, no, or auto"))
		options.agent = agent.Auto
	}
	return options, command, rest, failure
}

// defaultEnvironment gives the environment of a run without --env. doctor,
// identity, project, and notifications take OPEN_E2EE_ENV, then sandbox. new keeps Sandbox, so
// a variable left in a shell never changes the target of a new project. config
// ignores OPEN_E2EE_ENV, so the variable never narrows a pull or changes what a push
// applies.
func defaultEnvironment(command string, getenv func(string) string) (string, bool, error) {
	switch command {
	case "doctor", "project", "notifications", "identity":
		selected := getenv(envvar.Environment.Current)
		if selected == "" {
			return "sandbox", false, nil
		}
		if selected != "sandbox" && selected != "production" {
			return "", false, usageError(command, "OPEN_E2EE_ENV must be sandbox or production")
		}
		return selected, true, nil
	}
	return "sandbox", false, nil
}

func containsHelp(args []string) bool {
	for _, argument := range args {
		if argument == "--help" || argument == "-h" {
			return true
		}
	}
	return false
}

func newFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

// parseFlags parses the flags of command and refuses a positional argument.
func parseFlags(flags *flag.FlagSet, command string, args []string) error {
	if err := parseArguments(flags, command, args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return usageError(command, fmt.Sprintf("oe %s: unexpected argument %q", flags.Name(), flags.Arg(0)))
	}
	return nil
}

// parseArguments parses the flags of command and keeps its positional
// arguments in flags.Args.
func parseArguments(flags *flag.FlagSet, command string, args []string) error {
	if err := flags.Parse(args); err != nil {
		return usageError(command, "oe "+flags.Name()+": "+err.Error())
	}
	return nil
}

// canPrompt reports whether a person can answer a prompt: In is a terminal
// and no agent runs the CLI. When it is false, the CLI never prompts and
// never opens a browser.
func (r *runner) canPrompt() bool {
	return !r.underAgent && r.interactive()
}

// isTerminal reports whether in is a character device, so a person can answer
// a prompt on it.
func isTerminal(in io.Reader) bool {
	file, ok := in.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func validateControlURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid control URL %q", raw)
	}
	hostname := parsed.Hostname()
	if parsed.Scheme != "https" && hostname != "localhost" && hostname != "127.0.0.1" && hostname != "::1" {
		return errors.New("the control URL must use HTTPS except on loopback")
	}
	return nil
}

func operationID(getenv func(string) string) (string, error) {
	if supplied := strings.TrimSpace(getenv(envvar.OperationID.Current)); supplied != "" {
		return supplied, nil
	}
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return "oe_" + hex.EncodeToString(value), nil
}

func askConfirmation(in io.Reader, out io.Writer, prompt string) (bool, error) {
	fmt.Fprintf(out, "%s [y/N] ", prompt)
	answer, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

// defaultOpenURL opens a URL when Dependencies.OpenURL is nil. The tests
// of this package replace it, so a test that omits OpenURL fails instead of
// opening a browser on the machine that runs it.
var defaultOpenURL = openBrowser

func openBrowser(target string) error {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.Command("open", target)
	case "windows":
		command = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		command = exec.Command("xdg-open", target)
	}
	return command.Start()
}

// prepareProtection selects the provider credential of the run before its first
// request.
func (r *runner) prepareProtection() error {
	profile, _ := credential.Profile(r.controlURL)
	// Session resolution reports store errors.
	readStoredBypass := sync.OnceValue(func() string {
		stored, _ := r.store.Get(profile)
		return stored.ProtectionBypass
	})
	protection, err := control.SelectProtection(r.controlURL, r.getenv(envvar.ProtectionBypass.Current), r.getenv(envvar.AccessServiceToken), readStoredBypass)
	if err != nil {
		return err
	}
	// A run with OPEN_E2EE_ACCESS_TOKEN needs no keychain read. Each other run
	// uses the stored session, so a misplaced Access token stops it.
	if strings.TrimSpace(r.getenv(envvar.AccessToken.Current)) == "" {
		if err := control.CheckStoredBypass(readStoredBypass()); err != nil {
			return err
		}
	}
	r.protection = protection
	if protection.Retired {
		r.store = withoutBypassStore{r.store, profile}
		r.sessions = credential.NewSessions(r.store)
	}
	if client, ok := r.api.(*control.Client); ok {
		client.SetProtection(protection)
	}
	return nil
}

type withoutBypassStore struct {
	credential.Store
	profile string
}

func (s withoutBypassStore) Get(profile string) (credential.Credential, error) {
	value, err := s.Store.Get(profile)
	if profile == s.profile {
		value.ProtectionBypass = ""
	}
	return value, err
}

func (s withoutBypassStore) Set(profile string, value credential.Credential) error {
	if profile == s.profile {
		value.ProtectionBypass = ""
	}
	return s.Store.Set(profile, value)
}

func sleepContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func slug(value string) string {
	value = strings.ToLower(value)
	var result strings.Builder
	lastHyphen := false
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') {
			result.WriteRune(character)
			lastHyphen = false
		} else if !lastHyphen && result.Len() > 0 {
			result.WriteByte('-')
			lastHyphen = true
		}
	}
	return strings.Trim(result.String(), "-")
}

// environmentFiles names the env file that holds each environment's Relay
// connection.
var environmentFiles = map[string]string{"sandbox": ".env.local", "production": ".env.production.local"}

// detectConnection chooses the variable that environment uses in directory
// when no --env-var names one. Sandbox does not depend on the Production file.
func detectConnection(directory, environment string) (envfile.Connection, error) {
	if environment == "sandbox" {
		return envfile.DetectSandbox(directory)
	}
	return envfile.Detect(directory, "")
}

// writeSignalProtocolRelayEnvironment writes signalRelayURL to filename in the
// project directory under the connection variable, and keeps the file out of
// version control. warn receives the deprecation warning when the file still
// assigns the deprecated variable.
func writeSignalProtocolRelayEnvironment(directory, filename string, connection envfile.Connection, signalRelayURL string, warn func(string)) error {
	deprecated, err := envfile.Write(filepath.Join(directory, filename), connection, signalRelayURL)
	if err != nil {
		return err
	}
	if deprecated {
		warn(envfile.DeprecationWarning(filename, connection, false))
	}
	return ensureIgnored(directory, filename)
}

// warn writes a warning for a person to the error stream. JSON output stays
// on the output stream, so a warning never breaks a parser.
func (r *runner) warn(message string) {
	fmt.Fprintln(r.errOut, message)
}

// lockProject takes the advisory project lock of directory. The lock file
// stays in directory after the release, so it goes into .gitignore with the
// lock held, as oe new and oe link put it there.
func lockProject(ctx context.Context, directory string) (*projectlock.Lock, error) {
	lock, err := projectlock.Acquire(ctx, directory)
	if err != nil {
		return nil, err
	}
	if err := ensureIgnored(directory, projectlock.Filename); err != nil {
		lock.Release()
		return nil, err
	}
	return lock, nil
}

// ensureIgnored adds filename to the .gitignore file in directory once.
func ensureIgnored(directory, filename string) error {
	ignorePath := filepath.Join(directory, ".gitignore")
	ignored, err := os.ReadFile(ignorePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, line := range strings.Split(string(ignored), "\n") {
		if strings.TrimSpace(line) == filename {
			return nil
		}
	}
	prefix := string(ignored)
	if prefix != "" && !strings.HasSuffix(prefix, "\n") {
		prefix += "\n"
	}
	return writePublicFile(ignorePath, []byte(prefix+filename+"\n"))
}

func writePublicFile(path string, contents []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".open-e2ee-environment-*.tmp")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0o644); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(contents); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryName, path)
}

func mustConfigPath(start string) string {
	path, err := config.Find(start)
	if err != nil {
		return filepath.Join(start, config.Filename)
	}
	return path
}

var Version = "0.0.0-development"
