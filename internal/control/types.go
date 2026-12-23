package control

import (
	"context"
	"github.com/open-e2ee/oe/internal/binding"
	"github.com/open-e2ee/oe/internal/identity"
)

type API interface {
	Health(context.Context) error
	CheckIdentity(context.Context, CredentialRequest, string, string, identity.Draft) (identity.Check, error)
	StartAuthorization(context.Context, AuthorizationRequest) (Authorization, error)
	PollAuthorization(context.Context, Authorization) (Token, error)
	RefreshAuthorization(context.Context, string, string) (Token, error)
	BootstrapSandbox(context.Context, CredentialRequest, BootstrapRequest) (Bootstrap, error)
	Activation(context.Context, CredentialRequest, string) (Activation, error)
	Plan(context.Context, CredentialRequest, PlanRequest) (Plan, error)
	Deploy(context.Context, CredentialRequest, DeployRequest) (Deployment, error)
	GetProject(context.Context, CredentialRequest, string) (Project, error)
	ProjectUsage(context.Context, CredentialRequest, string, string) (Usage, error)
	ProjectCapacity(context.Context, CredentialRequest, string, string) (ProjectCapacity, error)
	ResetSandbox(context.Context, CredentialRequest, string, SandboxResetRequest) (SandboxResetResult, error)
	ListProjects(context.Context, CredentialRequest) ([]ProjectSummary, error)
	Notifications(context.Context, CredentialRequest, string, string) (NotificationConfiguration, error)
	ConfigureNotifications(context.Context, CredentialRequest, string, NotificationConfigurationRequest) (NotificationConfiguration, error)
	Terms(context.Context, CredentialRequest) (Terms, error)
	AcceptTerms(context.Context, CredentialRequest, TermsAcceptanceRequest) (TermsAcceptance, error)
	Session(context.Context, CredentialRequest) (Session, error)
	ListOrganizations(context.Context, CredentialRequest) (OrganizationList, error)
	ProjectPlans(context.Context, CredentialRequest, string) (ProjectPlans, error)
	QuotePlan(context.Context, CredentialRequest, string, PlanQuoteRequest) (PlanQuote, error)
	PurchasePlan(context.Context, CredentialRequest, string, PlanPurchaseRequest) (PlanPurchase, error)
	PurchaseStatus(context.Context, CredentialRequest, string, string) (PlanPurchase, error)
}

type CredentialRequest struct {
	AccessToken string
	OperationID string
	// Replayable marks a POST that the server answers the same way when it is
	// sent again, so a failed attempt is retried as it is without an
	// OperationID.
	Replayable bool
	// SingleAttempt sends the request once. The caller repeats the read on its
	// own schedule, so immediate retries would only add load to an outage.
	SingleAttempt bool
}

type AuthorizationRequest struct{}

type Authorization struct {
	ClientID         string `json:"-"`
	DeviceCode       string `json:"-"`
	ExpiresInSeconds int    `json:"-"`
	IntervalSeconds  int    `json:"intervalSeconds"`
	TokenEndpoint    string `json:"-"`
	UserCode         string `json:"userCode"`
	VerificationURL  string `json:"verificationUrl"`
	// BareVerificationURL is the page without the code, where a person on
	// another device types the code. It is empty when WorkOS gives none.
	BareVerificationURL string `json:"bareVerificationUrl"`
	// CodeInURL is true when VerificationURL already carries the user code, so
	// the page asks the person to confirm the code instead of typing it.
	CodeInURL bool `json:"-"`
}

type Token struct {
	Pending           bool   `json:"pending"`
	AccessToken       string `json:"accessToken,omitempty"`
	ExpiresAt         string `json:"expiresAt,omitempty"`
	RefreshToken      string `json:"refreshToken,omitempty"`
	RetryAfterSeconds int    `json:"-"`
}

// BootstrapRequest creates the project with its Sandbox environment when the
// organization has no project with the slug. Name is the display name.
type BootstrapRequest struct {
	Name        string                           `json:"name,omitempty"`
	Policy      SignalProtocolRelayPolicyRequest `json:"policy"`
	ProjectSlug string                           `json:"project"`
	Writer      string                           `json:"writer"`
}

// Bootstrap is the answer to a BootstrapRequest. Created is false when the
// project existed, and then the answer holds no Sandbox connection and no
// EnvironmentVersion. ProjectHandle is empty when the Console predates it.
type Bootstrap struct {
	Created                       bool                       `json:"created"`
	ProjectSlug                   string                     `json:"project"`
	ProjectHandle                 binding.ProjectHandle      `json:"projectHandle,omitempty"`
	Writer                        string                     `json:"writer"`
	Revision                      string                     `json:"revision"`
	EnvironmentVersion            binding.EnvironmentVersion `json:"environmentVersion,omitempty"`
	SandboxSignalProtocolRelayURL string                     `json:"sandboxRelayUrl"`
	Environment                   string                     `json:"environment"`
}

// ExpectedTarget is the target that a plan or a deploy must act on. The
// Console refuses the request when the project or the environment is another
// one. EnvironmentVersion is nil only for a Production that is not active, and
// the request then sends null. A request without an ExpectedTarget sends
// neither key, as a Console that predates the target needs.
type ExpectedTarget struct {
	EnvironmentVersion *binding.EnvironmentVersion `json:"expectedEnvironmentVersion"`
	ProjectHandle      binding.ProjectHandle       `json:"expectedProjectHandle"`
}

type PlanRequest struct {
	Environment string                           `json:"environment"`
	Policy      SignalProtocolRelayPolicyRequest `json:"policy"`
	ProjectSlug string                           `json:"project"`
	Writer      string                           `json:"writer"`
	*ExpectedTarget
}

// SignalProtocolRelayPolicyRequest is the Relay policy of a plan or a deploy. The control
// API owns the wire name deliveryTtlSeconds. The CLI calls the same value
// delivery retention, as the config does. SignalProtocolRelayReceipts turns Relay delivery
// receipts on or off.
type SignalProtocolRelayPolicyRequest struct {
	AttachmentRetentionSeconds  int  `json:"attachmentRetentionSeconds"`
	DeliveryRetentionSeconds    int  `json:"deliveryTtlSeconds"`
	SignalProtocolRelayReceipts bool `json:"relayReceipts"`
}

type Change struct {
	Path   string `json:"path"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

type Plan struct {
	ID               string   `json:"id"`
	ProjectSlug      string   `json:"project"`
	Environment      string   `json:"environment"`
	ExpectedRevision string   `json:"expectedRevision"`
	Changes          []Change `json:"changes"`
	BillingReady     bool     `json:"billingReady"`
	BillingSetupURL  string   `json:"billingSetupUrl,omitempty"`
}

// DeployRequest applies a plan to the environment that the plan names.
type DeployRequest struct {
	Environment      string                           `json:"environment"`
	ExpectedRevision string                           `json:"expectedRevision"`
	PlanID           string                           `json:"planId"`
	Policy           SignalProtocolRelayPolicyRequest `json:"policy"`
	ProjectSlug      string                           `json:"project"`
	Writer           string                           `json:"writer"`
	*ExpectedTarget
}

// Deployment is the answer to a DeployRequest. EnvironmentVersion is empty
// when the request had no ExpectedTarget.
type Deployment struct {
	ID                     string                     `json:"id"`
	Revision               string                     `json:"revision"`
	Status                 string                     `json:"status"`
	SignalProtocolRelayURL string                     `json:"relayUrl"`
	EnvironmentVersion     binding.EnvironmentVersion `json:"environmentVersion,omitempty"`
}

// Project is a project read. ProjectHandle is empty when the Console predates
// it, and then no environment has an EnvironmentVersion.
type Project struct {
	Sandbox       *ProjectEnvironment   `json:"sandbox,omitempty"`
	Production    *ProjectEnvironment   `json:"production,omitempty"`
	Slug          string                `json:"slug"`
	ProjectHandle binding.ProjectHandle `json:"projectHandle,omitempty"`
	Writer        string                `json:"writer"`
}

// A missing Production version means first activation only when Console
// explicitly says Production is available or inactive. A partial reply must
// never authorize removal of a connection.
func (p Project) validBinding() bool {
	if p.ProjectHandle == "" {
		return (p.Sandbox == nil || p.Sandbox.EnvironmentVersion == "") &&
			(p.Production == nil || p.Production.EnvironmentVersion == "")
	}
	if p.Sandbox != nil && (p.Sandbox.SignalProtocolRelayURL == "" || p.Sandbox.EnvironmentVersion == "") {
		return false
	}
	if p.Production == nil {
		return false
	}
	switch p.Production.State {
	case ProductionActive:
		return p.Production.SignalProtocolRelayURL != "" && p.Production.EnvironmentVersion != ""
	case ProductionAvailable, ProductionInactive:
		return p.Production.SignalProtocolRelayURL == "" && p.Production.EnvironmentVersion == ""
	}
	return false
}

// Target names both environments of a verified project with an active Sandbox.
func (p Project) Target() *binding.Target {
	if p.ProjectHandle == "" || p.Sandbox == nil || !p.validBinding() {
		return nil
	}
	target := &binding.Target{Version: binding.TargetVersion, ProjectHandle: p.ProjectHandle, SandboxVersion: p.Sandbox.EnvironmentVersion}
	if p.Production.State == ProductionActive {
		target.ProductionVersion = &p.Production.EnvironmentVersion
	}
	return target
}

// Usage is the current Relay billing-period snapshot. A nil Reported value
// means the reporting service could not provide trustworthy figures.
type Usage struct {
	Project     string         `json:"project"`
	Environment string         `json:"environment"`
	Period      string         `json:"period"`
	Status      string         `json:"status"`
	Reported    *UsageReported `json:"reported"`
	Coverage    *UsageCoverage `json:"coverage"`
	Limits      *UsageLimits   `json:"limits"`
}

type UsageReported struct {
	DeliveryUnits          *string `json:"deliveryUnits"`
	AttachmentOperations   *string `json:"attachmentOperations"`
	SignalProtocolRelayMAU *string `json:"relayMau"`
	LiveBytes              string  `json:"liveBytes"`
}

type UsageCoverage struct {
	Kind              string `json:"kind"`
	RegisteredSources int    `json:"registeredSources"`
	ReportedSources   int    `json:"reportedSources"`
}

type UsageLimits struct {
	DeliveryUnits          int `json:"deliveryUnits"`
	AttachmentOperations   int `json:"attachmentOperations"`
	SignalProtocolRelayMAU int `json:"relayMau"`
	StorageBytes           int `json:"storageBytes"`
}

// ProjectEnvironment is one environment of a project read. The Production
// read is always present: State is "active", "available", or "inactive", and
// BlockedBy names the first gate that stops activation. CanActivate and
// CardOnFile are set on Production only. Only an active environment has a
// SignalProtocolRelayURL, an EnvironmentVersion, and the policy fields.
// Revision counts policy changes and says nothing about EnvironmentVersion.
// SignalProtocolRelayReceipts is nil when the read does not give it.
type ProjectEnvironment struct {
	AttachmentRetentionSeconds  int                        `json:"attachmentRetentionSeconds"`
	DeliveryRetentionSeconds    int                        `json:"deliveryTtlSeconds"`
	SignalProtocolRelayReceipts *bool                      `json:"relayReceipts,omitempty"`
	SignalProtocolRelayURL      string                     `json:"relayUrl"`
	Revision                    string                     `json:"revision"`
	EnvironmentVersion          binding.EnvironmentVersion `json:"environmentVersion,omitempty"`
	State                       string                     `json:"state,omitempty"`
	BlockedBy                   string                     `json:"blockedBy,omitempty"`
	CanActivate                 bool                       `json:"canActivate,omitempty"`
	CardOnFile                  bool                       `json:"cardOnFile,omitempty"`
}

// Production states and the gates that stop an activation, in the order that
// the console checks them.
const (
	ProductionActive    = "active"
	ProductionAvailable = "available"
	ProductionInactive  = "inactive"

	BlockedByBillingPermission      = "billing_permission"
	BlockedByTerms                  = "terms"
	BlockedByFreeProjectLimit       = "free_project_limit"
	BlockedByCard                   = "card"
	BlockedByFreePaymentMethodLimit = "free_payment_method_limit"
)

// ProjectSummary is one project in the list of the projects that the caller
// can read.
type ProjectSummary struct {
	Slug       string             `json:"slug"`
	Name       string             `json:"name"`
	Product    string             `json:"product"`
	Production ProductionStanding `json:"production"`
}

type ProductionStanding struct {
	State string `json:"state"`
}

type NotificationProfile string

const (
	NotificationBackgroundOnly NotificationProfile = "background-only"
	NotificationVisibleAlert   NotificationProfile = "visible-alert"
	NotificationNSEVisible     NotificationProfile = "nse-visible"
)

type NotificationConfiguration struct {
	AllowedProfiles      []NotificationProfile `json:"allowedProfiles"`
	ConfigurationVersion int                   `json:"configurationVersion"`
	Environment          string                `json:"environment"`
	Providers            []string              `json:"providers"`
}

type NotificationConfigurationRequest struct {
	AllowedProfiles              []NotificationProfile `json:"allowedProfiles"`
	Environment                  string                `json:"environment"`
	ExpectedConfigurationVersion int                   `json:"expectedConfigurationVersion"`
}

const (
	TermsAccepted = "accepted"
	TermsRequired = "required"
)

// Terms is the terms standing of the caller's organization. One acceptance
// covers every document, and CanAccept reports whether the caller may give it.
type Terms struct {
	State      string          `json:"state"`
	CanAccept  bool            `json:"canAccept"`
	Documents  []TermsDocument `json:"documents"`
	AcceptedAt *string         `json:"acceptedAt"`
}

type TermsDocument struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Version string `json:"version"`
}

// TermsAcceptanceRequest is the act of acceptance only. The server records the
// document versions and the time. AgentName is the detected coding agent, and
// only an agent actor has one.
type TermsAcceptanceRequest struct {
	Actor     string `json:"actor"`
	AgentName string `json:"agentName,omitempty"`
}

// TermsAcceptance is the standing after an acceptance. Changed is false when
// the organization had accepted already, so nothing was recorded.
type TermsAcceptance struct {
	Terms
	Changed bool `json:"changed"`
}

// Session is the identity behind an access token: the person, the
// organization, and the role in it. Agent is set when an agent registration
// holds the session for the person.
type Session struct {
	SchemaVersion int                 `json:"schemaVersion"`
	User          SessionUser         `json:"user"`
	Organization  SessionOrganization `json:"organization"`
	Role          string              `json:"role"`
	Agent         *SessionAgent       `json:"agent"`
	// OrganizationCount is the number of organizations of the person. It is
	// zero when the control API does not give it.
	OrganizationCount int `json:"organizationCount"`
}

// SessionUser is the person of a session. Name is empty when the person has
// none.
type SessionUser struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

type SessionOrganization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type SessionAgent struct {
	RegistrationID string `json:"registrationId"`
}

// OrganizationList is the answer of the organization list: the organizations
// of the person, sorted by name, and the organization of the session. Current
// is empty when the session has no organization.
type OrganizationList struct {
	SchemaVersion int            `json:"schemaVersion"`
	Current       string         `json:"current"`
	Organizations []Organization `json:"organizations"`
}

// Organization is one organization of the person. Role is the role of the
// person in it. Switchable is false for the one organization of an agent
// session, and nil when the control API does not give it.
type Organization struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Role       string `json:"role"`
	Switchable *bool  `json:"switchable,omitempty"`
}
