package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func testAccessToken() string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":4102444800}`))
	return fmt.Sprintf("%s.%s.signature", header, payload)
}

func TestWorkOSDeviceAuthorizationAndRefreshStayOffTheControlOrigin(t *testing.T) {
	var polls atomic.Int32
	var refreshes atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		wantBypass := ""
		if request.URL.Path == "/v1/auth/configuration" {
			wantBypass = "control-bypass"
		}
		if request.Header.Get("x-vercel-protection-bypass") != wantBypass {
			t.Error("protection bypass header crossed the control boundary")
		}
		switch request.URL.Path {
		case "/v1/auth/configuration":
			json.NewEncoder(response).Encode(authConfiguration{
				ClientID: "client_test", DeviceAuthorizationEndpoint: server.URL + "/user_management/authorize/device",
				SchemaVersion: 1, TokenEndpoint: server.URL + "/user_management/authenticate",
			})
		case "/user_management/authorize/device":
			if err := request.ParseForm(); err != nil || request.Form.Get("client_id") != "client_test" {
				t.Fatalf("invalid device authorization form: %v %#v", err, request.Form)
			}
			json.NewEncoder(response).Encode(deviceAuthorizationResponse{
				DeviceCode: "device-secret", ExpiresIn: 300, Interval: 1,
				UserCode: "ABCD-EFGH", VerificationURIComplete: "https://auth.example/device?user_code=ABCD-EFGH",
				VerificationURI: "https://auth.example/device",
			})
		case "/user_management/authenticate":
			if err := request.ParseForm(); err != nil {
				t.Fatal(err)
			}
			switch request.Form.Get("grant_type") {
			case "urn:ietf:params:oauth:grant-type:device_code":
				if request.Form.Get("device_code") != "device-secret" {
					t.Fatal("device code changed")
				}
				switch polls.Add(1) {
				case 1:
					response.WriteHeader(http.StatusBadRequest)
					response.Write([]byte(`{"error":"authorization_pending"}`))
					return
				case 2:
					response.WriteHeader(http.StatusBadRequest)
					response.Write([]byte(`{"error":"slow_down"}`))
					return
				}
				json.NewEncoder(response).Encode(oauthTokenResponse{AccessToken: testAccessToken(), RefreshToken: "refresh-one"})
			case "refresh_token":
				if request.Form.Get("refresh_token") != "refresh-one" {
					t.Fatal("refresh token changed")
				}
				if refreshes.Add(1) < 3 {
					response.WriteHeader(http.StatusServiceUnavailable)
					response.Write([]byte(`{"error":"temporarily_unavailable"}`))
					return
				}
				json.NewEncoder(response).Encode(oauthTokenResponse{AccessToken: testAccessToken(), RefreshToken: "refresh-two"})
			default:
				t.Fatalf("unexpected grant %q", request.Form.Get("grant_type"))
			}
		default:
			t.Fatalf("unexpected path %q", request.URL.Path)
		}
	}))
	defer server.Close()

	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.SetProtectionBypass("control-bypass")
	authorization, err := client.StartAuthorization(context.Background(), AuthorizationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !authorization.CodeInURL || authorization.VerificationURL != "https://auth.example/device?user_code=ABCD-EFGH" ||
		authorization.BareVerificationURL != "https://auth.example/device" {
		t.Fatalf("complete verification URL: %#v", authorization)
	}
	pending, err := client.PollAuthorization(context.Background(), authorization)
	if err != nil || !pending.Pending {
		t.Fatalf("pending poll: %#v %v", pending, err)
	}
	slowed, err := client.PollAuthorization(context.Background(), authorization)
	if err != nil || !slowed.Pending || slowed.RetryAfterSeconds != 6 {
		t.Fatalf("slow-down poll: %#v %v", slowed, err)
	}
	issued, err := client.PollAuthorization(context.Background(), authorization)
	if err != nil || issued.AccessToken == "" || issued.RefreshToken != "refresh-one" || issued.ExpiresAt == "" {
		t.Fatalf("issued token: %#v %v", issued, err)
	}
	refreshed, err := client.RefreshAuthorization(context.Background(), issued.RefreshToken, "")
	if err != nil || refreshed.RefreshToken != "refresh-two" || refreshes.Load() != 3 {
		t.Fatalf("refreshed token: %#v %v", refreshed, err)
	}
}

func TestRefreshClassifiesInvalidGrantAsExpiredSession(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/auth/configuration" {
			json.NewEncoder(response).Encode(authConfiguration{
				ClientID: "client_test", DeviceAuthorizationEndpoint: server.URL + "/user_management/authorize/device",
				SchemaVersion: 1, TokenEndpoint: server.URL + "/user_management/authenticate",
			})
			return
		}
		response.WriteHeader(http.StatusBadRequest)
		response.Write([]byte(`{"error":"invalid_grant"}`))
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.RefreshAuthorization(context.Background(), "expired-refresh", "")
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("invalid_grant was not classified as expired: %v", err)
	}
}

func TestRefreshSendsATokenAgainOnlyAfterAReplyThatRefusesIt(t *testing.T) {
	reply := func(status int, body string) http.HandlerFunc {
		return func(response http.ResponseWriter, _ *http.Request) {
			response.WriteHeader(status)
			io.WriteString(response, body)
		}
	}
	for name, test := range map[string]struct {
		answer      http.HandlerFunc
		unreachable bool
		requests    int32
		uncertain   bool
	}{
		"lost reply":         {answer: func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, requests: 1, uncertain: true},
		"no refresh token":   {answer: reply(http.StatusOK, `{"access_token":"`+testAccessToken()+`"}`), requests: 1, uncertain: true},
		"undecodable access": {answer: reply(http.StatusOK, `{"access_token":"reply-secret","refresh_token":"refresh-two"}`), requests: 1, uncertain: true},
		"redirect": {answer: func(response http.ResponseWriter, request *http.Request) {
			http.Redirect(response, request, "/redirected", http.StatusTemporaryRedirect)
		}, requests: 1, uncertain: true},
		"truncated reply": {answer: func(response http.ResponseWriter, _ *http.Request) {
			response.Header().Set("Content-Length", "500")
			io.WriteString(response, `{"access_token":"reply-secret`)
		}, requests: 1, uncertain: true},
		"rate limit":            {answer: reply(http.StatusTooManyRequests, `{}`), requests: 3},
		"issuer refusal":        {answer: reply(http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`), requests: 3},
		"gateway error":         {answer: reply(http.StatusServiceUnavailable, `{}`), requests: 1, uncertain: true},
		"timed out":             {answer: reply(http.StatusRequestTimeout, ""), requests: 1, uncertain: true},
		"connection not opened": {unreachable: true},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				if request.URL.Path == "/v1/auth/configuration" {
					if test.unreachable {
						response.Header().Set("Connection", "close")
						server.Listener.Close()
					}
					json.NewEncoder(response).Encode(authConfiguration{
						ClientID: "client_test", DeviceAuthorizationEndpoint: server.URL + "/user_management/authorize/device",
						SchemaVersion: 1, TokenEndpoint: server.URL + "/user_management/authenticate",
					})
					return
				}
				requests.Add(1)
				test.answer(response, request)
			}))
			defer server.Close()
			client, err := New(server.URL, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.RefreshAuthorization(context.Background(), "refresh-one", "org_target")
			if requests.Load() != test.requests {
				t.Errorf("sent the refresh token %d times, want %d", requests.Load(), test.requests)
			}
			if errors.Is(err, ErrRefreshUncertain) != test.uncertain || IsTransient(err) == test.uncertain {
				t.Errorf("uncertain=%t transient=%t, want uncertain=%t: %v", errors.Is(err, ErrRefreshUncertain), IsTransient(err), test.uncertain, err)
			}
			if err == nil || strings.Contains(err.Error(), "refresh-") || strings.Contains(err.Error(), "reply-secret") {
				t.Errorf("the failure is missing or shows a token: %v", err)
			}
		})
	}
}

func TestRefreshSendsTheOrganizationOnlyWhenSet(t *testing.T) {
	var forms []map[string][]string
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/auth/configuration" {
			json.NewEncoder(response).Encode(authConfiguration{
				ClientID: "client_test", DeviceAuthorizationEndpoint: server.URL + "/user_management/authorize/device",
				SchemaVersion: 1, TokenEndpoint: server.URL + "/user_management/authenticate",
			})
			return
		}
		if err := request.ParseForm(); err != nil {
			t.Fatal(err)
		}
		forms = append(forms, request.PostForm)
		json.NewEncoder(response).Encode(oauthTokenResponse{AccessToken: testAccessToken(), RefreshToken: "refresh-two"})
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.RefreshAuthorization(context.Background(), "refresh-one", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RefreshAuthorization(context.Background(), "refresh-one", "org_target"); err != nil {
		t.Fatal(err)
	}
	if len(forms) != 2 {
		t.Fatalf("token requests: %d", len(forms))
	}
	plain, switched := forms[0], forms[1]
	if _, ok := plain["organization_id"]; ok {
		t.Fatalf("a refresh without an organization sent organization_id: %#v", plain)
	}
	want := map[string]string{
		"client_id": "client_test", "grant_type": "refresh_token",
		"refresh_token": "refresh-one", "organization_id": "org_target",
	}
	if len(switched) != len(want) {
		t.Fatalf("switch form fields: %#v", switched)
	}
	for name, value := range want {
		if got := switched[name]; len(got) != 1 || got[0] != value {
			t.Fatalf("switch form %s: %#v, want %q", name, got, value)
		}
	}
	if len(plain) != len(want)-1 || plain["refresh_token"][0] != "refresh-one" || plain["grant_type"][0] != "refresh_token" {
		t.Fatalf("plain refresh form: %#v", plain)
	}
}

func TestPollClassifiesExpiredTokenAsExpiredAuthorization(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/auth/configuration" {
			json.NewEncoder(response).Encode(authConfiguration{
				ClientID: "client_test", DeviceAuthorizationEndpoint: server.URL + "/user_management/authorize/device",
				SchemaVersion: 1, TokenEndpoint: server.URL + "/user_management/authenticate",
			})
			return
		}
		response.WriteHeader(http.StatusBadRequest)
		response.Write([]byte(`{"error":"expired_token"}`))
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.PollAuthorization(context.Background(), Authorization{ClientID: "client_test", DeviceCode: "device", TokenEndpoint: server.URL + "/user_management/authenticate"})
	if !errors.Is(err, ErrAuthorizationExpired) {
		t.Fatalf("expired_token was not classified as an expired authorization: %v", err)
	}
}

func TestMutationsCarryBearerAndIdempotencyHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if got := request.Header.Get("Authorization"); got != "Bearer secret-token" {
			t.Errorf("unexpected authorization header %q", got)
		}
		if got := request.Header.Get("Idempotency-Key"); got != "operation-1" {
			t.Errorf("unexpected idempotency key %q", got)
		}
		if request.URL.Path != "/v1/projects/bootstrap" {
			t.Errorf("unexpected path %q", request.URL.Path)
		}
		response.Header().Set("Content-Type", "application/json")
		json.NewEncoder(response).Encode(Bootstrap{ProjectSlug: "chat", Writer: "config"})
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.BootstrapSandbox(context.Background(), CredentialRequest{AccessToken: "secret-token", OperationID: "operation-1"}, BootstrapRequest{ProjectSlug: "chat", Writer: "config"})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNotificationConfigurationUsesExactEnvironmentAndVersion(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		calls++
		if request.URL.Path != "/v1/projects/chat/notifications" {
			t.Fatalf("unexpected path %q", request.URL.Path)
		}
		response.Header().Set("Content-Type", "application/json")
		if request.Method == http.MethodGet {
			if request.URL.Query().Get("environment") != "sandbox" {
				t.Fatalf("environment query was lost: %s", request.URL.RawQuery)
			}
			json.NewEncoder(response).Encode(NotificationConfiguration{
				AllowedProfiles:      []NotificationProfile{NotificationBackgroundOnly},
				ConfigurationVersion: 4, Environment: "sandbox", Providers: []string{"apns"},
			})
			return
		}
		if request.Header.Get("Idempotency-Key") != "notification-operation" {
			t.Fatal("notification mutation lost its idempotency key")
		}
		var input NotificationConfigurationRequest
		if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
			t.Fatal(err)
		}
		if input.ExpectedConfigurationVersion != 4 || input.Environment != "sandbox" || len(input.AllowedProfiles) != 2 {
			t.Fatalf("unexpected notification request: %#v", input)
		}
		json.NewEncoder(response).Encode(NotificationConfiguration{
			AllowedProfiles: input.AllowedProfiles, ConfigurationVersion: 5,
			Environment: "sandbox", Providers: []string{"apns"},
		})
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	current, err := client.Notifications(context.Background(), CredentialRequest{}, "chat", "sandbox")
	if err != nil || current.ConfigurationVersion != 4 {
		t.Fatalf("notification read failed: %#v %v", current, err)
	}
	updated, err := client.ConfigureNotifications(context.Background(), CredentialRequest{OperationID: "notification-operation"}, "chat", NotificationConfigurationRequest{
		AllowedProfiles: []NotificationProfile{NotificationBackgroundOnly, NotificationVisibleAlert},
		Environment:     "sandbox", ExpectedConfigurationVersion: current.ConfigurationVersion,
	})
	if err != nil || updated.ConfigurationVersion != 5 || calls != 2 {
		t.Fatalf("notification write failed: %#v calls=%d %v", updated, calls, err)
	}
}

func TestPostWithoutIdempotencyKeyIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/auth/configuration" {
			json.NewEncoder(response).Encode(authConfiguration{
				ClientID: "client_test", DeviceAuthorizationEndpoint: server.URL + "/user_management/authorize/device",
				SchemaVersion: 1, TokenEndpoint: server.URL + "/user_management/authenticate",
			})
			return
		}
		calls.Add(1)
		http.Error(response, `{"code":"temporary","message":"try later"}`, http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.StartAuthorization(context.Background(), AuthorizationRequest{})
	if err == nil {
		t.Fatal("expected authorization failure")
	}
	if calls.Load() != 1 {
		t.Fatalf("non-idempotent POST was retried %d times", calls.Load())
	}
}

func TestPostWithIdempotencyKeyRetriesTransientFailure(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(response, `{"code":"temporary","message":"try later"}`, http.StatusServiceUnavailable)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		json.NewEncoder(response).Encode(Bootstrap{ProjectSlug: "chat", Writer: "config"})
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.BootstrapSandbox(context.Background(), CredentialRequest{OperationID: "stable-operation"}, BootstrapRequest{ProjectSlug: "chat", Writer: "config"})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("want 3 calls, got %d", calls.Load())
	}
}

func TestErrorDoesNotEchoBearerToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		response.WriteHeader(http.StatusUnauthorized)
		response.Write([]byte(`{"code":"unauthorized","message":"credential rejected"}`))
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.GetProject(context.Background(), CredentialRequest{AccessToken: "secret-token"}, "chat")
	if err == nil {
		t.Fatal("expected health failure")
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatal("error exposed bearer token")
	}
}

func TestNewRejectsNonHTTPURLs(t *testing.T) {
	if _, err := New("file:///tmp/control", nil); err == nil {
		t.Fatal("accepted non-HTTP control URL")
	}
}

func TestTermsReadAndAcceptanceUseTheConsoleShapes(t *testing.T) {
	const documents = `[{"name":"Relay service terms","url":"https://open-e2ee.dev/legal/signal-relay-terms/2026-11-05","version":"signal-relay-2026-11-05"}]`
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		switch request.Method + " " + request.URL.Path {
		case "GET /v1/terms":
			response.Write([]byte(`{"acceptedAt":null,"canAccept":true,"documents":` + documents + `,"state":"required"}`))
		case "POST /v1/terms/acceptance":
			if request.Header.Get("Idempotency-Key") != "" {
				t.Error("an acceptance carried an idempotency key")
			}
			body, _ := io.ReadAll(request.Body)
			bodies = append(bodies, string(body))
			response.Write([]byte(`{"acceptedAt":"2026-09-30T12:00:00.000Z","canAccept":true,"changed":true,"documents":` + documents + `,"state":"accepted"}`))
		default:
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
		}
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	terms, err := client.Terms(context.Background(), CredentialRequest{AccessToken: "token"})
	if err != nil || terms.State != TermsRequired || !terms.CanAccept || terms.AcceptedAt != nil || len(terms.Documents) != 1 ||
		terms.Documents[0].Version != "signal-relay-2026-11-05" {
		t.Fatalf("terms read: %#v %v", terms, err)
	}
	for _, request := range []TermsAcceptanceRequest{{Actor: "agent", AgentName: "claude-code"}, {Actor: "person"}} {
		accepted, err := client.AcceptTerms(context.Background(), CredentialRequest{AccessToken: "token"}, request)
		if err != nil || accepted.State != TermsAccepted || !accepted.Changed || accepted.AcceptedAt == nil {
			t.Fatalf("acceptance: %#v %v", accepted, err)
		}
	}
	if len(bodies) != 2 || bodies[0] != `{"actor":"agent","agentName":"claude-code"}` || bodies[1] != `{"actor":"person"}` {
		t.Fatalf("acceptance bodies %q", bodies)
	}
}

func TestSessionReadUsesTheConsoleShape(t *testing.T) {
	answers := map[string]string{
		"person":               `{"schemaVersion":1,"user":{"id":"user_1","email":"jane@example.com","name":null},"organization":{"id":"org_1","name":"Acme Inc."},"role":null,"agent":null}`,
		"agent":                `{"schemaVersion":1,"user":{"id":"user_1","email":"jane@example.com","name":"Jane Doe"},"organization":{"id":"org_1","name":"Acme Inc."},"role":"admin","agent":{"registrationId":"agent_reg_1"}}`,
		"no organization name": `{"schemaVersion":1,"user":{"id":"user_1","email":"jane@example.com","name":null},"organization":{"id":"org_1","name":""},"role":null,"agent":null}`,
		"no registration":      `{"schemaVersion":1,"user":{"id":"user_1","email":"jane@example.com","name":null},"organization":{"id":"org_1","name":"Acme Inc."},"role":null,"agent":{}}`,
		"another version":      `{"schemaVersion":2,"user":{"id":"user_1","email":"jane@example.com","name":null},"organization":{"id":"org_1","name":"Acme Inc."},"role":null,"agent":null}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		if request.Method+" "+request.URL.Path != "GET /api/cli/v1/auth/session" {
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
		}
		bearer, ok := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
		if !ok {
			response.WriteHeader(http.StatusUnauthorized)
			response.Write([]byte(`{"code":"AUTHENTICATION_REQUIRED","message":"Run oe auth login first."}`))
			return
		}
		response.Write([]byte(answers[bearer]))
	}))
	defer server.Close()
	client, err := New(server.URL+"/api/cli", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	person, err := client.Session(context.Background(), CredentialRequest{AccessToken: "person"})
	if err != nil || person.User.Email != "jane@example.com" || person.User.Name != "" || person.Organization.Name != "Acme Inc." ||
		person.Role != "" || person.Agent != nil {
		t.Fatalf("person session: %#v %v", person, err)
	}
	agent, err := client.Session(context.Background(), CredentialRequest{AccessToken: "agent"})
	if err != nil || agent.User.Name != "Jane Doe" || agent.Role != "admin" || agent.Agent == nil || agent.Agent.RegistrationID != "agent_reg_1" {
		t.Fatalf("agent session: %#v %v", agent, err)
	}
	for _, token := range []string{"no organization name", "no registration", "another version"} {
		if _, err := client.Session(context.Background(), CredentialRequest{AccessToken: token}); err == nil {
			t.Fatalf("the %s answer passed", token)
		}
	}
	_, err = client.Session(context.Background(), CredentialRequest{})
	if failure, ok := errors.AsType[*APIError](err); !ok || failure.Status != http.StatusUnauthorized || failure.Code != "AUTHENTICATION_REQUIRED" {
		t.Fatalf("a read without a token: %v", err)
	}
}

func TestOrganizationListUsesTheConsoleShape(t *testing.T) {
	answers := map[string]string{
		"person":          `{"schemaVersion":1,"current":"org_2","organizations":[{"id":"org_1","name":"Acme Inc.","role":"admin"},{"id":"org_2","name":"Beta","role":"member"}]}`,
		"no organization": `{"schemaVersion":1,"current":null,"organizations":[{"id":"org_1","name":"Acme Inc.","role":"admin"}]}`,
		"agent":           `{"schemaVersion":1,"current":"org_1","organizations":[{"id":"org_1","name":"Acme Inc.","role":"admin","switchable":false}]}`,
		"no memberships":  `{"schemaVersion":1,"current":null,"organizations":[]}`,
		"no name":         `{"schemaVersion":1,"current":null,"organizations":[{"id":"org_1","name":"","role":"admin"}]}`,
		"another version": `{"schemaVersion":2,"current":null,"organizations":[]}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		if request.Method+" "+request.URL.Path != "GET /api/cli/v1/organizations" {
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
		}
		bearer, _ := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
		answer, ok := answers[bearer]
		if !ok {
			response.WriteHeader(http.StatusNotFound)
			response.Write([]byte(`{"message":"Not found."}`))
			return
		}
		response.Write([]byte(answer))
	}))
	defer server.Close()
	client, err := New(server.URL+"/api/cli", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	read := func(token string) (OrganizationList, error) {
		return client.ListOrganizations(context.Background(), CredentialRequest{AccessToken: token})
	}
	person, err := read("person")
	if err != nil || person.Current != "org_2" || len(person.Organizations) != 2 ||
		person.Organizations[0] != (Organization{ID: "org_1", Name: "Acme Inc.", Role: "admin"}) ||
		person.Organizations[1].Name != "Beta" || person.Organizations[1].Switchable != nil {
		t.Fatalf("person list: %#v %v", person, err)
	}
	none, err := read("no organization")
	if err != nil || none.Current != "" || len(none.Organizations) != 1 {
		t.Fatalf("list without an organization: %#v %v", none, err)
	}
	agent, err := read("agent")
	if err != nil || len(agent.Organizations) != 1 || agent.Organizations[0].Switchable == nil || *agent.Organizations[0].Switchable {
		t.Fatalf("agent list: %#v %v", agent, err)
	}
	empty, err := read("no memberships")
	if err != nil || empty.Organizations == nil || len(empty.Organizations) != 0 {
		t.Fatalf("empty list: %#v %v", empty, err)
	}
	for _, token := range []string{"no name", "another version"} {
		if _, err := read(token); err == nil {
			t.Fatalf("the %s answer passed", token)
		}
	}
	_, err = read("an older console")
	if !errors.Is(err, ErrOrganizationsNotAvailable) {
		t.Fatalf("a 404 was not mapped to ErrOrganizationsNotAvailable: %v", err)
	}
	if strings.Contains(err.Error(), "an older console") {
		t.Fatalf("the error echoes the bearer token: %v", err)
	}
}

func TestSessionReadsTheOrganizationCount(t *testing.T) {
	answers := map[string]string{
		"counted":   `{"schemaVersion":1,"user":{"id":"user_1","email":"jane@example.com","name":null},"organization":{"id":"org_1","name":"Acme Inc."},"role":"admin","agent":null,"organizationCount":3}`,
		"uncounted": `{"schemaVersion":1,"user":{"id":"user_1","email":"jane@example.com","name":null},"organization":{"id":"org_1","name":"Acme Inc."},"role":"admin","agent":null}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		bearer, _ := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
		response.Write([]byte(answers[bearer]))
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	counted, err := client.Session(context.Background(), CredentialRequest{AccessToken: "counted"})
	if err != nil || counted.OrganizationCount != 3 {
		t.Fatalf("counted session: %#v %v", counted, err)
	}
	uncounted, err := client.Session(context.Background(), CredentialRequest{AccessToken: "uncounted"})
	if err != nil || uncounted.OrganizationCount != 0 {
		t.Fatalf("an older console's session: %#v %v", uncounted, err)
	}
}

func TestRefreshClassifiesAnOrganizationSignInAsSignInRequired(t *testing.T) {
	answers := map[string]string{
		"sso":      `{"error":"sso_required","error_description":"SSO is required."}`,
		"mfa":      `{"code":"mfa_enrollment","message":"Enroll in MFA.","pending_authentication_token":"pending"}`,
		"redirect": `{"code":"organization_selection_required","authkit_redirect_url":"https://auth.example/sign-in"}`,
	}
	want := map[string]string{"sso": "sso_required", "mfa": "mfa_enrollment", "redirect": "organization_selection_required"}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/auth/configuration" {
			json.NewEncoder(response).Encode(authConfiguration{
				ClientID: "client_test", DeviceAuthorizationEndpoint: server.URL + "/user_management/authorize/device",
				SchemaVersion: 1, TokenEndpoint: server.URL + "/user_management/authenticate",
			})
			return
		}
		if err := request.ParseForm(); err != nil {
			t.Fatal(err)
		}
		response.WriteHeader(http.StatusBadRequest)
		response.Write([]byte(answers[request.PostForm.Get("refresh_token")]))
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	for refresh, reason := range want {
		_, err := client.RefreshAuthorization(context.Background(), refresh, "org_target")
		failure, ok := errors.AsType[*SignInRequiredError](err)
		if !ok || failure.Reason != reason {
			t.Fatalf("%s refusal: %v", refresh, err)
		}
		if strings.Contains(err.Error(), "https://auth.example") {
			t.Fatalf("%s refusal shows the redirect URL: %v", refresh, err)
		}
	}
}

func TestTermsRefusalsKeepTheDocumentsAndRejectAnUnknownState(t *testing.T) {
	var answer string
	var status int
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		response.WriteHeader(status)
		response.Write([]byte(answer))
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	status, answer = http.StatusOK, `{"acceptedAt":null,"canAccept":true,"documents":[],"state":"pending"}`
	if _, err := client.Terms(context.Background(), CredentialRequest{}); err == nil || !strings.Contains(err.Error(), `unknown terms state "pending"`) {
		t.Fatalf("an unknown terms state was accepted: %v", err)
	}
	status = http.StatusConflict
	answer = `{"code":"TERMS_REQUIRED","message":"Your Organization has not accepted the Relay service terms. Accept them, then retry.","canAccept":true,"documents":[{"name":"Relay service terms","url":"https://open-e2ee.dev/legal/signal-relay-terms/2026-11-05","version":"signal-relay-2026-11-05"}]}`
	_, err = client.GetProject(context.Background(), CredentialRequest{}, "chat")
	refusal, ok := errors.AsType[*APIError](err)
	if !ok || refusal.Code != "TERMS_REQUIRED" || !refusal.CanAccept || len(refusal.Documents) != 1 {
		t.Fatalf("a terms refusal lost its documents: %#v", err)
	}
}

func TestProductionStandingDeployBodiesAndCardRefusalMatchTheConsole(t *testing.T) {
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		switch request.Method + " " + request.URL.Path {
		case "GET /v1/projects/chat":
			response.Write([]byte(`{"production":{"blockedBy":"card","canActivate":false,"cardOnFile":false,"state":"inactive"},"sandbox":{"attachmentRetentionSeconds":86400,"deliveryTtlSeconds":86400,"relayReceipts":true,"relayUrl":"https://sandbox.example/signal-relay","revision":"2"},"slug":"chat","writer":"config"}`))
		case "POST /v1/deploys":
			body, _ := io.ReadAll(request.Body)
			bodies = append(bodies, string(body))
			response.WriteHeader(http.StatusConflict)
			response.Write([]byte(`{"code":"CARD_REQUIRED","message":"Add a card.","billingSetupUrl":"https://console.example/signal-relay/project_chat"}`))
		default:
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
		}
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	project, err := client.GetProject(context.Background(), CredentialRequest{}, "chat")
	if err != nil || project.Production == nil || project.Production.State != ProductionInactive || project.Production.BlockedBy != BlockedByCard ||
		project.Production.CardOnFile || project.Production.SignalProtocolRelayURL != "" || project.Sandbox.Revision != "2" || project.Sandbox.State != "" {
		t.Fatalf("project read lost the Production standing: %#v %v", project, err)
	}
	policy := SignalProtocolRelayPolicyRequest{AttachmentRetentionSeconds: 86_400, DeliveryRetentionSeconds: 86_400, SignalProtocolRelayReceipts: true}
	for _, request := range []DeployRequest{
		{Environment: "production", ExpectedRevision: "0", PlanID: "plan_production", Policy: policy, ProjectSlug: "chat", Writer: "config"},
		{Environment: "sandbox", ExpectedRevision: "2", PlanID: "plan_sandbox", Policy: policy, ProjectSlug: "chat", Writer: "config"},
	} {
		_, err = client.Deploy(context.Background(), CredentialRequest{OperationID: "operation"}, request)
		if refusal, ok := errors.AsType[*APIError](err); !ok || refusal.Code != "CARD_REQUIRED" || refusal.BillingSetupURL != "https://console.example/signal-relay/project_chat" {
			t.Fatalf("a card refusal lost its setup URL: %#v", err)
		}
	}
	// The console deploy route takes exactly these fields, and environment is
	// required for both environments.
	if len(bodies) != 2 ||
		bodies[0] != `{"environment":"production","expectedRevision":"0","planId":"plan_production","policy":{"attachmentRetentionSeconds":86400,"deliveryTtlSeconds":86400,"relayReceipts":true},"project":"chat","writer":"config"}` ||
		bodies[1] != `{"environment":"sandbox","expectedRevision":"2","planId":"plan_sandbox","policy":{"attachmentRetentionSeconds":86400,"deliveryTtlSeconds":86400,"relayReceipts":true},"project":"chat","writer":"config"}` {
		t.Fatalf("deploy bodies %q", bodies)
	}
}

func TestProtectionBypassControlRequests(t *testing.T) {
	for _, bypass := range []string{"", "control-bypass"} {
		t.Run("set="+fmt.Sprint(bypass != ""), func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Header.Get("x-vercel-protection-bypass") != bypass {
					t.Error("incorrect protection bypass header")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			client, err := New(server.URL, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			client.SetProtectionBypass("  " + bypass + "  ")
			if err := client.Health(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := client.do(t.Context(), http.MethodGet, "/v1/projects", CredentialRequest{AccessToken: "access"}, nil, nil); err != nil {
				t.Fatal(err)
			}
			if requests.Load() != 2 {
				t.Fatal("missing control requests")
			}
		})
	}
}

func TestProtectionBypassDoesNotFollowCrossOriginRedirects(t *testing.T) {
	var received atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		if r.Header.Get("x-vercel-protection-bypass") != "" {
			t.Error("redirect exposed the protection bypass")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-vercel-protection-bypass") != "control-bypass" {
			t.Error("control request omitted the protection bypass")
		}
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer origin.Close()
	for _, customRedirect := range []bool{false, true} {
		httpClient := origin.Client()
		if customRedirect {
			httpClient.CheckRedirect = func(r *http.Request, via []*http.Request) error {
				if r.Header.Get("x-vercel-protection-bypass") != "" {
					t.Error("redirect hook received the protection bypass")
				}
				return nil
			}
		}
		client, err := New(origin.URL, httpClient)
		if err != nil {
			t.Fatal(err)
		}
		client.SetProtectionBypass("control-bypass")
		if err := client.Health(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if received.Load() != 2 {
		t.Fatal("redirect destinations were not reached")
	}
}

func TestProtectionBypassIsRedactedFromControlErrors(t *testing.T) {
	const bypass = "control-bypass"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]any{
			"code": "TERMS_REQUIRED", "message": "header x-vercel-protection-bypass: " + bypass,
			"billingSetupUrl": "https://example.invalid/" + bypass,
			"documents":       []TermsDocument{{Name: bypass, URL: bypass, Version: bypass}},
		})
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.SetProtectionBypass(bypass)
	err = client.Health(t.Context())
	if err == nil || strings.Contains(err.Error(), bypass) {
		t.Fatal("control error exposed the protection bypass or did not fail")
	}
	refusal, ok := errors.AsType[*APIError](err)
	if !ok || refusal.Code != "TERMS_REQUIRED" || refusal.Status != http.StatusForbidden {
		t.Fatal("redaction lost the API error classification")
	}
	encoded, err := json.Marshal(refusal)
	if err != nil || strings.Contains(string(encoded), bypass) {
		t.Fatal("structured error exposed the protection bypass")
	}
}
