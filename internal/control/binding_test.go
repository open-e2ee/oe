package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/open-e2ee/oe/internal/binding"
)

const (
	testHandle  = "project_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0"
	testVersion = "envver_3sPtI7_P3-DEc0zDMRkgncui2WrznFm1D8ybSp2KG_Y"
)

func answering(t *testing.T, body string) *Client {
	t.Helper()
	body = strings.NewReplacer("HANDLE", testHandle, "VERSION", testVersion).Replace(body)
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		response.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// The Console sends a version with each connection URL and with nothing else.
// A Console that predates the binding sends neither field.
func TestProjectReadChecksTheBinding(t *testing.T) {
	const (
		sandbox  = `"sandbox":{"relayUrl":"https://relay.example/s","revision":"7","environmentVersion":"VERSION"}`
		inactive = `"production":{"state":"inactive"}`
	)
	for _, test := range []struct {
		name, body                  string
		handle, sandbox, production string
		refused                     bool
	}{
		{name: "sandbox only", body: `{"projectHandle":"HANDLE",` + sandbox + `,` + inactive + `}`, handle: testHandle, sandbox: testVersion},
		{name: "production only", body: `{"projectHandle":"HANDLE","production":{"state":"active","relayUrl":"https://relay.example/p","environmentVersion":"VERSION"}}`, handle: testHandle, production: testVersion},
		{name: "missing production", body: `{"projectHandle":"HANDLE",` + sandbox + `}`, refused: true},
		{name: "unknown production", body: `{"projectHandle":"HANDLE",` + sandbox + `,"production":{"state":"deleting"}}`, refused: true},
		{name: "active production without a connection", body: `{"projectHandle":"HANDLE",` + sandbox + `,"production":{"state":"active","environmentVersion":"VERSION"}}`, refused: true},
		{name: "inactive production with a connection", body: `{"projectHandle":"HANDLE",` + sandbox + `,"production":{"state":"inactive","relayUrl":"https://relay.example/p","environmentVersion":"VERSION"}}`, refused: true},
		{name: "empty sandbox", body: `{"projectHandle":"HANDLE","sandbox":{},` + inactive + `}`, refused: true},
		{name: "old server", body: `{"sandbox":{"relayUrl":"https://relay.example/s","revision":"7"},"production":{"state":"active","relayUrl":"https://relay.example/p","revision":"2"}}`},
		{name: "short handle", body: `{"projectHandle":"project_short",` + sandbox + `}`, refused: true},
		{name: "long handle", body: `{"projectHandle":"HANDLEA",` + sandbox + `}`, refused: true},
		{name: "empty handle", body: `{"projectHandle":"","sandbox":{"relayUrl":"https://relay.example/s"}}`, refused: true},
		{name: "null handle", body: `{"projectHandle":null,"sandbox":{"relayUrl":"https://relay.example/s"}}`, refused: true},
		{name: "revision as version", body: `{"projectHandle":"HANDLE","sandbox":{"relayUrl":"https://relay.example/s","environmentVersion":"7"}}`, refused: true},
		{name: "number as version", body: `{"projectHandle":"HANDLE","sandbox":{"relayUrl":"https://relay.example/s","environmentVersion":7}}`, refused: true},
		{name: "malformed version of an inactive environment", body: `{"projectHandle":"HANDLE",` + sandbox + `,"production":{"state":"inactive","environmentVersion":null}}`, refused: true},
		{name: "version of an inactive environment", body: `{"projectHandle":"HANDLE",` + sandbox + `,"production":{"state":"inactive","environmentVersion":"VERSION"}}`, refused: true},
		{name: "active sandbox without a version", body: `{"projectHandle":"HANDLE","sandbox":{"relayUrl":"https://relay.example/s","revision":"7"}}`, refused: true},
		{name: "active production without a version", body: `{"projectHandle":"HANDLE",` + sandbox + `,"production":{"state":"active"}}`, refused: true},
		{name: "version without a handle", body: `{` + sandbox + `}`, refused: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			project, err := answering(t, test.body).GetProject(context.Background(), CredentialRequest{}, "chat")
			if test.refused {
				if err == nil {
					t.Fatalf("GetProject accepted %#v", project)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			version := func(environment *ProjectEnvironment) binding.EnvironmentVersion {
				if environment == nil {
					return ""
				}
				return environment.EnvironmentVersion
			}
			if string(project.ProjectHandle) != test.handle || string(version(project.Sandbox)) != test.sandbox || string(version(project.Production)) != test.production {
				t.Fatalf("GetProject gave handle %q, sandbox %q, production %q", project.ProjectHandle, version(project.Sandbox), version(project.Production))
			}
		})
	}
}

func TestBootstrapChecksTheBinding(t *testing.T) {
	for _, test := range []struct {
		name, body, handle, version string
		refused                     bool
	}{
		{name: "created", body: `{"created":true,"sandboxRelayUrl":"https://relay.example/s","revision":"1","projectHandle":"HANDLE","environmentVersion":"VERSION"}`, handle: testHandle, version: testVersion},
		{name: "existing project", body: `{"created":false,"projectHandle":"HANDLE"}`, handle: testHandle},
		{name: "old server", body: `{"created":true,"sandboxRelayUrl":"https://relay.example/s","revision":"1"}`},
		{name: "created without a version", body: `{"created":true,"sandboxRelayUrl":"https://relay.example/s","revision":"1","projectHandle":"HANDLE"}`, refused: true},
		{name: "version without a handle", body: `{"created":true,"sandboxRelayUrl":"https://relay.example/s","environmentVersion":"VERSION"}`, refused: true},
		{name: "malformed handle", body: `{"created":false,"projectHandle":"chat"}`, refused: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			bootstrap, err := answering(t, test.body).BootstrapSandbox(context.Background(), CredentialRequest{OperationID: "operation"}, BootstrapRequest{})
			if test.refused {
				if err == nil {
					t.Fatalf("BootstrapSandbox accepted %#v", bootstrap)
				}
				return
			}
			if err != nil || string(bootstrap.ProjectHandle) != test.handle || string(bootstrap.EnvironmentVersion) != test.version {
				t.Fatalf("BootstrapSandbox gave %#v, %v", bootstrap, err)
			}
		})
	}
}

func TestProjectTargetNamesTheActiveEnvironments(t *testing.T) {
	const production = "envver_PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP0"
	for _, test := range []struct{ name, body, want string }{
		{"sandbox only", `{"projectHandle":"HANDLE","sandbox":{"relayUrl":"https://relay.example/s","environmentVersion":"VERSION"},"production":{"state":"inactive"}}`,
			`{"version":1,"projectHandle":"HANDLE","sandboxVersion":"VERSION","productionVersion":null}`},
		{"active production", `{"projectHandle":"HANDLE","sandbox":{"relayUrl":"https://relay.example/s","environmentVersion":"VERSION"},"production":{"state":"active","relayUrl":"https://relay.example/p","environmentVersion":"` + production + `"}}`,
			`{"version":1,"projectHandle":"HANDLE","sandboxVersion":"VERSION","productionVersion":"` + production + `"}`},
		{"no sandbox", `{"projectHandle":"HANDLE","production":{"state":"active","relayUrl":"https://relay.example/p","environmentVersion":"VERSION"}}`, `null`},
		{"old server", `{"sandbox":{"relayUrl":"https://relay.example/s","revision":"7"}}`, `null`},
	} {
		t.Run(test.name, func(t *testing.T) {
			project, err := answering(t, test.body).GetProject(context.Background(), CredentialRequest{}, "chat")
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(project.Target())
			if want := strings.NewReplacer("HANDLE", testHandle, "VERSION", testVersion).Replace(test.want); err != nil || string(got) != want {
				t.Fatalf("the target is %s, %v; want %s", got, err, want)
			}
		})
	}
}
