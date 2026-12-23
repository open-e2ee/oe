package control

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/open-e2ee/oe/internal/binding"
)

const testPolicy = `"policy":{"attachmentRetentionSeconds":86400,"deliveryTtlSeconds":86400,"relayReceipts":true},"project":"chat","writer":"config"`

func expecting(version string) *ExpectedTarget {
	target := &ExpectedTarget{ProjectHandle: testHandle}
	if version != "" {
		target.EnvironmentVersion = new(binding.EnvironmentVersion(version))
	}
	return target
}

// The console takes the two keys together or not at all, and takes null only
// for a Production that is not active. A retry repeats the body and the key.
func TestPlanAndDeploySendTheExpectedTarget(t *testing.T) {
	policy := SignalProtocolRelayPolicyRequest{AttachmentRetentionSeconds: 86_400, DeliveryRetentionSeconds: 86_400, SignalProtocolRelayReceipts: true}
	for _, test := range []struct {
		name, environment, keys string
		expected                *ExpectedTarget
	}{
		{"bound", "sandbox", `,"expectedEnvironmentVersion":"` + testVersion + `","expectedProjectHandle":"` + testHandle + `"`, expecting(testVersion)},
		{"first Production", "production", `,"expectedEnvironmentVersion":null,"expectedProjectHandle":"` + testHandle + `"`, expecting("")},
		{"unbound", "sandbox", "", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests []string
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				body, _ := io.ReadAll(request.Body)
				requests = append(requests, request.URL.Path+" "+request.Header.Get("Idempotency-Key")+" "+string(body))
				if len(requests)%2 == 1 {
					response.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				io.WriteString(response, `{"id":"deployment_test","revision":"1","status":"complete","environmentVersion":"`+testVersion+`"}`)
			}))
			defer server.Close()
			client, err := New(server.URL, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Plan(t.Context(), CredentialRequest{OperationID: "op_plan"}, PlanRequest{
				Environment: test.environment, Policy: policy, ProjectSlug: "chat", Writer: "config", ExpectedTarget: test.expected,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := client.Deploy(t.Context(), CredentialRequest{OperationID: "op_deploy"}, DeployRequest{
				Environment: test.environment, ExpectedRevision: "0", PlanID: "plan", Policy: policy, ProjectSlug: "chat", Writer: "config", ExpectedTarget: test.expected,
			}); err != nil {
				t.Fatal(err)
			}
			plan := `/v1/projects/chat/deploys/plan op_plan {"environment":"` + test.environment + `",` + testPolicy + test.keys + `}`
			deploy := `/v1/deploys op_deploy {"environment":"` + test.environment + `","expectedRevision":"0","planId":"plan",` + testPolicy + test.keys + `}`
			if want := []string{plan, plan, deploy, deploy}; !slices.Equal(requests, want) {
				t.Fatalf("sent\n%s\nwant\n%s", strings.Join(requests, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

func TestAnIncompleteExpectedTargetSendsNothing(t *testing.T) {
	sent := 0
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		sent++
		io.WriteString(response, `{"environmentVersion":"`+testVersion+`"}`)
	}))
	defer server.Close()
	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string]*ExpectedTarget{
		"no Sandbox version": expecting(""),
		"no handle":          {EnvironmentVersion: new(binding.EnvironmentVersion(testVersion))},
		"empty version":      {EnvironmentVersion: new(binding.EnvironmentVersion("")), ProjectHandle: testHandle},
		"malformed version":  expecting("7"),
		"wrong handle kind":  {EnvironmentVersion: new(binding.EnvironmentVersion(testVersion)), ProjectHandle: binding.ProjectHandle(testVersion)},
	} {
		_, resetErr := client.ResetSandbox(t.Context(), CredentialRequest{}, "chat", SandboxResetRequest{Confirmed: true, OperationID: "op_reset", ExpectedTarget: expected})
		_, planErr := client.Plan(t.Context(), CredentialRequest{}, PlanRequest{Environment: "sandbox", ProjectSlug: "chat", ExpectedTarget: expected})
		_, deployErr := client.Deploy(t.Context(), CredentialRequest{}, DeployRequest{Environment: "sandbox", ProjectSlug: "chat", ExpectedTarget: expected})
		if planErr == nil || deployErr == nil || resetErr == nil || sent != 0 {
			t.Errorf("%s: plan=%v deploy=%v reset=%v after %d request(s)", name, planErr, deployErr, resetErr, sent)
		}
	}
	// A plan can omit the target, but a reset is destructive and cannot.
	for name, request := range map[string]SandboxResetRequest{
		"no target":       {Confirmed: true, OperationID: "op_reset"},
		"no operation ID": {Confirmed: true, ExpectedTarget: expecting(testVersion)},
	} {
		if _, err := client.ResetSandbox(t.Context(), CredentialRequest{}, "chat", request); err == nil || sent != 0 {
			t.Errorf("a reset with %s: err=%v requests=%d", name, err, sent)
		}
	}
	for _, env := range []string{"", "prod"} {
		_, err := client.Plan(t.Context(), CredentialRequest{}, PlanRequest{Environment: env, ProjectSlug: "chat", ExpectedTarget: expecting(testVersion)})
		if err == nil || sent != 0 {
			t.Fatalf("bound plan for %q: err=%v requests=%d", env, err, sent)
		}
	}
}

func TestABoundDeployAnswerNamesTheExpectedVersion(t *testing.T) {
	const other = "envver_PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP0"
	const receipt = `{"id":"deployment_test","revision":"2","status":"complete",`
	for _, test := range []struct {
		name, body string
		expected   *ExpectedTarget
		refused    bool
	}{
		{"old URL name", receipt + `"relayUrl":"https://relay.example/s","environmentVersion":"VERSION"}`, expecting(testVersion), false},
		{"new URL name", receipt + `"signalRelayUrl":"https://relay.example/s","environmentVersion":"VERSION"}`, expecting(testVersion), false},
		{"first Production", receipt + `"relayUrl":"https://relay.example/s","environmentVersion":"` + other + `"}`, expecting(""), false},
		{"no receipt", `{"relayUrl":"https://relay.example/s","environmentVersion":"VERSION"}`, expecting(testVersion), true},
		{"unbound", `{"relayUrl":"https://relay.example/s"}`, nil, false},
		{"no version", receipt + `"relayUrl":"https://relay.example/s"}`, expecting(testVersion), true},
		{"another version", receipt + `"relayUrl":"https://relay.example/s","environmentVersion":"` + other + `"}`, expecting(testVersion), true},
		{"first Production without a version", receipt + `"relayUrl":"https://relay.example/s"}`, expecting(""), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			deployment, err := answering(t, test.body).Deploy(t.Context(), CredentialRequest{}, DeployRequest{Environment: "production", ExpectedTarget: test.expected})
			switch {
			case test.refused && (err == nil || !strings.Contains(err.Error(), "may have applied")):
				t.Fatalf("Deploy gave %#v, %v; want an error that keeps the outcome open", deployment, err)
			case !test.refused && (err != nil || deployment.SignalProtocolRelayURL != "https://relay.example/s"):
				t.Fatalf("Deploy gave %#v, %v", deployment, err)
			}
		})
	}
}
