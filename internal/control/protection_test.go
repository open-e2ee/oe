package control

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDeploymentProtectionClassificationIsSpecific(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
		protected  bool
	}{
		{"vendor error", `{"error":"Protected by Vercel Authentication"}`, 401, true},
		{"vendor message", `{"message":"Protected by Vercel Authentication"}`, 401, true},
		{"vendor envelope", `{"error":{"code":"401","message":"Protected deployment"},"message":"Protected by Vercel Authentication","protection":{"vercel_auth_enabled":true}}`, 401, true},
		{"envelope without protection", `{"error":{"code":"401","message":"Protected deployment"},"message":"Protected by Vercel Authentication"}`, 401, false},
		{"envelope with protection false", `{"error":{"code":"401","message":"Protected deployment"},"message":"Protected by Vercel Authentication","protection":{"vercel_auth_enabled":false}}`, 401, false},
		{"envelope with string protection", `{"error":{"code":"401","message":"Protected deployment"},"message":"Protected by Vercel Authentication","protection":{"vercel_auth_enabled":"true"}}`, 401, false},
		{"envelope with different nested code", `{"error":{"code":"INVALID_SESSION","message":"Protected deployment"},"message":"Protected by Vercel Authentication","protection":{"vercel_auth_enabled":true}}`, 401, false},
		{"envelope with different nested message", `{"error":{"code":"401","message":"Authentication required"},"message":"Protected by Vercel Authentication","protection":{"vercel_auth_enabled":true}}`, 401, false},
		{"envelope with different top message", `{"error":{"code":"401","message":"Protected deployment"},"message":"Authentication required","protection":{"vercel_auth_enabled":true}}`, 401, false},
		{"envelope with API code", `{"code":"INVALID_SESSION","error":{"code":"401","message":"Protected deployment"},"message":"Protected by Vercel Authentication","protection":{"vercel_auth_enabled":true}}`, 401, false},
		{"envelope with different status", `{"error":{"code":"401","message":"Protected deployment"},"message":"Protected by Vercel Authentication","protection":{"vercel_auth_enabled":true}}`, 403, false},
		{"unrelated object", `{"error":{"code":"401","message":"Protected deployment"}}`, 401, false},
		{"numeric error", `{"error":401,"message":"Protected by Vercel Authentication","protection":{"vercel_auth_enabled":true}}`, 401, false},
		{"ordinary session", `{"code":"AUTHENTICATION_REQUIRED","message":"Run oe auth login first."}`, 401, false},
		{"coded API refusal", `{"code":"INVALID_SESSION","message":"Protected by Vercel Authentication"}`, 401, false},
		{"generic text", `Protected by Vercel Authentication`, 401, false},
		{"HTML", `<html><body>Protected by Vercel Authentication</body></html>`, 401, false},
		{"substring", `{"error":"unrelated Protected by Vercel Authentication text"}`, 401, false},
		{"incomplete JSON", `{"error":"Protected by Vercel Authentication",`, 401, false},
		{"different status", `{"error":"Protected by Vercel Authentication"}`, 403, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := decodeResponse(&http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(test.body))}, nil)
			failure, ok := errors.AsType[*APIError](err)
			if !ok || (failure.Code == "DEPLOYMENT_PROTECTION_REQUIRED") != test.protected {
				t.Fatalf("unexpected classification: %v", err)
			}
		})
	}
}

func TestControlErrorPreservesStringAndCodedMessages(t *testing.T) {
	for _, test := range []struct {
		body, code, message string
	}{
		{`{"error":"legacy refusal"}`, "", "legacy refusal"},
		{`{"code":"INVALID_SESSION","message":"session refusal","error":{"code":"401"}}`, "INVALID_SESSION", "session refusal"},
		{`{"error":{"code":"401","message":"nested vendor text"}}`, "", "Unauthorized"},
	} {
		err := decodeResponse(&http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader(test.body))}, nil)
		failure, ok := errors.AsType[*APIError](err)
		if !ok || failure.Code != test.code || failure.Message != test.message {
			t.Fatalf("control error behavior changed: %v", err)
		}
	}
}

func TestWorkOSUnauthorizedIsNotDeploymentProtection(t *testing.T) {
	for _, body := range []string{
		`{"error":"Protected by Vercel Authentication"}`,
		`{"error":{"code":"401","message":"Protected deployment"},"message":"Protected by Vercel Authentication","protection":{"vercel_auth_enabled":true}}`,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(server.Close)
		client, err := New(server.URL, server.Client())
		if err != nil {
			t.Fatal(err)
		}
		// WorkOS form replies have a separate decoder. Even the vendor phrase
		// there must not produce a control deployment-protection classification.
		err = client.doForm(t.Context(), server.URL, nil, nil)
		if failure, ok := errors.AsType[*APIError](err); ok && failure.Code == "DEPLOYMENT_PROTECTION_REQUIRED" {
			t.Fatal("WorkOS failure was classified as control deployment protection")
		}
		if err == nil {
			t.Fatal("WorkOS unauthorized response succeeded")
		}
	}
}

func TestSelectProtectionMatrix(t *testing.T) {
	const (
		workers = "https://console-stage-workers.open-e2ee.dev/api/cli"
		staging = "https://stage.console.open-e2ee.dev/api/cli"
		prod    = "https://console.open-e2ee.dev/api/cli"
		vercel  = "https://console-candidate.vercel.app/api/cli"
		custom  = "https://console.example/api/cli"
		id      = "0123456789abcdef.access"
		secret  = "ACCESS_SECRET_CANARY"
		pair    = id + ":" + secret
	)
	for _, test := range []struct {
		name, url, bypass, stored, access string
		wantErr, wantRead, wantRetired    bool
		wantBypass, wantSource, wantID    string
	}{
		{name: "prod ignores stored", url: prod, stored: "stored", wantSource: "none", wantRetired: true},
		{name: "prod ignores env", url: prod, bypass: "env", wantSource: "none", wantRetired: true},
		{name: "prod root dot ignores", url: "https://console.open-e2ee.dev./api/cli", bypass: "env", wantSource: "none", wantRetired: true},
		{name: "staging uses stored", url: staging, stored: "stored", wantRead: true, wantBypass: "stored", wantSource: "keychain"},
		{name: "staging prefers env", url: "https://Stage.Console.open-e2ee.dev:443/api/cli", bypass: " env\n", stored: "stored", wantBypass: "env", wantSource: "environment"},
		{name: "vercel uses stored", url: vercel, stored: "stored", wantRead: true, wantBypass: "stored", wantSource: "keychain"},
		{name: "custom uses env", url: custom, bypass: "env", wantBypass: "env", wantSource: "environment"},
		{name: "workers valid pair", url: workers, access: pair + "\n", wantSource: "none", wantRetired: true, wantID: id},
		{name: "workers canonical spelling", url: "https://Console-Stage-Workers.open-e2ee.dev:443/api/cli/", access: pair, wantSource: "none", wantRetired: true, wantID: id},
		{name: "workers missing pair", url: workers, wantErr: true},
		{name: "workers bypass only", url: workers, bypass: "env", wantErr: true},
		{name: "workers both providers", url: workers, bypass: "env", access: pair, wantErr: true},
		{name: "pair no colon", url: workers, access: id, wantErr: true},
		{name: "pair empty secret", url: workers, access: id + ":", wantErr: true},
		{name: "pair extra colon", url: workers, access: pair + ":more", wantErr: true},
		{name: "pair header break", url: workers, access: pair + "\r\nX: y", wantErr: true},
		{name: "pair swapped", url: workers, access: secret + ":" + id, wantErr: true},
		{name: "workers wrong path", url: "https://console-stage-workers.open-e2ee.dev/api", access: pair, wantErr: true},
		{name: "workers encoded slash", url: "https://console-stage-workers.open-e2ee.dev/api%2Fcli", access: pair, wantErr: true},
		{name: "workers encoded ascii", url: "https://console-stage-workers.open-e2ee.dev/%61pi/cli", access: pair, wantErr: true},
		{name: "workers dot segment", url: "https://console-stage-workers.open-e2ee.dev/api/../api/cli", access: pair, wantErr: true},
		{name: "workers query", url: workers + "?a=1", access: pair, wantErr: true},
		{name: "workers empty query", url: workers + "?", access: pair, wantErr: true},
		{name: "workers fragment", url: workers + "#a", access: pair, wantErr: true},
		{name: "workers empty fragment", url: workers + "#", access: pair, wantErr: true},
		{name: "workers wrong port", url: "https://console-stage-workers.open-e2ee.dev:8443/api/cli", access: pair, wantErr: true},
		{name: "workers root dot", url: "https://console-stage-workers.open-e2ee.dev./api/cli", access: pair, wantErr: true},
		{name: "workers http", url: "http://console-stage-workers.open-e2ee.dev/api/cli", access: pair, wantErr: true},
		{name: "pair on prod", url: prod, access: pair, wantErr: true},
		{name: "staging pair ignores stored", url: staging, stored: "stored", access: pair + "\n", wantSource: "none", wantID: id},
		{name: "staging pair canonical spelling", url: "https://Stage.Console.open-e2ee.dev:443/api/cli/", access: pair, wantSource: "none", wantID: id},
		{name: "staging blank pair uses stored", url: staging, stored: "stored", access: " \n", wantRead: true, wantBypass: "stored", wantSource: "keychain"},
		{name: "staging both providers", url: staging, bypass: "env", access: pair, wantErr: true},
		{name: "staging malformed pair", url: staging, stored: "stored", access: id, wantErr: true},
		{name: "staging pair wrong path", url: "https://stage.console.open-e2ee.dev/api", access: pair, wantErr: true},
		{name: "staging pair encoded slash", url: "https://stage.console.open-e2ee.dev/api%2Fcli", access: pair, wantErr: true},
		{name: "staging pair query", url: staging + "?a=1", access: pair, wantErr: true},
		{name: "staging pair empty query", url: staging + "?", access: pair, wantErr: true},
		{name: "staging pair empty fragment", url: staging + "#", access: pair, wantErr: true},
		{name: "staging pair wrong port", url: "https://stage.console.open-e2ee.dev:8443/api/cli", access: pair, wantErr: true},
		{name: "staging pair root dot", url: "https://stage.console.open-e2ee.dev./api/cli", access: pair, wantErr: true},
		{name: "staging pair user", url: "https://user@stage.console.open-e2ee.dev/api/cli", access: pair, wantErr: true},
		{name: "staging pair http", url: "http://stage.console.open-e2ee.dev/api/cli", access: pair, wantErr: true},
		{name: "staging pair lookalike", url: "https://stage.console.open-e2ee.dev.example/api/cli", access: pair, wantErr: true},
		{name: "pair on vercel", url: vercel, bypass: "env", access: pair, wantErr: true},
		{name: "pair on lookalike", url: "https://console-stage-workers.open-e2ee.dev.example/api/cli", access: pair, wantErr: true},
		{name: "pair on query host alias", url: custom + "?host=console-stage-workers.open-e2ee.dev", access: pair, wantErr: true},
		{name: "pair on fragment host alias", url: custom + "#console-stage-workers.open-e2ee.dev", access: pair, wantErr: true},
		{name: "pair in bypass env", url: custom, bypass: pair, wantErr: true},
		{name: "pair in stored custom", url: custom, stored: pair, wantRead: true, wantErr: true},
		{name: "pair in stored vercel", url: vercel, stored: pair, wantRead: true, wantErr: true},
		{name: "pair in stored staging upper", url: staging, stored: strings.ToUpper(id) + ":" + secret, wantRead: true, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			read := false
			got, err := SelectProtection(test.url, test.bypass, test.access, func() string {
				read = true
				return test.stored
			})
			if read != test.wantRead {
				t.Errorf("readStoredBypass called=%v; want %v", read, test.wantRead)
			}
			if (err != nil) != test.wantErr {
				t.Fatalf("err=%v; wantErr=%v", err, test.wantErr)
			}
			if err != nil {
				if strings.Contains(err.Error(), id) || strings.Contains(err.Error(), secret) {
					t.Fatal("error leaked credential")
				}
				return
			}
			if got.Bypass != test.wantBypass || got.Source != test.wantSource || got.Retired != test.wantRetired || got.accessID != test.wantID {
				t.Fatalf("got %+v", got)
			}
		})
	}
	// Defense-in-depth: apply never writes an Access pair into the Vercel header.
	h := make(http.Header)
	(Protection{Bypass: pair}).apply(h)
	if h.Get("x-vercel-protection-bypass") != "" {
		t.Fatal("apply sent an Access pair as x-vercel-protection-bypass")
	}
}
