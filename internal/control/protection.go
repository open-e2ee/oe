package control

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	workersHost           = "console-stage-workers.open-e2ee.dev"
	stagingHost           = "stage.console.open-e2ee.dev"
	productionHost        = "console.open-e2ee.dev"
	protectionRequired    = "DEPLOYMENT_PROTECTION_REQUIRED"
	vercelProtection      = "Vercel deployment protection blocked the control API. Ask the deployment owner for a valid bypass and set OPEN_E2EE_PROTECTION_BYPASS. Then retry."
	sharedHostProtection  = "Deployment protection blocked the control API. This control URL accepts no protection bypass. Ask the deployment owner for the control URL of the deployment."
	accessProtection      = "Cloudflare Access blocked the control API. Ask the deployment owner for a valid service token and set OPEN_E2EE_ACCESS_SERVICE_TOKEN. Then retry."
	stagingProtection     = "Deployment protection blocked the control API. Ask the deployment owner which provider protects it. Set only OPEN_E2EE_ACCESS_SERVICE_TOKEN for Cloudflare Access, or only OPEN_E2EE_PROTECTION_BYPASS for Vercel. Then retry."
	accessRedirectPath    = "/cdn-cgi/access/"
	controlRedirectReason = "The control API answered with a redirect, and oe does not follow redirects. Check --control-url."
)

// Protection is the provider credential that opens the deployment of one
// control URL. SelectProtection makes it. The zero value sends no credential.
type Protection struct {
	Bypass, Source string
	// Retired tells that the control URL accepts no Vercel bypass, so the run
	// drops a stored one.
	Retired                bool
	accessID, accessSecret string
	// behindAccess tells that Cloudflare Access can protect the control URL.
	behindAccess bool
	remedy       string
}

// CheckStoredBypass refuses a Cloudflare Access service token that an earlier
// login stored as a Vercel bypass.
func CheckStoredBypass(stored string) error {
	if looksLikeAccessPair(stored) {
		return errors.New("the stored protection bypass holds a Cloudflare Access service token. Run oe auth logout to remove it")
	}
	return nil
}

func looksLikeAccessPair(value string) bool {
	lower := strings.ToLower(value)
	id, _, ok := strings.Cut(lower, ":")
	return strings.Contains(lower, ".access:") || ok && strings.HasSuffix(strings.TrimSpace(id), ".access")
}

// SelectProtection decides the provider credential for controlURL. It refuses
// missing, malformed, conflicting, wrong-host, or misplaced Access pairs, and
// calls readStoredBypass only when controlURL accepts a stored bypass and no
// environment bypass is set.
func SelectProtection(controlURL, bypass, access string, readStoredBypass func() string) (Protection, error) {
	target, err := url.Parse(controlURL)
	if err != nil {
		return Protection{}, errors.New("the control URL is invalid")
	}
	bypass, access = strings.TrimSpace(bypass), strings.TrimSpace(access)
	if looksLikeAccessPair(bypass) {
		return Protection{}, errors.New("OPEN_E2EE_PROTECTION_BYPASS holds a Cloudflare Access service token. Unset it and set OPEN_E2EE_ACCESS_SERVICE_TOKEN")
	}
	protection := Protection{Source: "none"}
	host := strings.TrimRight(strings.ToLower(target.Hostname()), ".")
	switch {
	case host == workersHost:
		if bypass != "" {
			return Protection{}, errors.New("this control URL uses Cloudflare Access and not a Vercel bypass. Unset OPEN_E2EE_PROTECTION_BYPASS")
		}
		protection.Retired, protection.behindAccess, protection.remedy = true, true, accessProtection
		return selectAccess(protection, controlURL, target, workersHost, access)
	case host == stagingHost:
		// Vercel or Cloudflare Access protects staging. The caller selects the
		// provider with the variable that it sets.
		protection.behindAccess, protection.remedy = true, stagingProtection
		if access != "" && bypass != "" {
			return Protection{}, errors.New("OPEN_E2EE_ACCESS_SERVICE_TOKEN and OPEN_E2EE_PROTECTION_BYPASS are both set. Unset the one that does not protect this control URL")
		}
		if access != "" {
			return selectAccess(protection, controlURL, target, stagingHost, access)
		}
	case access != "":
		return Protection{}, errors.New("OPEN_E2EE_ACCESS_SERVICE_TOKEN is not for this control URL. Unset it or change --control-url")
	case host == productionHost:
		protection.Retired, protection.remedy = true, sharedHostProtection
		return protection, nil
	}
	if bypass != "" {
		protection.Bypass, protection.Source = bypass, "environment"
	} else if readStoredBypass != nil {
		stored := strings.TrimSpace(readStoredBypass())
		if err := CheckStoredBypass(stored); err != nil {
			return Protection{}, err
		}
		if stored != "" {
			protection.Bypass, protection.Source = stored, "keychain"
		}
	}
	return protection, nil
}

// selectAccess adds the Access service token to protection. It requires the
// exact control URL on host, so the token goes to no other origin or path.
func selectAccess(protection Protection, raw string, target *url.URL, host, access string) (Protection, error) {
	authority := strings.TrimSuffix(strings.ToLower(target.Host), ":443")
	if target.Scheme != "https" || authority != host || target.RawPath != "" ||
		strings.TrimSuffix(target.Path, "/") != "/api/cli" || target.Opaque != "" ||
		target.User != nil || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || strings.Contains(raw, "#") {
		return Protection{}, errors.New("the control URL is not the exact URL that Cloudflare Access protects. Check --control-url")
	}
	id, secret, _ := strings.Cut(access, ":")
	unsafe := func(r rune) bool { return r <= ' ' || r > '~' || r == ':' }
	if name, ok := strings.CutSuffix(id, ".access"); !ok || name == "" || secret == "" || strings.ContainsFunc(id+secret, unsafe) {
		return Protection{}, errors.New("OPEN_E2EE_ACCESS_SERVICE_TOKEN does not hold a Cloudflare Access service token for this control URL. Set it to ID:SECRET")
	}
	protection.accessID, protection.accessSecret = id, secret
	return protection, nil
}

func (p Protection) apply(header http.Header) {
	if p.Bypass != "" && !looksLikeAccessPair(p.Bypass) {
		header.Set("x-vercel-protection-bypass", p.Bypass)
	}
	if p.accessID != "" {
		header.Set("CF-Access-Client-Id", p.accessID)
		header.Set("CF-Access-Client-Secret", p.accessSecret)
	}
}

// classify separates a provider refusal from a console refusal.
func (p Protection) classify(response *http.Response, err error) error {
	failure, ok := errors.AsType[*APIError](err)
	if !ok {
		return err
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		failure = &APIError{Status: response.StatusCode, Code: "CONTROL_REDIRECT_REFUSED", Message: controlRedirectReason}
		if location, err := response.Location(); err == nil && p.behindAccess && strings.HasPrefix(location.Path, accessRedirectPath) {
			failure.Code = protectionRequired
		}
	} else if p.behindAccess && failure.Code == "" && (response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden) {
		failure = &APIError{Status: response.StatusCode, Code: protectionRequired}
	}
	if failure.Code == protectionRequired {
		failure.Message = cmp.Or(p.remedy, vercelProtection)
	}
	return failure
}

func (p Protection) blocked(response *http.Response, data []byte) *APIError {
	copyResponse := *response
	copyResponse.Body = io.NopCloser(bytes.NewReader(data))
	if blocked, ok := errors.AsType[*APIError](p.classify(&copyResponse, decodeResponse(&copyResponse, nil))); ok && blocked.Code == protectionRequired {
		return blocked
	}
	return nil
}

func withoutRedirects(client *http.Client) *http.Client {
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &direct
}
