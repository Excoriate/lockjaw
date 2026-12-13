package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

var client = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Responses may contain tokens or reflect the request. Never propagate JSON,
// transport or provider errors from this boundary.
func readJSON(req *http.Request, out any) (http.Header, error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lockjaw")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("identity endpoint unavailable")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("identity request failed (HTTP %d)", resp.StatusCode)
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, out) != nil {
		return nil, errors.New("invalid identity response")
	}
	return resp.Header, nil
}

const unknown = "identity unknown · scopes unknown"

var (
	githubLogin = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
	azureID     = regexp.MustCompile("(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
)

// Check describes only grants the provider disclosed. The caller must still
// test actual repository visibility. In particular, a missing OAuth header
// on a fine-grained GitHub token says nothing about write access.
func Check(ctx context.Context, cred Credential, platform, org, baseURL string) string {
	t, err := newTarget(platform, org, baseURL)
	if err != nil || cred.Authorize == nil {
		return unknown
	}
	endpoint := t.base.String() + "/user"
	if platform == "ado" {
		endpoint = t.base.String() + "/" + url.PathEscape(org) + "/_apis/connectionData?connectOptions=0"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil || cred.Authorize(ctx, req) != nil {
		return unknown
	}
	if platform == "ado" {
		req.Header.Set("X-TFS-FedAuthRedirect", "Suppress")
	}
	var result struct {
		Login             string
		AuthenticatedUser struct{ ID string }
	}
	headers, err := readJSON(req, &result)
	if err != nil {
		return unknown
	}
	secret := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	if platform == "ado" {
		// Avoid email addresses and display names. This API discloses an
		// identity GUID but does not enumerate effective PAT scopes.
		if _, pat, ok := req.BasicAuth(); ok {
			secret = pat
		}
		id := result.AuthenticatedUser.ID
		if !azureID.MatchString(id) || strings.Contains(id, secret) {
			return unknown
		}
		return "user " + id + " · scopes unknown"
	}
	login := "identity unknown"
	if githubLogin.MatchString(result.Login) && !strings.Contains(result.Login, secret) {
		login = "@" + result.Login
	}
	return login + " · " + githubScopes(headers.Values("X-OAuth-Scopes"))
}

// Allow known scope names only. X-Accepted-OAuth-Scopes describes what an
// endpoint accepts, not the credential's grants.
func githubScopes(values []string) string {
	var known []string
	var write, other bool
	for _, raw := range values {
		for part := range strings.SplitSeq(raw, ",") {
			name := strings.TrimSpace(part)
			switch name {
			case "read:org", "read:user", "user:email", "read:public_key", "read:repo_hook", "read:discussion", "offline_access",
				"read:packages", "read:gpg_key", "read:ssh_signing_key", "read:enterprise", "read:audit_log", "read:project":
			case "repo", "public_repo", "repo:status", "repo_deployment", "repo:invite", "security_events", "workflow",
				"admin:org", "write:org", "admin:repo_hook", "write:repo_hook", "admin:org_hook", "admin:public_key",
				"write:public_key", "gist", "notifications", "user", "user:follow", "delete_repo", "write:discussion",
				"write:packages", "delete:packages", "admin:gpg_key", "write:gpg_key", "admin:ssh_signing_key",
				"write:ssh_signing_key", "admin:enterprise", "manage_runners:enterprise", "manage_billing:enterprise",
				"scim:enterprise", "audit_log", "project", "codespace", "copilot", "manage_billing:copilot":
				write = true
			default:
				other = true
				continue
			}
			if !slices.Contains(known, name) {
				known = append(known, name)
			}
		}
	}
	if len(known) == 0 {
		return "scopes unknown"
	}
	slices.Sort(known)
	result := "scopes " + strings.Join(known, ", ")
	if other {
		result += " (additional scopes unknown)"
	}
	if write {
		result += " · excess write access, lockjaw needs only read"
	}
	return result
}
