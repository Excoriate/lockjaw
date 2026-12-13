// Package identity borrows a single environment token for each platform.
// The caller owns token renewal and must never forward headers on redirects.
package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
)

// Credential is shared by the target's workers. Authorize signs a fresh request.
// Only Label may appear in diagnostic and report output.
type Credential struct {
	Label     string
	Authorize func(context.Context, *http.Request) error
}

type target struct {
	platform, org string
	base          *url.URL
}

// Only the caller can name an enterprise origin. A token must never follow a
// URL from a repository or a Location header to a different authority.
func newTarget(platform, org, baseURL string) (target, error) {
	wantPath := ""
	switch platform {
	case "gh":
		if baseURL == "" {
			baseURL = "https://api.github.com"
		} else if strings.TrimSuffix(baseURL, "/") != "https://api.github.com" {
			wantPath = "/api/v3"
		}
	case "ado":
		if baseURL == "" {
			baseURL = "https://dev.azure.com"
		}
	default:
		return target{}, errors.New("unknown credential platform")
	}
	if org == "" || org == "." || org == ".." || strings.ContainsAny(org, "/\\\r\n") {
		return target{}, errors.New("invalid organization for authentication")
	}
	u, err := url.Parse(strings.TrimSuffix(baseURL, "/"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.EscapedPath() != wantPath || strings.ContainsAny(baseURL, "?#") {
		return target{}, errors.New("expected an HTTPS platform origin without credentials, query or fragment (GitHub Enterprise requires /api/v3)")
	}
	return target{platform, org, u}, nil
}

func (t target) accepts(r *http.Request) bool {
	if r == nil || r.URL == nil || r.Response != nil || r.Header == nil {
		return false
	}
	u := r.URL
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Host != t.base.Host ||
		(r.Host != "" && r.Host != t.base.Host) || strings.Contains(u.Path, "\\") ||
		path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") {
		return false
	}
	if t.platform == "ado" {
		org, api, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
		if !strings.EqualFold(org, t.org) {
			return false
		}
		if api == "_apis/connectionData" {
			return r.Method == http.MethodGet
		}
		if !strings.HasPrefix(api, "_apis/") {
			_, api, _ = strings.Cut(api, "/") // optional project
		}
		const repos = "_apis/git/repositories"
		return (api == repos || strings.HasPrefix(api, repos+"/")) &&
			(r.Method == http.MethodGet || r.Method == http.MethodPost && strings.HasSuffix(api, "/blobs"))
	}
	if r.Method == http.MethodPost {
		return u.Path == strings.TrimSuffix(t.base.Path, "/v3")+"/graphql"
	}
	route, ok := strings.CutPrefix(u.Path, t.base.Path+"/")
	return ok && r.Method == http.MethodGet &&
		(route == "user" || strings.HasPrefix(route, "repos/") || strings.HasPrefix(route, "orgs/"))
}

// Match the native CLI conventions before compatibility aliases.
func (t target) tokenNames() []string {
	if t.platform == "ado" {
		return []string{
			"AZURE_DEVOPS_EXT_PAT", "SYSTEM_ACCESSTOKEN", "AZDO_PERSONAL_ACCESS_TOKEN",
			"AZURE_DEVOPS_TOKEN", "AZURE_DEVOPS_PAT", "AZDO_PAT", "ADO_PAT", "ADO_TOKEN",
		}
	}
	if t.base.Path == "/api/v3" {
		return []string{"GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GITHUB_TOKEN"}
	}
	return []string{"GH_TOKEN", "GITHUB_TOKEN"}
}

// Resolve selects one nonempty variable before workers start. Invalid
// credentials and denied requests never trigger a retry as another identity.
func Resolve(ctx context.Context, platform, org, baseURL string) (Credential, error) {
	if err := ctx.Err(); err != nil {
		return Credential{}, err
	}
	t, err := newTarget(platform, org, baseURL)
	if err != nil {
		return Credential{}, err
	}
	names := t.tokenNames()
	var name, token string
	for _, name = range names {
		token = os.Getenv(name)
		if token != "" {
			break
		}
	}
	if token == "" {
		return Credential{}, fmt.Errorf("set a read-only token in one of %s", strings.Join(names, ", "))
	}
	for i := range len(token) {
		if token[i] < '!' || token[i] > '~' {
			return Credential{}, fmt.Errorf("%s contains whitespace or invalid characters", name)
		}
	}
	header := "Bearer " + token
	if platform == "ado" && name != "SYSTEM_ACCESSTOKEN" && !jwtShape(token) {
		header = "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+token))
	}
	return Credential{Label: name, Authorize: func(ctx context.Context, req *http.Request) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !t.accepts(req) {
			return errors.New("refusing credentials outside the selected platform API")
		}
		req.Header.Set("Authorization", header)
		return nil
	}}, nil
}

// Entra access tokens use Bearer. Azure DevOps PATs use Basic. Inspect only
// the compact JWT shape to select the wire format. The server verifies claims.
func jwtShape(token string) bool {
	parts := strings.SplitN(token, ".", 4)
	if len(parts) != 3 {
		return false
	}
	for i, part := range parts {
		b, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil || len(b) == 0 {
			return false
		}
		if i < 2 && (b[0] != '{' || !json.Valid(b)) {
			return false
		}
	}
	return true
}
