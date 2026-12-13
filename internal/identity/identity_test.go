package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

// These tests never inherit a developer's credentials or call cloud services.
func isolate(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"AZURE_DEVOPS_EXT_PAT", "SYSTEM_ACCESSTOKEN", "AZDO_PERSONAL_ACCESS_TOKEN",
		"AZURE_DEVOPS_TOKEN", "AZURE_DEVOPS_PAT", "AZDO_PAT", "ADO_PAT", "ADO_TOKEN",
		"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
	} {
		t.Setenv(name, "")
	}
	transport := client.Transport
	t.Cleanup(func() { client.Transport = transport })
	client.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected identity request")
		return nil, errors.New("offline")
	})
}

func request(t *testing.T, method, address string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRequiredToken(t *testing.T) {
	isolate(t)
	t.Setenv("UNRELATED_TOKEN", "ignored")
	t.Setenv("GH_ENTERPRISE_TOKEN", "ignored")
	for platform, name := range map[string]string{"gh": "GITHUB_TOKEN", "ado": "ADO_TOKEN"} {
		t.Run(platform, func(t *testing.T) {
			for _, value := range []string{"", "sensitive\r\n", " sensitive"} {
				t.Setenv(name, value)
				c, err := Resolve(t.Context(), platform, "acme", "")
				if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "sensitive") || c.Authorize != nil {
					t.Error("missing or malformed credential must fail without disclosure or fallback")
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Resolve(ctx, "gh", "acme", ""); !errors.Is(err, context.Canceled) {
		t.Error("ignored cancellation")
	}
}

func TestAuthorizeSharedToken(t *testing.T) {
	isolate(t)
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	jwt := encode(`{"alg":"RS256"}`) + "." + encode(`{"sub":"fixture"}`) + "." + encode("synthetic")
	for _, tc := range []struct{ platform, url, name, value, scheme string }{
		{"ado", "https://dev.azure.com/acme/_apis/git/repositories", "ADO_TOKEN", "first", "Basic"},
		{"ado", "https://dev.azure.com/acme/_apis/git/repositories", "SYSTEM_ACCESSTOKEN", "opaque-job-token", "Bearer"},
		{"ado", "https://dev.azure.com/acme/_apis/git/repositories", "AZURE_DEVOPS_EXT_PAT", "example", "Basic"},
		{"ado", "https://dev.azure.com/acme/_apis/git/repositories", "AZURE_DEVOPS_TOKEN", jwt, "Bearer"},
		{"gh", "https://api.github.com/orgs/acme/repos", "GH_TOKEN", "example", "Bearer"},
		{"ado", "https://dev.azure.com/acme/_apis/git/repositories", "ADO_TOKEN", jwt, "Bearer"},
		{"gh", "https://api.github.com/orgs/acme/repos", "GITHUB_TOKEN", "first", "Bearer"},
	} {
		t.Run(tc.platform+tc.scheme, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			c, err := Resolve(t.Context(), tc.platform, "acme", "")
			if err != nil || c.Label != tc.name {
				t.Fatalf("got %s, %v", c.Label, err)
			}
			t.Setenv(tc.name, "changed")
			var workers sync.WaitGroup
			for range 8 {
				req := request(t, "GET", tc.url)
				workers.Go(func() {
					if err := c.Authorize(t.Context(), req); err != nil {
						t.Error(err)
						return
					}
					if tc.scheme == "Basic" {
						name, password, ok := req.BasicAuth()
						if !ok || name != "" || password != tc.value {
							t.Error("missing PAT")
						}
					} else if req.Header.Get("Authorization") != "Bearer "+tc.value {
						t.Error("wrong bearer")
					}
				})
			}
			workers.Wait()
		})
	}
	for _, s := range []string{"one.two.three", "e30.e30.", "e30.YWJj.e30", "e30.e30.e30.extra"} {
		if jwtShape(s) {
			t.Error("mistook malformed token for a JWT")
		}
	}
}

func TestDestinationBoundary(t *testing.T) {
	isolate(t)
	t.Setenv("GITHUB_TOKEN", "synthetic")
	t.Setenv("ADO_TOKEN", "synthetic")
	for _, base := range []string{
		"http://example.org/api/v3", "https://sensitive@example.org/api/v3", "https://example.org/api/v3?x=sensitive",
		"https://example.org/api/v3#sensitive", "https://example.org/other", "https://", "https://example.org/%61pi/v3",
	} {
		if _, err := Resolve(t.Context(), "gh", "acme", base); err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Error("untrusted base URL accepted or disclosed")
		}
	}
	for _, tc := range []struct{ platform, base, allowed, post, denied string }{
		{"gh", "", "https://api.github.com/user", "https://api.github.com/graphql", "https://api.github.com/../repos"},
		{"gh", "https://example.org/api/v3", "https://example.org/api/v3/user", "https://example.org/api/graphql", "https://example.org/api/v30/user"},
		{"ado", "", "https://dev.azure.com/acme/_apis/git/repositories", "https://dev.azure.com/acme/_apis/git/repositories/id/blobs", "https://dev.azure.com/acme-2/_apis/git/repositories"},
	} {
		c, err := Resolve(t.Context(), tc.platform, "acme", tc.base)
		if err != nil {
			t.Fatal(err)
		}
		for _, req := range []*http.Request{request(t, "GET", tc.allowed), request(t, "POST", tc.post)} {
			if err := c.Authorize(t.Context(), req); err != nil || req.Header.Get("Authorization") == "" {
				t.Errorf("missing valid authorization: %v", err)
			}
		}
		redirect := request(t, "GET", tc.allowed)
		redirect.Response = &http.Response{StatusCode: http.StatusFound, Body: http.NoBody}
		wrongHost := request(t, "GET", tc.allowed)
		wrongHost.Host = "other.invalid"
		opaque := request(t, "GET", tc.allowed)
		opaque.URL.Opaque = "//other.invalid"
		for _, req := range []*http.Request{
			request(t, "GET", tc.denied), request(t, "GET", "https://api.github.com.attacker.invalid/user"),
			request(t, "GET", strings.Replace(tc.allowed, "https:", "http:", 1)), request(t, "GET", strings.Replace(tc.allowed, "//", "//user@", 1)),
			request(t, "DELETE", tc.allowed), request(t, "POST", tc.allowed), redirect, wrongHost, opaque,
		} {
			if c.Authorize(t.Context(), req) == nil || req.Header.Get("Authorization") != "" {
				t.Error("authorized an out-of-scope request")
			}
		}
	}
}

func TestCheckDisclosesOnlyKnownValues(t *testing.T) {
	isolate(t)
	if Check(t.Context(), Credential{}, "gh", "acme", "") != unknown {
		t.Fatal("reported grants for an absent credential")
	}
	t.Setenv("GITHUB_TOKEN", "synthetic")
	t.Setenv("ADO_TOKEN", "synthetic")
	gh, _ := Resolve(t.Context(), "gh", "acme", "")
	ado, _ := Resolve(t.Context(), "ado", "acme", "")
	client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/user":
			res := response(200, `{"login":"octocat","other":"synthetic"}`)
			res.Header.Add("X-OAuth-Scopes", "repo, read:org, synthetic")
			res.Header.Add("X-Accepted-OAuth-Scopes", "workflow")
			return res, nil
		case "/acme/_apis/connectionData":
			return response(200, `{"authenticatedUser":{"id":"3a10c59e-f6ed-4512-bb03-514acd747213","displayName":"synthetic"}}`), nil
		default:
			t.Fatal("unexpected permission endpoint")
			return nil, nil
		}
	})
	if got := Check(t.Context(), gh, "gh", "acme", ""); got != "@octocat · scopes read:org, repo (additional scopes unknown) · excess write access, lockjaw needs only read" {
		t.Error(got)
	}
	if got := Check(t.Context(), ado, "ado", "acme", ""); got != "user 3a10c59e-f6ed-4512-bb03-514acd747213 · scopes unknown" {
		t.Error(got)
	}
	for _, status := range []int{200, 307, 401, 403, 429} {
		calls := 0
		client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			res := response(status, `{"login":"synthetic","message":"synthetic"}`)
			res.Header.Set("Location", "https://api.github.com/other")
			return res, nil
		})
		if got := Check(t.Context(), gh, "gh", "acme", ""); got != unknown || calls != 1 {
			t.Error("followed a redirect or disclosed a credential")
		}
	}
}

func TestRequestScope(t *testing.T) {
	isolate(t)
	for _, tc := range []struct{ platform, org string }{
		{"other", "acme"}, {"gh", ""}, {"gh", ".."}, {"ado", "other/acme"},
	} {
		if _, err := Resolve(t.Context(), tc.platform, tc.org, ""); err == nil {
			t.Error("accepted a malformed target")
		}
	}
	t.Setenv("ADO_TOKEN", "synthetic")
	c, err := Resolve(t.Context(), "ado", "acme", "https://example.org")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path  string
		allow bool
	}{
		{"/ACME/Team%201/_apis/git/repositories/id/items", true},
		{"/acme/_apis/git/repositories", true},
		{"/acme/_apis/git/repositoriesUnexpected", false},
		{"/acme/redirect", false},
		{"/acme/%2e%2e/_apis/git/repositories", false},
	} {
		req := request(t, "GET", "https://example.org"+tc.path)
		if got := c.Authorize(t.Context(), req) == nil; got != tc.allow {
			t.Errorf("%s: allowed %t", tc.path, got)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(c.Authorize(ctx, request(t, "GET", "https://example.org/acme/_apis/git/repositories")), context.Canceled) {
		t.Error("cancelled request authorized")
	}
	if got := Check(t.Context(), c, "ado", "acme", "https://other.invalid"); got != unknown {
		t.Error("reported grants for different origin")
	}
	client.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		return response(200, `{"authenticatedUser":{"id":"sensitive"}}`), nil
	})
	if got := Check(t.Context(), c, "ado", "acme", "https://example.org"); got != unknown {
		t.Error("returned unvalidated identity")
	}
}

func TestIdentityResponseBoundary(t *testing.T) {
	isolate(t)
	for _, tc := range []struct {
		status int
		body   string
	}{
		{0, ""}, {200, "sensitive"}, {200, `{"sensitive":"` + strings.Repeat("x", 1<<20) + `"}`}, {206, "{}"},
	} {
		client.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
			if tc.status == 0 {
				return nil, errors.New("sensitive")
			}
			return response(tc.status, tc.body), nil
		})
		if _, err := readJSON(request(t, "GET", "https://api.github.com/user"), new(any)); err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Error("expected redacted malformed response")
		}
	}
}

func TestTokenPrecedence(t *testing.T) {
	isolate(t)
	for _, tc := range []struct {
		platform, base string
		order          []string
	}{
		{"gh", "", []string{"GH_TOKEN", "GITHUB_TOKEN"}},
		{"gh", "https://example.org/api/v3", []string{"GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GITHUB_TOKEN"}},
		{"ado", "", []string{"AZURE_DEVOPS_EXT_PAT", "SYSTEM_ACCESSTOKEN", "AZDO_PERSONAL_ACCESS_TOKEN",
			"AZURE_DEVOPS_TOKEN", "AZURE_DEVOPS_PAT", "AZDO_PAT", "ADO_PAT", "ADO_TOKEN"}},
	} {
		t.Run(tc.platform+tc.base, func(t *testing.T) {
			for _, name := range tc.order {
				t.Setenv(name, "fixture")
			}
			for _, name := range tc.order {
				c, err := Resolve(t.Context(), tc.platform, "acme", tc.base)
				if err != nil || c.Label != name {
					t.Fatalf("want %s, got %s (%v)", name, c.Label, err)
				}
				t.Setenv(name, " private")
				c, err = Resolve(t.Context(), tc.platform, "acme", tc.base)
				if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "private") || c.Authorize != nil {
					t.Fatalf("malformed %s triggered fallback or disclosure", name)
				}
				t.Setenv(name, "")
			}
		})
	}
}
