package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/rules"
)

const oldAPI = "https://registry.terraform.io/v1/providers/hashicorp/azurerm/"

func TestTerraformV1Fallback(t *testing.T) {
	for name, v2 := range map[string]string{
		"incompatible endpoint":       "",
		"invalid JSON":                "{",
		"incomplete dates":            v2body(`{"type":"provider-versions","attributes":{"version":"1.0.0"}}`),
		"missing relationship member": `{"data":{"relationships":{"provider-versions":{"data":[{"id":"1.0.0"},{"id":"2.0.0"}]}}},"included":[` + v2record("1.0.0", outside) + `]}`,
		"advertised next page":        `{"meta":{"pagination":{"next-page":2}},"included":[` + v2record("1.0.0", outside) + `]}`,
		"duplicate release":           v2body(v2record("1.0.0", outside), v2record("1.0.0", inWindow)),
	} {
		t.Run(name, func(t *testing.T) {
			c := fixture(t, hashicorp, func(r *http.Request) (*http.Response, error) {
				switch r.URL.String() {
				case providerURL:
					if v2 == "" {
						return reply(404, "")
					}
					return reply(200, v2)
				case oldAPI + "versions":
					return reply(200, `{"versions":[{"version":"1.1.0-rc.1"},{"version":"1.0.0"},{"version":"0.9.9"}]}`)
				case oldAPI + "1.0.0":
					return reply(200, `{"version":"1.0.0","published_at":"2026-12-07T12:23:34Z"}`)
				default:
					t.Fatalf("unexpected request %s", r.URL)
					return nil, nil
				}
			})
			loose := provider("")
			loose.Constraint = ">= 0.9.9"
			f, g := c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{provider("1.0.0"), loose})
			if len(f) != 2 || len(g) != 0 || f[0].Rule != "LJ-WIN-001" || f[1].Rule != "LJ-WIN-002" || c.Stats().Calls != 3 {
				t.Fatalf("unrecovered %+v %+v %+v", f, g, c.Stats())
			}
		})
	}
}

func TestTerraformFallbackRejectsBadEvidence(t *testing.T) {
	for _, test := range []struct {
		list, date string
		calls      int64
	}{
		{`{"versions":[{"version":"1.0.0"}]}`, `{"version":"2.0.0","published_at":"2020-01-01T00:00:00Z"}`, 3},
		{`{"versions":[{"version":"1.0.0"}]}`, `{"version":"1.0.0"}`, 3},
		{`{"versions":[{"version":"1.0.0"}],"meta":{"pagination":{"total-count":2}}}`, "", 2},
		{`{"versions":[]}`, "", 2},
		{`{"versions":[{"version":"1.0.0"},{"version":"broken"}]}`, "", 2},
	} {
		c := fixture(t, hashicorp, func(r *http.Request) (*http.Response, error) {
			switch r.URL.String() {
			case providerURL:
				return reply(410, "")
			case oldAPI + "versions":
				return reply(200, test.list)
			case oldAPI + "1.0.0":
				return reply(200, test.date)
			default:
				t.Fatalf("unexpected request %s", r.URL)
				return nil, nil
			}
		})
		for range 2 {
			requireGap(t, c, provider("1.0.0"), "Undetermined")
		}
		if c.Stats().Calls != test.calls {
			t.Fatalf("repeated incomplete observation: %+v", c.Stats())
		}
	}
}

func TestOpenTofuJoinsThePublishDateByVersion(t *testing.T) {
	c := fixture(t, hashicorp, func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case "https://registry.opentofu.org/v1/providers/hashicorp/azurerm/versions":
			return reply(200, `{"versions":[{"version":"1.0.0"},{"version":"2.0.0"},{"version":"3.0.0"}]}`)
		case "https://api.opentofu.org/registry/docs/providers/hashicorp/azurerm/index.json":
			return reply(200, `{"versions":[{"id":"v2.0.0","published":"2026-12-04T12:01:02Z"},{"id":"v1.0.0","published":"2024-01-01T00:00:00Z"}]}`)
		default:
			t.Fatalf("unexpected request %s", r.URL)
			return nil, nil
		}
	})
	c.authorizeGitHub = func(context.Context, *http.Request) error { t.Fatal("credentials requested for OpenTofu"); return nil }
	current := provider("")
	current.Source = "registry.opentofu.org/hashicorp/azurerm"
	requireGap(t, c, current, "Undetermined")
	current.Constraint = "< 3"
	old := current
	old.Version = "1.0.0"
	f, g := c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{current, old})
	if len(f) != 1 || f[0].Rule != "LJ-WIN-002" || f[0].Exposure["version"] != "2.0.0" || len(g) != 0 || c.Stats().Calls != 2 {
		t.Fatalf("OpenTofu metadata mismatch %+v, %+v", f, g)
	}
}

func TestBinaries(t *testing.T) {
	for _, tc := range []struct{ tool, publisher string }{{"terraform", "hashicorp"}, {"opentofu", "opentofu"}, {"terragrunt", "gruntwork-io"}} {
		t.Run(tc.tool, func(t *testing.T) {
			calls := 0
			c := fixture(t, tc.publisher, func(r *http.Request) (*http.Response, error) {
				calls++
				want := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases?per_page=50&page=%d", tc.publisher, tc.tool, calls)
				if r.URL.String() != want || r.Method != http.MethodGet || r.Header.Get("X-Fixture") != "github" {
					t.Fatalf("unexpected request %s", r.URL)
				}
				if calls == 1 {
					return reply(200, `[{"tag_name":"v3.2.1","draft":true},{"tag_name":"v1.2.2","published_at":"2020-01-01T00:00:00Z"}]`, "Link", `<https://untrusted.example/>; rel="next"`)
				}
				return reply(200, `[{"tag_name":"v1.2.1","published_at":"2026-12-09T23:59:59Z"}]`)
			})
			c.authorizeGitHub = func(_ context.Context, r *http.Request) error {
				r.Header.Set("X-Fixture", "github")
				return nil
			}
			f, g := c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{binary(tc.publisher, tc.tool, "1.2.1"), binary(tc.publisher, tc.tool, "v1.2.2")})
			if len(f) != 1 || len(g) != 0 || f[0].Rule != "LJ-WIN-001" || f[0].Subject != tc.tool+"@1.2.1" || calls != 2 {
				t.Fatalf("wrong binary release %+v %+v", f, g)
			}
			requireGap(t, c, binary(tc.publisher, tc.tool, "3.2.1"), "NotFound")
			if calls != 2 {
				t.Fatal("observations fetched twice")
			}
		})
	}
}

func TestIncompleteBinaryListNeverClearsAnExactMatch(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{200, "null"}, {403, ""}, {200, `[{"tag_name":"v2.0.0"}]`}, {200, `[{"tag_name":"v1.0.0","published_at":"2026-12-03T10:00:00Z"}]`},
	} {
		n := 0
		c := fixture(t, hashicorp, func(*http.Request) (*http.Response, error) {
			n++
			if n == 1 {
				return reply(200, `[{"tag_name":"v1.0.0","published_at":"2020-01-01T00:00:00Z"}]`, "Link", `</ignored>; rel="next"`)
			}
			return reply(tc.status, tc.body)
		})
		requireGap(t, c, binary(hashicorp, "terraform", "1.0.0"), "Undetermined")
		if n != 2 {
			t.Fatalf("expected two pages, got %d", n)
		}
	}
}

func TestRefusesRedirectsAndRedactsFailures(t *testing.T) {
	for _, tc := range []string{"redirect", "failure", "outage"} {
		t.Run(tc, func(t *testing.T) {
			c := fixture(t, hashicorp, func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != providerURL {
					t.Fatalf("redirect followed to %s", r.URL)
				}
				switch tc {
				case "redirect":
					return reply(302, "", "Location", "https://untrusted.example/")
				case "failure":
					return nil, errors.New("private-diagnostics")
				default:
					return reply(503, "private-diagnostics")
				}
			})
			c.authorizeGitHub = func(context.Context, *http.Request) error {
				t.Fatal("attempted to authorize provider call")
				return nil
			}
			requireGap(t, c, provider("1.0.0"), "Undetermined")
			f, g := c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{provider("1.0.0")})
			if len(g) != 1 || strings.Contains(fmt.Sprint(f, g), "private-diagnostics") || c.Stats().Calls != 1 {
				t.Fatalf("failure not frozen or redacted %+v %+v", f, g)
			}
		})
	}
}

func TestBudgetsAndRateLimits(t *testing.T) {
	c := fixture(t, hashicorp, func(*http.Request) (*http.Response, error) { return reply(429, "") })
	requireGap(t, c, provider("1.0.0"), "Undetermined")
	other := provider("1.0.0")
	other.Source = "registry.terraform.io/hashicorp/random"
	requireGap(t, c, other, "Undetermined")
	if c.Stats().Calls != 1 {
		t.Fatal("ignored exhausted host")
	}
	c = fixture(t, hashicorp, func(*http.Request) (*http.Response, error) { return reply(200, v2body(v2record("1.0.0", outside))) })
	c.stats.Bytes = maxRunBytes - 10
	requireGap(t, c, provider("1.0.0"), "Undetermined")
	requireGap(t, c, other, "Undetermined")
	if c.Stats().Calls != 1 || c.Stats().Bytes != maxRunBytes+1 {
		t.Fatalf("expected byte budget plus one sentinel byte, got %+v", c.Stats())
	}
	c = fixture(t, hashicorp, func(*http.Request) (*http.Response, error) { t.Fatal("ignored request limit"); return nil, nil })
	c.stats.Calls = maxRequests
	requireGap(t, c, provider("1.0.0"), "Undetermined")
	c = fixture(t, hashicorp, func(*http.Request) (*http.Response, error) { return reply(200, "[]", "Link", "</ignored>; rel=next") })
	requireGap(t, c, binary(hashicorp, "terraform", "1.0.0"), "Undetermined")
	if c.Stats().Calls != 40 {
		t.Fatalf("ignored pagination budget %+v", c.Stats())
	}
}

func TestOpenTofuIncompleteMetadata(t *testing.T) {
	for _, tc := range []struct {
		status int
		docs   string
	}{
		{503, ""},
		{200, ""},
		{200, `{"versions":[{"id":"v1.0.0"},{"id":"1.0.0"}]}`},
		{200, `{"links":{"next":"elsewhere"},"versions":[{"id":"v1.0.0","published":"2020-01-01T00:00:00Z"}]}`},
	} {
		c := fixture(t, hashicorp, func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "registry.opentofu.org" {
				return reply(tc.status, `{"versions":[{"version":"1.0.0"}]}`)
			}
			if tc.docs == "" {
				return reply(503, "")
			}
			return reply(200, tc.docs)
		})
		input := provider("1.0.0")
		input.Source = "registry.opentofu.org/hashicorp/azurerm"
		requireGap(t, c, input, "Undetermined")
	}
}

func TestRegistryRelationships(t *testing.T) {
	for _, unexpected := range []string{"null", v2record("2.0.0", outside)} {
		c := fixture(t, hashicorp, func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != providerURL {
				return reply(503, "")
			}
			return reply(200, `{"data":{"relationships":{"provider-versions":{"data":[{"id":"1.0.0"}]}}},"included":[{"type":"namespaces"},`+v2record("1.0.0", outside)+","+unexpected+`]}`)
		})
		requireGap(t, c, provider("1.0.0"), "Undetermined")
	}
}

func TestMalformedDestination(t *testing.T) {
	c := fixture(t, hashicorp, func(*http.Request) (*http.Response, error) { t.Fatal("request must not start"); return nil, nil })
	if _, err := c.get(t.Context(), terraform, "@untrusted.example/", nil); err == nil {
		t.Fatal("request accepted an altered host")
	}
	bad := provider("1.0.0")
	bad.Source = "redact-me@example.invalid/hashicorp/azurerm"
	f, g := c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{bad})
	if len(g) != 1 || strings.Contains(fmt.Sprint(f, g), "redact-me") {
		t.Fatalf("untrusted source exposed in %+v %+v", f, g)
	}
	requireGap(t, c, binary(hashicorp, "opentofu", "1.0.0"), "Undetermined")
}
