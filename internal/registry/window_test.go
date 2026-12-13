package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Excoriate/lockjaw/internal/extract"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/rules"
)

const (
	hashicorp   = "hashicorp"
	azurerm     = "registry.terraform.io/hashicorp/azurerm"
	inWindow    = "2026-12-05T12:00:00Z"
	outside     = "2026-12-11T00:00:00Z"
	providerURL = "https://registry.terraform.io/v2/providers/hashicorp/azurerm?include=provider-versions"
)

func TestParseWindow(t *testing.T) {
	for _, raw := range []string{
		"", ":2026-01-01..2026-02-01", "hashicorp:2026-01-01", "hashicorp:2026-01-01..", "hashicorp:2026-02-29..2026-03-01",
		"hashicorp:2026-12-10..2026-12-09", "hashicorp:2026-12-04..2026-12-09Z", "hashicorp:2026-12-04..2026-12-09..2026-12-10",
		"hashicorp:0000-01-01..0001-01-01", "../private:2026-12-04..2026-12-09",
	} {
		if _, err := Parse(raw); err == nil || err.Error() != "expected publisher:YYYY-MM-DD..YYYY-MM-DD with ordered UTC dates" {
			t.Errorf("Parse(%q) error = %v", raw, err)
		}
	}
	w, err := Parse("HashiCorp:2024-02-29..2024-02-29")
	if err != nil || w.publisher != hashicorp || w.until.Sub(w.start) != 24*time.Hour {
		t.Fatalf("single day = %+v, %v", w, err)
	}
}

type transport func(*http.Request) (*http.Response, error)

func (fn transport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func fixture(t *testing.T, publisher string, fn transport) *Client {
	t.Helper()
	w, err := Parse(publisher + ":2026-12-04..2026-12-09")
	if err != nil {
		t.Fatal(err)
	}
	c := New(w, nil)
	c.http.Transport = fn
	return c
}

func reply(code int, body string, h ...string) (*http.Response, error) {
	header := make(http.Header)
	for i := 0; i < len(h); i += 2 {
		header.Add(h[i], h[i+1])
	}
	return &http.Response{StatusCode: code, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func provider(v string) rules.Selection {
	return rules.Selection{Publisher: hashicorp, Source: azurerm, Version: v, Path: "main.tf", Line: 17}
}

func binary(owner, name, v string) rules.Selection {
	return rules.Selection{Publisher: owner, Source: name, Version: v, Binary: true, Path: ".tool-versions", Line: 5}
}

func v2record(v, at string) string {
	return fmt.Sprintf(`{"type":"provider-versions","id":%q,"attributes":{"version":%q,"published-at":%q}}`, v, v, at)
}
func v2body(rows ...string) string {
	return `{"data":{"type":"providers"},"included":[` + strings.Join(rows, ",") + `]}`
}

func requireGap(t *testing.T, c *Client, input rules.Selection, state string) {
	t.Helper()
	f, g := c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{input})
	if len(f) != 1 || f[0].Rule != "LJ-WIN-003" || f[0].Severity != "MEDIUM" || f[0].Exposure["state"] != state ||
		len(g) != 1 || g[0].Path != input.Path || g[0].Line != input.Line || g[0].Kind != "registry" || g[0].Reason != f[0].Evidence {
		t.Fatalf("wanted %s and matching gap, got %+v and %+v", state, f, g)
	}
}

// TestWindowLaw checks all combinations of a fixed ordering, two selections
// and four UTC boundary instants against an independent table of day labels.
func TestWindowLaw(t *testing.T) {
	dates := []struct {
		stamp  string
		inside bool
	}{
		{"2026-12-04T00:59:59.999999999+01:00", false},
		{"2026-12-03T19:00:00-05:00", true},
		{"2026-12-10T00:59:59.999999999+01:00", true},
		{"2026-12-09T19:00:00-05:00", false},
	}
	for _, exact := range dates {
		for _, newer := range dates {
			for _, incomplete := range []bool{false, true} {
				for _, reverse := range []bool{false, true} {
					rows := []string{v2record("1.9.0", exact.stamp), v2record("1.10.0", newer.stamp), v2record("1.11.0-rc.1", inWindow), v2record("2.0.0", inWindow)}
					if reverse {
						slices.Reverse(rows)
					}
					body := v2body(rows...)
					if incomplete {
						body = `{"links":{"next":"ignored"},` + body[1:]
					}
					c := fixture(t, hashicorp, func(r *http.Request) (*http.Response, error) {
						switch r.URL.String() {
						case providerURL:
							return reply(200, body)
						case "https://registry.terraform.io/v1/providers/hashicorp/azurerm/versions":
							return reply(503, "")
						default:
							t.Fatalf("unexpected URL %s", r.URL)
							return nil, nil
						}
					})
					loose := provider("")
					loose.Constraint = "~> 1.0, != 1.8.2"
					for _, tc := range []struct {
						input         rules.Selection
						rule, version string
						inside        bool
					}{
						{provider("1.9.0"), "LJ-WIN-001", "1.9.0", exact.inside},
						{loose, "LJ-WIN-002", "1.10.0", newer.inside},
					} {
						if incomplete {
							requireGap(t, c, tc.input, "Undetermined")
							continue
						}
						repo := model.Repo{ID: "scope"}
						findings, gaps := c.Evaluate(t.Context(), repo, []rules.Selection{tc.input})
						if len(gaps) != 0 || len(findings) > 1 || (len(findings) == 1) != tc.inside {
							t.Fatalf("exact=%v newer=%v selector=%+v reverse=%v, got %+v and %+v", exact, newer, tc.input, reverse, findings, gaps)
						}
						if tc.inside {
							f := findings[0]
							if f.Rule != tc.rule || f.Severity != "HIGH" || f.Exposure["version"] != tc.version || f.Repo != repo || f.Path != tc.input.Path || f.Line != 17 || f.Name == "" || f.Fix == "" || f.Preview {
								t.Fatalf("wanted %s on %s, got %+v", tc.rule, tc.version, f)
							}
						}
					}
				}
			}
		}
	}
}

func TestSelectBeforeDateAndFreezePerRun(t *testing.T) {
	data := v2body(v2record("1.9.0", outside), v2record("1.10.0", inWindow), v2record("1.11.0-rc.1", outside))
	get := func(*http.Request) (*http.Response, error) { return reply(200, data) }
	c := fixture(t, hashicorp, get)
	loose := provider("")
	f, g := c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{loose, loose, provider("v1.10.0"), provider("1.9.0")})
	if len(g) != 0 || len(f) != 2 || f[0].Rule != "LJ-WIN-002" || f[0].Subject != azurerm+"@1.10.0" || f[0].Exposure["published_at"] != inWindow ||
		f[1].Rule != "LJ-WIN-001" || c.Stats().Calls != 1 || c.Stats().Bytes != int64(len(data)) || c.Stats().CacheHits != 3 {
		t.Fatalf("findings=%+v gaps=%+v stats=%+v", f, g, c.Stats())
	}
	f[0].Exposure["version"] = "modified"
	data = v2body(v2record("1.10.0", outside))
	f, g = c.Evaluate(t.Context(), model.Repo{ID: "other"}, []rules.Selection{loose})
	if len(f) != 1 || len(g) != 0 || f[0].Repo.ID != "other" || f[0].Exposure["version"] != "1.10.0" || c.Stats().Calls != 1 {
		t.Fatalf("unfrozen %+v, %+v", f, g)
	}
	f, g = fixture(t, hashicorp, get).Evaluate(t.Context(), model.Repo{}, []rules.Selection{loose})
	if len(f)+len(g) != 0 {
		t.Fatalf("new run reused state %+v, %+v", f, g)
	}
}

func TestNoMatchingRelease(t *testing.T) {
	c := fixture(t, hashicorp, func(*http.Request) (*http.Response, error) {
		return reply(200, v2body(v2record("1.5.0-rc.1", inWindow), v2record("2.0.0+build1", outside), v2record("2.0.0+build2", inWindow)))
	})
	requireGap(t, c, provider("1.0.0"), "NotFound")
	requireGap(t, c, provider("malformed"), "Undetermined")
	requireGap(t, c, provider(""), "Undetermined")
	for constraint, state := range map[string]string{"< 2.0.0": "NotFound", "!= 2.0.0": "NotFound", "invalid": "Undetermined"} {
		input := provider("")
		input.Constraint = constraint
		requireGap(t, c, input, state)
	}
	f, g := c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{provider("1.5.0-rc.1"), provider("2.0.0+build2")})
	if len(f) != 2 || len(g) != 0 {
		t.Fatalf("explicit prerelease or build not found %+v, %+v", f, g)
	}
}

func TestScopeAndClosedDestinations(t *testing.T) {
	c := fixture(t, hashicorp, func(*http.Request) (*http.Response, error) {
		t.Fatal("attempted an unapproved request")
		return nil, nil
	})
	other := provider("1.0.0")
	other.Publisher = "elsewhere"
	f, g := c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{other, binary(hashicorp, "terraform", "")})
	if len(f)+len(g) != 0 {
		t.Fatalf("out-of-scope input checked %+v %+v", f, g)
	}
	for _, source := range []string{"private.example/hashicorp/azurerm", "registry.terraform.io/hashicorp/../../other", azurerm + "?a=b", azurerm + "%2fother", "registry.terraform.io/other/azurerm", "registry.terraform.io@another.org/hashicorp/azurerm"} {
		s := provider("1.0.0")
		s.Source = source
		requireGap(t, c, s, "Undetermined")
	}
	requireGap(t, c, binary(hashicorp, "thirdparty", "1.0.0"), "Undetermined")
}

func TestCancellationAndAuthorization(t *testing.T) {
	c := fixture(t, hashicorp, func(*http.Request) (*http.Response, error) {
		t.Fatal("request must not start")
		return nil, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f, g := c.Evaluate(ctx, model.Repo{}, []rules.Selection{provider("1.0.0")})
	if len(f) != 1 || len(g) != 1 || c.Stats().Calls != 0 {
		t.Fatalf("cancellation lost %+v %+v", f, g)
	}
	c.authorizeGitHub = func(context.Context, *http.Request) error { return errors.New("private-callback-diagnostic") }
	f, g = c.Evaluate(t.Context(), model.Repo{}, []rules.Selection{binary(hashicorp, "terraform", "1.0.0")})
	if len(f) != 1 || len(g) != 1 || strings.Contains(fmt.Sprint(f, g), "private-callback-diagnostic") || c.Stats().Calls != 0 {
		t.Fatalf("unsafe authorization error %+v, %+v", f, g)
	}
}

func TestWindowInputsFromSnapshot(t *testing.T) {
	loose := []byte(`terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 1.0" }
  }
}`)
	snapshot := model.Snapshot{Repo: model.Repo{ID: "scope"}, Files: map[string][]byte{
		"locked/main.tf":             loose,
		"locked/.terraform.lock.hcl": []byte(`provider "registry.terraform.io/hashicorp/azurerm" { version = "1.1.0" }`),
		"floating/main.tf":           loose,
		"pinned/main.tf":             []byte(strings.Replace(string(loose), "~> 1.0", "= 1.1.0", 1)),
		".terraform-version":         []byte("1.2.0\n"),
	}}
	facts := extract.Extract(snapshot)
	if len(facts.Gaps) > 0 {
		t.Fatal(facts.Gaps)
	}
	_, _, inputs := rules.Assess(facts, nil)
	c := fixture(t, hashicorp, func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case providerURL:
			return reply(200, v2body(v2record("1.1.0", inWindow), v2record("1.2.0", inWindow)))
		case "https://api.github.com/repos/hashicorp/terraform/releases?per_page=50&page=1":
			return reply(200, `[{"tag_name":"v1.2.0","published_at":"2026-12-05T00:00:00Z"}]`)
		default:
			t.Fatalf("unexpected request %s", r.URL)
			return nil, nil
		}
	})
	f, g := c.Evaluate(t.Context(), snapshot.Repo, inputs)
	expected := map[string]string{
		"locked/.terraform.lock.hcl": "LJ-WIN-001 1.1.0",
		"floating/main.tf":           "LJ-WIN-002 1.2.0",
		"pinned/main.tf":             "LJ-WIN-001 1.1.0",
		".terraform-version":         "LJ-WIN-001 1.2.0",
	}
	if len(g) != 0 || len(f) != len(expected) || c.Stats().Calls != 2 {
		t.Fatalf("inputs=%+v findings=%+v gaps=%+v", inputs, f, g)
	}
	for _, item := range f {
		if expected[item.Path] != item.Rule+" "+item.Exposure["version"] {
			t.Fatalf("unexpected finding %+v", item)
		}
		delete(expected, item.Path)
	}
}
