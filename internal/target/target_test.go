package target

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

func TestCallerSyntax(t *testing.T) {
	for _, raw := range []string{"", "gh:", "gh:../x", "gh:org/a/b", "ado:org/p/repo/x", "ado:org//repo", "gh:org/r\r", "ado:org/p/@c", "ado:org/p/..", "ado:org/*/x", "gh:org/x[", "https://bad.example/x", "gh:org/%2e", "gh:org/ repo"} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	repo, err := Parse("ado:works/Shared Services/edge")
	if err != nil || !repo.Exact() || repo.Project != "Shared Services" || repo.Name != "edge" {
		t.Fatal(repo, err)
	}
	for _, raw := range []string{"gh:org", "gh:org/infra-*", "ado:org/Cloud", "./test:data", "."} {
		v, err := Parse(raw)
		if err != nil || v.Exact() || v.Platform == "local" && !filepath.IsAbs(v.Directory) {
			t.Error(v, err)
		}
	}
}

func TestExpansion(t *testing.T) {
	file := filepath.Join(t.TempDir(), "scope")
	for _, v := range []struct {
		body  string
		count int
	}{{"# comment\n\n gh:team \nado:dev/Cloud\ngh:team\n", 2}, {"# comment", 0}, {"@nested", 0}, {"gh:team/x/y", 0}} {
		if err := os.WriteFile(file, []byte(v.body), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := Expand([]string{"gh:team", "@" + file})
		if (err != nil) != (v.count == 0) || len(got) != v.count {
			t.Errorf("%q => %v %v", v.body, got, err)
		}
	}
	for _, args := range [][]string{nil, {"@" + file + ".missing"}} {
		if _, err := Expand(args); err == nil {
			t.Fatal(args)
		}
	}
}

func TestSelection(t *testing.T) {
	c := model.Candidate{Repo: model.Repo{Platform: "gh", Org: "team", Name: "net-edge"}, Topics: []string{"tools"}, Fork: true, Archived: true}
	for _, tc := range []struct {
		scope    string
		filters  Filters
		selected bool
		skip     string
	}{
		{"gh:TEAM/net-*", Filters{}, true, "archived"},
		{"gh:team", Filters{Archived: true}, true, "fork"},
		{"gh:team", Filters{Archived: true, Forks: true, Include: []string{"net-*"}, Topic: "TOOLS"}, true, ""},
		{"gh:team", Filters{Exclude: []string{"gh:team/*"}}, true, "excluded"},
		{"gh:team", Filters{Topic: "other"}, false, ""},
		{"gh:team", Filters{Include: []string{"app-*"}}, false, ""},
		{"gh:team/net-edge", Filters{Exclude: []string{"*"}}, true, ""},
		{"gh:team/app-*", Filters{}, false, ""},
		{"gh:else", Filters{}, false, ""},
		{"ado:team", Filters{}, false, ""},
	} {
		scope, err := Parse(tc.scope)
		if err != nil {
			t.Fatal(err)
		}
		selected, skip := tc.filters.Select(scope, c)
		if selected != tc.selected || skip != tc.skip {
			t.Errorf("%+v => %v %q", tc, selected, skip)
		}
	}
	scope, _ := Parse("gh:team")
	c.Empty = true
	if _, why := (Filters{}).Select(scope, c); why != "empty" {
		t.Fatal(why)
	}
	c.Disabled = true
	if _, why := (Filters{}).Select(scope, c); why != "disabled" {
		t.Fatal(why)
	}
}
