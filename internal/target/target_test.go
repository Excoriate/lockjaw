package target

import (
	"os"
	"path/filepath"
	"strings"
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

func TestExpandValidatesLocalTargetsBeforeDeduplication(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "targets")
	missing := filepath.Join(dir, "missing")
	if err := os.WriteFile(file, []byte("gh:team\n"+missing+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		missing, file, "@" + file, missing + string(filepath.Separator) + "..",
		dir + "\u200b", dir + "\ufeff", dir + "\u2060",
	} {
		got, err := Expand([]string{dir, raw})
		if err == nil || got != nil || !strings.Contains(err.Error(), "local target") {
			t.Errorf("Expand(%q, %q) = %v, %v", dir, raw, got, err)
		}
	}
	empty := t.TempDir()
	got, err := Expand([]string{empty, empty + string(filepath.Separator) + "."})
	if err != nil || len(got) != 1 || got[0].Directory != empty {
		t.Fatalf("empty directory with duplicate spelling: %v, %v", got, err)
	}
}

func TestExpandDoesNotRedirectThroughSymlinkParent(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "nested", "tree")
	if err := os.MkdirAll(tree, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(tree, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	got, err := Expand([]string{link})
	if err != nil || len(got) != 1 || got[0].Directory != link {
		t.Fatalf("explicit directory link: %v, %v", got, err)
	}
	// Join would erase the parent component before the test reached Expand.
	raw := link + string(filepath.Separator) + ".."
	requested, err := os.Stat(raw)
	if err != nil {
		t.Fatal(err)
	}
	cleaned, err := os.Stat(filepath.Clean(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(requested, cleaned) {
		if got, err := Expand([]string{raw}); err == nil || got != nil {
			t.Fatalf("silently scanned a different directory: %v, %v", got, err)
		}
	}
	if err := os.Remove(tree); err != nil {
		t.Fatal(err)
	}
	if got, err := Expand([]string{link}); err == nil || got != nil {
		t.Fatalf("accepted a dangling root: %v, %v", got, err)
	}
}
