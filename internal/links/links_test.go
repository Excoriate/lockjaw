package links

import (
	"net/url"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

func TestPinnedLocation(t *testing.T) {
	sha := strings.Repeat("a", 40)
	repo := model.Repo{Platform: "ado", Org: "acme", Project: "My Project", Name: "network + infra", ID: "1"}
	base := "https://dev.azure.com/acme/My%20Project/_git/network%20+%20infra"
	repo.URL = base
	f := model.Finding{Repo: repo, Path: "dir + env/a#b&flag.tf", Line: 18}
	row := model.Coverage{Repo: repo, Commit: sha, Read: "partial"}
	i := New(model.Report{Coverage: []model.Coverage{row}})
	address := i.File(f)
	u, err := url.Parse(address)
	if err != nil || i.Repository(repo) != base || !strings.HasPrefix(address, base+"?") {
		t.Fatal(address, err)
	}
	q := u.Query()
	if q.Get("path") != "/"+f.Path || q.Get("version") != "GC"+sha || q.Get("line") != "18" || q.Get("lineEnd") != "19" || u.Fragment != "" {
		t.Fatal(q)
	}
	if link := i.Location(repo, f.Path, 0); link == "" || strings.Contains(link, "line=") {
		t.Fatal(link)
	}
	f.Line = 0
	if i.File(f) != "" {
		t.Fatal("invented a line number")
	}
	f.Line = 1
	row2 := row
	row2.Commit = strings.Repeat("b", 40)
	if New(model.Report{Coverage: []model.Coverage{row, row2}}).File(f) != "" {
		t.Fatal("ambiguous revision")
	}
}

func TestGitHubLinkBoundary(t *testing.T) {
	sha := strings.Repeat("d", 40)
	repo := model.Repo{Platform: "gh", Org: "team", Name: "app", ID: "2", URL: "https://github.com/team/app"}
	f := model.Finding{Repo: repo, Path: "a dir/q#1?.tf", Line: 9}
	row := model.Coverage{Repo: repo, Commit: sha, Read: "complete"}
	i := New(model.Report{Coverage: []model.Coverage{row}})
	if got := i.File(f); got != repo.URL+"/blob/"+sha+"/a%20dir/q%231%3F.tf#L9" {
		t.Fatal(got)
	}
	for _, path := range []string{"", "..", "/abs", "a/../b", "x\\y", "a\n", "a\u202e"} {
		if i.Location(repo, path, 1) != "" {
			t.Errorf("accepted %q", path)
		}
	}
	for _, raw := range []string{"file:///private", "https://github.com@outside.invalid/team/app", "https://elsewhere.invalid/team/app", repo.URL + "?abc"} {
		changed := repo
		changed.URL = raw
		if i.Repository(changed) != "" {
			t.Fatal("trusted a supplied origin")
		}
	}
	for _, commit := range []string{"", "main", strings.Repeat("z", 40)} {
		row.Commit = commit
		if New(model.Report{Coverage: []model.Coverage{row}}).File(f) != "" {
			t.Fatal("linked to unverified revision")
		}
	}
	if i.Repository(model.Repo{Platform: "local", Org: "team", Name: "app"}) != "" {
		t.Fatal("linked a working tree")
	}
}
