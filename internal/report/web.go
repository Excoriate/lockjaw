package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/links"
	"github.com/Excoriate/lockjaw/internal/model"
)

// Only the static, embedded script and stylesheet can run in a saved report.
func contentHash(tag string) string {
	_, after, _ := strings.Cut(htmlSource, "<"+tag+">")
	body, _, _ := strings.Cut(after, "</"+tag+">")
	sum := sha256.Sum256([]byte(body))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

type webGroup struct {
	Name  string
	Count int
}

type webReport struct {
	model.Report
	PinNotice    string
	Links        links.Index
	Gating       int
	Repos, Rules []webGroup
}

// The export can be a selection. Rank its gating rows without changing Summary.
func web(r model.Report) webReport {
	v := webReport{Report: r, Links: links.New(r), PinNotice: Coverage(r).PinNotice()}
	repos, rules := map[string]int{}, map[string]int{}
	for _, f := range r.Findings {
		if f.Gating() {
			v.Gating++
			repos[f.Repo.Label()]++
			rules[f.Rule]++
		}
	}
	v.Repos, v.Rules = leaders(repos), leaders(rules)
	return v
}

func leaders(counts map[string]int) []webGroup {
	groups := make([]webGroup, 0, len(counts))
	for name, count := range counts {
		groups = append(groups, webGroup{name, count})
	}
	slices.SortFunc(groups, func(a, b webGroup) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
	})
	return groups[:min(3, len(groups))]
}

type webLink struct{ Label, URL string }

func sourceLink(label, url string) webLink { return webLink{Text(label), url} }
