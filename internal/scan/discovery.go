// Package scan reconciles the requested inventory with observations. Readers
// provide evidence. Only this package settles coverage.
package scan

import (
	"cmp"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/source"
	"github.com/Excoriate/lockjaw/internal/target"
)

type Reader interface {
	List(context.Context, string, string, string) ([]model.Candidate, error)
	Read(context.Context, model.Candidate, string) model.Snapshot
	Stats() model.Stats
}

type Remote struct {
	Reader     Reader
	Credential string
	Err        error
}

type Scope struct{ Platform, Org string }

func Account(platform, org string) Scope { return Scope{platform, strings.ToLower(org)} }

type Plan struct {
	Targets     []target.Target
	Inventory   []target.Target
	Filters     target.Filters
	Remotes     map[Scope]Remote
	Ref         string
	Concurrency int
}

type Inventory struct {
	Targets    []model.Target
	Rows       []model.Coverage
	Candidates map[string]model.Candidate
	AuthFailed bool
}

type listing struct {
	repos []model.Candidate
	err   error
}

func (p Plan) Discover(ctx context.Context, notify func(model.Progress)) Inventory {
	inv := Inventory{Targets: []model.Target{}, Rows: []model.Coverage{}, Candidates: map[string]model.Candidate{}}
	authFailures := 0
	lists := map[[4]string]listing{}
	for i, t := range p.Targets {
		notify(model.Progress{Stage: "Discovering", Platform: t.Platform, Name: t.Text, Done: i, Total: len(p.Targets)})
		row := model.Target{Target: t.Text, Discovery: "complete", InventoryBasis: "credential-visible"}
		var result listing
		if t.Platform == "local" {
			row.InventoryBasis = "working-tree"
			result.repos = []model.Candidate{{Repo: model.Repo{Platform: "local", Name: filepath.Base(t.Directory), ID: t.Directory}}}
		} else if ctx.Err() != nil {
			result.err = ctx.Err()
		} else {
			remote := p.Remotes[Account(t.Platform, t.Org)]
			row.Credential = remote.Credential
			exact := ""
			if t.Exact() && t.Platform == "gh" {
				exact = t.Name
			}
			key := [4]string{t.Platform, t.Org, t.Project, exact}
			var ok bool
			result, ok = lists[key]
			if !ok {
				if remote.Err != nil {
					result.err = remote.Err
				} else if remote.Reader == nil {
					result.err = source.ErrAuth
				} else {
					result.repos, result.err = remote.Reader.List(ctx, t.Org, t.Project, exact)
				}
				lists[key] = result
			}
		}
		if result.err != nil {
			row.Discovery = "incomplete"
			if len(result.repos) == 0 && ctx.Err() == nil {
				row.Discovery = "failed"
			}
			row.Reason = reason(ctx, result.err.Error())
			if errors.Is(result.err, source.ErrAuth) && len(result.repos) == 0 {
				authFailures++
			}
		}
		expected := map[string]target.Target{}
		if t.Exact() {
			expected[strings.ToLower(t.Text)] = t
		}
		for _, e := range p.Inventory {
			if Belongs(e, t) {
				row.InventoryBasis = "supplied"
				expected[strings.ToLower(e.Text)] = e
			}
		}
		for _, c := range result.repos {
			label := strings.ToLower(c.Repo.Label())
			included, skip := p.Filters.Select(t, c)
			if _, required := expected[label]; required {
				included = true
				skip = ""
				delete(expected, label)
			}
			if !included {
				continue
			}
			cover := model.Coverage{Target: t.Text, Repo: c.Repo, Read: "pending", Analysis: "not-applicable", Gaps: []model.Gap{}}
			if skip != "" {
				cover.Read = "skipped"
				cover.Reason = skip
				row.Repos.Skipped++
			} else {
				inv.Candidates[c.Repo.Key()] = c
			}
			inv.Rows = append(inv.Rows, cover)
			row.Repos.Discovered++
		}
		for _, e := range expected {
			message := "not found or not visible to this credential"
			if result.err != nil {
				message = row.Reason
			}
			if t.Exact() && row.Discovery == "complete" {
				row.Discovery = "failed"
				row.Reason = message
			}
			inv.Rows = append(inv.Rows, model.Coverage{Target: t.Text, Repo: model.Repo{Platform: e.Platform, Org: e.Org, Project: e.Project, Name: e.Name, ID: "missing:" + e.Name}, Read: "failed", Reason: message, Analysis: "not-applicable", Gaps: []model.Gap{}})
			row.Repos.Discovered++
		}
		inv.Targets = append(inv.Targets, row)
	}
	inv.AuthFailed = authFailures == len(p.Targets) && authFailures > 0
	slices.SortFunc(inv.Rows, func(a, b model.Coverage) int {
		return cmp.Or(cmp.Compare(a.Target, b.Target), cmp.Compare(a.Repo.Key(), b.Repo.Key()))
	})
	return inv
}

func Belongs(e, t target.Target) bool {
	if !e.Exact() {
		return false
	}
	c := model.Candidate{Repo: model.Repo{Platform: e.Platform, Org: e.Org, Project: e.Project, Name: e.Name}}
	selected, _ := (target.Filters{}).Select(t, c)
	return selected
}

func reason(ctx context.Context, otherwise string) string {
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return "budget exhausted (timeout)"
	case context.Canceled:
		return "cancelled"
	}
	return otherwise
}
