package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Excoriate/lockjaw/internal/model"
)

// A brief is a page of leads, never a replacement for a report. It deliberately
// excludes evidence, raw gap descriptions and the per-repository ledger.
type brief struct {
	GateScope    string          `json:"gate_scope"`
	Schema       string          `json:"schema"`
	GeneratedAt  string          `json:"generated_at"`
	Summary      model.Summary   `json:"summary"`
	Coverage     CoverageCounts  `json:"coverage"`
	Selection    model.Selection `json:"selection"`
	Repositories int             `json:"repositories"`
	GroupBy      string          `json:"group_by"`
	GroupCount   int             `json:"group_count"`
	Offset       int             `json:"offset"`
	Next         int             `json:"next_offset,omitempty"`
	Groups       []group         `json:"groups"`
}

type group struct {
	Key          string `json:"key"`
	Count        int    `json:"count"`
	Gating       int    `json:"gating"`
	Assumed      int    `json:"assumed"`
	Contingent   int    `json:"contingent"`
	Repositories int    `json:"repositories"`
	Sample       sample `json:"sample"`
	Truncated    bool   `json:"truncated,omitempty"`
}

type sample struct {
	Repo        string `json:"repository"`
	File        string `json:"path"`
	Line        int    `json:"line"`
	Rule        string `json:"rule"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Subject     string `json:"subject"`
	Via         string `json:"consumed,omitempty"`
	Lock        string `json:"lock,omitempty"`
	Ref         string `json:"ref,omitempty"`
	Assumed     bool   `json:"assumed,omitempty"`
	Contingent  bool   `json:"contingent,omitempty"`
	Scope       string `json:"scope"`
	Reference   string `json:"reference,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Fix         string `json:"fix"`
}

// Pool callers only for a named dependency. A coincidentally identical local
// path in two repositories is not proof of a shared dependency.
func groupKey(f model.Finding, by string) string {
	switch by {
	case "rule":
		return f.Rule
	case "change":
		return f.Repo.Label() + " · " + f.Rule
	case "source":
		if source := dependency(f); source != "" {
			return source
		}
		return f.Repo.Label() + " · " + f.Path
	default:
		return f.Repo.Label()
	}
}

type tally struct {
	group
	first   model.Finding
	repos   map[string]bool
	indices []int
}

func (t *tally) add(f model.Finding) {
	if t.Count == 0 || f.Gating() && !t.first.Gating() || f.Gating() == t.first.Gating() && model.Compare(f, t.first) < 0 {
		t.first = f
	}
	t.Count++
	if f.Gating() {
		t.Gating++
	}
	if f.Exposure["assumed"] == "true" {
		t.Assumed++
	}
	if f.Exposure["contingent"] == "true" {
		t.Contingent++
	}
	t.repos[f.Repo.Key()] = true
}

func (t *tally) result() group {
	g := t.group
	clip := func(v string) string {
		const limit = 240
		if len(v) > limit {
			i := limit
			for !utf8.RuneStart(v[i]) {
				i--
			}
			g.Truncated = true
			v = v[:i] + "…"
		}
		return Text(v)
	}
	f := t.first
	g.Repositories = len(t.repos)
	g.Key = clip(g.Key)
	g.Sample = sample{Repo: clip(f.Repo.Label()), File: clip(f.Path), Line: f.Line, Rule: clip(f.Rule), Title: clip(Title(f)), Severity: f.Severity,
		Subject: clip(Subject(f)), Via: clip(f.Exposure["consumed"]), Lock: clip(f.Exposure["lock"]), Ref: clip(f.Exposure["ref"]),
		Contingent: f.Exposure["contingent"] == "true", Scope: f.ReviewScope(), Reference: clip(f.Exposure["reference"]),
		Assumed: f.Exposure["assumed"] == "true", Fingerprint: clip(f.Fingerprint), Fix: clip(f.Fix)}
	return g
}

func rankedGroups(rows []model.Finding, by string) ([]*tally, int) {
	type identity struct{ name, repo string }
	groups := map[identity]*tally{}
	repos := map[string]bool{}
	var changes []string
	if by == "change" {
		changes = changeKeys(rows)
	}
	for i, f := range rows {
		var k identity
		if by == "change" {
			k.name = changes[i]
		} else {
			k.name = groupKey(f, by)
		}
		if by == "change" || by == "repo" {
			k.repo = f.Repo.Key()
		}
		if groups[k] == nil {
			groups[k] = &tally{group: group{Key: k.name}, repos: map[string]bool{}}
		}
		g := groups[k]
		g.add(f)
		if k.repo != "" {
			g.indices = append(g.indices, i)
		}
		repos[f.Repo.Key()] = true
	}
	ranked := make([]*tally, 0, len(groups))
	for _, g := range groups {
		ranked = append(ranked, g)
	}
	slices.SortFunc(ranked, func(a, b *tally) int {
		return cmp.Or(
			cmp.Compare(b.Gating, a.Gating),
			cmp.Compare(model.Rank(b.first.Severity), model.Rank(a.first.Severity)),
			cmp.Compare(b.Count, a.Count),
			cmp.Compare(a.Key, b.Key),
			cmp.Compare(a.first.Repo.Key(), b.first.Repo.Key()),
		)
	})
	return ranked, len(repos)
}

func summarize(r model.Report, by string, offset, limit int) brief {
	ranked, n := rankedGroups(r.Findings, by)
	start := min(offset, len(ranked))
	stop := start + min(len(ranked)-start, limit)
	b := brief{GateScope: cmp.Or(r.Options.GateScope, "all"), Schema: "lockjaw/brief/v1", GeneratedAt: r.GeneratedAt, Summary: r.Summary, Coverage: Coverage(r), Selection: selection(r), Repositories: n, GroupBy: by, GroupCount: len(ranked), Offset: offset, Groups: make([]group, 0, stop-start)}
	for _, g := range ranked[start:stop] {
		b.Groups = append(b.Groups, g.result())
	}
	if stop < len(ranked) {
		b.Next = stop
	}
	return b
}

func Brief(r model.Report, by string, offset, limit int, asJSON bool) ([]byte, error) {
	b := summarize(r, by, offset, limit)
	if asJSON {
		data, err := json.Marshal(b)
		return append(data, '\n'), err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Selection   %d of %d findings  ·  %d gating  ·  repos %d\n", b.Selection.Selected, b.Selection.Original, b.Selection.Gating, b.Repositories)
	fmt.Fprintf(&out, "Full scan   %s", Summary(r))
	fmt.Fprintf(&out, "\nBy %s  ·  showing %d of %d groups\n", by, len(b.Groups), b.GroupCount)
	for i, g := range b.Groups {
		s := g.Sample
		fmt.Fprintf(&out, "\n%2d  %s  ·  %d total  ·  %d gating", offset+i+1, g.Key, g.Count, g.Gating)
		if g.Repositories > 1 {
			fmt.Fprintf(&out, "  ·  %d repos", g.Repositories)
		}
		if g.Assumed > 0 {
			fmt.Fprintf(&out, "  ·  %d assumed", g.Assumed)
		}
		if g.Contingent > 0 {
			fmt.Fprintf(&out, "  ·  %d contingent", g.Contingent)
		}
		where := location(s.File, s.Line)
		if by == "source" || by == "rule" {
			where = s.Repo + "  " + where
		}
		fmt.Fprintf(&out, "\n    %s  %s  %s  ·  %s\n    %s\n", s.Severity, s.Rule, s.Title, s.Scope, where)
		if by != "source" {
			switch {
			case s.Via != "":
				fmt.Fprintf(&out, "    Via  %s\n", s.Via)
			case s.Reference != "":
				fmt.Fprintf(&out, "    %s  ·  %s\n", s.Reference, s.Subject)
			}
		}
		if s.Lock != "" {
			fmt.Fprintf(&out, "    Lock  %s\n", s.Lock)
		}
		if by == "change" {
			fix := strings.ReplaceAll(Wrap(s.Fix, 86), "\n", "\n         ")
			fmt.Fprintf(&out, "    Fix  %s\n", fix)
		}
	}
	if slices.ContainsFunc(b.Groups, func(g group) bool { return g.Assumed > 0 }) {
		out.WriteString("\nAssumed     Staging made the effective lock uncertain.\n")
	}
	if slices.ContainsFunc(b.Groups, func(g group) bool { return g.Contingent > 0 }) {
		out.WriteString("\nContingent  A missing template input blocks this invocation.\n")
	}
	if b.Next > 0 {
		fmt.Fprintf(&out, "\nNext page   --group-by %s --offset %d --limit %d\n", by, b.Next, limit)
	}
	return []byte(out.String()), nil
}
