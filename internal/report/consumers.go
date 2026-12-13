package report

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

// ConsumerQuery applies to the dependency inventory, never to finding rows.
type ConsumerQuery struct {
	Source, ExpectRef string
	ExpectRepos       []string
	Offset, Limit     int
}

type consumer struct {
	model.Dependency
	Repository   string `json:"repository"`
	Read         string `json:"read"`
	Analysis     string `json:"analysis"`
	CallerCommit string `json:"caller_commit"`
}

type inventory struct {
	Schema            string         `json:"schema"`
	Source            string         `json:"source"`
	Summary           model.Summary  `json:"summary"`
	Coverage          CoverageCounts `json:"coverage"`
	Repositories      int            `json:"repositories"`
	RepositoriesByRef map[string]int `json:"repositories_by_ref"`
	References        int            `json:"references"`
	Redacted          int            `json:"redacted_sources"`
	Unresolved        int            `json:"unresolved"`
	Expected          string         `json:"expect_ref,omitempty"`
	Mismatches        int            `json:"ref_mismatches"`
	Missing           []string       `json:"missing_repositories,omitempty"`
	Unexpected        []string       `json:"unexpected_repositories,omitempty"`
	Verdict           string         `json:"verdict"`
	ExitCode          int            `json:"exit_code"`
	Offset            int            `json:"offset"`
	Next              int            `json:"next_offset,omitempty"`
	Rows              []consumer     `json:"rows"`
}

func (q ConsumerQuery) matches(d model.Dependency) bool {
	key := strings.ToLower(q.Source)
	source := strings.ToLower(d.Source)
	return key == source || key == d.Platform+":"+source || d.Platform == "ado" && strings.Count(key, "/") == 1 && strings.HasSuffix(source, "/"+key)
}

// Require a nonempty, fully observed inventory to assert a pin. Discovery has
// no way to recover callers the token cannot see, so allow a separate roster.
func (v *inventory) check(q ConsumerQuery) {
	v.ExitCode = v.Summary.ExitCode
	v.Verdict = "observed"
	if q.ExpectRef == "" && len(q.ExpectRepos) == 0 {
		return
	}
	switch {
	case v.ExitCode == 130 || v.ExitCode == 3:
		v.Verdict = "unknown"
	case !v.Summary.CoverageComplete || v.Coverage.Skipped > 0 || v.Redacted > 0 || v.Unresolved > 0 || v.References == 0 || len(v.Missing) > 0:
		v.Verdict = "unknown"
		v.ExitCode = 4
	case v.Mismatches > 0 || len(v.Unexpected) > 0:
		v.Verdict = "mismatch"
		v.ExitCode = 1
	default:
		v.Verdict = "matched"
	}
}

func inventoryFor(r model.Report, q ConsumerQuery) (inventory, error) {
	v := inventory{Schema: "lockjaw/consumers/v1", Source: q.Source, Summary: r.Summary, Coverage: Coverage(r), RepositoriesByRef: map[string]int{}, Expected: q.ExpectRef, Offset: q.Offset, Rows: []consumer{}}
	if r.Dependencies == nil {
		return v, errors.New("report predates the dependency inventory. Scan again with -f json -o review.json")
	}
	ledger := map[model.Repo]model.Coverage{}
	for _, c := range r.Coverage {
		key := c.Repo
		key.URL, key.Branch = "", ""
		if c.Read != "complete" && c.Read != "partial" {
			continue
		}
		if prev, ok := ledger[key]; ok && prev.Commit != c.Commit {
			return v, errors.New("ambiguous caller revisions in saved report")
		}
		ledger[key] = c
	}
	callers := map[string]bool{}
	byRef := map[[2]string]bool{}
	identity := ""
	for _, d := range r.Dependencies {
		if d.Source == "[redacted]" {
			v.Redacted++
			continue
		}
		if !q.matches(d) {
			continue
		}
		actual := d.Platform + ":" + d.Source
		if identity != "" && !strings.EqualFold(identity, actual) {
			return v, errors.New("ambiguous source. Include the platform and organization")
		}
		identity = actual
		c, ok := ledger[d.Repo]
		if !ok || d.Line < 1 || d.Path == "" || d.Source == "" || !slices.Contains([]string{"resolved", "incomplete", "unresolved"}, d.Status) || d.Status == "resolved" && d.Commit == "" {
			return v, errors.New("dependency has no matching caller or resolution evidence")
		}
		repo := d.Repo.Label()
		callers[repo] = true
		pair := [2]string{repo, d.Ref}
		if !byRef[pair] {
			byRef[pair] = true
			v.RepositoriesByRef[d.Ref]++
		}
		if q.ExpectRef != "" && d.Ref != q.ExpectRef {
			v.Mismatches++
		}
		if d.Status != "resolved" {
			v.Unresolved++
		}
		v.Rows = append(v.Rows, consumer{d, repo, c.Read, c.Analysis, c.Commit})
	}
	if identity != "" {
		v.Source = identity
	}
	v.Repositories = len(callers)
	v.References = len(v.Rows)
	if len(q.ExpectRepos) > 0 {
		expected := map[string]bool{}
		for _, name := range q.ExpectRepos {
			if !callers[name] && !expected[name] {
				v.Missing = append(v.Missing, name)
			}
			expected[name] = true
		}
		for name := range callers {
			if !expected[name] {
				v.Unexpected = append(v.Unexpected, name)
			}
		}
		slices.Sort(v.Missing)
		slices.Sort(v.Unexpected)
	}
	v.check(q)
	slices.SortStableFunc(v.Rows, func(a, b consumer) int {
		return cmp.Or(cmp.Compare(a.Repository, b.Repository), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.File, b.File), cmp.Compare(a.Ref, b.Ref))
	})
	start := min(q.Offset, len(v.Rows))
	end := start + min(len(v.Rows)-start, q.Limit)
	if end < len(v.Rows) {
		v.Next = end
	}
	v.Rows = v.Rows[start:end]
	return v, nil
}

func Consumers(r model.Report, q ConsumerQuery, asJSON bool) ([]byte, int, error) {
	v, err := inventoryFor(r, q)
	if err != nil {
		return nil, 2, err
	}
	if asJSON {
		data, err := json.Marshal(v)
		return append(data, '\n'), v.ExitCode, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Direct consumers of %s\n%d repositories  ·  %d references  ·  %d unresolved\n", Text(v.Source), v.Repositories, v.References, v.Unresolved)
	if v.Redacted > 0 {
		fmt.Fprintf(&out, "%d redacted sources could not be checked.\n", v.Redacted)
	}
	fmt.Fprintf(&out, "Full scan   %s\n", Summary(r))
	if q.ExpectRef != "" {
		fmt.Fprintf(&out, "Expected %s  ·  %d mismatches\n", Text(q.ExpectRef), v.Mismatches)
	}
	for _, repo := range v.Missing {
		fmt.Fprintf(&out, "Missing     %s\n", Text(repo))
	}
	for _, repo := range v.Unexpected {
		fmt.Fprintf(&out, "Unexpected  %s\n", Text(repo))
	}
	fmt.Fprintf(&out, "Result  %s  ·  exit %d\n\n", v.Verdict, v.ExitCode)
	for _, c := range v.Rows {
		fmt.Fprintf(&out, "%s  %s  %s  %s\n    %s  ·  read %s  ·  analysis %s  ·  lock %s  ·  %s\n", Text(c.Repository), Text(c.Kind), Text(cmp.Or(c.Ref, "(default)")), Text(c.File), location(c.Path, c.Line), Text(c.Read), Text(c.Analysis), Text(c.Lock), Text(c.Status))
	}
	if v.Next > 0 {
		fmt.Fprintf(&out, "Next page   --offset %d --limit %d\n", v.Next, q.Limit)
	}
	out.WriteString("Only direct references in visible repositories. Lock status covers the caller repository, not a job directory.\n")
	return []byte(out.String()), v.ExitCode, nil
}
