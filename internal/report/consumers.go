package report

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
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
	Effective    string `json:"effective_ref"`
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
	PinOnly           int            `json:"pin_only,omitempty"`
	Expected          string         `json:"expect_ref,omitempty"`
	RefVerdict        string         `json:"ref_verdict,omitempty"`
	RosterVerdict     string         `json:"roster_verdict,omitempty"`
	MissingRefs       int            `json:"missing_refs"`
	Mismatches        int            `json:"ref_mismatches"`
	Missing           []string       `json:"missing_repositories,omitempty"`
	Unexpected        []string       `json:"unexpected_repositories,omitempty"`
	Verdict           string         `json:"verdict"`
	Reason            string         `json:"reason,omitempty"`
	ExitCode          int            `json:"exit_code"`
	Offset            int            `json:"offset"`
	Next              int            `json:"next_offset,omitempty"`
	Rows              []consumer     `json:"rows"`
}

// Preserve an omitted Azure ref in the raw row, even when comparing the
// platform default. Older reports omit DefaultRef on Azure templates.
func effectiveRef(d model.Dependency) string {
	if d.Ref != "" {
		return d.Ref
	}
	if d.DefaultRef != "" {
		return d.DefaultRef
	}
	if d.Platform == "ado" && d.Kind == "template" {
		return "refs/heads/main"
	}
	return ""
}

// A fully qualified tag can never match a branch with the same leaf.
// An unqualified expectation asks for the name without asserting its kind.
func sameRef(want, got string) bool {
	if want == got {
		return true
	}
	if strings.HasPrefix(want, "refs/heads/") {
		return !strings.HasPrefix(got, "refs/") && strings.TrimPrefix(want, "refs/heads/") == got
	}
	if strings.HasPrefix(want, "refs/") {
		return false
	}
	return got == "refs/heads/"+want || got == "refs/tags/"+want
}

func (q ConsumerQuery) matches(d model.Dependency) bool {
	key := strings.ToLower(q.Source)
	source := strings.ToLower(d.Source)
	return key == source || key == d.Platform+":"+source || d.Platform == "ado" && strings.Count(key, "/") == 1 && strings.HasSuffix(source, "/"+key)
}

// Require a nonempty, fully observed inventory to assert a pin. Discovery has
// no way to recover callers the token cannot see, so allow a separate roster.
func (v *inventory) check(q ConsumerQuery, conflict bool) {
	v.ExitCode = v.Summary.ExitCode
	v.Verdict = "observed"
	if v.References == 0 {
		v.Verdict = "not_observed"
	}
	if q.ExpectRef == "" && len(q.ExpectRepos) == 0 {
		return
	}
	if q.ExpectRef != "" {
		switch {
		case conflict:
			v.RefVerdict = "mismatch"
		case v.Unresolved != 0 || v.References == 0 || v.Redacted != 0 || v.Mismatches > 0:
			v.RefVerdict = "unknown"
		default:
			v.RefVerdict = "matched"
		}
	}
	if len(q.ExpectRepos) > 0 {
		switch {
		case len(v.Unexpected) > 0 || len(v.Missing) > 0:
			v.RosterVerdict = "mismatch"
		default:
			v.RosterVerdict = "matched"
		}
	}
	// This command tests a separate assertion. A counterexample is conclusive
	// even on incomplete scans. Summary keeps the original scan exit unchanged.
	switch {
	case v.ExitCode == 3:
		v.Reason = "authentication failed"
	case v.ExitCode == 130:
		v.Reason = "scan interrupted"
	case v.References == 0:
		v.Reason = "no direct references observed"
	case v.Redacted > 0:
		v.Reason = "redacted sources cannot be checked"
	case v.PinOnly > 0 && v.PinOnly == v.Unresolved && v.Mismatches == 0 && q.ExpectRef != "":
		v.Reason = "Declared refs match. Action code was not fetched. Use a remote scan to verify the revision."
	case v.Unresolved > 0 || v.RefVerdict == "unknown":
		v.Reason = "some references could not be verified"
	case !v.Summary.CoverageComplete:
		v.Reason = "incomplete scan coverage may hide callers"
	case v.Coverage.Skipped > 0:
		v.Reason = "skipped repositories may hide callers"
	}
	switch {
	case v.RefVerdict == "mismatch" || v.RosterVerdict == "mismatch":
		v.Verdict, v.Reason = "mismatch", ""
	case v.Reason != "":
		v.Verdict = "unknown"
	default:
		v.Verdict = "matched"
	}
	if v.ExitCode == 130 || v.ExitCode == 3 {
		return
	}
	switch v.Verdict {
	case "mismatch":
		v.ExitCode = 1
	case "unknown":
		v.ExitCode = 4
	}
}

// Normalize provider identities only. Local paths and revision strings are
// case-sensitive. Roster entries may omit the provider for remote callers.
func callerKey(label string) string {
	platform, _, hasProvider := strings.Cut(strings.ToLower(label), ":")
	if hasProvider && (platform == "gh" || platform == "ado") {
		return strings.ToLower(label)
	}
	if !hasProvider && !strings.HasPrefix(label, "/") {
		switch strings.Count(label, "/") {
		case 1:
			return "gh:" + strings.ToLower(label)
		case 2:
			return "ado:" + strings.ToLower(label)
		}
	}
	return label
}

// CallerName validates a qualified remote identity or absolute local path.
func CallerName(label string) (string, error) {
	key := callerKey(label)
	if !validCaller(key) {
		return "", errors.New("use ado:org/project/repo, gh:owner/repo or an absolute local path")
	}
	return key, nil
}

func validCaller(name string) bool {
	if filepath.IsAbs(name) {
		return true
	}
	platform, label, _ := strings.Cut(name, ":")
	if !fs.ValidPath(label) || Text(label) != label || strings.ContainsAny(label, "*?[]:\\") {
		return false
	}
	for _, part := range strings.Split(label, "/") {
		if part != strings.TrimSpace(part) || part == "" {
			return false
		}
	}
	n := strings.Count(label, "/")
	return platform == "ado" && n == 2 || platform == "gh" && n == 1
}

func validExpectedRef(ref string) bool {
	name := ref
	if tail, qualified := strings.CutPrefix(ref, "refs/"); qualified {
		kind, short, ok := strings.Cut(tail, "/")
		if !ok || (kind != "heads" && kind != "tags") {
			return false
		}
		name = short
	}
	if strings.HasPrefix(name, "-") {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return fs.ValidPath(ref) && Text(ref) == ref && !strings.HasSuffix(ref, ".") && !strings.Contains(ref, "..") &&
		!strings.ContainsAny(ref, " ~^:?*[\\") && !strings.Contains(ref, "@{") && ref != "@"
}

func inventoryFor(r model.Report, q ConsumerQuery) (inventory, error) {
	v := inventory{Schema: "lockjaw/consumers/v1", Source: q.Source, Summary: r.Summary, Coverage: Coverage(r), RepositoriesByRef: map[string]int{}, Expected: q.ExpectRef, Offset: q.Offset, Rows: []consumer{}}
	if _, err := CallerName(q.Source); err != nil || filepath.IsAbs(q.Source) {
		return v, errors.New("--of needs owner/repo or org/project/repo without empty names or surrounding spaces")
	}
	if strings.HasPrefix(q.ExpectRef, "heads/") || strings.HasPrefix(q.ExpectRef, "tags/") {
		return v, errors.New("--expect-ref needs refs/heads/NAME or refs/tags/NAME for a qualified ref")
	}
	switch {
	case strings.ContainsAny(q.ExpectRef, " \r\n\t"):
		return v, errors.New("--expect-ref cannot contain whitespace")
	case q.ExpectRef == "refs/heads/" || q.ExpectRef == "refs/tags/":
		return v, errors.New("--expect-ref needs a name after refs/heads/ or refs/tags/")
	case strings.Contains(q.ExpectRef, ".."):
		return v, errors.New("--expect-ref cannot contain two consecutive dots (..)")
	case q.ExpectRef != "" && !validExpectedRef(q.ExpectRef):
		return v, errors.New("invalid --expect-ref. Use a short name such as main or a full ref such as refs/tags/v1.2.0")
	}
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
	callers := map[string]string{}
	conflict := false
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
		if d.DefaultRef != "" && (d.Ref != "" || d.DefaultRef != "refs/heads/main" || (d.Kind != "template" && d.Kind != "checkout")) {
			return v, errors.New("invalid default ref on saved dependency")
		}
		c, ok := ledger[d.Repo]
		if !ok || d.Line < 1 || d.Path == "" || d.Source == "" || !slices.Contains([]string{"resolved", "incomplete", "unresolved", "pin-only"}, d.Status) || d.Status == "resolved" && d.Commit == "" {
			return v, errors.New("dependency has no matching caller or resolution evidence")
		}
		repo := d.Repo.Label()
		callers[callerKey(repo)] = repo
		pair := [2]string{callerKey(repo), d.Ref}
		if !byRef[pair] {
			byRef[pair] = true
			v.RepositoriesByRef[d.Ref]++
		}
		if d.Ref == "" {
			v.MissingRefs++
		}
		effective := effectiveRef(d)
		if q.ExpectRef != "" && !sameRef(q.ExpectRef, effective) {
			v.Mismatches++
			if d.Path != "[redacted]" && effective != "" && effective != "[redacted]" {
				conflict = true
			}
		}
		if d.Status == "pin-only" {
			v.PinOnly++
		}
		if d.Status != "resolved" {
			v.Unresolved++
		}
		v.Rows = append(v.Rows, consumer{d, repo, c.Read, c.Analysis, effective, c.Commit})
	}
	if identity != "" {
		v.Source = identity
	}
	v.Repositories = len(callers)
	v.References = len(v.Rows)
	if len(q.ExpectRepos) > 0 {
		azure := slices.ContainsFunc(r.Coverage, func(c model.Coverage) bool { return c.Repo.Platform == "ado" })
		expected := map[string]bool{}
		for _, name := range q.ExpectRepos {
			if azure && !filepath.IsAbs(name) && !strings.Contains(name, ":") && strings.Count(name, "/") == 1 {
				return v, errors.New("--expect-repo: include the Azure organization in org/project/repo or use gh:owner/repo for GitHub")
			}
			key, err := CallerName(name)
			if err != nil {
				return v, fmt.Errorf("--expect-repo: %w", err)
			}
			if callers[key] == "" && !expected[key] {
				v.Missing = append(v.Missing, name)
			}
			expected[key] = true
		}
		for key, name := range callers {
			if !expected[key] {
				v.Unexpected = append(v.Unexpected, name)
			}
		}
		slices.Sort(v.Missing)
		slices.Sort(v.Unexpected)
	}
	v.check(q, conflict)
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
	if v.PinOnly > 0 {
		fmt.Fprintf(&out, "Pin-only references  %d included in unresolved. Action code was not fetched.\n", v.PinOnly)
	}
	if v.References == 0 {
		out.WriteString("No direct reference observed. Check --of and the scanned scope. This cannot prove absence.\n")
	}
	if v.Redacted > 0 {
		fmt.Fprintf(&out, "%d redacted sources could not be checked.\n", v.Redacted)
	}
	fmt.Fprintf(&out, "Full scan   %d gating  ·  %d skipped  ·  %d failed  ·  %d incomplete analyses\n",
		r.Summary.Gating, v.Coverage.Skipped, v.Coverage.Failed, v.Coverage.AnalysisIncomplete)
	if q.ExpectRef != "" {
		fmt.Fprintf(&out, "Effective refs  %s  ·  expected %s  ·  %d mismatches  ·  %d implicit\n", v.RefVerdict, Text(q.ExpectRef), v.Mismatches, v.MissingRefs)
	}
	if v.RosterVerdict != "" {
		fmt.Fprintf(&out, "Observed roster  %s  ·  %d missing  ·  %d unexpected\n", v.RosterVerdict, len(v.Missing), len(v.Unexpected))
	}
	for _, repo := range v.Missing {
		fmt.Fprintf(&out, "Missing     %s\n", Text(repo))
	}
	for _, repo := range v.Unexpected {
		fmt.Fprintf(&out, "Unexpected  %s\n", Text(repo))
	}
	if v.Reason != "" {
		fmt.Fprintf(&out, "Reason  %s\n", v.Reason)
	}
	fmt.Fprintf(&out, "Result  %s  ·  exit %d\n\n", v.Verdict, v.ExitCode)
	if v.References > 0 {
		fmt.Fprintf(&out, "Showing %d of %d references · offset %d\n", len(v.Rows), v.References, v.Offset)
	}
	for _, c := range v.Rows {
		fmt.Fprintf(&out, "%s  %s  %s  %s\n    %s  ·  read %s  ·  analysis %s  ·  lock %s  ·  %s\n", Text(c.Repository), Text(c.Kind), Text(cmp.Or(c.Ref, "(default) "+c.Effective)), Text(c.File), location(c.Path, c.Line), Text(c.Read), Text(c.Analysis), Text(c.Lock), Text(c.Status))
	}
	if v.Next > 0 {
		fmt.Fprintf(&out, "Next page   --offset %d --limit %d\n", v.Next, q.Limit)
	}
	out.WriteString("Only direct references in visible repositories. Lock status covers the caller repository, not a job directory.\n")
	return []byte(out.String()), v.ExitCode, nil
}
