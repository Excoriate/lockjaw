// Package model defines the evidence that crosses the scan, policy and presentation boundaries.
package model

import (
	"cmp"
	"path/filepath"
	"strings"
)

const Schema = "lockjaw/report/v1"
const RulesVersion = "1.0.2"
const ExtractorVersion = "1.0.3"

type Repo struct {
	Platform string `json:"platform"`
	Org      string `json:"org"`
	Project  string `json:"project"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Branch   string `json:"branch,omitempty"`
	URL      string `json:"url,omitempty"`
}

func (r Repo) Key() string { return strings.Join([]string{r.Platform, r.Org, r.Project, r.ID}, "\x00") }
func (r Repo) Label() string {
	switch r.Platform {
	case "ado":
		return "ado:" + r.Org + "/" + r.Project + "/" + r.Name
	case "gh":
		return "gh:" + r.Org + "/" + r.Name
	default:
		return r.ID
	}
}
func (r Repo) Display() string {
	if r.Platform == "local" {
		return filepath.Base(r.ID)
	}
	return strings.TrimPrefix(r.Label(), r.Platform+":")
}

type Counts struct {
	Discovered int `json:"discovered"`
	Skipped    int `json:"skipped"`
	Judged     int `json:"judged"`
}
type Target struct {
	Target         string `json:"target"`
	Discovery      string `json:"discovery"`
	Reason         string `json:"reason,omitempty"`
	InventoryBasis string `json:"inventory_basis"`
	Credential     string `json:"credential,omitempty"`
	Repos          Counts `json:"repos"`
}
type Gap struct {
	Kind   string `json:"kind"`
	Path   string `json:"path,omitempty"`
	Line   int    `json:"line,omitempty"`
	Reason string `json:"reason"`
}
type Coverage struct {
	NoInputs  bool     `json:"no_inputs,omitempty"`
	Target    string   `json:"target"`
	Repo      Repo     `json:"repo"`
	Commit    string   `json:"commit"`
	Read      string   `json:"read"`
	Analysis  string   `json:"analysis"`
	Gaps      []Gap    `json:"gaps"`
	Missing   []string `json:"missing,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Recovered string   `json:"recovered,omitempty"`
}
type Suppression struct {
	Rule    string `json:"rule" yaml:"rule"`
	Repo    string `json:"repo,omitempty" yaml:"repo"`
	Path    string `json:"path,omitempty" yaml:"path"`
	Subject string `json:"subject,omitempty" yaml:"subject"`
	Source  string `json:"source" yaml:"-"`
	Owner   string `json:"owner" yaml:"owner"`
	Reason  string `json:"reason" yaml:"reason"`
	Expires string `json:"expires" yaml:"expires"`
}
type Finding struct {
	Assumed        bool              `json:"assumed"`
	Contingent     bool              `json:"contingent"`
	Title          string            `json:"title,omitempty"`
	Scope          string            `json:"scope,omitempty"`
	DisplaySubject string            `json:"display_subject,omitempty"`
	Rule           string            `json:"rule"`
	Name           string            `json:"name"`
	Severity       string            `json:"severity"`
	Preview        bool              `json:"preview"`
	Repo           Repo              `json:"repo"`
	Path           string            `json:"path"`
	Line           int               `json:"line"`
	Subject        string            `json:"subject"`
	Exposure       map[string]string `json:"exposure"`
	Evidence       string            `json:"evidence"`
	Fix            string            `json:"fix"`
	Fingerprint    string            `json:"fingerprint"`
	Partial        bool              `json:"partial"`
	Disposition    string            `json:"disposition"`
	Suppression    *Suppression      `json:"suppression,omitempty"`
}

// ReviewScope is derived from source facts, never from saved display metadata.
func (f Finding) ReviewScope() string {
	switch f.Rule {
	case "LJ-IMG-002", "LJ-IMG-003":
		return "hygiene"
	case "LJ-IMG-001":
		if f.Exposure["category"] == "pipeline" {
			return "hygiene"
		}
	case "LJ-TMPL-001", "LJ-TMPL-005":
		if f.Exposure["execution"] == "" {
			return "hygiene"
		}
	}
	return "terraform"
}

// Gating reports the decision already made by policy, including expired exceptions.
func (f Finding) Gating() bool {
	switch f.Disposition {
	case "gating", "expired", "suppressed-untrusted":
		return true
	}
	return false
}

type Rule struct {
	Severity []string `json:"severity"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Why      string   `json:"why"`
	Fix      string   `json:"fix"`
	Preview  bool     `json:"preview"`
}
type Options struct {
	RequireInputs         bool   `json:"require_inputs,omitempty"`
	AcceptanceDigest      string `json:"acceptance_digest,omitempty"`
	GateScope             string `json:"gate_scope,omitempty"`
	FailOn                string `json:"fail_on"`
	AllowPartial          bool   `json:"allow_partial"`
	Preview               bool   `json:"preview"`
	TrustRepoSuppressions bool   `json:"trust_repo_suppressions"`
	CompromiseWindow      string `json:"compromise_window,omitempty"`
}
type Summary struct {
	GateScope        string         `json:"gate_scope,omitempty"`
	BySeverity       map[string]int `json:"by_severity"`
	CoverageComplete bool           `json:"coverage_complete"`
	Gate             string         `json:"gate"`
	Gating           int            `json:"gating"`
	ExitCode         int            `json:"exit_code"`
}
type Stats struct {
	Calls      int64 `json:"calls"`
	Bytes      int64 `json:"bytes"`
	CacheHits  int64 `json:"cache_hits"`
	Retries    int64 `json:"retries"`
	DurationMS int64 `json:"duration_ms"`
}

// Filters restrict display rows only. A second view can narrow a saved
// selection, but cannot recover findings omitted from it.
type Filter struct {
	Rule       string `json:"rule,omitempty"`
	Text       string `json:"filter,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Scope      string `json:"scope,omitempty"`
	ConsumerOf string `json:"consumer_of,omitempty"`
	GatingOnly bool   `json:"gating_only,omitempty"`
}
type Selection struct {
	Original   int            `json:"original_count"`
	Selected   int            `json:"selected_count"`
	Gating     int            `json:"gating"`
	BySeverity map[string]int `json:"by_severity"`
	Filters    []Filter       `json:"filters,omitempty"`
}

type Report struct {
	Dependencies     []Dependency `json:"dependencies"`
	Selection        *Selection   `json:"selection,omitempty"`
	Schema           string       `json:"schema"`
	LockjawVersion   string       `json:"lockjaw_version"`
	RulesVersion     string       `json:"rules_version"`
	ExtractorVersion string       `json:"extractor_version"`
	GeneratedAt      string       `json:"generated_at"`
	Options          Options      `json:"options"`
	Targets          []Target     `json:"targets"`
	Coverage         []Coverage   `json:"coverage"`
	Findings         []Finding    `json:"findings"`
	Summary          Summary      `json:"summary"`
	Stats            Stats        `json:"stats"`
}

func Rank(s string) int {
	switch strings.ToUpper(s) {
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	case "INFO":
		return 1
	default:
		return 0
	}
}
func Compare(a, b Finding) int {
	return cmp.Or(cmp.Compare(Rank(b.Severity), Rank(a.Severity)), cmp.Compare(a.Repo.Key(), b.Repo.Key()), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Subject, b.Subject))
}

// Progress contains only events the coordinator has settled.
type Progress struct {
	Stage, Platform, Name string
	Done, Total           int
	Calls                 int64
	Coverage              *Coverage
	Findings              []Finding
}
