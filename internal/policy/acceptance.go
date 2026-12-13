package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Excoriate/lockjaw/internal/model"
	"go.yaml.in/yaml/v3"
)

type Config struct {
	FailOn       string              `yaml:"fail_on"`
	Targets      []string            `yaml:"targets"`
	Include      []string            `yaml:"include"`
	Exclude      []string            `yaml:"exclude"`
	Suppressions []model.Suppression `yaml:"suppressions"`
}

func ParseConfig(data []byte, known map[string]bool) (Config, error) {
	var c Config
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return c, configError(err)
	}
	if !errors.Is(d.Decode(new(any)), io.EOF) {
		return c, errors.New("policy must be one YAML document")
	}
	if c.FailOn != "" && !slices.Contains([]string{"high", "medium", "low", "none"}, c.FailOn) {
		return c, errors.New("fail_on must be high, medium, low or none")
	}
	for i, s := range c.Suppressions {
		if key, err := validateSuppression(s, known); err != nil {
			line := suppressionLine(data, i, key)
			issue := fmt.Errorf("suppression %d: %w", i+1, err)
			return c, &fieldError{issue, line, issue.Error()}
		}
		c.Suppressions[i].Source = "config"
	}
	return c, nil
}

// A caller-supplied policy may show the original field name. A repository
// policy is untrusted. Only the location and our own guidance enter a report.
type fieldError struct {
	error
	line int
	hint string
}

func configError(err error) error {
	if errors.Is(err, io.EOF) {
		return errors.New("empty policy file. Add YAML settings or use {} for the defaults")
	}
	var fields *yaml.TypeError
	if !errors.As(err, &fields) || len(fields.Errors) == 0 {
		return fmt.Errorf("policy: %w", err)
	}
	const policyKeys = "Use fail_on, targets, include, exclude or suppressions"
	const entryKeys = "Use rule, repo, path, subject, owner, reason or expires"
	first := fields.Errors[0]
	var line int
	_, _ = fmt.Sscanf(first, "line %d:", &line)
	hint := "Check the YAML structure and field types"
	switch {
	case strings.HasSuffix(first, "not found in type policy.Config"):
		hint = "Unknown policy key. " + policyKeys
	case strings.HasSuffix(first, "not found in type model.Suppression"):
		hint = "Unknown suppression key. " + entryKeys
	}
	names := strings.NewReplacer(
		"not found in type policy.Config", "is unknown. "+policyKeys,
		"not found in type model.Suppression", "is unknown. "+entryKeys,
		"[]model.Suppression", "a list of suppressions",
		"model.Suppression", "a suppression",
		"policy.Config", "a policy mapping",
	)
	return &fieldError{fmt.Errorf("policy: %s", names.Replace(strings.Join(fields.Errors, "\n"))), line, hint}
}

func policyGap(file string, err error) model.Gap {
	gap := model.Gap{Kind: "policy", Path: file, Reason: "invalid repository suppression file"}
	var field *fieldError
	if errors.As(err, &field) {
		gap.Line = field.line
		gap.Reason = field.hint
	}
	return gap
}

// Decode locations only when a valid YAML document fails a semantic check.
// Keep strict KnownFields decoding on the normal path. An omitted key points
// to the entry that needs it. Never guess a line for an indirect YAML alias.
func suppressionLine(data []byte, index int, key string) int {
	var doc struct {
		Entries []yaml.Node `yaml:"suppressions"`
	}
	if yaml.Unmarshal(data, &doc) != nil || index >= len(doc.Entries) {
		return 0
	}
	entry := doc.Entries[index]
	if entry.Kind != yaml.MappingNode {
		return 0
	}
	for i := 0; i < len(entry.Content); i += 2 {
		if entry.Content[i].Value == key {
			return entry.Content[i].Line
		}
	}
	return entry.Line
}

func validateSuppression(s model.Suppression, known map[string]bool) (string, error) {
	if !known[s.Rule] {
		return "rule", errors.New("unknown suppression rule, see 'lockjaw rules'")
	}
	if strings.TrimSpace(s.Owner) == "" {
		return "owner", errors.New("owner is required")
	}
	if strings.TrimSpace(s.Reason) == "" {
		return "reason", errors.New("reason is required")
	}
	if _, err := time.Parse(time.DateOnly, s.Expires); err != nil {
		return "expires", errors.New("expires must be YYYY-MM-DD")
	}
	return "", nil
}

type Exception struct {
	Value model.Suppression
	Line  int
}

var inline = regexp.MustCompile(`(?:^|\s)(?:#|//)\s*lockjaw:ignore\s+(LJ-[A-Z]+-[0-9]{3})\s+reason="([^"]+)"\s+owner="([^"]+)"\s+expires=(\d{4}-\d{2}-\d{2})\s*$`)

// Exceptions never inherits targets, filters or gate settings from scanned bytes.
func Exceptions(s model.Snapshot, known map[string]bool) ([]Exception, []model.Gap) {
	var out []Exception
	var gaps []model.Gap
	for _, p := range slices.Sorted(maps.Keys(s.Files)) {
		b := s.Files[p]
		if p == ".lockjaw.yaml" {
			config, err := ParseConfig(b, known)
			if err != nil {
				gaps = append(gaps, policyGap(p, err))
				continue
			}
			for _, v := range config.Suppressions {
				v.Source = p
				out = append(out, Exception{Value: v})
			}
			continue
		}
		if !bytes.Contains(b, []byte("lockjaw:ignore")) {
			continue
		}
		for i, line := range strings.Split(string(b), "\n") {
			if !strings.Contains(line, "lockjaw:ignore") {
				continue
			}
			m := inline.FindStringSubmatch(line)
			if m != nil {
				v := model.Suppression{Rule: m[1], Reason: m[2], Owner: m[3], Expires: m[4], Path: p, Source: "inline"}
				if _, err := validateSuppression(v, known); err == nil {
					n := i + 1
					if strings.TrimSpace(line[:strings.Index(line, m[0])]) == "" {
						n++
					}
					out = append(out, Exception{v, n})
					continue
				}
			}
			gaps = append(gaps, model.Gap{Kind: "policy", Path: p, Line: i + 1, Reason: "invalid inline suppression"})
		}
	}
	return out, gaps
}

type Entry struct {
	Fingerprint  string `json:"fingerprint"`
	Severity     string `json:"severity"`
	RulesVersion string `json:"rules_version"`
	Rule         string `json:"rule,omitempty"`
	Repository   string `json:"repository,omitempty"`
	Path         string `json:"path,omitempty"`
	Line         int    `json:"line,omitempty"`
}
type Baseline struct {
	Schema  string  `json:"schema"`
	Entries []Entry `json:"entries"`
}

func Record(r model.Report) Baseline {
	b := Baseline{"lockjaw/baseline/v1", []Entry{}}
	for _, f := range r.Findings {
		b.Entries = append(b.Entries, Entry{
			Fingerprint: f.Fingerprint, Severity: f.Severity, RulesVersion: r.RulesVersion,
			Rule: f.Rule, Repository: f.Repo.Label(), Path: f.Path, Line: f.Line,
		})
	}
	return b
}
func ParseBaseline(data []byte) (map[string]string, error) {
	var b Baseline
	if json.Unmarshal(data, &b) != nil || b.Schema != "lockjaw/baseline/v1" || b.Entries == nil {
		return nil, errors.New("expected a lockjaw/baseline/v1 document")
	}
	m := make(map[string]string, len(b.Entries))
	for _, e := range b.Entries {
		digest, err := hex.DecodeString(e.Fingerprint)
		if err != nil || len(digest) != 32 || model.Rank(e.Severity) == 0 || e.RulesVersion == "" || m[e.Fingerprint] != "" {
			return nil, errors.New("invalid or duplicate baseline entry")
		}
		m[e.Fingerprint] = e.Severity
	}
	return m, nil
}

type Policy struct {
	Config   Config
	Options  model.Options
	Baseline map[string]string
	Today    string
}

// AcceptanceDigest compares the effective baseline and trusted suppression
// inputs without serializing their paths or uploading their contents.
// encoding/json sorts map keys. Suppression order determines the last match.
func (p Policy) AcceptanceDigest(trusted map[string][]Exception) string {
	if len(p.Baseline) == 0 && len(p.Config.Suppressions) == 0 && len(trusted) == 0 {
		return ""
	}
	data, _ := json.Marshal(struct {
		Baseline     map[string]string      `json:"baseline,omitempty"`
		Suppressions []model.Suppression    `json:"suppressions,omitempty"`
		Repository   map[string][]Exception `json:"repository,omitempty"`
	}{p.Baseline, p.Config.Suppressions, trusted})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func applies(s model.Suppression, f model.Finding) bool {
	return s.Rule == f.Rule && (s.Repo == "" || s.Repo == f.Repo.Label()) && (s.Path == "" || s.Path == f.Path) && (s.Subject == "" || s.Subject == f.Subject)
}

func (p Policy) Apply(f *model.Finding, repo []Exception) bool {
	identity, _ := json.Marshal([]string{f.Rule, f.Repo.Key(), f.Path, f.Subject})
	f.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(identity))
	var active, expired, untrusted *model.Suppression
	consider := func(s model.Suppression, trusted bool) {
		if !applies(s, *f) {
			return
		}
		switch {
		case !trusted:
			untrusted = &s
		case s.Expires < p.Today:
			expired = &s
		default:
			active = &s
		}
	}
	for _, s := range repo {
		if s.Line == 0 || s.Line == f.Line {
			consider(s.Value, p.Options.TrustRepoSuppressions)
		}
	}
	for _, s := range p.Config.Suppressions {
		consider(s, true)
	}
	d, gate := Decide(f.Severity, f.Preview, ForFinding(p.Options, *f), p.Baseline[f.Fingerprint], active != nil, expired != nil, untrusted != nil)
	f.Disposition = d
	switch {
	case expired != nil:
		f.Suppression = expired
	case active != nil:
		f.Suppression = active
	default:
		f.Suppression = untrusted
	}
	return gate
}
