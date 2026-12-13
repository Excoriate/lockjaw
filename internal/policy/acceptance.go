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
		return c, fmt.Errorf("policy: %w", err)
	}
	if !errors.Is(d.Decode(new(any)), io.EOF) {
		return c, errors.New("policy must be one YAML document")
	}
	if c.FailOn != "" && !slices.Contains([]string{"high", "medium", "low", "none"}, c.FailOn) {
		return c, errors.New("fail_on must be high, medium, low or none")
	}
	for i, s := range c.Suppressions {
		if err := valid(s, known); err != nil {
			return c, fmt.Errorf("suppression %d: %w", i+1, err)
		}
		c.Suppressions[i].Source = "config"
	}
	return c, nil
}

func valid(s model.Suppression, known map[string]bool) error {
	if !known[s.Rule] {
		return errors.New("unknown suppression rule, see 'lockjaw rules'")
	}
	if strings.TrimSpace(s.Reason) == "" || strings.TrimSpace(s.Owner) == "" {
		return errors.New("reason and owner are required")
	}
	if _, err := time.Parse(time.DateOnly, s.Expires); err != nil {
		return errors.New("expires must be YYYY-MM-DD")
	}
	return nil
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
				gaps = append(gaps, model.Gap{Kind: "policy", Path: p, Reason: "invalid repository suppression file"})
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
				if valid(v, known) == nil {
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
}
type Baseline struct {
	Schema  string  `json:"schema"`
	Entries []Entry `json:"entries"`
}

func Record(r model.Report) Baseline {
	b := Baseline{"lockjaw/baseline/v1", []Entry{}}
	for _, f := range r.Findings {
		b.Entries = append(b.Entries, Entry{f.Fingerprint, f.Severity, r.RulesVersion})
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
