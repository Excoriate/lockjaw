// Package registry checks selected releases against a publisher's compromise
// window. A scan shares one Client across its serial repository evaluations.
package registry

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/go-version"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/rules"
)

// Window includes both named UTC days. The exclusive upper bound avoids
// rounding the final day's subsecond timestamps.
type Window struct {
	publisher    string
	start, until time.Time
}

var label = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func Parse(text string) (Window, error) {
	publisher, dates, _ := strings.Cut(text, ":")
	from, to, _ := strings.Cut(dates, "..")
	start, err1 := time.Parse(time.DateOnly, from)
	end, err2 := time.Parse(time.DateOnly, to)
	if !label.MatchString(publisher) || err1 != nil || err2 != nil || start.Year() < 1 || start.After(end) {
		return Window{}, errors.New("expected publisher:YYYY-MM-DD..YYYY-MM-DD with ordered UTC dates")
	}
	return Window{strings.ToLower(publisher), start, end.AddDate(0, 0, 1)}, nil
}

type release struct {
	version   *version.Version
	published time.Time
}

var errNoRelease = errors.New("no matching release in the complete version list")

// Resolve before checking dates. A newer stable release outside the window
// must displace an older match inside it, regardless of publication order.
func resolve(list []release, input rules.Selection) (release, error) {
	if input.Version != "" {
		want, err := version.NewVersion(input.Version)
		if err != nil {
			return release{}, errors.New("invalid selection")
		}
		key := want.String()
		for _, r := range list {
			if r.version.String() == key {
				return r, nil
			}
		}
		return release{}, errNoRelease
	}

	var constraint version.Constraints
	if raw := strings.TrimSpace(input.Constraint); raw != "" {
		var err error
		constraint, err = version.NewConstraint(raw)
		if err != nil {
			return release{}, errors.New("invalid version constraint")
		}
	}
	var best release
	ambiguous := false
	for _, r := range list {
		if r.version.Prerelease() != "" || !constraint.Check(r.version) {
			continue
		}
		if best.version == nil || r.version.GreaterThan(best.version) {
			best, ambiguous = r, false
		} else if r.version.Equal(best.version) {
			ambiguous = true // Distinct builds can have equal precedence.
		}
	}
	if best.version == nil {
		return release{}, errNoRelease
	}
	if ambiguous {
		return release{}, errors.New("multiple releases share the highest matching version")
	}
	return best, nil
}

// Evaluate also returns gaps so filtering a finding cannot hide incomplete
// coverage. Identical selections in one file share a baseline identity.
func (c *Client) Evaluate(ctx context.Context, repo model.Repo, inputs []rules.Selection) ([]model.Finding, []model.Gap) {
	var findings []model.Finding
	var gaps []model.Gap
	seen := make(map[[3]string]bool)
	for _, input := range inputs {
		if !strings.EqualFold(input.Publisher, c.window.publisher) || input.Binary && input.Version == "" {
			continue
		}
		r, err := c.lookup(ctx, input)
		f := c.window.judge(repo, input, r, err)
		key := [3]string{f.Path, f.Rule, f.Subject}
		if f.Rule == "" || seen[key] {
			continue
		}
		seen[key] = true
		findings = append(findings, f)
		if err != nil {
			gaps = append(gaps, model.Gap{Kind: "registry", Path: f.Path, Line: f.Line, Reason: f.Evidence})
		}
	}
	return findings, gaps
}

func (w Window) judge(repo model.Repo, input rules.Selection, r release, err error) model.Finding {
	f := model.Finding{Repo: repo, Path: input.Path, Line: input.Line, Subject: input.Source, Exposure: map[string]string{"publisher": w.publisher}}
	switch {
	case err != nil:
		f.Rule, f.Severity = "LJ-WIN-003", "MEDIUM"
		state := "Undetermined"
		if errors.Is(err, errNoRelease) {
			state = "NotFound"
		}
		f.Exposure["state"] = state
		if errors.Is(err, errSource) {
			// A malformed address can contain credentials. Keep a stable
			// identity for the gap without echoing its raw contents.
			f.Subject = fmt.Sprintf("unsupported source %.6x", sha256.Sum256([]byte(input.Source)))
		}
		if r.version != nil {
			f.Subject += "@" + r.version.String()
		} else if v, e := version.NewVersion(input.Version); e == nil {
			f.Subject += "@" + v.String()
		}
		f.Evidence = fmt.Sprintf("%s publish date %s (%s)", f.Subject, state, err)
	case r.published.Before(w.start) || !r.published.Before(w.until):
		return model.Finding{}
	default:
		v := r.version.String()
		when := r.published.UTC().Format(time.RFC3339Nano)
		f.Subject += "@" + v
		f.Exposure["version"], f.Exposure["published_at"] = v, when
		f.Rule, f.Severity = "LJ-WIN-001", "HIGH"
		f.Evidence = fmt.Sprintf("%s published %s", f.Subject, when)
		if input.Version == "" {
			f.Rule = "LJ-WIN-002"
			f.Evidence += " (newest matching stable release)"
		}
	}
	for _, rule := range rules.Catalog() {
		if rule.ID == f.Rule {
			f.Name, f.Fix = rule.Name, rule.Fix
			break
		}
	}
	return f
}
