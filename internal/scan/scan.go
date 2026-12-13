package scan

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
	"github.com/Excoriate/lockjaw/internal/registry"
	"github.com/Excoriate/lockjaw/internal/rules"
)

type Run struct {
	Plan     Plan
	Version  string
	Now      time.Time
	Policy   policy.Policy
	Registry *registry.Client
	Notify   func(model.Progress)
}

func (run Run) Execute(ctx context.Context) model.Report {
	start := time.Now()
	notify := run.Notify
	if notify == nil {
		notify = func(model.Progress) {}
	}
	p := run.Plan
	inv := p.Discover(ctx, notify)
	r := model.Report{
		Schema: model.Schema, LockjawVersion: run.Version, RulesVersion: model.RulesVersion, ExtractorVersion: model.ExtractorVersion,
		GeneratedAt: run.Now.UTC().Format(time.RFC3339), Options: run.Policy.Options,
		Targets: inv.Targets, Coverage: inv.Rows, Findings: []model.Finding{}, Dependencies: []model.Dependency{},
		Summary: model.Summary{GateScope: run.Policy.Options.GateScope, Gate: run.Policy.Options.FailOn, BySeverity: map[string]int{"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}},
	}
	known := map[string]bool{}
	for _, def := range rules.Catalog() {
		known[def.ID] = true
	}
	observations := p.readAll(ctx, inv, known, notify)
	trusted := map[string][]policy.Exception{}
	if run.Policy.Options.TrustRepoSuppressions {
		for key, observation := range observations {
			if len(observation.exceptions) > 0 {
				trusted[key] = observation.exceptions
			}
		}
	}
	r.Options.AcceptanceDigest = run.Policy.AcceptanceDigest(trusted)
	idx := p.resolve(ctx, inv, observations, notify)
	for i, k := range slices.Sorted(maps.Keys(observations)) {
		v := observations[k]
		if v.facts == nil {
			continue
		}
		r.Dependencies = append(r.Dependencies, dependencies(v, idx)...)
		findings, gaps, inputs := rules.Assess(*v.facts, idx)
		if run.Registry != nil {
			more, missing := run.Registry.Evaluate(ctx, v.coverage.Repo, inputs)
			findings = append(findings, more...)
			gaps = append(gaps, missing...)
		}
		c := v.coverage
		if c.NoInputs && r.Options.RequireInputs {
			c.Gaps = append(c.Gaps, model.Gap{Kind: "no-inputs", Reason: "No supported files. Check the checkout and working directory."})
		}
		c.Gaps = append(c.Gaps, gaps...)
		c.Analysis = "complete"
		seen := map[string]bool{}
		for j := range findings {
			f := &findings[j]
			f.Repo = c.Repo
			f.Partial = c.Read == "partial"
			if f.Line < 1 {
				f.Line = 1
			}
			if f.Exposure == nil {
				f.Exposure = map[string]string{}
			}
			if run.Policy.Apply(f, v.exceptions) {
				r.Summary.Gating++
			}
			if seen[f.Fingerprint] {
				c.Gaps = append(c.Gaps, model.Gap{Kind: "ambiguous-subject", Path: f.Path, Line: f.Line, Reason: "multiple findings share a baseline identity"})
			}
			seen[f.Fingerprint] = true
			r.Summary.BySeverity[f.Severity]++
		}
		if len(c.Gaps) > 0 {
			c.Analysis = "incomplete"
			slices.SortFunc(c.Gaps, func(a, b model.Gap) int {
				return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Reason, b.Reason))
			})
			c.Gaps = slices.Compact(c.Gaps)
		}
		v.coverage = c
		observations[k] = v
		r.Findings = append(r.Findings, findings...)
		notify(model.Progress{Stage: "Evaluating", Platform: c.Repo.Platform, Name: c.Repo.Display(), Done: i + 1, Total: len(observations), Calls: p.stats().Calls, Coverage: &c, Findings: findings})
	}
	targets := map[string]*model.Target{}
	for i := range r.Targets {
		targets[r.Targets[i].Target] = &r.Targets[i]
	}
	for i, c := range r.Coverage {
		if c.Read != "pending" {
			continue
		}
		v, ok := observations[c.Repo.Key()]
		if !ok {
			c.Read = "failed"
			c.Reason = reason(ctx, "no read result")
			r.Coverage[i] = c
			continue
		}
		v.coverage.Target = c.Target
		r.Coverage[i] = v.coverage
		if v.facts != nil {
			targets[c.Target].Repos.Judged++
		}
	}
	slices.SortFunc(r.Findings, model.Compare)
	slices.SortFunc(r.Targets, func(a, b model.Target) int { return cmp.Compare(a.Target, b.Target) })
	r.Stats = p.stats()
	if run.Registry != nil {
		addStats(&r.Stats, run.Registry.Stats())
	}
	r.Stats.DurationMS = time.Since(start).Milliseconds()
	r.Summary.CoverageComplete = policy.Complete(r.Targets, r.Coverage)
	r.Summary.ExitCode = policy.Exit(false, inv.AuthFailed, ctx.Err() == context.Canceled, false, r.Summary.CoverageComplete, r.Options.AllowPartial, r.Summary.Gating > 0)
	return r
}
