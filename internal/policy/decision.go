// Package policy decides whether callers must act on the unfiltered evidence.
package policy

import (
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

// Complete requires affirmative evidence at each independent coverage boundary.
// The coordinator reserves rows before scheduling work, including on interruption.
func Complete(targets []model.Target, coverage []model.Coverage) bool {
	if len(targets) == 0 {
		return false
	}
	remaining := make(map[string]int, len(targets))
	for _, t := range targets {
		if _, duplicate := remaining[t.Target]; duplicate || t.Discovery != "complete" || t.Repos.Discovered < 0 {
			return false
		}
		remaining[t.Target] = t.Repos.Discovered
	}
	seen := make(map[[2]string]bool, len(coverage))
	for _, c := range coverage {
		key := [2]string{c.Target, c.Repo.Key()}
		if c.Repo.ID != "" && seen[key] {
			return false
		}
		seen[key] = true
		if remaining[c.Target] <= 0 || len(c.Gaps) > 0 || len(c.Missing) > 0 {
			return false
		}
		remaining[c.Target]--
		if c.Read == "skipped" && c.Analysis == "not-applicable" {
			continue
		}
		if c.Read != "complete" || c.Analysis != "complete" {
			return false
		}
	}
	for _, n := range remaining {
		if n != 0 {
			return false
		}
	}
	return true
}

// Exit uses the same precedence before publication and after the writer closes.
func Exit(usage, authFailed, cancelled, deliveryFailed, complete, allowPartial, gating bool) int {
	switch {
	case usage:
		return 2
	case authFailed:
		return 3
	case cancelled:
		return 130
	case deliveryFailed:
		return 5
	case !complete && !allowPartial:
		return 4
	case gating:
		return 1
	default:
		return 0
	}
}

func Decide(severity string, preview bool, opts model.Options, baselineSeverity string, trustedActive, trustedExpired, untrusted bool) (string, bool) {
	switch {
	case strings.EqualFold(opts.FailOn, "none") || model.Rank(severity) < model.Rank(opts.FailOn) || preview && !opts.Preview:
		return "reported", false
	case trustedExpired:
		return "expired", true
	case trustedActive:
		return "suppressed", false
	case baselineSeverity != "" && model.Rank(severity) <= model.Rank(baselineSeverity):
		return "accepted", false
	case untrusted:
		return "suppressed-untrusted", true
	default:
		return "gating", true
	}
}

// ForFinding applies an explicit gate boundary before the ordinary threshold
// and trust checks. Scope is never inferred from a display filter.
func ForFinding(opts model.Options, f model.Finding) model.Options {
	if (opts.GateScope == "terraform" || opts.GateScope == "hygiene") && opts.GateScope != f.ReviewScope() {
		opts.FailOn = "none"
	}
	return opts
}
