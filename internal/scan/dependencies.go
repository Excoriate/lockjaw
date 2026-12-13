package scan

import (
	"cmp"
	"encoding/hex"
	"io/fs"
	"path"
	"slices"
	"strings"
	"unicode"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/rules"
)

// The resolution index also contains transitive requests. Only references
// extracted from this scanned revision belong to this caller's inventory.
func dependencies(v observation, index rules.Index) []model.Dependency {
	f := v.facts
	if len(f.Refs) == 0 {
		return nil
	}
	lock := callerLock(v)
	repo := f.Repo
	repo.URL, repo.Branch = "", ""
	rows := make([]model.Dependency, 0, len(f.Refs))
	for _, r := range f.Refs {
		d := model.Dependency{
			Repo: repo, Lock: lock, Path: r.Path, Line: r.Line, Kind: r.Kind, Platform: r.Platform,
			Source: path.Join(r.Org, r.Project, r.Name), File: r.File, Ref: r.Raw, Status: "unresolved",
		}
		if r.AzureResource && r.Raw == "" {
			d.DefaultRef = requested(r).ref
		}
		fillResolution(&d, index[r])
		// Dropping a row here could make a check of every declared ref
		// succeed despite a conflicting reference in an unsafe path.
		if r.Line < 1 || !dependencyPath(r.Path) {
			d.Path, d.Line, d.Status = "[redacted]", max(1, r.Line), "incomplete"
		}
		if r.File != "" && !dependencyPath(r.File) {
			d.File, d.Status = "[redacted]", "incomplete"
		}
		if r.Project != "" && (r.Project == "." || !dependencyPath(r.Project)) {
			d.Source, d.Status = "[redacted]", "incomplete"
		}
		rows = append(rows, d)
	}
	slices.SortFunc(rows, func(a, b model.Dependency) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Platform, b.Platform), cmp.Compare(a.Source, b.Source), cmp.Compare(a.File, b.File), cmp.Compare(a.Ref, b.Ref))
	})
	return slices.Compact(rows)
}

// Existence in the caller's selected files says nothing about whether an
// invocation receives a usable lock. Even a malformed lock is a file.
func callerLock(v observation) string {
	if v.coverage.Read != "complete" {
		return "unknown"
	}
	found := "tracked"
	if v.facts.Repo.Platform == "local" {
		found = "present"
	}
	for _, d := range v.facts.Dirs {
		if d.Lock {
			return found
		}
	}
	for _, gap := range v.facts.Gaps {
		if gap.Kind == "parse" && path.Base(gap.Path) == ".terraform.lock.hcl" {
			return found
		}
	}
	return "absent"
}

// Organization, repository and revision have already passed extract.Ref's
// grammar. Keep URL components, substitutions and control text out of paths.
func dependencyPath(s string) bool {
	return fs.ValidPath(s) && !strings.ContainsAny(s, "\\:?%#$`@{}=") && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) < 0
}

func fillResolution(d *model.Dependency, res rules.Resolution) {
	if res.PinOnly {
		d.Status = "pin-only"
		return
	}
	target := res.Facts
	if target == nil || target.Commit == "" {
		return
	}
	d.Commit = target.Commit
	d.Status = "incomplete"
	// Reading a SHA through the API does not make it a supported Azure
	// repository resource ref. Git modules can select the same commit.
	if (d.Kind == "template" || d.Kind == "checkout") && len(d.Ref) == 40 {
		if _, err := hex.DecodeString(d.Ref); err == nil {
			return
		}
	}
	switch d.Kind {
	case "checkout":
	case "module":
		if target.Dirs[d.File] == nil {
			return
		}
	default:
		if _, ok := target.Pipelines[d.File]; !ok {
			if d.Kind != "action" {
				return
			}
			alternate := strings.TrimSuffix(d.File, ".yml") + ".yaml"
			if _, ok := target.Pipelines[alternate]; !ok {
				return
			}
			d.File = alternate
		}
	}
	if res.Reason != "" {
		return
	}
	for _, gap := range target.Gaps {
		if d.Kind == "checkout" || gap.Path == d.File || d.Kind == "module" && path.Dir(gap.Path) == d.File {
			return
		}
	}
	d.Status = "resolved"
}
