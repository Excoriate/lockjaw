package rules

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/extract"
)

var sha = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
var versionTag = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+)*(?:[-+][[:alnum:].-]+)?$`)

var safeRef = regexp.MustCompile(`^[[:alnum:]_./+-]+$`)

func referenceName(r extract.Ref, withFile bool) string {
	name := path.Join(r.Org, r.Project, r.Name)
	if withFile && r.File != "" {
		file := r.File
		if r.Kind == "action" {
			file = path.Dir(file)
		}
		name = path.Join(name, file)
	}
	if safeRef.MatchString(r.Raw) {
		name += "@" + r.Raw
	}
	return name
}

// PinnedAction identifies an immutable step declaration. A reusable workflow
// defines jobs of its own and still needs the target file for coverage.
func PinnedAction(r extract.Ref) bool {
	return r.Platform == "gh" && r.Kind == "action" && sha.MatchString(r.Raw)
}

func refKind(raw string) string {
	switch {
	case unresolved(raw):
		return "expression"
	case sha.MatchString(raw):
		return "commit"
	case strings.HasPrefix(raw, "refs/tags/") || versionTag.MatchString(raw):
		return "tag"
	case raw == "":
		return "none"
	default:
		return "branch"
	}
}

func (j *judgment) reference(id string, r extract.Ref, at extract.At, subject string, runs, exposed bool) {
	k := refKind(r.Raw)
	// A version-shaped Azure short name can resolve to a branch. Only a
	// qualified tag warrants the lower grade for repository resources.
	if id == "TMPL-001" && versionTag.MatchString(r.Raw) {
		k = "unqualified"
	}
	if k == "expression" {
		j.gap(at, "reference", "reference depends on an unresolved expression")
		return
	}
	if k == "commit" {
		if id == "TMPL-001" {
			j.gap(at, "reference", "Azure repository resources cannot select a commit SHA")
		}
		return
	}
	level := "MEDIUM"
	if k == "tag" && !runs {
		level = "LOW"
	}
	if k != "tag" && exposed {
		level = "HIGH"
	}
	x := map[string]string{"reference": k}
	if safeRef.MatchString(r.Raw) {
		x["ref"] = r.Raw
	}
	if runs {
		x["execution"] = "Terraform"
		if id == "TMPL-007" {
			x["execution"] = "HashiCorp action"
		}
	}
	if res := j.idx[r]; res.Facts != nil {
		x["commit"] = res.Facts.Commit
	}
	j.add(id, level, at, subject, k+" reference selects mutable code", x)
}

func (j *judgment) resolve(r extract.Ref, at extract.At) *extract.Facts {
	if refKind(r.Raw) == "expression" || unresolved(r.File) {
		j.gap(at, "reference", "reference depends on an unresolved expression")
		return nil
	}
	res := j.idx[r]
	if res.PinOnly {
		return nil
	}
	if res.Reason != "" || res.Facts == nil || res.Facts.Commit == "" {
		j.gap(at, "reference", cmp.Or(res.Reason, "consumed revision is unavailable"))
		if res.Facts == nil || res.Facts.Commit == "" {
			return nil
		}
	}
	for _, g := range res.Facts.Gaps {
		if g.Path == r.File || r.Kind == "module" && path.Dir(g.Path) == r.File || r.Kind == "checkout" {
			j.gap(at, "reference", "consumed file could not be fully analyzed")
			break
		}
	}
	return res.Facts
}

func (j *judgment) checkout(r extract.Ref, at extract.At) {
	f := j.resolve(r, at)
	runs, unsafe := false, false
	if f != nil {
		for _, d := range f.Dirs {
			runs = true
			unsafe = unsafe || !d.Lock || exposed(d, false)
		}
	}
	j.reference("TMPL-001", r, at, referenceName(r, false), runs, unsafe)
}

func (j *judgment) include(from *extract.Facts, s extract.Step, c context, args map[string]string, visited map[string]bool) {
	r := s.Ref
	at := location(c, s.At)
	external := r.Platform != ""
	target := from
	if external {
		target = j.resolve(r, at)
	}
	action := strings.ToLower(r.Org + "/" + r.Name)
	subject := referenceName(r, true)
	tool := actions[action]
	otherHashicorp := r.Kind == "action" && strings.EqualFold(r.Org, "hashicorp") && (tool == "" || r.File != "action.yml")
	if otherHashicorp {
		j.reference("TMPL-007", r, at, subject, true, true)
	}
	if r.Kind == "action" && tool != "" && r.File == "action.yml" {
		j.reference("TMPL-003", r, at, subject, true, true)
		v := cmp.Or(args["terraform_version"], args["tofu_version"], args["terragrunt_version"], args["tg_version"])
		if action == "hashicorp/setup-terraform" {
			v = args["terraform_version"]
			if !exact(v) {
				j.add("TMPL-004", "HIGH", at, subject, "setup-terraform does not select one exact release", nil)
				if unresolved(v) {
					j.gap(at, "expression", "setup action version cannot be resolved")
				}
			}
		}
		j.binary(at, tool, v)
		if !s.Conditional {
			c.runner.installs[tool] = install{"setup action", exact(v)}
		}
	}
	start := len(j.sites)
	if target != nil {
		c.include = at
		file := r.File
		if r.Kind == "action" {
			if _, ok := target.Pipelines[file]; !ok {
				file = strings.TrimSuffix(file, ".yml") + ".yaml"
			}
		}
		if r.Kind == "workflow" {
			// A reusable workflow creates new jobs with separate runners.
			c.runner = nil
			c.env = nil
			c.dir = ""
		} else if s.Conditional {
			c.runner = &runner{installs: maps.Clone(c.runner.installs), stage: c.runner.stage, container: c.runner.container}
		}
		if external {
			c.caller = at
			c.origin = &templateSource{subject: subject, repo: target.Repo.Display(), commit: target.Commit}
			if safeRef.MatchString(r.Raw) {
				c.origin.ref = r.Raw
			}
		}
		if _, ok := target.Pipelines[file]; !ok && !external {
			j.gap(at, "reference", "local template is absent")
			return
		}
		j.pipeline(target, file, c, args, visited)
	}
	if !external {
		return
	}
	runs, unsafe := len(j.sites) > start, false
	for _, site := range j.sites[start:] {
		if !site.pinned || exposed(j.f.Dirs[site.dir], site.staged) {
			unsafe = true
		}
	}
	switch r.Kind {
	case "template":
		if from == &j.f {
			at = extract.At{Path: r.Path, Line: r.Line}
		}
		j.reference("TMPL-001", r, at, referenceName(r, false), runs, unsafe)
	case "workflow":
		if runs || target == nil || target.Pipelines[r.File].Jobs == nil {
			j.reference("TMPL-005", r, at, subject, runs, runs)
		}
	case "action":
		if tool == "" && runs && !otherHashicorp {
			j.reference("TMPL-003", r, at, subject, true, true)
		}
	}
}

func local(src string) bool {
	return strings.HasPrefix(src, "./") || strings.HasPrefix(src, "../") || src == "."
}
func (j *judgment) module(m extract.Module) {
	if extract.IsGit(m.Source) {
		subject := "git::" + m.Ref.Org + "/" + m.Ref.Name
		if m.Ref.Platform == "ado" {
			subject = "git::" + m.Ref.Org + "/" + m.Ref.Project + "/" + m.Ref.Name
		}
		if m.Ref.Platform == "" {
			subject = "git::" + m.Name
		}
		if m.Ref.File != "." && m.Ref.File != "" {
			subject += "//" + m.Ref.File
		}
		j.reference("MOD-001", m.Ref, m.At, subject, true, true)
		j.followModule(nil, m.Ref, m.At, nil)
		return
	}
	if local(m.Source) {
		if j.f.Dirs[path.Join(path.Dir(m.Path), m.Source)] == nil {
			j.gap(m.At, "module", "local child module is unavailable")
		}
		return
	}
	if unresolved(m.Source) || m.Name == "terragrunt" {
		return
	}
	source, _, _ := strings.Cut(m.Source, "//")
	if n := strings.Count(source, "/"); n != 2 && n != 3 {
		if source != "" {
			j.gap(m.At, "module", "module source could not be classified")
		}
		return
	}
	if strings.ContainsAny(source, "?@#=") {
		j.gap(m.At, "module", "invalid registry module address")
		return
	}
	if extract.Classify(m.Version) == "EXACT" {
		return
	}
	level := "MEDIUM"
	if m.Version == "" {
		level = "HIGH"
	}
	j.add("MOD-002", level, m.At, source, "registry module has no exact version", map[string]string{"class": extract.Classify(m.Version)})
}

func (j *judgment) followModule(f *extract.Facts, r extract.Ref, at extract.At, chain []string) {
	if len(chain) >= 5 {
		j.gap(at, "reference", "module depth limit of five")
		return
	}
	if f == nil {
		f = j.resolve(r, at)
	}
	if f == nil {
		return
	}
	for _, g := range f.Gaps {
		if path.Dir(g.Path) == r.File {
			j.gap(at, "reference", "consumed file could not be fully analyzed")
			break
		}
	}
	key := f.Repo.Key() + "\x00" + f.Commit + "\x00" + r.File
	if slices.Contains(chain, key) {
		j.gap(at, "reference", "module cycle")
		return
	}
	d := f.Dirs[r.File]
	if d == nil {
		j.gap(at, "reference", "module directory missing at the consumed revision")
		return
	}
	for _, m := range d.Modules {
		if extract.IsGit(m.Source) || local(m.Source) {
			j.steps++
			if j.steps > 100000 {
				j.gap(at, "reference", "module expansion limit reached")
				return
			}
			if local(m.Source) {
				j.followModule(f, extract.Ref{File: path.Join(r.File, m.Source)}, at, append(chain, key))
			} else {
				j.followModule(nil, m.Ref, at, append(chain, key))
			}
		}
	}
}
