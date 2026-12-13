package rules

import (
	"cmp"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/go-version"

	"github.com/Excoriate/lockjaw/internal/extract"
)

func hashicorp(source string) bool { return publisher(source) == "hashicorp" }
func publisher(source string) string {
	p := strings.Split(source, "/")
	if len(p) < 2 {
		return ""
	}
	return p[len(p)-2]
}

func locked(d *extract.Directory, p extract.Provider, staged bool) bool {
	if d == nil || !d.Lock || staged {
		return false
	}
	var constraint version.Constraints
	if strings.TrimSpace(p.Constraint) != "" {
		var err error
		constraint, err = version.NewConstraint(p.Constraint)
		if err != nil {
			return false
		}
	}
	for _, l := range d.Locks {
		if l.Name != p.Source {
			continue
		}
		if v, err := version.NewVersion(l.Value); err == nil && constraint.Check(v) {
			return true
		}
	}
	return false
}

func exposed(d *extract.Directory, staged bool) bool {
	if d == nil {
		return false
	}
	for _, p := range d.Providers {
		if hashicorp(p.Source) && extract.Classify(p.Constraint) != "EXACT" && !locked(d, p, staged) {
			return true
		}
	}
	return false
}

func wide(class string) bool {
	switch class {
	case "MISSING", "UNBOUNDED", "EXCLUSION_ONLY", "INVALID":
		return true
	}
	return false
}
func grade(class string, hc, root, protected, example bool) string {
	if !root {
		if hc && wide(class) {
			return "LOW"
		}
		return "INFO"
	}
	if protected || example {
		return "LOW"
	}
	if wide(class) || class == "MINOR_FLOAT" {
		return "HIGH"
	}
	if !hc {
		return "LOW"
	}
	return "MEDIUM"
}

func examplePath(dir string) bool {
	for _, part := range strings.Split(strings.ToLower(dir), "/") {
		switch part {
		case "examples", "example", "tests", "test", "templates", "template":
			return true
		}
	}
	return false
}

func (j *judgment) directories() bool {
	j.localCycles()
	byDir := map[string][]site{}
	for _, s := range j.sites {
		byDir[s.dir] = append(byDir[s.dir], s)
	}
	roots := false
	ignored := map[extract.At]string{}
	for _, dir := range slices.Sorted(maps.Keys(j.f.Dirs)) {
		d := j.f.Dirs[dir]
		for _, m := range d.Modules {
			j.module(m)
		}
		for _, l := range d.Locks {
			j.selected = append(j.selected, Selection{Publisher: publisher(l.Name), Source: l.Name, Version: l.Value, Path: l.Path, Line: l.Line})
		}
		sites := byDir[dir]
		root := d.Unit || d.Backend || d.ProviderConfig || d.RootHint || len(sites) > 0
		roots = roots || root
		example := examplePath(dir)
		for _, s := range sites {
			if !examplePath(s.at.Path) && !strings.Contains(strings.ToLower(s.job), "test") {
				example = false
			}
		}
		match := ignoredBy(j.f.Ignore, dir)
		if match.Path != "" {
			level := "LOW"
			if root && !example {
				level = "MEDIUM"
				if !d.Lock {
					level = "HIGH"
				}
			}
			if ignored[match] == "" || level == "HIGH" || level == "MEDIUM" && ignored[match] == "LOW" {
				ignored[match] = level
			}
		}
		if len(sites) == 0 {
			sites = []site{{dir: dir}}
		}
		if root {
			j.root(dir, d, sites, example)
		}
		for _, p := range d.Providers {
			// A lock covers the declaration once only if it reaches every
			// invocation. Retain the highest-risk witness in the report.
			s := sites[0]
			for _, candidate := range sites {
				if candidate.staged || !s.staged && !candidate.readonly && s.readonly {
					s = candidate
				}
			}
			j.provider(d, p, s, root, example, match.Path != "")
		}
	}
	for _, at := range slices.SortedFunc(maps.Keys(ignored), func(a, b extract.At) int { return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line)) }) {
		j.add("PROV-003", ignored[at], at, ".terraform.lock.hcl", "effective Git ignore rule excludes provider locks", nil)
	}
	return roots
}

// Only lock-dependent grades rely on the staging assumption.
func (s site) describeLock(x map[string]string, d *extract.Directory, protected bool) {
	switch {
	case s.staged:
		x["lock"] = "undetermined after staging"
		x["assumed"] = "true"
	case protected:
		x["lock"] = "matching provider"
	case d.Lock:
		x["lock"] = "missing or incompatible provider entry"
	default:
		x["lock"] = "none"
	}
}

func describeRoot(x map[string]string, d *extract.Directory, s site) {
	if d.Backend || d.Unit || s.command != "" {
		return
	}
	switch {
	case d.ProviderConfig:
		x["root_basis"] = "provider block (inferred)"
	case d.RootHint:
		x["root_basis"] = "variable or state filename (inferred)"
	}
}

func (j *judgment) provider(d *extract.Directory, p extract.Provider, s site, root, example, ignored bool) {
	class := extract.Classify(p.Constraint)
	protected := locked(d, p, s.staged)
	sel := Selection{Publisher: publisher(p.Source), Source: p.Source, Path: p.Path, Line: p.Line, Constraint: p.Constraint}
	if class == "EXACT" {
		sel.Version = strings.TrimSpace(strings.TrimPrefix(p.Constraint, "="))
		j.selected = append(j.selected, sel)
		return
	}
	if !protected {
		j.selected = append(j.selected, sel)
	}
	x := s.exposure()
	s.describeLock(x, d, protected)
	id := "PROV-010"
	x["scope"] = "module"
	if root {
		id = "PROV-001"
		x["scope"] = "root"
		describeRoot(x, d, s)
	}
	if example {
		x["scope"] = "example"
	}
	x["class"] = class
	x["source"] = p.Source
	x["constraint"] = cmp.Or(p.Constraint, "absent")
	if class == "INVALID" {
		x["constraint"] = "invalid"
	}
	if d.Lock && ignored {
		x["force-added"] = "true"
	}
	if j.f.Repo.Platform == "local" {
		x["tracked"] = "unknown (working tree)"
	}
	grade := grade(class, hashicorp(p.Source), root, protected, example)
	j.add(id, grade, p.At, p.Source, p.Name+" "+x["constraint"]+" · lock "+x["lock"], x)
}

func (j *judgment) root(dir string, d *extract.Directory, sites []site, example bool) {
	if !d.Lock && len(d.Providers) > 0 {
		level := "MEDIUM"
		for _, p := range d.Providers {
			if extract.Classify(p.Constraint) != "EXACT" {
				level = "HIGH"
			}
		}
		if example {
			level = "LOW"
		}
		x := sites[0].exposure()
		describeRoot(x, d, sites[0])
		j.add("PROV-002", level, d.At, dir, "provider lock absent from "+dir, x)
	}
	if d.Unit && !d.Lock {
		level := "MEDIUM"
		evidence := "Terragrunt unit lacks its own lock"
		for _, m := range d.Modules {
			if m.Name != "terragrunt" {
				continue
			}
			if !local(m.Source) {
				level = "HIGH"
				evidence += " · remote or unresolved module"
				break
			}
			target := j.f.Dirs[path.Join(dir, m.Source)]
			if target == nil {
				level = "HIGH"
				j.gap(m.At, "module", "Terragrunt local module is unavailable")
				break
			}
			for _, p := range target.Providers {
				if extract.Classify(p.Constraint) != "EXACT" {
					level = "HIGH"
					evidence += " · " + p.Name + " has a loose constraint"
					break
				}
			}
		}
		j.add("PROV-004", level, d.At, dir, evidence, sites[0].exposure())
	}
	for _, s := range sites {
		if s.ci && exposed(d, s.staged) {
			id := "PROV-007"
			if s.origin != nil {
				id = "TMPL-002"
			}
			x := s.executionExposure()
			s.describeLock(x, d, false)
			j.add(id, "HIGH", s.at, s.subject(), "automation can select a new HashiCorp provider in "+dir, x)
		}
	}
	required := d.Required
	if len(required) == 0 && !d.Unit {
		required = []extract.Value{{At: d.At, Name: "terraform"}}
	}
	for _, v := range required {
		class := extract.Classify(v.Value)
		if class == "EXACT" {
			continue
		}
		witness := sites[0]
		for _, s := range sites {
			if !s.pinned {
				witness = s
				break
			}
		}
		level := "LOW"
		if !witness.pinned && (wide(class) || class == "MINOR_FLOAT") {
			level = "MEDIUM"
		}
		x := witness.exposure()
		x["class"] = class
		j.add("CORE-007", level, v.At, dir, "required_version is "+strings.ToLower(strings.ReplaceAll(class, "_", " ")), x)
	}
	j.implicit(dir, d, sites)
}

func (j *judgment) implicit(root string, d *extract.Directory, sites []site) {
	declared := map[string]bool{}
	for _, p := range d.Providers {
		declared[p.Source] = true
	}
	seen := map[string]bool{}
	queue := []string{root}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		if seen[dir] {
			continue
		}
		seen[dir] = true
		child := j.f.Dirs[dir]
		for _, v := range child.Uses {
			// Provider local names are scoped to a module. Resolve the
			// declared address before attempting prefix inference.
			src, constraint := "", ""
			for _, provider := range child.Providers {
				if provider.Name == v.Name {
					src = provider.Source
					constraint = provider.Constraint
					break
				}
			}
			if src == "" {
				if inferred, ok := prefixes[v.Name]; ok {
					src = extract.Address(inferred, "")
				}
			}
			if src == "" || declared[src] {
				continue
			}
			protected := true
			s := sites[0]
			for _, site := range sites {
				if !locked(d, extract.Provider{Source: src, Constraint: constraint}, site.staged) {
					protected = false
					s = site
					break
				}
			}
			level := "MEDIUM"
			if !protected {
				level = "HIGH"
				j.selected = append(j.selected, Selection{Publisher: publisher(src), Source: src, Constraint: constraint, Path: v.Path, Line: v.Line})
			}
			x := s.exposure()
			s.describeLock(x, d, protected)
			x["source"] = src
			j.add("PROV-005", level, v.At, src, "root "+root+" omits "+v.Name+" used by "+v.Value, x)
		}
		for _, m := range child.Modules {
			if !local(m.Source) {
				continue
			}
			next := path.Join(dir, m.Source)
			if j.f.Dirs[next] == nil {
				j.gap(m.At, "module", "local child module is unavailable")
				continue
			}
			queue = append(queue, next)
		}
	}
}

// A negation cannot restore a file under an excluded parent. For each
// ancestor, evaluate per-directory rules from shallowest to deepest. The
// last match at a given depth wins.
func ignoredBy(rules []extract.Value, dir string) extract.At {
	name := path.Join(dir, ".terraform.lock.hcl")
	parts := strings.Split(name, "/")
	for i := range parts {
		target := strings.Join(parts[:i+1], "/")
		match := extract.At{}
		depth := -1
		for _, rule := range rules {
			base := path.Dir(rule.Path)
			rel := target
			if base != "." {
				if !strings.HasPrefix(target, base+"/") {
					continue
				}
				rel = strings.TrimPrefix(target, base+"/")
			}
			d := strings.Count(rule.Path, "/")
			if d < depth {
				continue
			}
			pattern := strings.TrimPrefix(rule.Value, "!")
			if strings.HasSuffix(pattern, "/") && i == len(parts)-1 {
				continue
			}
			pattern = strings.TrimSuffix(pattern, "/")
			if !strings.Contains(pattern, "/") {
				rel = path.Base(rel)
			}
			pattern = strings.TrimPrefix(pattern, "/")
			if !glob(pattern, rel) {
				continue
			}
			depth = d
			match = rule.At
			if strings.HasPrefix(rule.Value, "!") {
				match = extract.At{}
			}
		}
		if match.Path != "" {
			return match
		}
	}
	return extract.At{}
}

func glob(pattern, name string) bool {
	if !strings.Contains(pattern, "**") {
		ok, _ := path.Match(pattern, name)
		return ok
	}
	parts := strings.Split(name, "/")
	ok := make([]bool, len(parts)+1)
	ok[0] = true
	for _, p := range strings.Split(pattern, "/") {
		if p == "**" {
			for i := range parts {
				ok[i+1] = ok[i] || ok[i+1]
			}
			continue
		}
		for i := len(parts) - 1; i >= 0; i-- {
			m, _ := path.Match(p, parts[i])
			ok[i+1] = ok[i] && m
		}
		ok[0] = false
	}
	return ok[len(parts)]
}

// A module reached twice through siblings is legal. Only a back edge to
// the active traversal path indicates a cycle.
func (j *judgment) localCycles() {
	active, complete := map[string]bool{}, map[string]bool{}
	var visit func(string)
	visit = func(dir string) {
		if complete[dir] {
			return
		}
		active[dir] = true
		for _, m := range j.f.Dirs[dir].Modules {
			if !local(m.Source) {
				continue
			}
			next := path.Join(dir, m.Source)
			if active[next] {
				j.gap(m.At, "module", "cycle in local module sources")
				continue
			}
			if j.f.Dirs[next] != nil {
				visit(next)
			}
		}
		delete(active, dir)
		complete[dir] = true
	}
	for _, dir := range slices.Sorted(maps.Keys(j.f.Dirs)) {
		visit(dir)
	}
}
