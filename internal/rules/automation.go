package rules

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Excoriate/lockjaw/internal/extract"
)

type site struct {
	consumed                               extract.At
	reference                              string
	at                                     extract.At
	dir, job, source, command              string
	pinned, readonly, staged, template, ci bool
}
type install struct {
	source string
	pinned bool
}

// Installation and staging flow forward only through inline steps of the same
// job. A named job or reusable workflow always gets a fresh runner.
type runner struct {
	installs map[string]install
	stage    string
}

// An Azure job template can use a container declared by its caller. Bind
// the image in the declaring pipeline and grade it once after all its jobs.
type containerBinding struct {
	image string
	runs  bool
}

type context struct {
	containers map[string]*containerBinding
	reference  string
	job, dir   string
	env        map[string]string
	runner     *runner
	caller     extract.At
	include    extract.At
	chain      []string
}

func (j *judgment) automation() {
	for _, s := range j.f.Scripts {
		if s.Kind != "run" {
			continue
		}
		dir := path.Clean(expand(s.Dir, s.Env))
		if unresolved(dir) {
			j.gap(s.At, "directory", "script working directory cannot be bound")
			continue
		}
		i := j.source(context{}, s.Name, dir)
		j.sites = append(j.sites, site{at: s.At, dir: dir, job: "script", source: i.source, pinned: i.pinned, command: s.Version})
	}
	local := map[string]bool{}
	for _, p := range j.f.Pipelines {
		for _, job := range p.Jobs {
			for _, step := range job.Steps {
				if step.Kind == "include" && step.Ref.Platform == "" && !j.f.Pipelines[step.Ref.File].Direct {
					local[step.Ref.File] = true
				}
			}
		}
	}
	// Start at entry points. A component containing only local cycles has
	// no entry point, so visit any files still unseen in a second pass.
	visited := map[string]bool{}
	for _, pass := range []bool{false, true} {
		for _, file := range slices.Sorted(maps.Keys(j.f.Pipelines)) {
			if local[file] != pass || visited[file] && !j.f.Pipelines[file].Direct {
				continue
			}
			j.pipeline(&j.f, file, context{}, nil, visited)
		}
	}
}

func (j *judgment) pipeline(f *extract.Facts, file string, ctx context, args map[string]string, visited map[string]bool) {
	if f == &j.f {
		visited[file] = true
	}
	key := f.Repo.Key() + "\x00" + f.Commit + "\x00" + file
	if len(ctx.chain) > 5 || slices.Contains(ctx.chain, key) {
		j.gap(location(ctx, extract.At{Path: file, Line: 1}), "reference", "template cycle or depth limit of five")
		return
	}
	ctx.chain = append(slices.Clone(ctx.chain), key)
	p, ok := f.Pipelines[file]
	if !ok {
		j.gap(ctx.caller, "reference", "consumed template or action file is absent")
		return
	}
	if ctx.caller.Path != "" {
		for _, gap := range f.Gaps {
			if gap.Path == file {
				j.gap(ctx.caller, "reference", "consumed file could not be fully analyzed")
				break
			}
		}
		for _, marker := range f.Hosted {
			if marker.Path == file {
				j.hosted(ctx.caller, marker.Marker, marker.Explicit)
			}
		}
	}
	env := map[string]string{}
	maps.Copy(env, ctx.env)
	params := p.Params
	if ctx.include.Path == "" && p.Dispatch != nil {
		params = p.Dispatch
	}
	for k, v := range params {
		if a, ok := args[k]; ok {
			v = a
		}
		if v == extract.Required && p.ADO && strings.EqualFold(k, "terraformVersion") && ctx.include.Path != "" {
			j.add("CORE-009", "MEDIUM", ctx.include, ctx.job+"/"+cmp.Or(ctx.dir, "."), "template requires terraformVersion without a default", nil)
		}
		env["parameters."+k] = v
		env["inputs."+k] = v
	}
	j.variables(f, ctx, env, p.VariableFiles)
	maps.Copy(env, p.Env)
	if ctx.caller.Path != "" {
		for _, img := range f.Images {
			if img.Path == file && !jobImage(p, img) {
				j.image(ctx.caller, expand(img.Value, env), img.Name, false)
			}
		}
	}
	for _, r := range p.Resources {
		at := location(ctx, extract.At{Path: r.Path, Line: r.Line})
		j.reference("TMPL-001", r, at, referenceName(r, false), false, false)
	}
	if len(p.Containers) > 0 {
		inherited := ctx.containers
		ctx.containers = make(map[string]*containerBinding, len(inherited)+len(p.Containers))
		maps.Copy(ctx.containers, inherited)
		for alias, resource := range p.Containers {
			ctx.containers[alias] = &containerBinding{image: expand(resource.Value, env)}
		}
	}
	for _, job := range p.Jobs {
		if enabled, _ := j.enabled(job.Guards, env, ctx); !enabled {
			continue
		}
		c := ctx
		if ctx.runner == nil || !job.Inline {
			c.runner = &runner{installs: map[string]install{}}
			c.job = cmp.Or(job.Name, "default")
		}
		c.dir = cmp.Or(job.Dir, c.dir)
		c.env = maps.Clone(env)
		j.variables(f, c, c.env, job.VariableFiles)
		maps.Copy(c.env, job.Env)
		start := len(j.sites)
		var image *extract.Step
		var resource *containerBinding
		for i := range job.Steps {
			s := job.Steps[i]
			enabled, unknown := j.enabled(s.Guards, c.env, c)
			if !enabled {
				continue
			}
			s.Conditional = s.Conditional || unknown
			j.steps++
			if j.steps > 100000 {
				j.gap(location(c, s.At), "reference", "job expansion limit reached")
				return
			}
			at := location(c, s.At)
			vars := maps.Clone(c.env)
			maps.Copy(vars, s.Env)
			s.Version = expand(s.Version, vars)
			if s.Relative && c.dir != "" {
				s.Dir = path.Join(c.dir, s.Dir)
			}
			switch s.Kind {
			case "container":
				s.Name = expand(s.Name, vars)
				j.command(s, at)
			case "checkout":
				j.checkout(s.Ref, at)
			case "image":
				s.Name = expand(s.Name, vars)
				if resource = c.containers[s.Name]; resource != nil {
					s.Name = resource.image
				}
				image = &s
				if digest.MatchString(s.Name) {
					tool := cmp.Or(imageTool(s.Name), "*")
					c.runner.installs[tool] = install{"pinned image", true}
				}
			case "include":
				params := map[string]string{}
				for k, v := range s.Args {
					params[k] = expand(v, vars)
				}
				j.include(f, s, c, params, visited)
			case "install":
				j.installer(s, at, c)
			case "staging":
				c.runner.stage = at.Path + ":" + strconv.Itoa(at.Line)
			case "run":
				j.run(at, s, c, vars, p.ADO)
			case "precommit":
				j.precommit(at, c)
			default:
				j.command(s, at)
				if s.Kind == "download" && !s.Conditional {
					c.runner.installs[s.Name] = install{"download", exact(s.Version) && s.Verification == "literal"}
				}
			}
		}
		if resource != nil {
			resource.runs = resource.runs || len(j.sites) > start
		} else if image != nil {
			j.image(location(c, image.At), image.Name, "pipeline", len(j.sites) > start)
		}
	}
	for _, alias := range slices.Sorted(maps.Keys(p.Containers)) {
		resource := ctx.containers[alias]
		j.image(location(ctx, p.Containers[alias].At), resource.image, "pipeline", resource.runs)
	}
}

func location(c context, at extract.At) extract.At {
	if c.caller.Path != "" {
		return c.caller
	}
	return at
}

var variable = regexp.MustCompile(`\$\(\s*([\w.-]+)\s*\)|\$\{\{\s*([\w.-]+)\s*\}\}|\$\{([\w.-]+)\}|\$([\w.]+)`)

func unresolved(s string) bool { return strings.ContainsAny(s, "$\x60") || strings.Contains(s, "{{") }

func expand(s string, env map[string]string) string {
	if s == "" {
		return s
	}
	for range 5 {
		left := 8192
		next := variable.ReplaceAllStringFunc(s, func(raw string) string {
			m := variable.FindStringSubmatch(raw)
			k := cmp.Or(m[1], m[2], m[3], m[4])
			k = strings.TrimPrefix(strings.TrimPrefix(k, "variables."), "env.")
			if k == "Build.SourcesDirectory" || k == "System.DefaultWorkingDirectory" || k == "GITHUB_WORKSPACE" || k == "github.workspace" {
				return "."
			}
			if v, ok := env[k]; ok {
				left -= len(v)
				if left < 0 {
					return raw
				}
				return v
			}
			return raw
		})
		if next == s || len(next) > 8192 {
			return s
		}
		s = next
	}
	return s
}
func upgrade(flags string) bool {
	requested := false
	for _, v := range strings.Fields(flags) {
		key, value, hasValue := strings.Cut(strings.Trim(v, "'\""), "=")
		if key == "-upgrade" || key == "--upgrade" {
			requested = true
			if hasValue {
				if b, err := strconv.ParseBool(strings.Trim(value, "'\"")); err == nil {
					requested = b
				}
			}
		}
	}
	return requested
}

func (j *judgment) installer(s extract.Step, at extract.At, c context) {
	v := s.Version
	j.binary(at, s.Name, v)
	if !exact(v) {
		grade, why := "MEDIUM", "installer version is unresolved or loose"
		switch {
		case v == "" || strings.EqualFold(v, "latest"):
			grade, why = "HIGH", "installer selects the latest release"
		case v == extract.Required:
			grade, why = "LOW", "caller must provide a version"
		case unresolved(v):
			j.gap(at, "expression", "installer version cannot be resolved")
		}
		j.add("CORE-001", grade, at, c.job+"/"+cmp.Or(s.Dir, c.dir, "."), why, nil)
	}
	if !s.Conditional {
		c.runner.installs[s.Name] = install{"installer", exact(v)}
	}
}

func (j *judgment) source(c context, tool, dir string) install {
	if c.runner != nil {
		if i, ok := c.runner.installs[tool]; ok {
			return i
		}
		if i, ok := c.runner.installs["*"]; ok {
			return i
		}
	}
	for {
		for _, v := range j.f.Versions {
			if v.Name == tool && path.Dir(v.Path) == dir {
				return install{v.Path, exact(v.Value)}
			}
		}
		if dir == "." || dir == "/" || dir == ".." {
			break
		}
		dir = path.Dir(dir)
	}
	return install{}
}

func (j *judgment) run(at extract.At, s extract.Step, c context, env map[string]string, ado bool) {
	dir := cmp.Or(s.Dir, c.dir, ".")
	dir = path.Clean(expand(dir, env))
	if unresolved(dir) || strings.HasPrefix(dir, "/") || dir == ".." || strings.HasPrefix(dir, "../") {
		j.gap(at, "directory", "working directory cannot be bound to the scanned tree")
		dir = "?"
	}
	flags := expand(strings.Join([]string{env["TF_CLI_ARGS"], env["TF_CLI_ARGS_"+s.Version], s.Flags}, " "), env)
	if unresolved(flags) {
		j.gap(at, "expression", "Terraform arguments cannot be fully resolved")
	}
	if c.runner.stage != "" {
		j.gap(at, "lineage", "effective lock undetermined after artifact boundary at "+c.runner.stage)
	}
	i := j.source(c, s.Name, dir)
	site := site{at: at, consumed: s.At, dir: dir, job: c.job, source: i.source, command: s.Version, pinned: i.pinned, template: c.caller.Path != "", reference: c.reference, staged: c.runner.stage != "", ci: true}
	for _, v := range strings.Fields(flags) {
		key, value, _ := strings.Cut(strings.Trim(v, "'\""), "=")
		if key == "-lockfile" || key == "--lockfile" {
			site.readonly = strings.Trim(value, "'\"") == "readonly"
		}
	}
	j.sites = append(j.sites, site)
	if ado && !j.ado {
		j.add("META-003", "INFO", at, "TF_CLI_ARGS", "Azure pipeline UI and variable group values are outside this scan", nil)
		j.ado = true
	}
	if s.Version == "init" && upgrade(flags) {
		j.add("PROV-006", "HIGH", at, c.job+"/"+dir, "automation requests provider upgrades", site.exposure())
	}
	if i.source == "" {
		id, level := "CORE-004", "HIGH"
		if site.template {
			id, level = "TMPL-006", "MEDIUM"
		}
		j.add(id, level, at, site.subject(), "no prior "+s.Name+" installation in this job", site.exposure())
	}
	if s.Version == "init" && !site.readonly && !site.template {
		var consumers []string
		for r, res := range j.idx {
			if r.File == s.Path && res.Facts != nil && res.Facts.Repo.Key() == j.f.Repo.Key() && res.Facts.Commit == j.f.Commit && res.Caller.Key() != j.f.Repo.Key() {
				consumers = append(consumers, res.Caller.Label())
			}
		}
		if len(consumers) > 0 {
			slices.Sort(consumers)
			j.add("PROV-009", "MEDIUM", at, c.job, "init can update locks for "+strings.Join(slices.Compact(consumers), ", "), site.exposure())
		}
	}
}

func (s site) subject() string {
	invocation := s.job + "/" + s.dir
	if s.reference != "" {
		return s.reference + " " + invocation
	}
	return invocation
}

func (s site) exposure() map[string]string {
	x := map[string]string{"directory": s.dir, "job": s.job, "install": cmp.Or(s.source, "agent image"), "readonly": strconv.FormatBool(s.readonly), "template": strconv.FormatBool(s.template)}
	if s.at.Path != "" {
		x["site"] = s.at.Path + ":" + strconv.Itoa(s.at.Line)
		x["command"] = s.command
		if s.reference != "" {
			x["consumed"] = s.reference + ":" + strconv.Itoa(s.consumed.Line)
		}
	}
	return x
}

func (j *judgment) precommit(at extract.At, c context) {
	if !j.f.PreCommit {
		return
	}
	// A hook starts its own executable. A version file does not establish
	// that pre-commit selected the corresponding version manager or shims.
	if !c.runner.installs["terraform"].pinned && !c.runner.installs["*"].pinned {
		j.add("CORE-006", "MEDIUM", at, c.job+"/"+cmp.Or(c.dir, "."), "pre-commit hooks have no pinned Terraform binary", nil)
	}
	if j.f.Validate {
		for _, dir := range slices.Sorted(maps.Keys(j.f.Dirs)) {
			if exposed(j.f.Dirs[dir], false) {
				j.add("PROV-008", "HIGH", at, c.job+"/"+dir, "validation may initialize unlocked directory "+dir, nil)
			}
		}
	}
}
