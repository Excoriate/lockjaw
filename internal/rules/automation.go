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

// The declared entry point identifies a baseline subject. The command can
// live in a different file included locally at the same revision.
type templateSource struct {
	subject, repo, ref, commit string
}

type site struct {
	at, consumed                                 extract.At
	origin                                       *templateSource
	dir, job, source, command                    string
	pinned, readonly, staged, missingVersion, ci bool
	container                                    bool
}
type install struct {
	source string
	pinned bool
}

// Installation and staging flow forward only through inline steps of the same
// job. A named job or reusable workflow always gets a fresh runner.
type runner struct {
	container *containerBinding
	installs  map[string]install
	stage     string
}

// An Azure job template can use a container declared by its caller. Bind
// the image in the declaring pipeline and grade it once after all its jobs.
type containerBinding struct {
	at    extract.At
	image string
	runs  bool
}

type context struct {
	missingVersion bool
	containers     map[string]*containerBinding
	origin         *templateSource
	job, dir       string
	env            map[string]string
	runner         *runner
	caller         extract.At
	include        extract.At
	chain          []string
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
		} else if v == extract.Required && p.ADO && strings.EqualFold(k, "terraformVersion") && ctx.include.Path != "" {
			ctx.missingVersion = true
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
			ctx.containers[alias] = &containerBinding{at: location(ctx, resource.At), image: expand(resource.Value, env)}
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
		var directImage *containerBinding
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
			case "service":
				name := expand(s.Name, vars)
				// Azure grades a named resource once at its declaration.
				if !p.ADO || c.containers[name] == nil {
					j.image(at, name, "pipeline", false)
				}
			case "container":
				j.image(at, expand(s.Name, vars), "pipeline", false)
			case "checkout":
				j.checkout(s.Ref, at)
			case "image":
				name := expand(s.Name, vars)
				binding := c.containers[name]
				if binding == nil {
					directImage = &containerBinding{at: at, image: name}
					binding = directImage
				}
				c.runner.container = binding
				if digest.MatchString(binding.image) {
					tool := cmp.Or(imageTool(binding.image), "*")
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
				j.run(at, s, c, vars, p)
			case "precommit":
				j.precommit(at, c)
			default:
				j.command(s, at)
				if s.Kind == "download" && !s.Conditional {
					c.runner.installs[s.Name] = install{"download", exact(s.Version) && s.Verification == "literal"}
				}
			}
		}
		if directImage != nil {
			j.image(directImage.at, directImage.image, "pipeline", directImage.runs)
		}
	}
	for _, alias := range slices.Sorted(maps.Keys(p.Containers)) {
		resource := ctx.containers[alias]
		j.image(resource.at, resource.image, "pipeline", resource.runs)
	}
}

func location(c context, at extract.At) extract.At {
	if c.caller.Path != "" {
		return c.caller
	}
	return at
}

var variable = regexp.MustCompile(`\$\(\s*([\w.-]+)\s*\)|\$\{\{\s*([\w.-]+)\s*\}\}|\$\{([\w.-]+)\}|\$([\w.]+)`)

func unresolved(s string) bool {
	return strings.ContainsAny(s, "$\x60") || strings.Contains(s, "{{") || strings.Contains(s, extract.Required)
}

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

func (j *judgment) run(at extract.At, s extract.Step, c context, env map[string]string, p extract.Pipeline) {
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
	// A nested workflow may run on its own runner. Only the current runner's
	// container is evidence for this command.
	container := c.runner.container
	if container != nil {
		container.runs = true
	}
	site := site{
		at: at, consumed: s.At, dir: dir, job: c.job, source: i.source, command: s.Version,
		pinned: i.pinned, origin: c.origin, container: container != nil,
		staged: c.runner.stage != "", missingVersion: c.missingVersion, ci: true,
	}
	for _, v := range strings.Fields(flags) {
		key, value, _ := strings.Cut(strings.Trim(v, "'\""), "=")
		if key == "-lockfile" || key == "--lockfile" {
			site.readonly = strings.Trim(value, "'\"") == "readonly"
		}
	}
	j.sites = append(j.sites, site)
	if p.ADO && !j.ado {
		j.add("META-003", "INFO", at, "TF_CLI_ARGS", "Azure pipeline UI and variable group values are outside this scan", nil)
		j.ado = true
	}
	upgrading := s.Version == "init" && upgrade(flags)
	if upgrading {
		j.add("PROV-006", "HIGH", at, c.job+"/"+dir, "automation requests provider upgrades", site.executionExposure())
	}
	if i.source == "" {
		id, level := "CORE-004", "HIGH"
		x := site.executionExposure()
		x["tool"] = s.Name
		why := "no prior " + s.Name + " installation in this job"
		if site.origin != nil {
			id, level = "TMPL-006", "MEDIUM"
		} else if container != nil && s.Name == "terraform" && container.image != "" &&
			!unresolved(container.image) && !strings.ContainsAny(container.image, "@?= ") && !productImage(container.image) {
			x["job_image"], _ = imageSubject(container.image)
			x["image_site"] = container.at.Path + ":" + strconv.Itoa(container.at.Line)
			why = "the job image has no pinned digest and no separate installation establishes the Terraform CLI version"
		}
		j.add(id, level, at, site.subject(), why, x)
	}
	if s.Version != "init" {
		return
	}
	// Reusable templates run in the caller's checkout. Only require the
	// named directory where this scan can bind it to a specific checkout.
	standalone := p.ADO && !p.Direct && len(p.Params) > 0 && c.include.Path == ""
	var consumers []string
	if site.origin == nil && (!site.readonly || j.f.Dirs[dir] == nil) {
		consumers = j.consumers(s.Path)
	}
	if dir != "?" && dir != "." && j.f.Dirs[dir] == nil && (site.origin != nil || !standalone && len(consumers) == 0) {
		j.gap(at, "directory", "no Terraform configuration found in init directory "+dir+". Check the checkout root or generated files.")
	}
	if site.readonly || site.origin != nil {
		return
	}
	if len(consumers) > 0 {
		j.add("PROV-009", "MEDIUM", at, c.job, "init can update locks for "+strings.Join(consumers, ", "), site.executionExposure())
		return
	}
	// A template signature alone cannot establish cross-repository use.
	// Explicit upgrades already have a decision independent of the caller.
	if !upgrading && standalone && j.f.Dirs[dir] == nil {
		j.gap(at, "template", "init lacks -lockfile=readonly and has no known caller or root. Scan the consuming pipelines with this template.")
	}
}

func (j *judgment) consumers(file string) []string {
	var names []string
	for r, res := range j.idx {
		if r.File == file && res.Facts != nil && res.Facts.Repo.Key() == j.f.Repo.Key() && res.Facts.Commit == j.f.Commit && res.Caller.Key() != j.f.Repo.Key() {
			names = append(names, res.Caller.Label())
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func (s site) subject() string {
	invocation := s.job + "/" + s.dir
	if s.origin != nil {
		return s.origin.subject + " " + invocation
	}
	return invocation
}

func (s site) exposure() map[string]string {
	x := map[string]string{"directory": s.dir, "job": s.job, "install": cmp.Or(s.source, "agent image"), "readonly": strconv.FormatBool(s.readonly), "template": strconv.FormatBool(s.origin != nil)}
	if s.container && s.source == "" {
		x["install"] = "job container without a verified tool pin"
	}
	if s.at.Path != "" {
		x["site"] = s.at.Path + ":" + strconv.Itoa(s.at.Line)
		x["command"] = s.command
		if src := s.origin; src != nil {
			file := path.Join(src.repo, s.consumed.Path)
			if src.ref != "" {
				file += "@" + src.ref
				x["ref"] = src.ref
			}
			x["consumed"] = file + ":" + strconv.Itoa(s.consumed.Line)
			x["commit"] = src.commit
		}
	}
	return x
}

// Missing required input prevents this invocation from compiling. The
// caller's own declarations still stand even when this invocation is blocked.
func (s site) executionExposure() map[string]string {
	x := s.exposure()
	if s.missingVersion {
		x["contingent"] = "true"
		x["missing_input"] = "terraformVersion"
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
