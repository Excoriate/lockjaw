package extract

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"
)

func get(n *yaml.Node, keys ...string) *yaml.Node {
	for _, key := range keys {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		var child *yaml.Node
		for i := 0; i < len(n.Content); i += 2 {
			if strings.EqualFold(n.Content[i].Value, key) {
				child = n.Content[i+1]
				break
			}
		}
		n = child
	}
	return n
}
func val(n *yaml.Node, keys ...string) string {
	if c := get(n, keys...); c != nil {
		return c.Value
	}
	return ""
}
func items(n *yaml.Node) []*yaml.Node {
	if n == nil {
		return nil
	}
	return n.Content
}
func fields(n *yaml.Node) map[string]string {
	m := map[string]string{}
	if n == nil {
		return m
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i < len(n.Content); i += 2 {
			if key := n.Content[i].Value; !privateField(key) {
				m[key] = n.Content[i+1].Value
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if k := val(c, "name"); k != "" && !privateField(k) {
				m[k] = val(c, "value")
			}
		}
	}
	return m
}

func variables(n *yaml.Node) map[string]string {
	m := fields(get(n, "variables"))
	maps.Copy(m, fields(get(n, "env")))
	return m
}

func parameters(n *yaml.Node) map[string]string {
	m := map[string]string{}
	if n == nil {
		return m
	}
	if n.Kind == yaml.SequenceNode {
		for _, c := range n.Content {
			if k := val(c, "name"); k != "" && !privateField(k) {
				if get(c, "default") == nil {
					m[k] = Required
				} else {
					m[k] = val(c, "default")
				}
			}
		}
	} else {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i].Value, n.Content[i+1]
			if privateField(k) {
				continue
			}
			if v.Kind == yaml.MappingNode {
				m[k] = val(v, "default")
				if val(v, "required") == "true" && get(v, "default") == nil {
					m[k] = Required
				}
			} else {
				m[k] = v.Value
			}
		}
	}
	return m
}

const Required = "\x00required"

// Helm charts also use jobs, steps and extends. Require workflow structure
// before treating the document's images as pipeline dependencies.
func workflowDocument(root *yaml.Node) bool {
	if get(root, "extends", "template") != nil || get(root, "resources", "repositories") != nil ||
		get(root, "resources", "containers") != nil || get(root, "stages") != nil {
		return true
	}
	if steps := get(root, "steps"); steps != nil && steps.Kind == yaml.SequenceNode {
		if len(steps.Content) == 0 {
			return true
		}
		for _, step := range steps.Content {
			if step.Kind == yaml.MappingNode || strings.HasPrefix(step.Value, "${{") {
				return true
			}
		}
	}
	for _, job := range items(get(root, "jobs")) {
		if len(job.Content) == 2 && strings.HasPrefix(job.Content[0].Value, "${{") {
			return true
		}
		if get(job, "job") != nil || get(job, "deployment") != nil || get(job, "template") != nil ||
			get(job, "runs-on") != nil || get(job, "uses") != nil || get(job, "container") != nil ||
			get(job, "services") != nil || strings.HasPrefix(job.Value, "${{") {
			return true
		}
		if steps := get(job, "steps"); steps != nil && steps.Kind == yaml.SequenceNode {
			return true
		}
	}
	return false
}

// A variables template can supply inputs to a pipeline without running a job.
// Other YAML documents may have the same keys alongside application settings.
func variableTemplate(root *yaml.Node) bool {
	if root.Kind != yaml.MappingNode || len(root.Content) == 0 {
		return false
	}
	for i := 0; i < len(root.Content); i += 2 {
		key := root.Content[i].Value
		if !strings.EqualFold(key, "variables") && !strings.EqualFold(key, "parameters") {
			return false
		}
	}
	return true
}

func (f *Facts) yaml(file string, b []byte) {
	if f.helm(file, b) {
		return
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			f.Gap(At{file, 1}, "parse", "invalid YAML syntax")
			return
		}
		if len(doc.Content) == 0 {
			continue
		}
		root := doc.Content[0]
		ghFile := strings.HasPrefix(file, ".github/workflows/") || path.Base(file) == "action.yml" || path.Base(file) == "action.yaml"
		gh := ghFile || get(root, "on") != nil
		workflow := ghFile || workflowDocument(root)
		pipeline := workflow || variableTemplate(root)
		imageScope := "app"
		if workflow {
			imageScope = "pipeline"
		}
		f.walk(file, root, pipeline, imageScope, 0, "")
		if !pipeline {
			continue
		}
		p := Pipeline{ADO: !gh, Env: variables(root), Params: parameters(get(root, "parameters"))}
		if gh {
			p.Params = parameters(get(root, "on", "workflow_call", "inputs"))
			p.Direct = directTrigger(get(root, "on"))
			if get(root, "on", "workflow_dispatch") != nil {
				p.Dispatch = parameters(get(root, "on", "workflow_dispatch", "inputs"))
			}
			if get(root, "inputs") != nil {
				p.Params = parameters(get(root, "inputs"))
			}
			src := string(b)
			if strings.Contains(src, "dependabot") && (strings.Contains(src, "--auto") || strings.Contains(src, "enable-pull-request-automerge") || strings.Contains(src, "automerge-action")) {
				f.AutoMerge = true
			}
		}
		if p.ADO {
			p.Direct = get(root, "trigger") != nil || get(root, "pr") != nil || get(root, "schedules") != nil
			p.Containers = f.containerResources(file, root)
		}
		resources := map[string]Ref{}
		for _, v := range items(get(root, "resources", "repositories")) {
			a := val(v, "repository")
			r := Ref{AzureResource: true, Path: file, Line: v.Line, Raw: val(v, "ref"), Kind: "checkout", Platform: "ado", Org: f.Repo.Org, Project: f.Repo.Project, Name: val(v, "name")}
			if left, right, ok := strings.Cut(r.Name, "/"); ok {
				r.Project, r.Name = left, right
			}
			if strings.EqualFold(val(v, "type"), "github") {
				r.Platform, r.Org, r.Project = "gh", r.Project, ""
			}
			if !repoName(r.Platform, r.Name) || strings.ContainsAny(r.Project, ":/\\$") {
				f.Gap(At{file, v.Line}, "reference", "repository identifier is dynamic or unsupported")
				r.Name = ""
			}
			resources[a] = r
		}
		dir := val(root, "defaults", "run", "working-directory")
		if get(root, "steps") != nil || get(root, "extends") != nil || get(root, "runs") != nil {
			job := f.job(file, Job{Name: "default", Inline: true}, dir, root, resources)
			p.Jobs = append(p.Jobs, job)
		}
		p.VariableFiles = f.variableFiles(file, root, resources)
		for _, section := range append([]entry{{node: root}}, f.entries(file, get(root, "stages"), nil)...) {
			jobs := get(section.node, "jobs")
			if jobs == nil {
				if get(section.node, "template") != nil {
					j := f.job(file, Job{Name: "template"}, dir, section.node, resources)
					j.Guards = section.guards
					p.Jobs = append(p.Jobs, j)
				}
				continue
			}
			for _, e := range f.entries(file, jobs, section.guards) {
				bound := f.deployment(file, dir, e, resources)
				if len(bound) == 0 {
					name := e.name
					if name == "" {
						name = val(e.node, "job")
					}
					j := f.job(file, Job{Name: name}, dir, e.node, resources)
					j.Guards = e.guards
					bound = []Job{j}
				}
				for _, job := range bound {
					if section.node != root {
						env := variables(section.node)
						maps.Copy(env, job.Env)
						job.Env = env
						job.VariableFiles = append(f.variableFiles(file, section.node, resources), job.VariableFiles...)
					}
					p.Jobs = append(p.Jobs, job)
				}
			}
		}
		used := map[int]bool{}
		for _, s := range p.VariableFiles {
			used[s.Ref.Line] = true
		}
		for _, j := range p.Jobs {
			for _, s := range append(j.VariableFiles, j.Steps...) {
				if (s.Ref.Kind == "template" || s.Kind == "checkout") && s.Ref.Platform != "" {
					used[s.Ref.Line] = true
				}
			}
		}
		for _, v := range items(get(root, "resources", "repositories")) {
			r := resources[val(v, "repository")]
			if !used[r.Line] && r.Name != "" {
				// A declaration is mutable, but does not execute the target.
				p.Resources = append(p.Resources, r)
			}
		}
		if _, ok := f.Pipelines[file]; ok {
			f.Gap(At{file, root.Line}, "parse", "multiple pipeline documents are ambiguous")
			continue
		}
		f.Pipelines[file] = p
	}
}

// Helm's Go templates are a separate language. Preserve visible static
// images, identify the first unresolved image (or template directive) and
// keep the analysis incomplete without treating templates as invalid YAML.
func (f *Facts) helm(file string, b []byte) bool {
	if !strings.Contains("/"+file, "/templates/") || !bytes.Contains(b, []byte("{{")) {
		return false
	}
	var directive, image int
	var images []Value
	for i, line := range strings.Split(string(b), "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "#") {
			continue
		}
		has := strings.Contains(s, "{{") && !strings.Contains(s, "${{")
		if has && directive == 0 {
			directive = i + 1
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(s, "- "), ":")
		if !ok || k != "image" {
			continue
		}
		if has {
			if image == 0 {
				image = i + 1
			}
		} else {
			v, _, _ = strings.Cut(v, " #")
			if name := clean(strings.TrimSpace(v)); name != "" {
				images = append(images, Value{At{file, i + 1}, "app", name})
			}
		}
	}
	if directive == 0 {
		return false
	}
	f.Images = append(f.Images, images...)
	if image != 0 {
		f.Gap(At{file, image}, "image", "Helm image expression requires chart rendering")
	} else {
		f.Gap(At{file, directive}, "expression", "Helm template cannot be expanded without rendering")
	}
	return true
}

// walk visits each node once and deliberately never expands aliases.
func (f *Facts) walk(file string, n *yaml.Node, ci bool, imageScope string, depth int, host string) {
	at := At{file, n.Line}
	if depth > 128 {
		f.Gap(at, "parse", "YAML exceeds supported nesting")
		return
	}
	switch n.Kind {
	case yaml.AliasNode:
		f.Gap(at, "expression", "YAML aliases are not expanded")
	case yaml.MappingNode:
		seen := map[string]bool{}
		if ci {
			host = scopeHost(n, host)
			if name := val(n, "name"); name != "" && get(n, "value") != nil {
				f.hostedYAML(at, name, val(n, "value"), host)
			}
		}
		if strings.Contains(file, "pre-commit-config") {
			name := val(n, "id")
			if strings.HasPrefix(name, "terraform_") || strings.HasPrefix(name, "tofu_") {
				f.PreCommit = true
				if strings.HasSuffix(name, "_validate") {
					f.Validate = true
				}
			}
		}
		if strings.Contains(file, "dependabot") && val(n, "package-ecosystem") == "terraform" && !positive.MatchString(val(n, "cooldown", "default-days")) {
			f.Dependabot = append(f.Dependabot, at)
		}
		if tool := Tool(val(n, "name")); tool != "" {
			for _, k := range []string{"default", "value"} {
				if get(n, k) != nil {
					f.Defaults = append(f.Defaults, Value{at, tool, val(n, k)})
				}
			}
		}
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			loc := At{file, k.Line}
			if ci {
				f.hostedYAML(loc, k.Value, v.Value, host)
			}
			if seen[k.Value] {
				f.Gap(loc, "parse", "duplicate YAML key")
			}
			seen[k.Value] = true
			if tool := Tool(k.Value); tool != "" {
				value := v.Value
				if get(v, "default") != nil {
					value = val(v, "default")
				}
				f.Defaults = append(f.Defaults, Value{loc, tool, value})
			}
			if k.Value == "image" {
				img := v.Value
				if imageScope == "pipeline" && val(n, "using") == "docker" {
					// A Docker action can point at a local build file instead of a registry.
					if remote, ok := strings.CutPrefix(img, "docker://"); ok {
						img = remote
					} else if path.Base(img) == "Dockerfile" && !strings.ContainsAny(img, "$\x60{") {
						img = ""
					}
				}
				if repo := val(v, "repository"); repo != "" {
					img = repo
					if tag := val(v, "tag"); tag != "" {
						img += ":" + tag
					}
					if digest := val(v, "digest"); digest != "" {
						img += "@" + digest
					}
				}
				if img != "" {
					f.Images = append(f.Images, Value{At{file, v.Line}, imageScope, img})
				}
			}
			f.walk(file, v, ci, imageScope, depth+1, host)
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			f.walk(file, c, ci, imageScope, depth+1, host)
		}
	}
}

func (f *Facts) job(file string, j Job, dir string, n *yaml.Node, resources map[string]Ref) Job {
	if d := val(n, "defaults", "run", "working-directory"); d != "" {
		dir = d
	}
	j.Dir, j.Env = dir, variables(n)
	if !j.Inline {
		j.VariableFiles = f.variableFiles(file, n, resources)
	}
	if c := get(n, "container"); c != nil {
		img := c.Value
		line := c.Line
		if img == "" {
			img = val(c, "image")
			if v := get(c, "image"); v != nil {
				line = v.Line
			}
		}
		j.Steps = append(j.Steps, Step{At: At{file, line}, Kind: "image", Name: img})
	}
	if services := get(n, "services"); services != nil && services.Kind == yaml.MappingNode {
		for i := 1; i < len(services.Content); i += 2 {
			image := services.Content[i]
			if image.Kind == yaml.MappingNode {
				image = get(image, "image")
			}
			if image != nil && image.Kind == yaml.ScalarNode && image.Value != "" {
				j.Steps = append(j.Steps, Step{At: At{file, image.Line}, Kind: "service", Name: image.Value})
			}
		}
	}
	if get(n, "template") != nil || get(n, "uses") != nil {
		j.Steps = append(j.Steps, f.steps(file, n, resources)...)
	}
	if e := get(n, "extends"); e != nil {
		j.Steps = append(j.Steps, f.steps(file, e, resources)...)
	}
	for _, steps := range []*yaml.Node{get(n, "steps"), get(n, "runs", "steps")} {
		for _, item := range f.entries(file, steps, nil) {
			for _, s := range f.steps(file, item.node, resources) {
				s.Guards = item.guards
				j.Steps = append(j.Steps, s)
			}
		}
	}
	return j
}

func (f *Facts) steps(file string, n *yaml.Node, resources map[string]Ref) []Step {
	at := At{file, n.Line}
	inputs := get(n, "inputs")
	s := Step{At: at, Env: variables(n), Dir: val(n, "working-directory"), Conditional: get(n, "if") != nil || get(n, "condition") != nil}
	if s.Dir == "" {
		s.Dir = val(n, "workingDirectory")
	}
	if s.Dir == "" {
		s.Dir = val(inputs, "workingDirectory")
	}
	if v, ok := strings.CutPrefix(val(n, "checkout"), "git://"); ok {
		target, raw, _ := strings.Cut(v, "@")
		project, name, qualified := strings.Cut(target, "/")
		if !qualified {
			project, name = f.Repo.Project, target
		}
		s.Kind = "checkout"
		s.Ref = f.ref(Ref{Platform: "ado", Org: f.Repo.Org, Project: project, Name: name, Raw: raw, Kind: "checkout", Path: file, Line: at.Line})
		return []Step{s}
	}
	if alias := val(n, "checkout"); alias != "" && alias != "self" && alias != "none" {
		r, ok := resources[alias]
		if !ok || r.Name == "" {
			f.Gap(at, "reference", "checkout alias is not declared or cannot be resolved")
			return nil
		}
		s.Kind = "checkout"
		s.At = At{file, r.Line}
		s.Ref = f.ref(r)
		return []Step{s}
	}
	if v := val(n, "template"); v != "" {
		s.Kind = "include"
		s.Args = fields(get(n, "parameters"))
		p, alias, _ := strings.Cut(v, "@")
		r := resources[alias]
		if alias == "" || alias == "self" {
			r = Ref{Path: file, Line: at.Line}
			if !strings.HasPrefix(p, "/") {
				p = path.Join(path.Dir(file), p)
			}
		} else if r.Name == "" {
			f.Gap(at, "reference", "template alias is not declared")
			return nil
		}
		r.File = path.Clean(strings.TrimPrefix(p, "/"))
		r.Kind = "template"
		s.Ref = f.ref(r)
		return []Step{s}
	}
	if v := val(n, "uses"); v != "" {
		if strings.HasPrefix(v, "docker://") {
			f.Images = append(f.Images, Value{at, "pipeline", strings.TrimPrefix(v, "docker://")})
			return nil
		}
		s.Kind = "include"
		s.Args = fields(get(n, "with"))
		full, raw, _ := strings.Cut(v, "@")
		r := Ref{Kind: "action", Path: file, Line: at.Line, Raw: raw}
		if strings.HasPrefix(full, "./") {
			r.File = path.Clean(full)
		} else {
			parts := strings.SplitN(full, "/", 3)
			if len(parts) < 2 || !ident.MatchString(parts[0]) || !ident.MatchString(parts[1]) {
				f.Gap(at, "reference", "unresolved action target")
				return nil
			}
			r.Platform, r.Org, r.Name = "gh", parts[0], parts[1]
			if len(parts) == 3 {
				r.File = parts[2]
			}
		}
		if strings.HasPrefix(r.File, ".github/workflows/") {
			r.Kind = "workflow"
		} else {
			r.File = path.Join(r.File, "action.yml")
		}
		s.Ref = f.ref(r)
		return []Step{s}
	}
	task := strings.ToLower(val(n, "task"))
	if strings.HasPrefix(task, "docker@") {
		switch command := strings.ToLower(val(inputs, "command")); command {
		case "run", "pull", "create":
			if image := val(inputs, "repository"); image != "" {
				return []Step{{At: at, Kind: "container", Name: image}}
			}
			return serviceSteps(nil, at, "docker "+command+" "+val(inputs, "arguments"), "")
		}
	}
	if strings.Contains(task, "terraform") || strings.Contains(task, "tofu") || strings.Contains(task, "terragrunt") {
		s.Name = "terraform"
		if strings.Contains(task, "tofu") {
			s.Name = "opentofu"
		}
		if strings.Contains(task, "terragrunt") {
			s.Name = "terragrunt"
		}
		if strings.Contains(task, "install") {
			s.Kind = "install"
			for _, k := range []string{s.Name + "Version", "tofuVersion", "tfVersion", "version"} {
				if get(inputs, k) != nil {
					s.Version = val(inputs, k)
					break
				}
			}
			return []Step{s}
		}
		s.Kind = "run"
		s.Flags = val(inputs, "commandOptions")
		s.Version = val(inputs, "command")
		if s.Version == "" {
			s.Version = "init"
		}
		return []Step{s}
	}
	if strings.Contains(task, "copyfiles") || strings.Contains(task, "artifact") && strings.Contains(val(inputs, "contents")+val(inputs, "itemPattern")+val(inputs, "patterns"), ".terraform") {
		s.Kind = "staging"
		return []Step{s}
	}
	for _, k := range []string{"run", "script", "bash", "powershell", "pwsh", "inlineScript"} {
		v := get(n, k)
		if v == nil {
			v = get(inputs, k)
		}
		if v == nil {
			continue
		}
		at.Line = v.Line
		if v.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			at.Line++
		}
		out := commands(at, v.Value)
		for i := range out {
			if out[i].Dir == "" {
				out[i].Dir = s.Dir
			} else if s.Dir != "" {
				out[i].Dir = path.Join(s.Dir, out[i].Dir)
			} else {
				out[i].Relative = true
			}
			env := variables(n)
			maps.Copy(env, out[i].Env)
			out[i].Env = env
			out[i].Conditional = s.Conditional
		}
		return out
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			if strings.HasPrefix(n.Content[i].Value, "${{") {
				f.Gap(at, "expression", "conditional step expansion cannot be proven")
			}
		}
	}
	return nil
}
