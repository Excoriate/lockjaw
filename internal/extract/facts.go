// Package extract reduces a snapshot to source-located facts without performing
// I/O. It never executes configuration, fetches dependencies or reads the clock.
package extract

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Excoriate/lockjaw/internal/model"
)

// Ref describes a request for the coordinator. The origin and revision are part
// of the key so two callers can never accidentally exchange their answers.
type Ref struct {
	AzureResource                                       bool // Azure repository resources default to refs/heads/main.
	From, Commit                                        string
	Platform, Org, Project, Name, Raw, File, Kind, Path string
	Line                                                int
}

type At struct {
	Path string
	Line int
}

type Value struct {
	At
	Name, Value string
}

type Provider struct {
	At
	Name, Source, Constraint string
}

type Module struct {
	At
	Name, Source, Version string
	Ref                   Ref
}

type Directory struct {
	At
	Backend, Unit, Lock, ProviderConfig, RootHint bool
	Providers                                     []Provider
	Locks, Uses                                   []Value
	Modules                                       []Module
	Required                                      []Value
}

// Pipeline retains job and step order. Binding arguments, installation and
// init flags requires a caller and the actual revision of every included file.
type Pipeline struct {
	Direct        bool
	Dispatch      map[string]string
	VariableFiles []Step
	ADO           bool
	Params, Env   map[string]string
	Jobs          []Job
	Resources     []Ref
	Containers    map[string]Value
}

type Job struct {
	VariableFiles []Step
	Guards        []Guard
	Name, Dir     string
	Env           map[string]string
	Steps         []Step
	Inline        bool
}

type Step struct {
	Guards []Guard
	At
	Relative                                                bool
	Kind, Name, Version, Dir, Flags, Verification, Artifact string
	Env, Args                                               map[string]string
	Ref                                                     Ref
	Conditional                                             bool
}

type Facts struct {
	Hosted                             []Hosted
	Repo                               model.Repo
	Commit                             string
	Refs                               []Ref
	Dirs                               map[string]*Directory
	Pipelines                          map[string]Pipeline
	Scripts                            []Step
	Ignore, Versions, Images, Defaults []Value
	Renovate, Dependabot               []At
	AutoMerge, PreCommit, Validate     bool
	Gaps                               []model.Gap
}

func (f *Facts) Gap(at At, kind, reason string) {
	f.Gaps = append(f.Gaps, model.Gap{Kind: kind, Path: at.Path, Line: at.Line, Reason: reason})
}

func (f *Facts) directory(at At) *Directory {
	dir := path.Dir(at.Path)
	if f.Dirs[dir] == nil {
		f.Dirs[dir] = &Directory{At: at}
	}
	return f.Dirs[dir]
}

var revision = regexp.MustCompile(`^[[:alnum:]_./+-]*$`)

func (f *Facts) ref(r Ref) Ref {
	r.From, r.Commit = f.Repo.Key(), f.Commit
	if r.Platform != "" && r.Name != "" {
		if !revision.MatchString(r.Raw) || strings.Contains(r.Raw, "..") || strings.HasPrefix(r.Raw, "/") ||
			strings.ContainsAny(r.File, "$\\") || strings.HasPrefix(r.File, "../") ||
			!repoName(r.Platform, r.Name) || !ident.MatchString(r.Org) && f.Repo.Platform != "local" || strings.ContainsAny(r.Project, "/$:\\") {
			f.Gap(At{r.Path, r.Line}, "reference", "dynamic or unsupported revision or path")
			return r
		}
		f.Refs = append(f.Refs, r)
	}
	return r
}

// Input is the single selector for blob batches, archives and local trees.
func Input(file string) bool { return kind(file) != "" }

func kind(file string) string {
	name := strings.ToLower(path.Base(file))
	switch name {
	case ".terraform.lock.hcl", "terragrunt.hcl":
		return "hcl"
	case ".gitignore":
		return "ignore"
	case ".terraform-version", ".opentofu-version", ".terragrunt-version", ".tofu-version", ".tool-versions", "mise.toml", ".mise.toml":
		return "versions"
	case "renovate.json", ".renovaterc", ".renovaterc.json", ".renovaterc.json5", "renovate.json5":
		return "renovate"
	case "makefile", "gnumakefile", "justfile", ".justfile":
		return "script"
	}
	if strings.HasPrefix(name, "dockerfile") || strings.HasSuffix(name, ".dockerfile") || name == "containerfile" {
		return "docker"
	}
	switch path.Ext(name) {
	case ".tf":
		return "hcl"
	case ".yml", ".yaml":
		return "yaml"
	case ".sh", ".bash", ".ps1", ".zsh", ".mk", ".just":
		return "script"
	}
	if strings.HasSuffix(name, ".tf.json") {
		return "excluded"
	}
	return ""
}

func Extract(s model.Snapshot) Facts {
	f := Facts{Repo: s.Repo, Commit: s.Commit, Dirs: map[string]*Directory{}, Pipelines: map[string]Pipeline{}}
	for _, file := range slices.Sorted(maps.Keys(s.Files)) {
		b := s.Files[file]
		at := At{file, 1}
		k := kind(file)
		if k == "" {
			continue
		}
		if k == "excluded" {
			f.Gap(at, "excluded", "Terraform JSON syntax is outside the parser's scope")
			continue
		}
		if !utf8.Valid(b) || slices.Contains(b, byte(0)) {
			f.Gap(at, "parse", "expected a UTF-8 text file")
			continue
		}
		switch k {
		case "hcl":
			f.hcl(file, b)
		case "yaml":
			f.yaml(file, b)
		case "script":
			f.Scripts = append(f.Scripts, commands(at, string(b))...)
		case "ignore":
			for i, s := range strings.Split(string(b), "\n") {
				s = strings.TrimRight(s, " \r")
				if s != "" && !strings.HasPrefix(s, "#") {
					f.Ignore = append(f.Ignore, Value{At{file, i + 1}, "", s})
				}
			}
		case "docker":
			f.docker(file, string(b))
		case "versions":
			f.versions(file, b)
		case "renovate":
			f.renovate(file, b)
		}
	}
	for dir := range s.RootHints {
		if d := f.inputOwner(dir); d != nil {
			d.RootHint = true
		}
	}
	return f
}

// inputOwner stops at the closest configuration. A separate input tree
// belongs to that configuration only if it starts in a conventional folder.
func (f *Facts) inputOwner(dir string) *Directory {
	if d := f.Dirs[dir]; d != nil {
		return d
	}
	for dir != "." && dir != "/" {
		child := strings.ToLower(path.Base(dir))
		switch child {
		case "docs", "documentation", "examples", "example", "tests", "test", "vendor", "modules", "fixtures":
			return nil
		}
		dir = path.Dir(dir)
		if d := f.Dirs[dir]; d != nil {
			switch child {
			case "env", "envs", "environment", "environments", "vars", "variables", "tfvars",
				"config", "configs", "configuration", "configurations":
				return d
			}
			return nil
		}
	}
	return nil
}
