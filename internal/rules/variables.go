package rules

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/Excoriate/lockjaw/internal/extract"
)

// An unknown condition keeps its findings and gap. A conditional installer
// must never count as a guaranteed installation outside that branch.
func (j *judgment) enabled(guards []extract.Guard, env map[string]string, c context) (enabled, unknown bool) {
	for _, g := range guards {
		v, err := strconv.ParseBool(env["parameters."+g.Parameter])
		if g.Parameter == "" || err != nil {
			j.gap(location(c, g.At), "expression", "Azure condition cannot be resolved from boolean parameters")
			unknown = true
			continue
		}
		if v != g.Want {
			return false, false
		}
	}
	return true, unknown
}

func (j *judgment) variables(from *extract.Facts, c context, env map[string]string, includes []extract.Step) {
	for _, s := range includes {
		if enabled, unknown := j.enabled(s.Guards, env, c); !enabled || unknown {
			continue
		}
		j.steps++
		at := location(c, s.At)
		if j.steps > 100000 {
			j.gap(at, "reference", "variable expansion limit reached")
			return
		}
		r := s.Ref
		f := from
		if r.Platform != "" {
			f = j.resolve(r, at)
			j.reference("TMPL-001", r, at, referenceName(r, false), false, false)
			if f == nil {
				continue
			}
		}
		p, ok := f.Pipelines[r.File]
		if !ok {
			j.gap(at, "reference", "variable template is absent or unreadable")
			continue
		}
		k := f.Repo.Key() + "\x00" + f.Commit + "\x00" + r.File
		if len(c.chain) > 5 || slices.Contains(c.chain, k) {
			j.gap(at, "reference", "variable template cycle or depth limit of five")
			continue
		}
		next := c
		next.caller = at
		next.chain = append(slices.Clone(c.chain), k)
		bound := maps.Clone(env)
		for name, value := range p.Params {
			if arg, ok := s.Args[name]; ok {
				value = arg
			}
			bound["parameters."+name] = expand(value, env)
		}
		j.variables(f, next, bound, p.VariableFiles)
		maps.Copy(bound, p.Env)
		for k, v := range bound {
			if !strings.HasPrefix(k, "parameters.") {
				env[k] = expand(v, bound)
			}
		}
	}
}
