package extract

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Guard contains only the boolean condition we can evaluate after template
// parameters are bound. Other expression forms keep a gap and their evidence.
type Guard struct {
	At
	Parameter string
	Want      bool
}
type entry struct {
	node   *yaml.Node
	name   string
	guards []Guard
}

var ifBool = regexp.MustCompile(`(?i)^\$\{\{\s*if\s+(eq|ne)\s*\(\s*parameters\.([a-z0-9_-]+)\s*,\s*(true|false)\s*\)\s*\}\}$`)
var ifParam = regexp.MustCompile(`(?i)^\$\{\{\s*if\s+parameters\.([a-z0-9_-]+)\s*\}\}$`)

func (f *Facts) entries(file string, list *yaml.Node, guards []Guard) []entry {
	if list == nil {
		return nil
	}
	var result []entry
	if len(guards) > 64 {
		f.Gap(At{file, list.Line}, "expression", "nested Azure conditions exceed analysis depth")
		return nil
	}
	for i := 0; i < len(list.Content); i++ {
		n := list.Content[i]
		name := ""
		if list.Kind == yaml.MappingNode {
			name = n.Value
			i++
			n = list.Content[i]
		}
		if n.Kind == yaml.MappingNode && len(n.Content) == 2 && strings.HasPrefix(n.Content[0].Value, "${{") {
			g := Guard{At: At{file, n.Line}}
			expr := n.Content[0].Value
			if m := ifBool.FindStringSubmatch(expr); m != nil {
				g.Parameter = m[2]
				g.Want = strings.EqualFold(m[1], "eq") == strings.EqualFold(m[3], "true")
			} else if m := ifParam.FindStringSubmatch(expr); m != nil {
				g.Parameter, g.Want = m[1], true
			}
			result = append(result, f.entries(file, n.Content[1], append(slices.Clone(guards), g))...)
			continue
		}
		if n.Kind == yaml.ScalarNode && strings.HasPrefix(n.Value, "${{") {
			f.Gap(At{file, n.Line}, "expression", "dynamic Azure sequence is not statically available")
			continue
		}
		result = append(result, entry{n, name, guards})
	}
	return result
}

// Each deployment hook may run on another agent. Never pass an installation
// or a staged lock from one hook into the next.
func (f *Facts) deployment(file, dir string, job entry, resources map[string]Ref) []Job {
	n := job.node
	name := val(n, "deployment")
	if name == "" {
		return nil
	}
	var out []Job
	for _, strategy := range []string{"runOnce", "rolling", "canary"} {
		body := get(n, "strategy", strategy)
		if body == nil {
			continue
		}
		for _, phase := range []string{"preDeploy", "deploy", "routeTraffic", "postRouteTraffic", "on/success", "on/failure"} {
			hook := get(body, strings.Split(phase, "/")...)
			if hook == nil {
				continue
			}
			j := f.job(file, Job{Name: name + "/" + phase}, dir, hook, resources)
			j.Guards = job.guards
			j.VariableFiles = append(f.variableFiles(file, n, resources), j.VariableFiles...)
			env := variables(n)
			maps.Copy(env, j.Env)
			j.Env = env
			out = append(out, j)
		}
	}
	if len(out) == 0 {
		f.Gap(At{file, n.Line}, "expression", "Azure deployment has no recognized lifecycle hooks")
	}
	return out
}

func (f *Facts) variableFiles(file string, n *yaml.Node, resources map[string]Ref) []Step {
	var out []Step
	list := get(n, "variables")
	if list == nil || list.Kind != yaml.SequenceNode {
		return nil
	}
	for _, e := range f.entries(file, list, nil) {
		if get(e.node, "template") == nil {
			continue
		}
		for _, s := range f.steps(file, e.node, resources) {
			s.Guards = e.guards
			out = append(out, s)
		}
	}
	return out
}

func directTrigger(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.ScalarNode {
		return n.Value != "workflow_call"
	}
	for i, v := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 1 {
			continue
		}
		if v.Value != "workflow_call" {
			return true
		}
	}
	return false
}

// Container names in a job can refer to an image declared in resources.
// Keep its source location for reporting after the job parameters are bound.
func (f *Facts) containerResources(file string, root *yaml.Node) map[string]Value {
	resources := items(get(root, "resources", "containers"))
	if len(resources) == 0 {
		return nil
	}
	out := map[string]Value{}
	for _, item := range resources {
		alias := val(item, "container")
		image := get(item, "image")
		_, duplicate := out[alias]
		if alias == "" || image == nil || image.Value == "" || duplicate || strings.Contains(alias, "$") {
			f.Gap(At{file, item.Line}, "image", "container resource has no unique static alias and image")
			continue
		}
		out[alias] = Value{At{file, image.Line}, "pipeline", image.Value}
	}
	return out
}
