package extract

import (
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

func binary(key string) string {
	switch strings.ToLower(key) {
	case "terraform", "tf":
		return "terraform"
	case "opentofu", "tofu":
		return "opentofu"
	case "terragrunt", "tg":
		return "terragrunt"
	}
	return ""
}

func Tool(key string) string {
	key = strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(key))
	if !strings.HasSuffix(key, "version") {
		return ""
	}
	key = strings.TrimSuffix(key, "version")
	switch key {
	case "tflint", "cosign", "oras", "snyk":
		return key
	}
	return binary(key)
}

func (f *Facts) versions(file string, b []byte) {
	name := strings.ToLower(path.Base(file))
	lines := strings.Split(string(b), "\n")
	switch name {
	case "mise.toml", ".mise.toml":
		var m struct{ Tools map[string]any }
		if err := toml.Unmarshal(b, &m); err != nil {
			f.Gap(At{file, 1}, "parse", "invalid mise TOML")
			return
		}
		for _, k := range []string{"terraform", "tofu", "opentofu", "terragrunt"} {
			raw, ok := m.Tools[k]
			if !ok {
				continue
			}
			line := 1
			for i, s := range lines {
				if strings.HasPrefix(strings.TrimSpace(s), k) {
					line = i + 1
					break
				}
			}
			if t, ok := raw.(map[string]any); ok {
				raw = t["version"]
			}
			v, ok := raw.(string)
			if !ok {
				f.Gap(At{file, line}, "version", "unsupported mise tool selector")
			}
			f.Versions = append(f.Versions, Value{At{file, line}, binary(k), v})
		}
	case ".tool-versions":
		for i, s := range lines {
			s, _, _ = strings.Cut(s, "#")
			fields := strings.Fields(s)
			if len(fields) > 0 && binary(fields[0]) != "" {
				f.Versions = append(f.Versions, Value{At{file, i + 1}, binary(fields[0]), strings.Join(fields[1:], " ")})
			}
		}
	default:
		v := strings.TrimSpace(string(b))
		k := strings.TrimSuffix(strings.TrimPrefix(name, "."), "-version")
		f.Versions = append(f.Versions, Value{At{file, 1}, binary(k), v})
	}
}

var buildArg = regexp.MustCompile(`\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)`)

func imageDefault(s string, defaults map[string]string) string {
	left := 8192
	return buildArg.ReplaceAllStringFunc(clean(s), func(v string) string {
		key := strings.Trim(v, "${}")
		if value, ok := defaults[key]; ok && value != "" {
			left -= len(value)
			if left >= 0 {
				return value
			}
		}
		return v
	})
}

func (f *Facts) docker(file, src string) {
	stages := map[string]int{}
	defaults := map[string]string{}
	stageCount := 0
	current := -1
	lines := strings.Split(src, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], " \r\t")
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		at := At{file, i + 1}
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, "\\") + " " + strings.TrimRight(lines[i], " \r\t")
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		args := fields[1:]
		switch strings.ToUpper(fields[0]) {
		case "FROM":
			current = -1
			if len(args) > 0 && strings.HasPrefix(args[0], "--platform=") {
				args = args[1:]
			}
			if len(args) == 0 {
				f.Gap(at, "parse", "missing Dockerfile base image")
				continue
			}
			image := imageDefault(args[0], defaults)
			name := strings.ToLower(image)
			if previous, ok := stages[name]; ok {
				current = previous
			} else if name != "scratch" {
				current = len(f.Images)
				f.Images = append(f.Images, Value{at, "docker", image})
			}
			stages[strconv.Itoa(stageCount)] = current
			stageCount++
			if len(args) >= 3 && strings.EqualFold(args[1], "as") {
				stages[strings.ToLower(args[2])] = current
			}
		case "COPY":
			for _, arg := range args {
				if !strings.HasPrefix(arg, "--") {
					break
				}
				name, ok := strings.CutPrefix(arg, "--from=")
				if !ok {
					continue
				}
				name = clean(name)
				if _, internal := stages[strings.ToLower(name)]; !internal {
					f.Images = append(f.Images, Value{at, "docker", name})
				}
			}
		case "ARG", "ENV":
			for j, arg := range args {
				k, v, ok := strings.Cut(arg, "=")
				if !ok && j == 0 && len(args) > 1 {
					v = args[1]
				}
				if stageCount == 0 && strings.EqualFold(fields[0], "ARG") && ok && !privateField(k) {
					defaults[k] = imageDefault(v, defaults)
				}
				if tool := Tool(k); tool != "" {
					f.Defaults = append(f.Defaults, Value{at, "docker/" + tool, strings.Trim(v, "'\"")})
				}
			}
		case "RUN":
			steps := commands(at, strings.TrimSpace(strings.TrimSpace(line)[3:]))
			for _, step := range steps {
				if current >= 0 && step.Kind == "run" {
					f.Images[current].Name = "docker-run"
				}
			}
			f.Scripts = append(f.Scripts, steps...)
		}
	}
}

var positive = regexp.MustCompile(`[1-9]`)

type renovation struct {
	Automerge         *bool
	MinimumReleaseAge *string
	MatchManagers     []string
	EnabledManagers   []string
}

func (f *Facts) renovate(file string, b []byte) {
	var cfg struct {
		renovation
		PackageRules []renovation
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		f.Gap(At{file, 1}, "parse", "Renovate configuration requires valid JSON")
		return
	}
	for _, mgr := range []string{"terraform", "terraform-version", "tflint"} {
		auto, age := false, ""
		if !matches(cfg.EnabledManagers, mgr) {
			continue
		}
		for _, rule := range append([]renovation{cfg.renovation}, cfg.PackageRules...) {
			if !matches(rule.MatchManagers, mgr) {
				continue
			}
			if rule.Automerge != nil {
				auto = *rule.Automerge
			}
			if rule.MinimumReleaseAge != nil {
				age = *rule.MinimumReleaseAge
			}
		}
		if auto && !positive.MatchString(age) {
			f.Renovate = append(f.Renovate, At{file, 1})
			return
		}
	}
}

func matches(list []string, key string) bool {
	included := len(list) == 0
	positive := false
	for _, s := range list {
		if s == "!"+key {
			return false
		}
		if !strings.HasPrefix(s, "!") {
			positive = true
		}
		if s == key || s == "*" {
			included = true
		}
	}
	return included || !positive
}
