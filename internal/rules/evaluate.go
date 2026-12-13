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
	"github.com/Excoriate/lockjaw/internal/model"
)

type judgment struct {
	f        extract.Facts
	idx      Index
	findings []model.Finding
	gaps     []model.Gap
	selected []Selection
	sites    []site
	ado      bool
	steps    int
}

// Assess binds every site once and emits both the normal result and the exact
// set of inputs the optional publication-window lookup needs. No decision
// depends on extraction order or on whether another rule emitted a finding.
func Assess(f extract.Facts, idx Index) ([]model.Finding, []model.Gap, []Selection) {
	j := judgment{f: f, idx: idx, gaps: slices.Clone(f.Gaps)}
	for _, g := range f.Gaps {
		at := extract.At{Path: g.Path, Line: g.Line}
		switch g.Kind {
		case "parse":
			j.add("META-001", "MEDIUM", at, "syntax", g.Reason, nil)
		case "excluded":
			j.add("META-002", "INFO", at, "Terraform JSON", g.Reason, nil)
		}
	}
	j.tools()
	for _, marker := range f.Hosted {
		j.hosted(marker.At, marker.Marker, marker.Explicit)
	}
	j.automation()
	root := j.directories()
	j.images(root)
	j.findings = bySubject(j.findings)
	slices.SortFunc(j.gaps, func(a, b model.Gap) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Reason, b.Reason))
	})
	j.gaps = slices.Compact(j.gaps)
	return j.findings, j.gaps, j.selected
}

// Keep one baseline identity per file and subject. An init and a plan can be
// two witnesses for the same job exposure. Grade both before retaining the
// strongest witness and recording every distinct invocation on that row.
func bySubject(all []model.Finding) []model.Finding {
	seen := map[[3]string]int{}
	witnesses := map[int][]string{}
	result := all[:0]
	for _, f := range all {
		key := [3]string{f.Path, f.Rule, f.Subject}
		i, found := seen[key]
		if !found {
			seen[key] = len(result)
			result = append(result, f)
			continue
		}
		if len(witnesses[i]) == 0 {
			witnesses[i] = append(witnesses[i], witness(result[i]))
		}
		witnesses[i] = append(witnesses[i], witness(f))
		previous := result[i].Exposure
		if strongerWitness(f, result[i]) {
			result[i] = f
		}
		// One invocation identity can have several witnesses. A link to one
		// image would misrepresent them if different runners supplied the CLI.
		if f.Rule == "LJ-CORE-004" && (previous["job_image"] != f.Exposure["job_image"] || previous["image_site"] != f.Exposure["image_site"]) {
			delete(result[i].Exposure, "job_image")
			delete(result[i].Exposure, "image_site")
		}
	}
	for i, where := range witnesses {
		slices.Sort(where)
		result[i].Exposure["observations"] = strings.Join(slices.Compact(where), " · ")
	}
	slices.SortStableFunc(result, model.Compare)
	return result
}

func strongerWitness(a, b model.Finding) bool {
	if a.Severity == b.Severity {
		if a.Exposure["execution"] != b.Exposure["execution"] {
			return a.Exposure["execution"] != ""
		}
		// Prefer a runnable invocation and then a known lock state.
		for _, k := range []string{"contingent", "assumed"} {
			if a.Exposure[k] != b.Exposure[k] {
				return b.Exposure[k] == "true"
			}
		}
	}
	return model.Compare(a, b) < 0
}

func witness(f model.Finding) string {
	s := strconv.Itoa(f.Line) + " " + f.Severity
	for _, k := range []string{"consumed", "command", "readonly", "install", "tool", "job_image", "image_site", "directory", "job", "verification", "execution", "reference", "ref", "commit", "lock", "assumed", "contingent", "missing_input"} {
		if value := f.Exposure[k]; value != "" {
			s += " " + k + "=" + value
		}
	}
	return s
}

func (j *judgment) gap(at extract.At, kind, reason string) {
	j.gaps = append(j.gaps, model.Gap{Kind: kind, Path: at.Path, Line: at.Line, Reason: reason})
}
func (j *judgment) add(id, level string, at extract.At, subject, evidence string, exposure map[string]string) {
	if exposure == nil {
		exposure = map[string]string{"observation": evidence}
	}
	for _, r := range catalog {
		if r.ID == "LJ-"+id {
			j.findings = append(j.findings, model.Finding{Repo: j.f.Repo, Rule: r.ID, Name: r.Name, Preview: r.Preview, Severity: level, Path: at.Path, Line: at.Line, Subject: subject, Evidence: evidence, Fix: r.Fix, Exposure: maps.Clone(exposure)})
			return
		}
	}
	panic("uncatalogued rule " + id)
}

var completeVersion = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9a-zA-Z.+-]+)?$`)

func exact(v string) bool { return completeVersion.MatchString(v) && extract.Classify(v) == "EXACT" }

func (j *judgment) binary(at extract.At, name, v string) {
	if !exact(v) {
		return
	}
	pub := map[string]string{"terraform": "hashicorp", "opentofu": "opentofu", "terragrunt": "gruntwork-io"}[name]
	if pub != "" {
		j.selected = append(j.selected, Selection{Publisher: pub, Source: name, Version: v, Path: at.Path, Line: at.Line, Binary: true})
	}
}

func (j *judgment) tools() {
	for _, v := range j.f.Versions {
		if !exact(v.Value) {
			j.add("CORE-003", "HIGH", v.At, v.Name, "version file does not select one full release", nil)
		}
		j.binary(v.At, v.Name, v.Value)
	}
	for _, v := range j.f.Defaults {
		k := strings.TrimPrefix(v.Name, "docker/")
		j.binary(v.At, k, v.Value)
		if !strings.EqualFold(v.Value, "latest") {
			continue
		}
		switch k {
		case "terraform", "opentofu", "terragrunt":
			id := "CORE-002"
			if v.Name != k {
				id = "CORE-008"
			}
			j.add(id, "HIGH", v.At, k, k+" version defaults to latest", nil)
		default:
			j.add("FETCH-002", "MEDIUM", v.At, k, k+" version defaults to latest", nil)
		}
	}
	for _, at := range j.f.Renovate {
		j.add("BOT-001", "MEDIUM", at, "Renovate", "Terraform manager can merge with no release age", nil)
	}
	if j.f.AutoMerge {
		for _, at := range j.f.Dependabot {
			j.add("BOT-001", "MEDIUM", at, "Dependabot", "Terraform updates and an automatic merge workflow have no cooldown", nil)
		}
	}
	for _, s := range j.f.Scripts {
		if s.Kind == "run" && s.Version == "init" && upgrade(s.Flags) {
			j.add("PROV-006", "MEDIUM", s.At, "script/"+path.Clean(s.Dir), "local init requests provider upgrades", nil)
		}
		j.command(s, s.At)
	}
}

func (j *judgment) hosted(at extract.At, marker string, explicit bool) {
	certainty := "possible"
	if explicit {
		certainty = "explicit"
	}
	j.add("HCP-001", "INFO", at, marker, certainty+" HCP Terraform configuration · "+marker, map[string]string{"certainty": certainty, "marker": marker, "scope": "configuration only"})
}

func (j *judgment) command(s extract.Step, at extract.At) {
	switch s.Kind {
	case "hosted":
		j.hosted(at, s.Name, s.Version == "explicit")
	case "container":
		if productImage(s.Name) || imageTool(s.Name) != "" || unresolved(s.Name) {
			j.image(at, s.Name, "script", false)
		}
	case "unknown-host":
		j.gap(at, "expression", "Terraform login endpoint is unresolved")
	case "moving":
		j.add("FETCH-001", "MEDIUM", at, "download", "script or release fetched from a moving location", nil)
	case "pip":
		j.add("FETCH-003", "LOW", at, s.Name, "pip installs "+s.Name+" without an exact version", nil)
	case "install", "download":
		j.binary(at, s.Name, s.Version)
		if s.Kind == "download" && s.Verification != "literal" {
			j.add("CORE-005", "MEDIUM", at, cmp.Or(s.Artifact, s.Name), "download verification is "+s.Verification, map[string]string{"verification": s.Verification})
		}
	}
}

var digest = regexp.MustCompile(`@sha256:[a-fA-F0-9]{64}$`)

func imageTool(img string) string {
	base := strings.ToLower(path.Base(img))
	for _, k := range []string{"terraform", "tofu", "terragrunt"} {
		if strings.Contains(base, k) {
			if k == "tofu" {
				return "opentofu"
			}
			return k
		}
	}
	return ""
}

// Job containers and services are assessed after binding their inputs.
// The generic YAML walk may have recorded the same image before binding.
func jobImage(p extract.Pipeline, v extract.Value) bool {
	for _, resource := range p.Containers {
		if resource == v {
			return true
		}
	}
	for _, job := range p.Jobs {
		for _, step := range job.Steps {
			if (step.Kind == "image" || step.Kind == "service") && step.Name == v.Value && step.Line == v.Line {
				return true
			}
		}
	}
	return false
}

func (j *judgment) images(root bool) {
	for _, v := range j.f.Images {
		if v.Name == "docker" && !root && imageTool(v.Value) == "" && !productImage(v.Value) && !unresolved(v.Value) {
			continue
		}
		if !jobImage(j.f.Pipelines[v.Path], v) {
			j.image(v.At, v.Value, v.Name, v.Name == "docker-run")
		}
	}
}

func imageSubject(img string) (name, tag string) {
	_, tag, _ = strings.Cut(path.Base(img), ":")
	name = strings.TrimSuffix(img, ":"+tag)
	if strings.ContainsAny(name, "@?= ") {
		name = "container"
	}
	return name, tag
}

func (j *judgment) image(at extract.At, img, scope string, runs bool) {
	if img == "" || unresolved(img) {
		j.gap(at, "image", "container image depends on an unresolved variable")
		return
	}
	if tool := imageTool(img); tool != "" {
		base, _, _ := strings.Cut(img, "@")
		_, v, _ := strings.Cut(path.Base(base), ":")
		j.binary(at, tool, v)
	}
	if digest.MatchString(img) {
		return
	}
	last := path.Base(img)
	if strings.Contains(last, "@") {
		j.gap(at, "image", "unrecognized image digest")
		return
	}
	name, tag := imageSubject(img)
	floating := tag == "" || tag == "latest"
	id, level := "IMG-001", "MEDIUM"
	category := "Terraform"
	switch {
	case productImage(img):
		id, category = "IMG-004", "HashiCorp"
		if floating {
			level = "HIGH"
		}
	case runs || imageTool(img) != "":
		if floating {
			level = "HIGH"
		}
	case scope == "app":
		if !floating {
			return
		}
		id, level, category = "IMG-003", "LOW", "FLOATING_APP"
	case floating:
		category, level = "pipeline", "HIGH"
	default:
		id, level, category = "IMG-002", "LOW", "pipeline"
	}
	j.add(id, level, at, name, category+" image lacks a pinned digest", map[string]string{"category": category, "tagged": strconv.FormatBool(tag != ""), "latest": strconv.FormatBool(tag == "latest")})
}
