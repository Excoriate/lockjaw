package report

import (
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

func dependency(f model.Finding) string {
	if ref := f.Exposure["consumed"]; ref != "" {
		return ref
	}
	if f.Exposure["reference"] != "" || f.Rule == "LJ-MOD-002" {
		return Subject(f)
	}
	return ""
}

// Reason distinguishes a grade from a claim that a pipeline actually ran.
func Reason(f model.Finding) string {
	x := f.Exposure
	if x["contingent"] == "true" {
		return "requires missing template input before execution"
	}
	switch f.Rule {
	case "LJ-CORE-004":
		if strings.HasPrefix(x["install"], "job container") {
			return "job image has no verified tool pin"
		}
	case "LJ-MOD-001":
		if x["reference"] == "tag" {
			return "movable module tag, outside the provider lock"
		}
	case "LJ-TMPL-001", "LJ-TMPL-005":
		if x["execution"] == "" {
			return "no Terraform execution observed"
		}
		if x["reference"] == "tag" {
			return "movable tag on a Terraform path"
		}
		if f.Severity == "HIGH" {
			return "mutable reference on an exposed Terraform path"
		}
		return "mutable reference on a Terraform path"
	case "LJ-IMG-001":
		if x["category"] == "pipeline" {
			return "floating pipeline image, no Terraform execution observed"
		}
	}
	return ""
}
