package report

import (
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

// Short labels fit the narrow findings column. Machine reports retain the
// stable rule names. Older clients can still display unfamiliar rules.
func Title(f model.Finding) string {
	if f.Rule == "LJ-CORE-004" && strings.HasPrefix(f.Exposure["install"], "job container") {
		return "Unverified tool in job container"
	}
	if f.Exposure["assumed"] == "true" && (f.Rule == "LJ-PROV-007" || f.Rule == "LJ-TMPL-002") {
		return "Lock unverified after staging"
	}
	if f.Rule == "LJ-IMG-001" && f.Exposure["category"] == "pipeline" {
		return "Floating pipeline image"
	}
	if s := titles[f.Name]; s != "" {
		return s
	}
	return Text(strings.ReplaceAll(f.Name, "-", " "))
}

var titles = map[string]string{
	"hcp-terraform-configured":          "HCP Terraform connection",
	"root-constraint-loose":             "Loose provider constraint",
	"root-no-lock":                      "Missing root lock",
	"lock-gitignored":                   "Git ignores the lock file",
	"terragrunt-unit-no-lock":           "Missing Terragrunt lock",
	"implicit-provider":                 "Undeclared provider",
	"init-upgrade":                      "Upgrade during init",
	"ci-init-unlocked-dir":              "CI runs without a lock",
	"precommit-validate-unlocked":       "Validation without a lock",
	"shared-template-init-not-readonly": "Template can rewrite locks",
	"module-constraint":                 "Module version range",
	"installer-version":                 "Unpinned installer",
	"version-literal-latest":            "Latest version requested",
	"version-file-not-exact":            "Inexact tool version",
	"unverified-tool-source":            "Unverified tool source",
	"binary-from-agent-image":           "Tool inherited from agent",
	"unverified-download":               "Unverified download",
	"precommit-binary-unpinned":         "Unpinned pre-commit tool",
	"required-version-loose":            "Loose CLI constraint",
	"dockerfile-version-latest":         "Build selects latest",
	"template-missing-required-version": "Missing template input",
	"template-repo-floating-ref":        "Mutable template source",
	"template-init-unlocked-root":       "Unlocked template caller",
	"gha-terraform-action-not-sha":      "Mutable Terraform action",
	"gha-setup-terraform-version":       "Unpinned setup version",
	"gha-reusable-workflow-ref":         "Mutable shared workflow",
	"external-template-unpinned-binary": "Unpinned template tool",
	"hashicorp-action-not-sha":          "Mutable HashiCorp action",
	"git-module-floating":               "Mutable Git module",
	"registry-module-unversioned":       "Unpinned registry module",
	"script-from-branch":                "Script fetched from branch",
	"tool-default-latest":               "Tool defaults to latest",
	"unpinned-pip-tool":                 "Unpinned pip tool",
	"mutable-execution-image":           "Mutable Terraform image",
	"tf-image-floating":                 "Mutable Terraform image",
	"iac-image-no-digest":               "Image lacks a digest",
	"app-image-floating":                "Mutable application image",
	"hashicorp-image-no-digest":         "Mutable HashiCorp image",
	"terraform-automerge":               "Automatic dependency merge",
	"pinned-in-window":                  "Pin inside date range",
	"resolves-into-window":              "Selection in date range",
	"publish-date-undetermined":         "Unknown release date",
	"unparsed-file":                     "Unreadable syntax",
	"excluded-input-present":            "Unsupported input",
	"effective-settings-unknown":        "Unknown effective settings",
}
