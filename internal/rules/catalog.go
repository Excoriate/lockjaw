// Package rules grades source-located facts. All external observations must be
// supplied by the coordinator. Missing evidence is reported independently of
// the findings so filtering or accepting risk cannot conceal gaps.
package rules

import (
	"slices"

	"github.com/Excoriate/lockjaw/internal/extract"
	"github.com/Excoriate/lockjaw/internal/model"
)

// Resolution represents only the consumed revision. Facts may be partial, in
// which case Reason also carries the read failure.
type Resolution struct {
	Facts  *extract.Facts
	Reason string
	Caller model.Repo
}
type Index map[extract.Ref]Resolution

type Selection struct {
	Publisher, Source, Version, Constraint, Path string
	Binary                                       bool
	Line                                         int
}

func rule(id, name, why, fix string) model.Rule {
	return model.Rule{ID: "LJ-" + id, Name: name, Why: why, Fix: fix}
}

const lockFix = "Review the selected versions, run terraform providers lock -platform=linux_amd64 -platform=darwin_arm64, commit .terraform.lock.hcl beside the root and use terraform init -lockfile=readonly."
const imageFix = "Resolve the reviewed image for the target platforms and pin it with @sha256:<manifest digest>."
const binaryFix = "Select a reviewed full version in this job before the first Terraform command and check the binary against a committed SHA256."
const shaFix = "Pin the reviewed revision to its full 40-character commit SHA."
const windowFix = "Check publisher advisories and select a reviewed replacement outside the affected releases. Refresh and verify checksums."

var catalog = []model.Rule{
	rule("HCP-001", "hcp-terraform-configured", "INFO identifies explicit hosted configuration or a possible integration. Configuration alone cannot establish service access, affected workspaces or incident impact.", "Confirm the endpoint and organization with the workspace owner. Check vendor notifications and review workspace access and audit records."),
	rule("PROV-001", "root-constraint-loose", "A root can select a different provider. Broad unlocked ranges are HIGH, bounded ranges MEDIUM and covered or example paths LOW. A lock covers only its own source and constraint.", lockFix),
	rule("PROV-002", "root-no-lock", "An unlocked root lacks a checksum record. Loose providers make this HIGH, exact versions MEDIUM and examples LOW.", lockFix),
	rule("PROV-003", "lock-gitignored", "An ignore pattern can drop future locks. A missing deployed lock is HIGH, a force-added lock MEDIUM and library-only exposure LOW.", "Negate the matching pattern with !.terraform.lock.hcl after the exclusion and commit the lock."),
	rule("PROV-004", "terragrunt-unit-no-lock", "Terragrunt needs its own lock. Loose or remote dependencies are HIGH. Exact local dependencies are MEDIUM.", "Generate and commit a lock for this unit. Ensure staging preserves it and make init readonly."),
	rule("PROV-005", "implicit-provider", "A resource can cause an undeclared provider to be installed. An unlocked source is HIGH and a matching lock reduces it to MEDIUM.", "Declare source and version in required_providers at the root and commit the reviewed lock."),
	rule("PROV-006", "init-upgrade", "An upgrade can replace reviewed selections. This is HIGH in automation and MEDIUM in a local script or build target.", "Remove -upgrade from normal runs and use -lockfile=readonly. Review upgrades in a separate change."),
	rule("PROV-007", "ci-init-unlocked-dir", "An automation job can select a new HashiCorp provider. This is HIGH when the directory lacks a usable lock.", lockFix),
	rule("PROV-008", "precommit-validate-unlocked", "Terraform validation hooks may initialize unlocked directories in CI. Unconstrained HashiCorp selection is HIGH.", "Commit locks for the validated directories and configure the hook to initialize with -lockfile=readonly."),
	rule("PROV-009", "shared-template-init-not-readonly", "A shared installer can rewrite provider selections in its consumers. This is MEDIUM even when some callers have locks.", "Add -lockfile=readonly to this template's init step and ensure every caller supplies its lock."),
	rule("PROV-010", "module-constraint", "A caller chooses the installed version. Open HashiCorp constraints are LOW and bounded or other module constraints are INFO.", "Declare supported bounds and test the module using a caller with a reviewed lock."),
	rule("CORE-001", "installer-version", "An installer without a specific version can select a new binary. Missing or latest is HIGH, an unresolved value MEDIUM and a required argument without a default LOW.", binaryFix),
	rule("CORE-002", "version-literal-latest", "A latest default is HIGH because omitting an override accepts the next release.", "Replace latest with a reviewed full version. Remove competing defaults."),
	rule("CORE-003", "version-file-not-exact", "A tool manager can select another release at the next install. This is HIGH.", "Set the tool to one complete reviewed version, including the patch component."),
	rule("CORE-004", "binary-from-agent-image", "The agent controls the executable when no installation is visible earlier in this job. This is HIGH even if a separate job pins its binary.", binaryFix),
	rule("CORE-005", "unverified-download", "A compromised release channel can also supply signatures and checksum lists. A download without an independent comparison is MEDIUM.", "Before unpacking, compare the reviewed literal using echo '<reviewed SHA256>  archive.zip' | sha256sum -c - and stop on failure."),
	rule("CORE-006", "precommit-binary-unpinned", "Terraform hooks can use a changing binary in CI. This is MEDIUM without a job pin.", binaryFix),
	rule("CORE-007", "required-version-loose", "required_version checks compatibility. With broad bounds and no exact job installation this is MEDIUM, otherwise LOW.", binaryFix),
	rule("CORE-008", "dockerfile-version-latest", "A build argument or environment default selects the latest release. This is HIGH.", "Set the build variable to a reviewed full version and verify the downloaded archive."),
	rule("CORE-009", "template-missing-required-version", "A missing required input stops template compilation. Fixing only the argument can expose an unlocked init. This is MEDIUM.", "Pass an exact terraformVersion and supply a reviewed lock for the template's working directory."),
	rule("TMPL-001", "template-repo-floating-ref", "A branch reference is MEDIUM and becomes HIGH on an exposed Terraform path. A mutable tag is LOW or MEDIUM when it runs Terraform.", "Use a reviewed, protected refs/tags/<version> reference. Azure repository resources cannot pin a commit SHA, so a mutable-tag finding remains."),
	rule("TMPL-002", "template-init-unlocked-root", "A consumed template can select new HashiCorp providers in the caller's directory. This is HIGH.", lockFix),
	rule("TMPL-003", "gha-terraform-action-not-sha", "The action is executable code. A branch or missing reference is HIGH and a movable tag MEDIUM.", shaFix),
	rule("TMPL-004", "gha-setup-terraform-version", "The setup action selects the newest matching release when the version is missing or loose. This is HIGH even with a pinned action.", "Supply one reviewed major.minor.patch in with.terraform_version."),
	rule("TMPL-005", "gha-reusable-workflow-ref", "A reusable workflow runs code on the caller's behalf. Branches are HIGH and movable tags MEDIUM.", shaFix),
	rule("TMPL-006", "external-template-unpinned-binary", "A consumed template depends on the runner binary with no visible installation. This is MEDIUM.", binaryFix),
	rule("TMPL-007", "hashicorp-action-not-sha", "A HashiCorp action can change before the next run. A branch or missing reference is HIGH and a movable tag MEDIUM. Setup Terraform has its own check.", shaFix),
	rule("MOD-001", "git-module-floating", "Provider locks do not pin git modules. A branch or missing ref is HIGH and a mutable tag MEDIUM.", "Set ?ref=<reviewed full commit SHA> on the module source."),
	rule("MOD-002", "registry-module-unversioned", "Provider locks do not cover registry modules. A missing version is HIGH and a range MEDIUM.", "Set the module version to one reviewed major.minor.patch release."),
	rule("FETCH-001", "script-from-branch", "A moving download location can change between runs. This is MEDIUM.", "Fetch a reviewed revision by full commit SHA and verify its digest before use."),
	rule("FETCH-002", "tool-default-latest", "The next tool release can enter a build without review. A latest default is MEDIUM.", "Use an exact reviewed release and verify its checksum."),
	rule("FETCH-003", "unpinned-pip-tool", "Installing a checker without a version can change a validation run. This is LOW.", "Pin the checker with == and install reviewed dependencies using --require-hashes."),
	rule("IMG-001", "tf-image-floating", "An untagged or latest pipeline image is HIGH. A tagged Terraform execution image is MEDIUM without a digest.", imageFix),
	rule("IMG-002", "iac-image-no-digest", "A tagged supporting image in an infrastructure build can change. This is LOW.", imageFix),
	rule("IMG-003", "app-image-floating", "An untagged or latest application image can change on redeployment. This is LOW.", imageFix),
	rule("IMG-004", "hashicorp-image-no-digest", "A HashiCorp product image can change between pulls. An absent tag or latest is HIGH and another tag without a digest is MEDIUM. Terraform images use IMG-001.", imageFix),
	rule("BOT-001", "terraform-automerge", "Automatic merging can introduce a new release before review. No minimum release age is MEDIUM.", "Disable automatic merging or set a positive minimum release age for Terraform and related managers."),
	rule("WIN-001", "pinned-in-window", "A selected release was published inside the requested window. This is HIGH. A date alone cannot establish compromise.", windowFix),
	rule("WIN-002", "resolves-into-window", "The newest matching stable release falls inside the window. This is HIGH and does not prove installation.", windowFix),
	rule("WIN-003", "publish-date-undetermined", "A required release date could not be established. This is MEDIUM and leaves coverage incomplete.", "Check publisher, release and registry availability, then repeat the window scan."),
	rule("META-001", "unparsed-file", "A selected input could not be parsed. This is MEDIUM and leaves coverage incomplete.", "Check syntax and encoding at the reported location, then repeat the scan."),
	rule("META-002", "excluded-input-present", "An unsupported Terraform input is present. This is INFO and leaves coverage incomplete.", "Review this input separately or use native Terraform syntax for scanner coverage."),
	rule("META-003", "effective-settings-unknown", "Azure UI and variable groups can supply additional Terraform arguments. This is an INFO assurance limit.", "Review TF_CLI_ARGS and TF_CLI_ARGS_init in the pipeline UI and linked variable groups."),
}

// Catalog returns an independent copy. Callers may reorder it for display.
func Catalog() []model.Rule { return slices.Clone(catalog) }
