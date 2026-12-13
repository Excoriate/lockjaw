package rules

import "strings"

// Match the publisher namespace, not a suffix inside an unrelated registry.
// Terraform has its own image rule, including images named for the CLI.
func productImage(image string) bool {
	short, _, _ := strings.Cut(strings.ToLower(image), "@")
	name, _, _ := strings.Cut(short, ":")
	for _, registry := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/", "ghcr.io/", "public.ecr.aws/"} {
		if rest, ok := strings.CutPrefix(name, registry); ok {
			name = rest
			break
		}
	}
	product, ok := strings.CutPrefix(name, "hashicorp/")
	if !ok || strings.Contains(product, "/") {
		return false
	}
	for _, family := range []string{"vault", "consul", "nomad", "boundary", "packer", "waypoint", "vagrant", "hcp", "terraform-enterprise", "tfc-agent", "sentinel"} {
		if product == family || strings.HasPrefix(product, family+"-") {
			return true
		}
	}
	return false
}

// The action inventory and implicit provider prefixes are part of RulesVersion.
var actions = map[string]string{
	"hashicorp/setup-terraform":      "terraform",
	"opentofu/setup-opentofu":        "opentofu",
	"gruntwork-io/terragrunt-action": "terragrunt",
	"terraform-linters/setup-tflint": "tflint",
}

var prefixes = map[string]string{
	"aws":         "hashicorp/aws",
	"awscc":       "hashicorp/awscc",
	"azuread":     "hashicorp/azuread",
	"azurerm":     "hashicorp/azurerm",
	"azurestack":  "hashicorp/azurestack",
	"azapi":       "azure/azapi",
	"azuredevops": "microsoft/azuredevops",
	"google":      "hashicorp/google",
	"google-beta": "hashicorp/google-beta",
	"random":      "hashicorp/random",
	"time":        "hashicorp/time",
	"null":        "hashicorp/null",
	"local":       "hashicorp/local",
	"external":    "hashicorp/external",
	"tls":         "hashicorp/tls",
	"archive":     "hashicorp/archive",
	"template":    "hashicorp/template",
	"http":        "hashicorp/http",
	"dns":         "hashicorp/dns",
	"helm":        "hashicorp/helm",
	"kubernetes":  "hashicorp/kubernetes",
	"vault":       "hashicorp/vault",
	"consul":      "hashicorp/consul",
	"nomad":       "hashicorp/nomad",
	"cloudinit":   "hashicorp/cloudinit",
	"github":      "integrations/github",
	"gitlab":      "gitlabhq/gitlab",
	"cloudflare":  "cloudflare/cloudflare",
	"docker":      "kreuzwerker/docker",
	"datadog":     "datadog/datadog",
	"databricks":  "databricks/databricks",
	"tfe":         "hashicorp/tfe",
}
