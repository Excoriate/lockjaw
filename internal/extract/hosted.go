package extract

import (
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Hosted is a configuration marker. Retain the kind of reference only.
// Organization names, account names and credential values are unnecessary.
type Hosted struct {
	At
	Marker   string
	Explicit bool
}

const hostedName = "app.terraform.io"

func hostedHost(s string) bool {
	name := strings.ToLower(strings.TrimSpace(s))
	name = strings.TrimPrefix(name, "https://")
	return strings.TrimSuffix(name, "/") == hostedName
}

func (f *Facts) backend(at At, kind, host string) {
	switch {
	case host == "":
		f.Hosted = append(f.Hosted, Hosted{at, kind + " (default host)", true})
	case hostedHost(host):
		f.Hosted = append(f.Hosted, Hosted{at, kind + " (app.terraform.io)", true})
	case strings.Contains(host, "$"):
		f.Hosted = append(f.Hosted, Hosted{at, kind + " (unresolved host)", false})
	}
}

func privateField(k string) bool {
	key := strings.ToUpper(k)
	return strings.Contains(key, "TOKEN") || strings.Contains(key, "SECRET") ||
		strings.Contains(key, "PASSWORD") || strings.Contains(key, "PRIVATE_KEY") ||
		key == "TF_CLOUD_ORGANIZATION" || key == "TFC_ORGANIZATION"
}

func hostKey(key string) bool {
	switch strings.ToUpper(key) {
	case "TF_CLOUD_HOSTNAME", "TFE_HOSTNAME", "TFC_HOSTNAME", "TF_HOSTNAME", "CLI_CONFIG_CREDENTIALS_HOSTNAME":
		return true
	}
	return false
}

// Pipeline variables can override the default endpoint. An explicit custom
// hostname excludes ambiguous markers in that scope and its descendants.
func scopeHost(n *yaml.Node, inherited string) string {
	for _, section := range []string{"variables", "env", "with"} {
		c := get(n, section)
		if c == nil {
			continue
		}
		switch c.Kind {
		case yaml.MappingNode:
			for i := 0; i < len(c.Content); i += 2 {
				actionHost := section == "with" && strings.EqualFold(c.Content[i].Value, "hostname") && strings.HasPrefix(strings.ToLower(val(n, "uses")), "hashicorp/")
				if hostKey(c.Content[i].Value) || actionHost {
					inherited = c.Content[i+1].Value
				}
			}
		case yaml.SequenceNode:
			for _, entry := range c.Content {
				if hostKey(val(entry, "name")) {
					inherited = val(entry, "value")
				}
			}
		}
	}
	return inherited
}

func (f *Facts) hostedYAML(at At, key, value, host string) {
	k := strings.ToUpper(key)
	switch {
	case k == "TF_TOKEN_APP_TERRAFORM_IO" || privateField(key) && tokenRef.MatchString(value):
		f.Hosted = append(f.Hosted, Hosted{at, "TF_TOKEN_app_terraform_io", true})
		return
	case hostKey(k):
		if hostedHost(value) {
			f.Hosted = append(f.Hosted, Hosted{at, k, true})
		}
		return
	case k == "USES" && strings.HasPrefix(strings.ToLower(value), "hashicorp/tfc-workflows-"):
		k = "hashicorp/tfc-workflows-*"
	case k == "TF_CLOUD_ORGANIZATION" || k == "TFC_ORGANIZATION" || k == "TFC_TOKEN" || k == "TFC_API_TOKEN" || k == "TFE_TOKEN" || k == "TF_API_TOKEN" || k == "CLI_CONFIG_CREDENTIALS_TOKEN":
		if value == "" {
			return
		}
		// Compatible with both the hosted service and Terraform Enterprise.
	default:
		return
	}
	if host == "" || hostedHost(host) || strings.Contains(host, "$") {
		f.Hosted = append(f.Hosted, Hosted{at, k, hostedHost(host)})
	}
}

var (
	imageExpression  = regexp.MustCompile(`\$\{\{\s*env\.([A-Za-z0-9_]+)\s*\}\}`)
	tokenRef         = regexp.MustCompile(`(?i)\$(?:[({]+\s*(?:secrets\.|env\.)?|env:)?TF_TOKEN_app_terraform_io\b`)
	hostedAPI        = regexp.MustCompile(`(?i)https://app\.terraform\.io(?:/|[\s'"]|$)`)
	hostedLogin      = regexp.MustCompile(`(?i)(?:^|\s)terraform\s+login(?:\s+['"]?app\.terraform\.io['"]?)?\s*$`)
	hostedAssignment = regexp.MustCompile(`(?i)(?:^|\s)(?:export\s+|\$env:)?(TF_TOKEN_app_terraform_io|TF_CLOUD_ORGANIZATION|TFC_ORGANIZATION|TF_API_TOKEN|TFC_TOKEN|TFC_API_TOKEN|TFE_TOKEN)(?:\s*=|\s*$)`)
	dockerCommand    = regexp.MustCompile(`(?:^|\s)(?:docker|podman|nerdctl)\s+(?:image\s+)?(?:pull|run|create)\s+`)
)

// A script is never run. Recognize direct service references and literal
// image arguments without retaining the rest of a command line.
func serviceSteps(out []Step, at At, cmd, host string) []Step {
	marker := ""
	switch {
	case strings.Contains(cmd, "terraform login ") && strings.Contains(cmd, "$"):
		out = append(out, Step{At: at, Kind: "unknown-host"})
	case hostedLogin.MatchString(cmd):
		marker = "terraform login"
	case tokenRef.MatchString(cmd):
		marker = "TF_TOKEN_app_terraform_io"
	case hostedAPI.MatchString(cmd):
		marker = "app.terraform.io API"
	case hostedHost(host) && strings.Contains(strings.ToUpper(cmd), "TF_CLOUD_HOSTNAME"):
		marker = "TF_CLOUD_HOSTNAME"
	}
	if marker != "" {
		out = append(out, Step{At: at, Kind: "hosted", Name: marker, Version: "explicit"})
	}
	for _, m := range hostedAssignment.FindAllStringSubmatch(cmd, -1) {
		k := strings.ToUpper(m[1])
		certainty := "possible"
		if k == "TF_TOKEN_APP_TERRAFORM_IO" {
			certainty = "explicit"
			k = "TF_TOKEN_app_terraform_io"
		} else if host != "" && !hostedHost(host) && !strings.Contains(host, "$") {
			continue
		}
		out = append(out, Step{At: at, Kind: "hosted", Name: k, Version: certainty})
	}
	if m := dockerCommand.FindStringIndex(cmd); m != nil {
		skipValue := false
		for _, arg := range strings.Fields(imageExpression.ReplaceAllString(cmd[m[1]:], "$$$1")) {
			if skipValue {
				skipValue = false
				continue
			}
			switch arg {
			case "--pull", "--name", "--platform", "-e", "--env", "--env-file", "--entrypoint", "-v", "--volume", "-p", "--publish", "--network", "-u", "--user", "--workdir", "-w":
				skipValue = true
				continue
			}
			arg = clean(arg)
			if strings.Contains(arg, "=") || strings.HasPrefix(arg, "-") {
				continue
			}
			if strings.HasPrefix(arg, "hashicorp/") || strings.Contains(arg, "/hashicorp/") || strings.Contains(arg, "$") {
				out = append(out, Step{At: at, Kind: "container", Name: arg})
			}
			break // Anything after the image belongs to the invoked program.
		}
	}
	return out
}
