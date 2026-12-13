package extract

import (
	"regexp"
	"strings"
)

// Extract only a positional image. A value belonging to an unknown option
// could be a credential, so return an unresolved image rather than guessing.
func dockerImage(args string) string {
	args = imageExpression.ReplaceAllString(args, "$$$1")
	for {
		word, rest := dockerWord(args)
		if !strings.HasPrefix(word, "-") {
			return word
		}
		args = rest
		if strings.Contains(word, "=") {
			continue
		}
		switch word {
		case "--":
			image, _ := dockerWord(args)
			return image
		case "--rm", "--privileged", "--read-only", "--init", "--quiet", "--all-tags", "--interactive", "--tty", "--detach", "--publish-all", "--network-disabled", "--disable-content-trust", "--sig-proxy", "--no-healthcheck", "--replace", "-q", "-d", "-t", "-i", "-it", "-ti", "-P":
			continue
		case "--pull", "--name", "--platform", "-e", "--env", "--env-file", "--entrypoint", "-v", "--volume", "-p", "--publish", "--network", "--net", "-u", "--user", "--workdir", "-w",
			"--device", "--mount", "--volumes-from", "--group-add", "--cap-add", "--cap-drop", "--add-host", "--label", "-l", "--security-opt", "--hostname", "-h", "--ipc", "--pid", "--shm-size", "--memory", "-m", "--cpus", "--ulimit", "--restart", "--runtime", "--gpus", "--dns", "--userns", "--network-alias", "--tmpfs":
			_, args = dockerWord(args)
		default:
			return ""
		}
	}
}

// Keep quoted option values and CI expressions together. No shell expansion
// takes place. An unclosed quote or unsupported substitution is a gap.
var dockerArgument = regexp.MustCompile(`^(?:[^\s'"$\\]+|'[^']*'|"(?:[^"\\]|\\.)*"|\$\{\{[^}]*\}\}|\$\([^()]*\)|\$[^{(\s]*|\\.)+(?:\s|$)`)

func dockerWord(args string) (string, string) {
	args = strings.TrimSpace(args)
	token := dockerArgument.FindString(args)
	if token == "" {
		return "", ""
	}
	return clean(strings.TrimSpace(token)), args[len(token):]
}
