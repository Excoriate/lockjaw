package extract

import (
	"maps"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// These are syntax recognizers, not a shell. Only facts used by the binder
// survive extraction. Discard URL credentials, headers and script bodies.
var (
	tfCommand    = regexp.MustCompile(`(?i)(?:^|[\s@/(])(?:terraform|tofu|opentofu|terragrunt)(?:\.exe)?\s+`)
	chdir        = regexp.MustCompile(`(?:^|\s)-{1,2}(?:chdir|terragrunt-working-dir|working-dir)(?:=|\s+)("[^"]+"|'[^']+'|\S+)`)
	subcommand   = regexp.MustCompile(`(?:^|\s)(init|plan|validate|apply|destroy|import|refresh)(?:$|\s)`)
	assign       = regexp.MustCompile(`(?i)(?:^|\s)(?:export\s+|\$env:)?(TF_[A-Za-z0-9_]+)\s*=\s*("[^"]*"|'[^']*'|\S+)`)
	download     = regexp.MustCompile(`(?i)\b(?:curl|wget|invoke-webrequest|iwr)\b`)
	checksum     = regexp.MustCompile(`(?i)sha256sums|\.sha256\b|\.sig\b`)
	firstUse     = regexp.MustCompile(`(?i)(?:^|\s)(?:unzip|tar|install|expand-archive|chmod|mv)\s`)
	literalCheck = regexp.MustCompile(`(?i)^(?:echo|printf)\s+[^|]+\|\s*(?:sha256sum|shasum\s+-a\s+256)\s+(?:-c|--check)(?:\s+-)?\s*$`)
	toolURL      = regexp.MustCompile(`(?i)(?:/|:)(terraform|tofu|opentofu|terragrunt)(?:/|_|-)(?:releases/download/)?v?([0-9]+\.[0-9]+\.[0-9]+)?`)
	moving       = regexp.MustCompile(`(?i)raw\.githubusercontent\.com/[^/]+/[^/]+/(?:main|master|HEAD)/|/latest/|/releases/latest\b`)
	pipInstall   = regexp.MustCompile(`(?i)\bpip3?\s+install\s`)
	pipTool      = regexp.MustCompile(`(?i)^(checkov|tfsec|terraform-compliance)(?:$|[<>=!~])`)
	stageCopy    = regexp.MustCompile(`(?i)(?:^|\s)(?:cp|copy(?:-item)?|rsync)\s.*(?:\*\.tf\b|--exclude[= ]+['"]?\.terraform)`)
	compare      = regexp.MustCompile(`(?i)\b(?:sha256sum|shasum)\b.*(?:-c\b|--check)|(?:get-filehash|sha256sum|shasum).*(?:==| = | -eq )`)
	hashFile     = regexp.MustCompile(`(?i)(?:^|[\s'"])([a-f0-9]{64})\s+\*?([a-z0-9_./+-]+)`)
	outFile      = regexp.MustCompile(`(?:^|\s)(?:-o|-O|--output|--output-document|-OutFile)(?:\s+|=)(\S+)`)
	artifact     = regexp.MustCompile(`https?://\S+/([a-zA-Z0-9_.-]+)(?:$|[\s?'"])`)
	install      = regexp.MustCompile(`(?i)\b(tfenv|tenv|tfswitch|asdf|mise)\s+(?:install\s+|use\s+)?(?:(terraform|tofu|opentofu|terragrunt)[@ ]+)?(latest|v?[0-9][.0-9]*)\b`)
)

func clean(s string) string { return strings.Trim(s, "'\"") }

func commands(at At, src string) []Step {
	var out []Step
	lastUse := 0
	src = strings.ReplaceAll(src, "\\\n", " ")
	var dir string
	env := map[string]string{}
	for i, line := range strings.Split(src, "\n") {
		loc := At{at.Path, at.Line + i}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		line, _, _ = strings.Cut(line, " #")
		for _, cmd := range strings.Split(strings.ReplaceAll(line, "&&", ";"), ";") {
			cmd = strings.TrimLeft(strings.TrimSpace(cmd), "@")
			if cmd == "" {
				continue
			}
			if firstUse.MatchString(cmd) {
				lastUse = len(out)
			}
			if (strings.HasPrefix(cmd, "echo ") || strings.HasPrefix(cmd, "printf ")) && !compare.MatchString(cmd) {
				continue
			}
			// A shell assignment prefix belongs to one command. A separate
			// export or assignment lasts until this script ends.
			active := env
			pos := tfCommand.FindStringIndex(cmd)
			if pos != nil || strings.TrimSpace(assign.ReplaceAllString(cmd, "")) != "" {
				active = maps.Clone(env)
			}
			for _, m := range assign.FindAllStringSubmatch(cmd, -1) {
				if !privateField(m[1]) {
					active[m[1]] = clean(m[2])
				}
			}
			out = serviceSteps(out, loc, cmd, active["TF_CLOUD_HOSTNAME"])
			if strings.HasPrefix(cmd, "cd ") || strings.HasPrefix(cmd, "Set-Location ") {
				v := clean(strings.TrimSpace(cmd[strings.IndexByte(cmd, ' ')+1:]))
				dir = path.Join(dir, v)
				continue
			}
			if stageCopy.MatchString(cmd) {
				out = append(out, Step{At: loc, Kind: "staging"})
			}
			if download.MatchString(cmd) {
				if moving.MatchString(cmd) {
					out = append(out, Step{At: loc, Kind: "moving"})
				}
				if m := toolURL.FindStringSubmatch(cmd); m != nil && !checksum.MatchString(cmd) {
					name := ""
					if p := outFile.FindStringSubmatch(cmd); p != nil {
						name = clean(p[1])
					} else if p := artifact.FindStringSubmatch(cmd); p != nil {
						name = p[1]
					}
					out = append(out, Step{At: loc, Kind: "download", Name: binary(m[1]), Version: m[2], Flags: name, Verification: "none", Artifact: artifactURL(cmd, m[1])})
				}
			}
			if compare.MatchString(cmd) || strings.Contains(strings.ToLower(cmd), "sha256sums") || strings.Contains(cmd, "gpg --verify") {
				for j := len(out) - 1; j >= lastUse; j-- {
					if out[j].Kind == "run" {
						break
					}
					if out[j].Kind != "download" {
						continue
					}
					m := hashFile.FindStringSubmatch(cmd)
					if m != nil && literalCheck.MatchString(cmd) && m[2] == out[j].Flags {
						out[j].Verification = "literal"
					} else if out[j].Verification != "literal" {
						out[j].Verification = "same-channel only"
					}
					break
				}
			}
			if pipInstall.MatchString(cmd) {
				for _, arg := range strings.Fields(cmd) {
					arg = clean(arg)
					if m := pipTool.FindStringSubmatch(arg); m != nil && !strings.HasPrefix(strings.TrimPrefix(arg, m[1]), "==") {
						out = append(out, Step{At: loc, Kind: "pip", Name: m[1]})
					}
				}
			}
			if strings.Contains(cmd, "pre-commit run") {
				out = append(out, Step{At: loc, Kind: "precommit"})
			}
			if m := install.FindStringSubmatch(cmd); m != nil {
				tool := binary(m[2])
				if tool == "" && (m[1] == "tfenv" || m[1] == "tfswitch") {
					tool = "terraform"
				}
				if tool != "" {
					out = append(out, Step{At: loc, Kind: "install", Name: tool, Version: m[3]})
				}
			}
			if pos != nil {
				rest := cmd[pos[1]:]
				if m := subcommand.FindStringSubmatch(rest); m != nil {
					tool := strings.ToLower(strings.TrimSpace(strings.TrimLeft(cmd[pos[0]:pos[1]], " \t@/(")))
					here := dir
					if ch := chdir.FindStringSubmatch(rest); ch != nil {
						here = path.Join(dir, clean(ch[1]))
					}
					e := Step{At: loc, Kind: "run", Name: binary(strings.TrimSuffix(tool, ".exe")), Version: m[1], Flags: rest, Dir: here, Env: map[string]string{}}
					for k, v := range active {
						e.Env[k] = v
					}
					out = append(out, e)
				}
			}
		}
	}
	return out
}

func artifactURL(cmd, tool string) string {
	for _, arg := range strings.Fields(cmd) {
		u, err := url.Parse(clean(arg))
		if err == nil && u.Hostname() != "" && (u.Scheme == "http" || u.Scheme == "https") && strings.Contains(strings.ToLower(u.Path), strings.ToLower(tool)) {
			return u.Scheme + "://" + u.Hostname() + u.EscapedPath()
		}
	}
	return ""
}
