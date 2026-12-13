// Package cli binds terminal, credential and publication lifetimes to one invocation.
package cli

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/cache"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/Excoriate/lockjaw/internal/rules"
)

const help = `lockjaw   ·   Terraform pinning audit

  lockjaw scan .                         Check the working tree offline
  lockjaw scan ado:org/Project gh:owner  Read the visible default branches
  lockjaw scan gh:owner/repo -f json -o audit.json
  lockjaw view audit.json -f html -o audit.html

  scan TARGET...                    Directory, gh:org[/repo], ado:org[/project[/repo]]
  auth check TARGET...              Check credentials and visible repositories
  rules [--format json]             List rules, --schema or --gaps
  explain RULE                      Show the reason and fix
  baseline create FILE TARGET...    Record accepted findings explicitly
  baseline show FILE                Inspect the recorded severity ceilings
  cache path | prune                Locate or remove cached inputs
  skills list | show | install      Inspect or install the bundled agent skills
  version [--format json]           Show build and detector versions

For remote scans set ADO_TOKEN or GITHUB_TOKEN for the selected provider.
Run lockjaw scan --help for filters, CI and export options.
`

//go:embed report.schema.json
var schema []byte

// Version can be set for a distribution build. go install supplies its own tag.
var Version = "dev"

func version() map[string]string {
	info := map[string]string{"version": Version, "rules_version": model.RulesVersion, "extractor_version": model.ExtractorVersion, "commit": "unknown", "date": "unknown"}
	if b, ok := debug.ReadBuildInfo(); ok {
		if info["version"] == "dev" && b.Main.Version != "" && b.Main.Version != "(devel)" {
			info["version"] = b.Main.Version
		}
		for _, s := range b.Settings {
			switch s.Key {
			case "vcs.revision":
				info["commit"] = s.Value
			case "vcs.time":
				info["date"] = s.Value
			}
		}
	}
	return info
}
func bad(err error) int {
	fmt.Fprintln(os.Stderr, "lockjaw:", report.Text(err.Error()))
	return 2
}
func text(s string) int { return deliver("", []byte(s), nil) }

func cacheDir() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "lockjaw"), nil
}

func Main(args []string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" || args[0] == "-h" {
		return text(help)
	}
	cmd, rest := args[0], args[1:]
	if slices.Contains(rest, "--help") || slices.Contains(rest, "-h") {
		if cmd == "skills" {
			return text(skillUsage)
		}
		if cmd != "scan" && cmd != "view" {
			return text(help)
		}
		return text(help + "\nOptions\n" + flags(&options{}, cmd).FlagUsagesWrapped(88) + "\nData goes to stdout. Exit 0 passed, 1 gate failed, 2 usage, 3 authentication,\n4 incomplete, 5 delivery failed, 130 interrupted. ADO reads ADO_TOKEN. GitHub reads GITHUB_TOKEN.\n")
	}
	jsonFlag := slices.Equal(rest, []string{"--format", "json"}) || slices.Equal(rest, []string{"--format=json"})
	switch cmd {
	case "skills":
		return skillCommand(rest)
	case "version", "--version":
		v := version()
		if jsonFlag {
			return jsonOutput("", v)
		}
		if len(rest) > 0 {
			return bad(errors.New("usage: lockjaw version [--format json]"))
		}
		return text(fmt.Sprintf("lockjaw %s  ·  rules %s  ·  extractor %s  ·  %s  ·  %s\n", v["version"], v["rules_version"], v["extractor_version"], v["commit"], v["date"]))
	case "cache":
		dir, err := cacheDir()
		if err != nil {
			return bad(err)
		}
		if slices.Equal(rest, []string{"path"}) {
			return text(dir + "\n")
		}
		if slices.Equal(rest, []string{"prune"}) {
			if err := cache.Prune(dir, 0); err != nil {
				return bad(err)
			}
			return text("Removed cached Lockjaw inputs from " + dir + "\n")
		}
		return bad(errors.New("usage: lockjaw cache path | prune"))
	case "rules":
		if jsonFlag {
			return jsonOutput("", rules.Catalog())
		}
		if slices.Equal(rest, []string{"--schema"}) {
			return deliver("", schema, nil)
		}
		if slices.Equal(rest, []string{"--gaps"}) {
			return text("Terraform JSON (*.tf.json) produces an analysis gap.\nPipeline UI variables, variable-group values and workspace settings are outside the repository.\nWorking trees cannot prove tracking. Offline scans cannot resolve external template revisions.\n")
		}
		if len(rest) > 0 {
			return bad(errors.New("usage: lockjaw rules [--format json | --schema | --gaps]"))
		}
		var out strings.Builder
		for _, r := range rules.Catalog() {
			fmt.Fprintf(&out, "%-15s  %s\n", r.ID, r.Name)
		}
		return text(out.String())
	case "explain":
		if len(rest) == 1 {
			for _, r := range rules.Catalog() {
				if strings.EqualFold(r.ID, rest[0]) {
					return text(r.ID + "  ·  " + r.Name + "\n\n" + r.Why + "\n\nFix\n" + r.Fix + "\n\nCheck the reported job, path and revision. If the rule does not apply,\nrecord a scoped exception with a reason, owner and expiry in trusted policy.\n")
				}
			}
		}
		return bad(errors.New("expected a rule ID from 'lockjaw rules'"))
	case "baseline":
		if len(rest) < 2 {
			return bad(errors.New("usage: lockjaw baseline create FILE TARGET... | show FILE"))
		}
		if rest[0] == "show" && len(rest) == 2 {
			b, err := os.ReadFile(rest[1])
			if err != nil {
				return bad(err)
			}
			if _, err = policy.ParseBaseline(b); err != nil {
				return bad(err)
			}
			return jsonOutput("", json.RawMessage(b))
		}
		if rest[0] != "create" {
			return bad(errors.New("expected baseline create or show"))
		}
		o, err := parse(cmd, rest[2:])
		if err != nil {
			return bad(err)
		}
		o.output = rest[1]
		return execute(cmd, o)
	case "auth":
		if len(rest) < 1 || rest[0] != "check" {
			return bad(errors.New("usage: lockjaw auth check TARGET [TARGET...]"))
		}
		rest = rest[1:]
	case "scan", "view":
	default:
		return bad(errors.New("unknown command, see 'lockjaw --help'"))
	}
	o, err := parse(cmd, rest)
	if err != nil {
		return bad(err)
	}
	return execute(cmd, o)
}
