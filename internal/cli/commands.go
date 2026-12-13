// Package cli binds terminal, credential and publication lifetimes to one invocation.
package cli

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/module"

	"github.com/Excoriate/lockjaw/internal/cache"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/Excoriate/lockjaw/internal/rules"
)

const help = `lockjaw   ·   Terraform pinning audit

  Scan      lockjaw scan .
            lockjaw scan 'ado:org/My Project'
            lockjaw scan gh:owner/repo --plain --gating

  Browser   lockjaw scan 'ado:org/My Project' --html audit.html --open
            lockjaw scan gh:owner/repo --open
            lockjaw scan ado:org gh:owner --html fleet.html

  Review    lockjaw scan . -f json -o audit.json
            lockjaw view audit.json --brief
            lockjaw consumers audit.json --of team/shared
            lockjaw tickets audit.json --gating --owner Platform
            lockjaw diff before.json after.json

  Tokens    AZURE_DEVOPS_EXT_PAT, AZURE_DEVOPS_TOKEN · GH_TOKEN, GITHUB_TOKEN
  Views     Tab list / split   [ ] resize   Enter details   ? shortcuts
  Exits     0 passed   1 gate failed   2 usage   3 authentication
            4 incomplete coverage   5 delivery failed   130 interrupted
  Help      lockjaw scan --help   lockjaw view --help   lockjaw explain assumed
  More      auth  rules  baseline  fix  cache  skills  version  completion
`

const credentials = `Targets   A directory, gh:owner[/repo] or ado:org[/project[/repo]]

Remote credentials   ·   First nonempty variable wins
  Azure DevOps   AZURE_DEVOPS_EXT_PAT, SYSTEM_ACCESSTOKEN,
                 AZDO_PERSONAL_ACCESS_TOKEN, AZURE_DEVOPS_TOKEN,
                 AZURE_DEVOPS_PAT, AZDO_PAT, ADO_PAT, ADO_TOKEN
  GitHub         GH_TOKEN, GITHUB_TOKEN
  Enterprise     GH_ENTERPRISE_TOKEN, GITHUB_ENTERPRISE_TOKEN, GITHUB_TOKEN

  lockjaw auth check 'ado:org/My Project'
  lockjaw auth check gh:owner/repo
`

//go:embed report.schema.json
var schema []byte

// Version can be set for a distribution build. go install supplies its own tag.
var Version = "dev"

// Source archives have no .git directory. Distributors can stamp the
// reviewed revision and UTC commit time alongside the version.
var Commit, Date string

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
	stamp(info)
	if strings.HasSuffix(info["version"], "+dirty") {
		if digest := localDigest(); digest != "" {
			info["version"] += "." + digest
		}
	}
	return info
}

// An uncommitted local build has no unique source revision. Give its reports
// the same short checksum a reviewer sees with shasum -a 256.
func localDigest() string {
	name, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(name)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return ""
	}
	return fmt.Sprintf("%x", hash.Sum(nil)[:6])
}

func stamp(info map[string]string) {
	if Commit != "" {
		info["commit"] = Commit
	}
	if Date != "" {
		info["date"] = Date
	}
	v := info["version"]
	if !module.IsPseudoVersion(v) {
		return
	}
	if rev, err := module.PseudoVersionRev(v); err == nil && info["commit"] == "unknown" {
		info["commit"] = rev
	}
	if t, err := module.PseudoVersionTime(v); err == nil && info["date"] == "unknown" {
		info["date"] = t.UTC().Format(time.RFC3339)
	}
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

func commandHelp(cmd string) string {
	var intro string
	switch cmd {
	case "completion":
		return completionHelp
	case "diff", "consumers", "tickets", "fix":
		return offlineHelp[cmd] + "\nOptions\n" + (&offlineOptions{}).flags(cmd).FlagUsagesWrapped(79)
	case "skills":
		return skillUsage
	case "auth":
		return "lockjaw auth check TARGET...    Check access and visible repositories\n\n" + credentials + "\nOptions\n" + flags(&options{}, cmd).FlagUsagesWrapped(79)
	case "baseline":
		return `lockjaw baseline create FILE TARGET...    Record a complete, unfiltered scan
lockjaw baseline show FILE                Inspect accepted severity ceilings
lockjaw scan TARGET --baseline FILE       Gate new or worse findings

Review the file before trusting it. Creation can replace an existing baseline.
`
	case "cache":
		return "lockjaw cache path     Show the local input cache\nlockjaw cache prune    Remove cached inputs\n\nThe cache holds inputs, not reports. Use --no-cache to bypass it.\n"
	case "rules":
		return "lockjaw rules [--format json]   List rules and possible severities\nlockjaw rules --schema          Print the full JSON report schema\nlockjaw rules --gaps            Show limits on analysis\n"
	case "version":
		return "lockjaw version [--format json]    Show the build and detector versions\n"
	case "explain":
		return "lockjaw explain RULE    Show why a rule fires and how to fix it\nTry lockjaw explain LJ-PROV-001 or list IDs with lockjaw rules.\nTerms    assumed, contingent, judged, discovery, credential-visible, partial, pin-only\n"
	case "view":
		intro = `lockjaw view REPORT.json [options]   Review a saved scan offline

  lockjaw view audit.json --open                         Search in a browser
  lockjaw view audit.json --brief --gating               Top failing repos
  lockjaw view audit.json --group-by change              Fixes by repo and rule
  lockjaw view audit.json --group-by source              Shared dependencies
  lockjaw view audit.json --consumer-of org/team/shared  Matching callers
  lockjaw view audit.json --brief -f json --limit 3      Small agent response
  lockjaw view audit.json --plain --rows-only            Copy ticket rows

Use the path you gave -o or exported in the viewer. Scans are not autosaved.
Save a full scan with lockjaw scan TARGET -f json -o audit.json.
Filters keep the original coverage, gate and exit. A brief cannot be reopened.
`
	case "scan":
		intro = `lockjaw scan TARGET... [options]   Audit the working tree or visible default branches

  lockjaw scan .                                            Interactive review
  lockjaw scan 'ado:org/My Project' --html audit.html --open  Save and open HTML
  lockjaw scan gh:owner/repo --plain --gating                Copy gate failures
  lockjaw scan ado:org gh:owner -f json -o audit.json        Save a full report
  lockjaw scan . --gate-scope terraform                      Gate Terraform only

--scope filters the view only. --gate-scope selects which findings can fail CI.
Coverage still includes all sources. See lockjaw view --help for offline review.

` + credentials
	default:
		return help
	}
	return intro + "\nOptions\n" + flags(&options{}, cmd).FlagUsagesWrapped(79) + "\nData goes to stdout. Exit 0 passed, 1 gate failed, 2 usage, 3 authentication,\n4 incomplete, 5 delivery failed, 130 interrupted. Use --brief instead of head.\n"
}

func Main(args []string) int {
	if len(args) >= 2 && args[0] == "help" {
		args = []string{args[1], "--help"}
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" || args[0] == "-h" {
		return text(help)
	}
	cmd, rest := args[0], args[1:]
	if !slices.Contains(strings.Fields(commands), cmd) && cmd != "--version" {
		if hint := suggest(cmd, strings.Fields(commands)); hint != "" {
			return bad(fmt.Errorf("unknown command. Did you mean 'lockjaw %s'?", hint))
		}
		return bad(errors.New("unknown command, see 'lockjaw --help'"))
	}
	flagsOnly := rest
	if stop := slices.Index(rest, "--"); stop >= 0 {
		flagsOnly = rest[:stop]
	}
	if slices.Contains(flagsOnly, "--help") || slices.Contains(flagsOnly, "-h") {
		return text(commandHelp(cmd))
	}
	jsonFlag := slices.Equal(rest, []string{"--format", "json"}) || slices.Equal(rest, []string{"--format=json"}) ||
		slices.Equal(rest, []string{"-f", "json"}) || slices.Equal(rest, []string{"-f=json"})
	switch cmd {
	case "diff", "consumers", "tickets", "fix":
		return offline(cmd, rest)
	case "completion":
		if len(rest) != 1 || !slices.Contains(choices("completion"), rest[0]) {
			return bad(errors.New("usage: lockjaw completion bash|zsh|fish|powershell"))
		}
		return text(completion(rest[0]))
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
			return text("Terraform JSON (*.tf.json) produces an analysis gap.\nPipeline UI variables, variable-group values and workspace settings are outside the repository.\nWorking trees cannot prove tracking. Offline scans cannot resolve external template revisions.\nFor GitHub action steps pinned by full SHA, offline scans check the declaration and inputs only (pin-only).\n")
		}
		if len(rest) > 0 {
			return bad(errors.New("usage: lockjaw rules [--format json | --schema | --gaps]"))
		}
		var out strings.Builder
		for _, r := range rules.Catalog() {
			fmt.Fprintf(&out, "%-15s  %-15s  %s\n", r.ID, strings.Join(r.Severity, "/"), r.Name)
		}
		return text(out.String())
	case "explain":
		if len(rest) == 1 {
			if meaning := glossary[strings.ToLower(rest[0])]; meaning != "" {
				return text(meaning + "\n")
			}
			for _, r := range rules.Catalog() {
				if strings.EqualFold(r.ID, rest[0]) {
					return text(r.ID + "  ·  " + r.Name + "  ·  " + strings.Join(r.Severity, " / ") + "\n\n" + r.Why + "\n\nFix\n" + r.Fix + "\n\nCheck the reported job, path and revision. If the rule does not apply,\nrecord a scoped exception with a reason, owner and expiry in trusted policy.\n")
				}
			}
		}
		if len(rest) == 1 {
			return bad(errors.New("unknown rule or term. See 'lockjaw rules' or try assumed, contingent, judged, discovery, credential-visible, partial or pin-only"))
		}
		return bad(errors.New("usage: lockjaw explain RULE"))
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
