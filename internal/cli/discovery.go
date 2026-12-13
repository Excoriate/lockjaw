package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/pflag"
)

const commands = "scan view consumers diff tickets fix auth baseline cache rules explain skills version completion help"
const completionHelp = `lockjaw completion bash|zsh|fish|powershell    Print shell completions

  source <(lockjaw completion zsh)    After compinit in zsh
  source <(lockjaw completion bash)   In an interactive Bash session
  lockjaw completion fish | source
  lockjaw completion powershell > lockjaw.ps1    Then dot-source .\lockjaw.ps1
`

// Only static subcommands and registered flags enter a shell script. Asking
// for completions must never read a report, load credentials or list repos.
func choices(cmd string) []string {
	var fs *pflag.FlagSet
	var words []string
	switch cmd {
	case "scan", "view", "auth":
		fs = flags(&options{}, cmd)
		if cmd == "auth" {
			words = append(words, "check")
		}
	case "consumers", "diff", "tickets", "fix":
		fs = (&offlineOptions{}).flags(cmd)
	case "completion":
		return []string{"bash", "zsh", "fish", "powershell"}
	case "cache":
		return []string{"path", "prune"}
	case "baseline":
		return []string{"create", "show"}
	case "skills":
		return []string{"list", "show", "install"}
	case "rules":
		return []string{"--format", "--schema", "--gaps"}
	case "version":
		return []string{"--format"}
	case "help":
		return strings.Fields(commands)
	}
	if fs != nil {
		fs.VisitAll(func(f *pflag.Flag) { words = append(words, "--"+f.Name) })
	}
	return append(words, "--help")
}

func completion(shell string) string {
	var out strings.Builder
	switch shell {
	case "fish":
		fmt.Fprintf(&out, "complete -c lockjaw -n __fish_use_subcommand -f -a '%s'\n", commands)
		for cmd := range strings.FieldsSeq(commands) {
			for _, word := range choices(cmd) {
				if flag, ok := strings.CutPrefix(word, "--"); ok {
					fmt.Fprintf(&out, "complete -c lockjaw -n '__fish_seen_subcommand_from %s' -l %s\n", cmd, flag)
				} else {
					fmt.Fprintf(&out, "complete -c lockjaw -n '__fish_seen_subcommand_from %s' -a %s\n", cmd, word)
				}
			}
		}
		return out.String()
	case "powershell":
		out.WriteString(`Register-ArgumentCompleter -Native -CommandName lockjaw -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $items = $commandAst.CommandElements
    $choices = switch ($items[1].Extent.Text) {
`)
		for cmd := range strings.FieldsSeq(commands) {
			fmt.Fprintf(&out, "        '%s' { '%s' }\n", cmd, strings.Join(choices(cmd), " "))
		}
		fmt.Fprintf(&out, "        default { '%s' }\n", commands)
		out.WriteString(`    }
    $choices.Split(' ') | Where-Object { $_.StartsWith($wordToComplete, [StringComparison]::OrdinalIgnoreCase) }
}
`)
		return out.String()
	}
	out.WriteString("_lockjaw_complete() {\n  local candidates\n")
	if shell == "bash" {
		out.WriteString("  case \"${COMP_CWORD}:${COMP_WORDS[1]}\" in\n    1:*)")
	} else {
		out.WriteString("  case \"${CURRENT}:${words[2]}\" in\n    2:*)")
	}
	fmt.Fprintf(&out, " candidates='%s' ;;\n", commands)
	for cmd := range strings.FieldsSeq(commands) {
		fmt.Fprintf(&out, "    *:%s) candidates='%s' ;;\n", cmd, strings.Join(choices(cmd), " "))
	}
	out.WriteString("  esac\n")
	if shell == "bash" {
		out.WriteString(`  COMPREPLY=( $(compgen -W "$candidates" -- "${COMP_WORDS[COMP_CWORD]}") )
}
complete -o default -F _lockjaw_complete lockjaw
`)
	} else {
		out.WriteString(`  compadd -- ${=candidates} || _files
}
compdef _lockjaw_complete lockjaw
`)
	}
	return out.String()
}

// Suggest a unique one-edit neighbour, including an adjacent transposition.
// Never substitute it for the user's original input.
func suggest(word string, candidates []string) string {
	found := ""
	for _, option := range candidates {
		short, long := word, option
		if len(short) > len(long) {
			short, long = long, short
		}
		if len(short) < 3 || len(long)-len(short) > 1 {
			continue
		}
		i := 0
		for i < len(short) && short[i] == long[i] {
			i++
		}
		match := len(short) < len(long) && short[i:] == long[i+1:]
		if len(short) == len(long) && i < len(short) {
			match = short[i+1:] == long[i+1:] || i+1 < len(short) && short[i] == long[i+1] && short[i+1] == long[i] && short[i+2:] == long[i+2:]
		}
		if match {
			if found != "" {
				return ""
			}
			found = option
		}
	}
	return found
}

func parseFlags(fs *pflag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if err == nil {
		return nil
	}
	word, unknown := strings.CutPrefix(err.Error(), "unknown flag: ")
	if unknown {
		if hint := suggest(word, choices(fs.Name())); hint != "" {
			return errors.New(err.Error() + ". Did you mean " + hint + "?")
		}
	}
	return err
}
