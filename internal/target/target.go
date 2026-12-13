// Package target parses caller-selected inventory before any network access.
package target

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/Excoriate/lockjaw/internal/model"
)

type Target struct {
	Text, Platform, Org, Project, Name, Directory string
}

func (t Target) Exact() bool { return t.Name != "" && !strings.ContainsAny(t.Name, "*?[") }

var organization = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]*$`)

func Parse(s string) (Target, error) {
	t := Target{Text: s}
	bad := errors.New("expected a directory, gh:org[/repo], or ado:org[/project[/repo]]")
	if s == "" || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return t, bad
	}
	scheme, loc, has := strings.Cut(s, ":")
	if scheme != "gh" && scheme != "ado" || !has {
		if has && filepath.VolumeName(s) == "" && !strings.ContainsAny(scheme, "/\\") {
			return t, bad
		}
		abs, err := filepath.Abs(s)
		if err != nil {
			return t, err
		}
		t.Platform = "local"
		t.Directory = abs
		t.Text = abs
		return t, nil
	}
	parts := strings.Split(loc, "/")
	if len(parts) > 3 || scheme == "gh" && len(parts) > 2 || !organization.MatchString(parts[0]) {
		return t, bad
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.TrimSpace(part) != part || strings.ContainsAny(part, "@:#%\\") {
			return t, bad
		}
	}
	t.Platform = scheme
	t.Org = parts[0]
	if scheme == "ado" && len(parts) > 1 {
		t.Project = parts[1]
		if strings.ContainsAny(t.Project, "*?[") {
			return t, bad
		}
	}
	if scheme == "ado" && len(parts) == 3 || scheme == "gh" && len(parts) == 2 {
		t.Name = parts[len(parts)-1]
	}
	if _, err := path.Match(t.Name, ""); err != nil {
		return t, fmt.Errorf("invalid repository glob: %w", err)
	}
	return t, nil
}

func Lines(file string) ([]string, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if s != "" && !strings.HasPrefix(s, "#") {
			out = append(out, s)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("target file contains no targets")
	}
	return out, nil
}

// Check the caller's spelling before deduplication. Abs cleans "..", which
// can hide a missing component or change the destination after a symlink.
func checkDirectory(raw, absolute string) error {
	info, err := os.Stat(raw)
	if err != nil {
		return fmt.Errorf("local target: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("local target %q must be a directory", raw)
	}
	if raw == absolute {
		return nil
	}
	dest, err := os.Stat(absolute)
	if err != nil {
		return fmt.Errorf("local target: %w", err)
	}
	if !os.SameFile(info, dest) {
		return fmt.Errorf("local target %q changes after path cleanup, specify the directory directly", raw)
	}
	return nil
}

func Expand(args []string) ([]Target, error) {
	var out []Target
	seen := map[string]bool{}
	for _, a := range args {
		raw := []string{a}
		if strings.HasPrefix(a, "@") {
			var err error
			raw, err = Lines(a[1:])
			if err != nil {
				return nil, err
			}
		}
		for _, s := range raw {
			if strings.HasPrefix(s, "@") {
				return nil, errors.New("target files cannot include other files")
			}
			t, err := Parse(s)
			if err != nil {
				return nil, err
			}
			if t.Platform == "local" {
				if err := checkDirectory(s, t.Directory); err != nil {
					return nil, err
				}
			}
			if !seen[t.Text] {
				out = append(out, t)
				seen[t.Text] = true
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("choose a target, for example 'lockjaw scan .'")
	}
	return out, nil
}

type Filters struct {
	Include, Exclude []string
	Topic            string
	Archived, Forks  bool
}

func matches(raw []string, r model.Repo) bool {
	for _, g := range raw {
		v := r.Name
		if strings.Contains(g, ":") {
			v = r.Label()
		}
		if yes, _ := path.Match(g, v); yes {
			return true
		}
	}
	return false
}

// Select returns whether a row belongs to this target, and its explicit skip reason.
func (f Filters) Select(t Target, c model.Candidate) (bool, string) {
	r := c.Repo
	if r.Platform != t.Platform || !strings.EqualFold(t.Org, r.Org) || t.Project != "" && !strings.EqualFold(t.Project, r.Project) {
		return false, ""
	}
	if t.Name != "" {
		if yes, _ := path.Match(strings.ToLower(t.Name), strings.ToLower(r.Name)); !yes {
			return false, ""
		}
	}
	if t.Exact() || t.Platform == "local" {
		return true, ""
	}
	if len(f.Include) > 0 && !matches(f.Include, r) {
		return false, ""
	}
	if f.Topic != "" && t.Platform == "gh" {
		found := false
		for _, topic := range c.Topics {
			if strings.EqualFold(f.Topic, topic) {
				found = true
				break
			}
		}
		if !found {
			return false, ""
		}
	}
	switch {
	case matches(f.Exclude, r):
		return true, "excluded"
	case c.Disabled:
		return true, "disabled"
	case c.Empty:
		return true, "empty"
	case c.Archived && !f.Archived:
		return true, "archived"
	case c.Fork && !f.Forks:
		return true, "fork"
	default:
		return true, ""
	}
}
