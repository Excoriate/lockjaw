// Package links constructs browser destinations from scanned repository identities.
// Never follow an arbitrary URL or a mutable default branch from a saved report.
package links

import (
	"encoding/hex"
	"io/fs"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/Excoriate/lockjaw/internal/model"
)

// Index joins findings to the revision read for their repository.
type Index struct{ revisions map[model.Repo]string }

func New(r model.Report) Index {
	revisions := make(map[model.Repo]string)
	for _, row := range r.Coverage {
		if row.Read != "complete" && row.Read != "partial" {
			continue
		}
		sha := row.Commit
		if previous, ok := revisions[row.Repo]; ok && previous != sha {
			sha = ""
		}
		revisions[row.Repo] = sha
	}
	return Index{revisions: revisions}
}

func segment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\") && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// Repository permits the two public web origins. A custom installation must
// never fall through to a public service with a private project name.
func (Index) Repository(repo model.Repo) string {
	if !segment(repo.Org) || !segment(repo.Name) {
		return ""
	}
	var base string
	switch repo.Platform {
	case "gh":
		base = "https://github.com/" + url.PathEscape(repo.Org) + "/" + url.PathEscape(repo.Name)
	case "ado":
		if !segment(repo.Project) {
			return ""
		}
		base = "https://dev.azure.com/" + url.PathEscape(repo.Org) + "/" + url.PathEscape(repo.Project) + "/_git/" + url.PathEscape(repo.Name)
	default:
		return ""
	}
	if repo.URL != "" && repo.URL != base {
		return ""
	}
	return base
}

func (i Index) File(f model.Finding) string {
	if f.Line < 1 {
		return ""
	}
	return i.Location(f.Repo, f.Path, f.Line)
}

// Location returns no link when a path or immutable revision is unavailable.
func (i Index) Location(repo model.Repo, path string, line int) string {
	base, sha := i.Repository(repo), i.revisions[repo]
	if base == "" || len(sha) != 40 || !fs.ValidPath(path) || path == "." || line < 0 || line > 1<<31-1 {
		return ""
	}
	if _, err := hex.DecodeString(sha); err != nil {
		return ""
	}
	parts := strings.Split(path, "/")
	for n, s := range parts {
		if !segment(s) {
			return ""
		}
		parts[n] = url.PathEscape(s)
	}
	n := strconv.Itoa(line)
	if repo.Platform == "gh" {
		link := base + "/blob/" + sha + "/" + strings.Join(parts, "/")
		if line > 0 {
			link += "#L" + n
		}
		return link
	}
	query := url.Values{
		"_a": {"contents"}, "version": {"GC" + sha}, "path": {"/" + path},
	}
	if line > 0 {
		query.Set("line", n)
		query.Set("lineEnd", strconv.Itoa(line+1))
		query.Set("lineStartColumn", "1")
		query.Set("lineEndColumn", "1")
		query.Set("lineStyle", "plain")
	}
	return base + "?" + strings.ReplaceAll(query.Encode(), "+", "%20")
}
