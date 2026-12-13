package report

import (
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

// One pinned job image can address both checks. Keep policy, fingerprints
// and suppressions independent. Never infer a pair from a shared image name.
func pairedChecks(rows []model.Finding) map[int]int {
	type site struct {
		repo      model.Repo
		image, at string
	}
	type witnesses struct{ tools, images []int }
	groups := map[site]witnesses{}
	for i, f := range rows {
		if f.Exposure["observations"] != "" {
			continue
		}
		switch f.Rule {
		case "LJ-IMG-001":
			k := site{f.Repo, f.Subject, fmt.Sprintf("%s:%d", f.Path, f.Line)}
			w := groups[k]
			w.images = append(w.images, i)
			groups[k] = w
		case "LJ-CORE-004":
			k := site{f.Repo, f.Exposure["job_image"], f.Exposure["image_site"]}
			if k.at == "" || k.image == "" {
				continue
			}
			w := groups[k]
			w.tools = append(w.tools, i)
			groups[k] = w
		}
	}
	pairs := map[int]int{}
	for _, w := range groups {
		if len(w.images) == 1 && len(w.tools) == 1 {
			a, b := w.images[0], w.tools[0]
			pairs[a], pairs[b] = b, a
		}
	}
	return pairs
}

// Source paths use forward slashes even on Windows. Reject unresolved
// expressions and invalid components before treating a value as a root.
func literalRoot(dir string) bool {
	return fs.ValidPath(dir) && dir == Text(dir) && !strings.ContainsAny(dir, "\\:{}*?") && !strings.Contains("/"+dir, "/$")
}

// A root can declare several loose providers across different files. Join
// them only to the missing lock observed for that same literal directory.
func changeKeys(rows []model.Finding) []string {
	type root struct{ repo, dir string }
	type checks struct {
		loose, missing bool
		members        []int
	}
	roots := map[root]*checks{}
	keys := make([]string, len(rows))
	for i, f := range rows {
		keys[i] = groupKey(f, "change")
		if f.Rule != "LJ-PROV-001" && f.Rule != "LJ-PROV-002" {
			continue
		}
		dir := path.Dir(f.Path)
		if !fs.ValidPath(f.Path) || f.Path == "." || !literalRoot(dir) || f.Rule == "LJ-PROV-002" && f.Subject != dir {
			continue
		}
		if declared := f.Exposure["directory"]; declared != "" && declared != dir {
			continue
		}
		k := root{f.Repo.Key(), dir}
		if roots[k] == nil {
			roots[k] = new(checks)
		}
		c := roots[k]
		c.members = append(c.members, i)
		c.loose = c.loose || f.Rule == "LJ-PROV-001"
		c.missing = c.missing || f.Rule == "LJ-PROV-002"
	}
	for k, c := range roots {
		if !c.loose || !c.missing {
			continue
		}
		for _, i := range c.members {
			keys[i] = rows[i].Repo.Label() + " · LJ-PROV-001 + LJ-PROV-002 · " + k.dir
		}
	}
	for i, j := range pairedChecks(rows) {
		img := rows[i]
		if img.Rule != "LJ-IMG-001" {
			continue
		}
		keys[i] = img.Repo.Label() + " · LJ-CORE-004 + LJ-IMG-001 · " + location(img.Path, img.Line) + " · " + img.Subject
		keys[j] = keys[i]
	}
	return keys
}
