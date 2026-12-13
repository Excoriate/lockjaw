package report

import (
	"fmt"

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

func changeKey(rows []model.Finding, pairs map[int]int, i int) string {
	if j, ok := pairs[i]; ok {
		img := rows[i]
		if img.Rule != "LJ-IMG-001" {
			img = rows[j]
		}
		return img.Repo.Label() + " · LJ-CORE-004 + LJ-IMG-001 · " + location(img.Path, img.Line) + " · " + img.Subject
	}
	return groupKey(rows[i], "change")
}
