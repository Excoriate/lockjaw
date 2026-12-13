package report

import (
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

// The log carries even the targets we could not enumerate. A run, including
// an empty run, means the repository actually reached a read state.
func sarif(r model.Report) map[string]any {
	findings := make(map[string][]model.Finding)
	for _, f := range r.Findings {
		key := f.Repo.Key()
		findings[key] = append(findings[key], f)
	}
	runs := []any{}
	seen := make(map[string]bool)
	for _, c := range r.Coverage {
		key := c.Repo.Key()
		if seen[key] || c.Read != "complete" && c.Read != "partial" {
			continue
		}
		seen[key] = true

		repo := c.Repo
		uri := repo.URL
		if repo.Platform == "local" {
			path := filepath.ToSlash(repo.ID)
			uri = (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(path, "/")}).String()
		} else if uri == "" {
			uri = "urn:lockjaw:" + url.PathEscape(repo.Label())
		}
		provenance := map[string]string{"repositoryUri": uri}
		if c.Commit != "" {
			provenance["revisionId"] = c.Commit
		}
		if repo.Branch != "" {
			provenance["branch"] = repo.Branch
		}

		results := []any{}
		for _, f := range findings[key] {
			level := "note"
			switch strings.ToUpper(f.Severity) {
			case "HIGH":
				level = "error"
			case "MEDIUM":
				level = "warning"
			}
			artifact := (&url.URL{Path: f.Path}).String()
			physical := map[string]any{"artifactLocation": map[string]string{"uri": artifact}}
			if f.Line > 0 {
				physical["region"] = map[string]int{"startLine": f.Line}
			}
			message := []string{Text(f.Name), Text(f.Evidence), strings.Join(factPairs(f), "  ·  "), Text(f.Fix)}
			result := map[string]any{
				"ruleId": f.Rule, "level": level,
				"message":             map[string]string{"text": strings.Join(slices.DeleteFunc(message, func(s string) bool { return s == "" }), "\n")},
				"locations":           []any{map[string]any{"physicalLocation": physical}},
				"partialFingerprints": map[string]string{"lockjaw/v1": f.Fingerprint},
				"properties":          map[string]any{"lockjaw": f},
			}
			results = append(results, result)
		}
		runs = append(runs, map[string]any{
			"tool":                     map[string]any{"driver": map[string]string{"name": "lockjaw", "version": r.LockjawVersion}},
			"versionControlProvenance": []any{provenance},
			"properties":               map[string]any{"platform": repo.Platform, "coverage": c},
			"results":                  results,
		})
	}
	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0", "runs": runs,
		"properties": map[string]any{"lockjaw": map[string]any{
			"targets": r.Targets, "coverage": r.Coverage, "summary": r.Summary,
		}},
	}
}
