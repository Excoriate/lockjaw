package report

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Excoriate/lockjaw/internal/links"
	"github.com/Excoriate/lockjaw/internal/model"
)

// Text handed to a spreadsheet must not start a formula, even when a
// spreadsheet strips whitespace or imports full-width punctuation.
func cell(s string) string {
	trimmed := strings.TrimLeftFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) })
	if first, _ := utf8.DecodeRuneInString(trimmed); strings.ContainsRune("=+-@＝＋－＠", first) {
		return "'" + Text(s)
	}
	return Text(s)
}

func delimited(r model.Report, format string, rowsOnly bool) ([]byte, error) {
	var buf bytes.Buffer
	index := links.New(r)
	w := csv.NewWriter(&buf)
	if format == "tsv" {
		w.Comma = '\t'
	}
	header := strings.Fields("kind target repository repo_id commit discovery inventory_basis discovered skipped judged read analysis reason missing gaps recovered rule name severity path line subject exposure evidence fix fingerprint partial preview disposition suppression coverage_complete gate exit_code original_count exported_count gating repository_url file_url project title scope display_subject ref consumed lock assumed contingent gate_scope")
	if !rowsOnly {
		if err := w.Write(header); err != nil {
			return nil, err
		}
	}
	original, exported := strconv.Itoa(total(r.Summary)), strconv.Itoa(len(r.Findings))
	write := func(row map[string]string) {
		row["gate_scope"] = cmp.Or(r.Options.GateScope, "all")
		row["original_count"] = original
		row["exported_count"] = exported
		row["gating"] = strconv.Itoa(r.Summary.Gating)
		row["coverage_complete"] = strconv.FormatBool(r.Summary.CoverageComplete)
		row["gate"] = r.Summary.Gate
		row["exit_code"] = strconv.Itoa(r.Summary.ExitCode)
		fields := make([]string, len(header))
		for i, k := range header {
			fields[i] = cell(row[k])
		}
		_ = w.Write(fields) // Error reports buffered write failures after Flush.
	}
	if !rowsOnly {
		for _, t := range r.Targets {
			write(map[string]string{
				"kind": "target", "target": t.Target, "discovery": t.Discovery, "inventory_basis": t.InventoryBasis, "reason": t.Reason,
				"discovered": strconv.Itoa(t.Repos.Discovered), "skipped": strconv.Itoa(t.Repos.Skipped), "judged": strconv.Itoa(t.Repos.Judged),
			})
		}
		for _, c := range r.Coverage {
			gaps, err := json.Marshal(c.Gaps)
			if err != nil {
				return nil, err
			}
			missing, err := json.Marshal(c.Missing)
			if err != nil {
				return nil, err
			}
			write(map[string]string{
				"kind": "coverage", "project": c.Repo.Project, "repository_url": index.Repository(c.Repo), "target": c.Target, "repository": c.Repo.Label(), "repo_id": c.Repo.ID, "commit": c.Commit, "read": c.Read,
				"analysis": c.Analysis, "reason": c.Reason, "recovered": c.Recovered, "missing": string(missing), "gaps": string(gaps),
			})
		}
	}
	for _, f := range r.Findings {
		exposure, err := json.Marshal(f.Exposure)
		if err != nil {
			return nil, err
		}
		var suppression []byte
		if f.Suppression != nil {
			suppression, err = json.Marshal(f.Suppression)
			if err != nil {
				return nil, err
			}
		}
		write(map[string]string{
			"kind": "finding", "project": f.Repo.Project, "title": Title(f), "scope": f.ReviewScope(), "display_subject": Subject(f),
			"ref": f.Exposure["ref"], "consumed": f.Exposure["consumed"], "lock": f.Exposure["lock"], "assumed": f.Exposure["assumed"], "contingent": f.Exposure["contingent"], "repository_url": index.Repository(f.Repo), "file_url": index.File(f), "repository": f.Repo.Label(), "repo_id": f.Repo.ID, "rule": f.Rule, "name": f.Name, "severity": f.Severity,
			"path": f.Path, "line": strconv.Itoa(f.Line), "subject": f.Subject, "exposure": string(exposure), "evidence": f.Evidence,
			"fix": f.Fix, "fingerprint": f.Fingerprint, "partial": strconv.FormatBool(f.Partial), "preview": strconv.FormatBool(f.Preview),
			"disposition": f.Disposition, "suppression": string(suppression),
		})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}
