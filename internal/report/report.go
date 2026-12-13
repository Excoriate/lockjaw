// Package report projects an immutable scan outcome for people and machines.
package report

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/Excoriate/lockjaw/internal/model"
	"go.yaml.in/yaml/v3"
)

// Text keeps untrusted paths, evidence and labels on one terminal line.
// In particular an escape or bidi override must never affect its neighbours.
func Text(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

// Render constructs the document before the caller starts delivery. Only the
// terminal table folds lower severities. File formats carry every selected row.
func Render(r model.Report, format, show string) ([]byte, error) {
	if r.Targets == nil {
		r.Targets = []model.Target{}
	}
	if r.Coverage == nil {
		r.Coverage = []model.Coverage{}
	}
	if r.Findings == nil {
		r.Findings = []model.Finding{}
	}
	by := map[string]int{"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
	maps.Copy(by, r.Summary.BySeverity)
	r.Summary.BySeverity = by
	r.Coverage = slices.Clone(r.Coverage)
	for i, c := range r.Coverage {
		if c.Gaps == nil {
			r.Coverage[i].Gaps = []model.Gap{}
		}
	}
	if format == "json" || format == "yaml" || slices.ContainsFunc(r.Findings, func(f model.Finding) bool { return f.Exposure == nil }) {
		r.Findings = slices.Clone(r.Findings)
		for i, f := range r.Findings {
			r.Findings[i].Assumed = f.Exposure["assumed"] == "true"
			r.Findings[i].Contingent = f.Exposure["contingent"] == "true"
			r.Findings[i].Title = Title(f)
			r.Findings[i].Scope = f.ReviewScope()
			r.Findings[i].DisplaySubject = Subject(f)
			if f.Exposure == nil {
				r.Findings[i].Exposure = map[string]string{}
			}
		}
	}

	var buf bytes.Buffer
	switch format {
	case "table":
		return []byte(table(r, show)), nil
	case "compact":
		return []byte(compact(r, false)), nil
	case "md":
		return []byte(markdown(r)), nil
	case "csv", "tsv":
		return delimited(r, format, false)
	case "html":
		if err := page.Execute(&buf, web(r)); err != nil {
			return nil, err
		}
	case "json", "sarif":
		var doc any = r
		if format == "sarif" {
			doc = sarif(r)
		}
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(doc); err != nil {
			return nil, err
		}
	case "yaml":
		// Use the JSON field names (including optional fields) without a
		// second schema or a float64 round-trip for integer counters.
		raw, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		blockStyle(&doc)
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(&doc); err != nil {
			return nil, err
		}
		if err := enc.Close(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown report format %q", format)
	}
	return buf.Bytes(), nil
}

// Rows omits the coverage ledger for ticket and spreadsheet imports.
func Rows(r model.Report, format string) ([]byte, error) {
	if format == "compact" {
		return []byte(compact(r, true)), nil
	}
	return delimited(r, format, true)
}

func blockStyle(n *yaml.Node) {
	if n.Kind != yaml.ScalarNode {
		n.Style = 0
	}
	for _, child := range n.Content {
		blockStyle(child)
	}
}

//go:embed report.html
var htmlSource string

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"text":       Text,
	"link":       sourceLink,
	"hash":       contentHash,
	"title":      Title,
	"scope":      model.Finding.ReviewScope,
	"subject":    Subject,
	"grade":      Reason,
	"where":      location,
	"total":      total,
	"severity":   func(s string) string { return strings.ToUpper(Text(s)) },
	"exposure":   Exposure,
	"severities": func() []string { return []string{"HIGH", "MEDIUM", "LOW", "INFO"} },
	"lower":      strings.ToLower,
}).Parse(htmlSource))

func total(s model.Summary) int {
	n := 0
	for _, count := range s.BySeverity {
		n += count
	}
	return n
}

func location(path string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", Text(path), line)
	}
	return Text(path)
}

// Exposure removes empty labels and a duplicate observation from human
// views. Structured evidence in the scan itself remains intact.
func Exposure(f model.Finding) map[string]string {
	fields := make(map[string]string, len(f.Exposure))
	for k, v := range f.Exposure {
		if v == "" || (k == "observation" && v == f.Evidence) {
			continue
		}
		fields[k] = v
	}
	return fields
}

func factPairs(f model.Finding) []string {
	var parts []string
	fields := Exposure(f)
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		parts = append(parts, Text(name)+"="+Text(fields[name]))
	}
	return parts
}

func labels(f model.Finding) string {
	items := []string{Text(f.Disposition)}
	if f.Preview {
		items = append(items, "preview")
	}
	if f.Exposure["assumed"] == "true" {
		items = append(items, "assumed")
	}
	if f.Exposure["contingent"] == "true" {
		items = append(items, "contingent")
	}
	if f.Partial {
		items = append(items, "partial read")
	}
	return strings.Join(items, " · ")
}

func acceptance(s *model.Suppression) string {
	return Text(fmt.Sprintf("%s · %s · expires %s · %s", s.Source, s.Owner, s.Expires, s.Reason))
}
