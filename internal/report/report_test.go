package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"go.yaml.in/yaml/v3"
)

func fixture() model.Report {
	a := model.Repo{Platform: "ado", Org: "acme", Project: "Platform", ID: "01", Name: "network", Branch: "main", URL: "https://dev.azure.com/acme/Platform/_git/network"}
	b := model.Repo{Platform: "gh", Org: "cedar", ID: "1", Name: "docs", URL: "https://github.com/cedar/docs"}
	c := model.Repo{Platform: "gh", Org: "cedar", ID: "2", Name: "security"}
	d := model.Repo{Platform: "gh", Org: "cedar", ID: "3", Name: "prototype"}
	return model.Report{
		Schema: model.Schema, LockjawVersion: "0.1.0", RulesVersion: model.RulesVersion, ExtractorVersion: model.ExtractorVersion,
		GeneratedAt: "2026-01-02T03:04:05Z",
		Options:     model.Options{FailOn: "high"},
		Targets: []model.Target{
			{Target: "ado:acme", Discovery: "complete", InventoryBasis: "credential-visible", Repos: model.Counts{Discovered: 1, Judged: 1}},
			{Target: "gh:cedar", Discovery: "incomplete", Reason: "page unavailable", InventoryBasis: "credential-visible", Repos: model.Counts{Discovered: 3, Skipped: 1, Judged: 1}},
		},
		Coverage: []model.Coverage{
			{Target: "ado:acme", Repo: a, Commit: "abc", Read: "partial", Analysis: "incomplete", Missing: []string{"versions.tf"}, Gaps: []model.Gap{{Kind: "unparsed-file", Path: "build.yml", Line: 3, Reason: "ambiguous input"}}},
			{Target: "gh:cedar", Repo: b, Read: "complete", Analysis: "complete", Recovered: "archive"},
			{Target: "gh:cedar", Repo: c, Read: "failed", Analysis: "not-applicable", Reason: "access denied"},
			{Target: "gh:cedar", Repo: d, Read: "skipped", Analysis: "not-applicable", Reason: "archived"},
		},
		Findings: []model.Finding{
			{Repo: a, Rule: "LJ-MOD-001", Name: "Floating module source", Severity: "HIGH", Path: "prod/main file#1.tf", Line: 9,
				Exposure: map[string]string{"root": "production", "ref": "main"}, Subject: "vpc", Evidence: "ref=main", Fix: "Pin the module to a reviewed commit.", Disposition: "expired", Partial: true, Fingerprint: strings.Repeat("a", 64),
				Suppression: &model.Suppression{Rule: "LJ-MOD-001", Owner: "platform", Source: "config", Reason: "pending migration", Expires: "2025-01-01"}},
			{Repo: a, Rule: "LJ-IMG-003", Name: "Image tag can change", Severity: "LOW", Path: "container.yml", Line: 8,
				Subject: "deployer", Exposure: map[string]string{"image": "runner:beta"}, Evidence: "mutable tag", Fix: "Replace the tag with a digest.", Disposition: "reported", Partial: true, Fingerprint: strings.Repeat("b", 64)},
		},
		Summary: model.Summary{BySeverity: map[string]int{"HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 0}, Gate: "high", Gating: 1, ExitCode: 4},
		Stats:   model.Stats{Bytes: 9007199254740993},
	}
}

func render(t *testing.T, r model.Report, format, show string) string {
	t.Helper()
	b, err := Render(r, format, show)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAllProjectionsKeepCoverageAndEvidence(t *testing.T) {
	r := fixture()
	before, _ := json.Marshal(r)
	for _, format := range []string{"table", "json", "yaml", "md", "html", "csv", "tsv", "sarif"} {
		t.Run(format, func(t *testing.T) {
			doc := render(t, r, format, "all")
			for _, want := range []string{"page unavailable", "access denied", "archived", "versions.tf", "ambiguous input", "archive", "LJ-MOD-001", "LJ-IMG-003", "mutable tag", "production", "pending migration", "Pin the module"} {
				if !strings.Contains(doc, want) {
					t.Errorf("missing %q", want)
				}
			}
			if again := render(t, r, format, "all"); doc != again {
				t.Error("unstable rendering")
			}
			if format != "table" && doc != render(t, r, format, "high") {
				t.Error("table depth changed export")
			}
		})
	}
	after, _ := json.Marshal(r)
	if !bytes.Equal(before, after) {
		t.Error("render modified report")
	}
	if _, err := Render(r, "excel", "all"); err == nil {
		t.Error("accepted unsupported format")
	}
}

func TestFilteringCannotChangeTheOutcome(t *testing.T) {
	r := fixture()
	for _, tc := range []struct {
		rule, query, sev string
		n                int
	}{
		{"", "AcMe", "", 2}, {"", "container.YML", "LOW", 1}, {"", "Lj-MoD", "", 1}, {"", "module", "", 1},
		{"LJ-IMG-003", "", "high", 0}, {"lj-mod-001", "docs", "", 0}, {"LJ-MOD-001", "vpc", "", 1}, {"LJ-MOD-001", "not-a-module", "", 0},
	} {
		got := Filter(r, model.Filter{Rule: tc.rule, Text: tc.query, Severity: tc.sev})
		if len(got.Findings) != tc.n || !reflect.DeepEqual(got.Summary, r.Summary) || !reflect.DeepEqual(got.Coverage, r.Coverage) || !reflect.DeepEqual(got.Targets, r.Targets) {
			t.Errorf("wrong selection or decision for %+v", tc)
		}
	}
	empty := Filter(r, model.Filter{Text: "none"})
	doc := render(t, empty, "json", "all")
	var parsed model.Report
	if err := json.Unmarshal([]byte(doc), &parsed); err != nil || parsed.Findings == nil || parsed.Summary.ExitCode != 4 || parsed.Coverage[1].Gaps == nil {
		t.Fatalf("missing arrays or exit in %s", doc)
	}
	table := render(t, r, "table", "medium")
	if strings.Contains(table, "mutable tag") || !strings.Contains(table, "--show all") || !strings.Contains(table, "1 LOW") || !strings.Contains(table, "credential-visible") {
		t.Error(table)
	}
}

func TestYAMLUsesTheJSONContract(t *testing.T) {
	r := fixture()
	r.Findings[0].Exposure["true"] = "001"
	r.Findings[1].Exposure = nil
	raw := render(t, r, "yaml", "all")
	var value any
	if err := yaml.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded model.Report
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Findings) != 2 || decoded.Findings[1].Exposure == nil || decoded.Stats.Bytes != 9007199254740993 || decoded.Findings[0].Exposure["true"] != "001" || decoded.Findings[0].Suppression.Source != "config" {
		t.Fatalf("YAML lost a typed value or required object\n%s", raw)
	}
	want := render(t, r, "json", "all")
	if render(t, decoded, "json", "all") != want {
		t.Fatalf("YAML renamed a field or changed a value\n%s", raw)
	}
	if r.Findings[1].Exposure != nil {
		t.Fatal("normalization edited the scan")
	}
}

func TestSARIFDistinguishesCleanPartialAndUnread(t *testing.T) {
	type run struct {
		Results []struct {
			RuleID    string
			Level     string
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct{ URI string }
					Region           struct{ StartLine int }
				}
			}
		}
		VersionControlProvenance []struct{ RepositoryURI, RevisionID, Branch string }
		Properties               struct {
			Platform string
			Coverage model.Coverage
		}
	}
	r := fixture()
	r.Coverage = append(r.Coverage, r.Coverage[0])
	for _, none := range []bool{false, true} {
		if none {
			r.Coverage = r.Coverage[2:4]
			r.Findings = nil
		}
		log := struct {
			Version    string
			Runs       []run
			Properties struct{ Lockjaw model.Report }
		}{}
		if err := json.Unmarshal([]byte(render(t, r, "sarif", "all")), &log); err != nil {
			t.Fatal(err)
		}
		if log.Version != "2.1.0" || log.Runs == nil || len(log.Properties.Lockjaw.Coverage) != len(r.Coverage) || len(log.Properties.Lockjaw.Targets) != 2 {
			t.Fatal("missing log-level coverage")
		}
		if none {
			if len(log.Runs) != 0 {
				t.Fatal("unread repository produced a run")
			}
			continue
		}
		if len(log.Runs) != 2 || log.Runs[1].Results == nil || len(log.Runs[1].Results) != 0 {
			t.Fatal("wrong run count or no clean run")
		}
		a := log.Runs[0]
		if a.Properties.Platform != "ado" || a.Properties.Coverage.Read != "partial" || len(a.Results) != 2 {
			t.Fatal(a)
		}
		v := a.VersionControlProvenance[0]
		if v.RevisionID != "abc" || v.Branch != "main" || v.RepositoryURI != r.Coverage[0].Repo.URL {
			t.Fatal(v)
		}
		loc := a.Results[0].Locations[0].PhysicalLocation
		if loc.ArtifactLocation.URI != "prod/main%20file%231.tf" || loc.Region.StartLine != 9 || a.Results[0].Level != "error" || a.Results[1].Level != "note" {
			t.Fatal(a)
		}
	}
}

func TestUntrustedFieldsStayData(t *testing.T) {
	r := fixture()
	r.Findings[0].Evidence = "```</script><img src=x>\n\u001b[2J\u202e"
	r.Findings[0].Path = "\t=1+1"
	r.Findings[0].Name = "  ＋3"
	r.Findings[0].Subject = "@formula"
	for _, format := range []string{"table", "md", "html", "csv"} {
		s := render(t, r, format, "all")
		if strings.ContainsAny(s, "\x1b\u202e") {
			t.Fatalf("%s emitted terminal controls", format)
		}
		if format == "html" && (strings.Contains(s, "<img") || strings.Count(s, "</script>") != 1 || !strings.Contains(s, "&lt;img")) {
			t.Error("HTML injection")
		}
		if format == "md" && !strings.Contains(s, "```` ```</script>") {
			t.Error("unsafe Markdown code span")
		}
	}
	records, err := csv.NewReader(strings.NewReader(render(t, r, "csv", "all"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1+len(r.Targets)+len(r.Coverage)+len(r.Findings) {
		t.Fatal("incorrect CSV row count")
	}
	first := records[len(records)-2]
	for _, key := range []string{"path", "name", "subject"} {
		if !strings.HasPrefix(first[slices.Index(records[0], key)], "'") {
			t.Errorf("spreadsheet formula in %s", key)
		}
	}
}

func TestTableWrapsLongRowsWithoutSplittingFlags(t *testing.T) {
	r := fixture()
	f := &r.Findings[0]
	f.Repo = model.Repo{Platform: "local", ID: "/work/deployments/harbor"}
	r.Coverage[0].Repo = f.Repo
	f.Path = strings.Repeat("module/", 25) + "main.tf"
	f.Fix = strings.Repeat("Review ", 10) + "-platform=linux_amd64 --require-hashes"
	f.Exposure = map[string]string{"job": "", "observation": f.Evidence, "directory": strings.Repeat("staging/", 24), "origin": "ci"}
	f.Preview = true
	got := render(t, r, "table", "high")
	for line := range strings.Lines(got) {
		if width := len([]rune(strings.TrimSuffix(line, "\n"))); width > 96 {
			t.Errorf("%d cells: %s", width, line)
		}
	}
	for _, want := range []string{"HIGH    harbor", "/work/deployments/harbor", "-platform=linux_amd64", "--require-hashes", "preview", "origin=ci"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s\n%s", want, got)
		}
	}
	if strings.Contains(got, "job=") || strings.Count(got, f.Evidence) != 1 {
		t.Error(got)
	}
}

func TestEmptyViewsHaveExplicitCollectionsAndAValidDecision(t *testing.T) {
	r := model.Report{Schema: model.Schema, Summary: model.Summary{CoverageComplete: true, Gate: "none"}}
	var parsed model.Report
	if err := json.Unmarshal([]byte(render(t, r, "json", "all")), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Findings == nil || parsed.Targets == nil || parsed.Coverage == nil || len(parsed.Summary.BySeverity) != 4 {
		t.Fatal(parsed)
	}
	if !strings.Contains(render(t, r, "html", "all"), "No findings") {
		t.Fatal("empty HTML view gave no guidance")
	}
	if !strings.Contains(render(t, r, "table", "all"), "Coverage complete") {
		t.Fatal("empty table hid coverage")
	}
	r = Filter(fixture(), model.Filter{Text: "none"})
	if !strings.Contains(render(t, r, "md", "all"), "Showing 0 of 2 findings") {
		t.Fatal("filtered Markdown could be mistaken for an empty scan")
	}
}

func TestSARIFLocalAndUnnamedRemote(t *testing.T) {
	r := fixture()
	local := model.Repo{Platform: "local", ID: "/work/space #2"}
	r.Coverage[0].Repo = local
	r.Coverage[1].Repo.URL = ""
	r.Findings[0].Repo = local
	r.Findings[1].Repo = local
	r.Findings[1].Severity = "MEDIUM"
	s := render(t, r, "sarif", "all")
	for _, want := range []string{"file:///work/space%20%232", "urn:lockjaw:", `"level": "warning"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q", want)
		}
	}
}

func TestCompactKeepsDuplicateNamesQualified(t *testing.T) {
	r := fixture()
	a := r.Findings[0]
	b := a
	b.Repo.Project = "another"
	r.Findings = []model.Finding{a, b, a}
	text := compact(r, false)
	if strings.Count(text, a.Repo.Label()) != 2 || strings.Count(text, b.Repo.Label()) != 1 || !strings.Contains(text, "prod/main file#1.tf:9") {
		t.Fatal(text)
	}
}
