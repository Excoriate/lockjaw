package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

func ticketDocument(t *testing.T, r model.Report, owner string) string {
	t.Helper()
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Tickets(r, owner)
	if err != nil {
		t.Fatal(err)
	}
	if after, err := json.Marshal(r); err != nil || !bytes.Equal(before, after) {
		t.Fatal("ticket export mutated the scan", err)
	}
	return string(doc)
}

func TestTicketsSeparateChangesAndRetainEveryLocation(t *testing.T) {
	r := fixture()
	ado, gh := strings.Repeat("a", 40), strings.Repeat("b", 40)
	r.Coverage[0].Commit, r.Coverage[1].Commit = ado, gh
	same := r.Findings[0]
	same.Path, same.Line, same.Subject, same.Evidence = "test/main.tf", 21, "security", "second witness"
	same.Fingerprint = strings.Repeat("c", 64)
	other := same
	other.Repo, other.Path, other.Partial = r.Coverage[1].Repo, "dev/a #1.tf", false
	other.Evidence, other.Fingerprint = "different repository", strings.Repeat("d", 64)
	r.Findings = append(r.Findings, same, other)
	r.Summary.Gating += 2
	r.Summary.BySeverity["HIGH"] += 2
	doc := ticketDocument(t, r, "Platform Team")
	slices.Reverse(r.Findings)
	if ticketDocument(t, r, "Platform Team") != doc {
		t.Error("ticket order or content depends on input order")
	}
	tickets := strings.Split("\n"+doc, "\n## ")[1:]
	if len(tickets) != 3 {
		t.Fatalf("expected three repository and rule groups, got %d\n%s", len(tickets), doc)
	}
	expected := map[string][]string{
		"second witness": {
			"ado:acme/Platform/network", "LJ-MOD-001", "`HIGH`", "prod/main file#1.tf:9",
			"test/main.tf:21", "ref=main", "Pin the module", "version=GC" + ado,
			"path=%2Ftest%2Fmain.tf", "line=21", "path=%2Fprod%2Fmain%20file%231.tf",
		},
		"different repository": {
			"gh:cedar/docs", "LJ-MOD-001", "`HIGH`", "dev/a #1.tf:21",
			"https://github.com/cedar/docs/blob/" + gh + "/dev/a%20%231.tf#L21",
		},
		"mutable tag": {"LJ-IMG-003", "`LOW`", "container.yml:8", "Replace the tag"},
	}
	for evidence := range expected {
		if strings.Count(doc, evidence) != 1 {
			t.Errorf("missing or repeated evidence %q", evidence)
		}
	}
	for _, ticket := range tickets {
		for _, want := range []string{"Owner", "Platform Team", "Coverage incomplete", "exit 4", "### Verify", "lockjaw diff"} {
			if !strings.Contains(ticket, want) {
				t.Errorf("ticket missing %q\n%s", want, ticket)
			}
		}
		matches := 0
		for evidence, fields := range expected {
			if !strings.Contains(ticket, evidence) {
				continue
			}
			matches++
			for _, field := range fields {
				if !strings.Contains(ticket, field) {
					t.Errorf("missing %q for %q\n%s", field, evidence, ticket)
				}
			}
		}
		if matches != 1 {
			t.Errorf("expected evidence from exactly one change, got %d\n%s", matches, ticket)
		}
	}
}

func TestTicketsPreserveSelectionAndGrade(t *testing.T) {
	r := fixture()
	r.Findings[0].Exposure = map[string]string{"reference": "tag", "ref": "v1.2.3"}
	selected := Filter(r, model.Filter{GatingOnly: true})
	doc := ticketDocument(t, selected, "  ")
	if !strings.Contains(doc, "Unassigned") {
		t.Fatal("missing fallback owner")
	}
	if strings.Contains(doc, "mutable tag") || !strings.Contains(doc, "movable module tag") || !strings.Contains(doc, "vpc?ref=v1.2.3") {
		t.Fatal(doc)
	}
	empty := ticketDocument(t, Filter(r, model.Filter{Text: "no match"}), "alice")
	if strings.Contains("\n"+empty, "\n## ") || !strings.Contains(empty, "Coverage incomplete") || !strings.Contains(empty, "exit 4") {
		t.Fatalf("empty selection invented work or hid incomplete coverage\n%s", empty)
	}
}

func TestTicketFieldsCannotCreateNewSections(t *testing.T) {
	r := Filter(fixture(), model.Filter{GatingOnly: true})
	hostile := "bad\r\n## injected\n- [x] forged\x1b\u202e"
	f := &r.Findings[0]
	f.Path, f.Subject, f.Evidence, f.Fix = hostile, hostile, hostile, hostile
	r.Coverage[0].Commit = strings.Repeat("a", 40)
	doc := ticketDocument(t, r, hostile)
	if strings.Count("\n"+doc, "\n## ") != 1 || strings.ContainsAny(doc, "\x1b\r\u202e") || strings.Contains(doc, "\n- [x] forged") || strings.Contains(doc, "https://") {
		t.Fatal(doc)
	}
}

func TestTicketCustomHostKeepsLocationWithoutPublicLink(t *testing.T) {
	r := fixture()
	r.Targets, r.Coverage = r.Targets[:1], r.Coverage[:1]
	repo := r.Coverage[0].Repo
	repo.URL = "https://custom.example/acme/Platform/_git/network"
	r.Coverage[0] = model.Coverage{Target: "ado:acme", Repo: repo, Commit: strings.Repeat("a", 40), Read: "complete", Analysis: "complete"}
	for i := range r.Findings {
		r.Findings[i].Repo = repo
		r.Findings[i].Partial = false
	}
	r.Summary.CoverageComplete, r.Summary.ExitCode = true, 1
	doc := ticketDocument(t, Filter(r, model.Filter{Severity: "LOW"}), "katie")
	for _, text := range []string{"Coverage complete", "1 gating", "exit 1", "container.yml:8"} {
		if !strings.Contains(doc, text) {
			t.Errorf("lost %q in filtered ticket\n%s", text, doc)
		}
	}
	if strings.Contains(doc, "https://") || strings.Contains(doc, "prod/main") {
		t.Fatal(doc)
	}
}
