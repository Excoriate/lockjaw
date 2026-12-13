package report

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

func TestWebLinksAndOfflinePolicy(t *testing.T) {
	r := fixture()
	sha := strings.Repeat("a", 40)
	r.Coverage[0].Commit = sha
	r.Coverage[1].Commit = sha
	r.Findings[1].Repo = r.Coverage[1].Repo
	r.Coverage[2].Repo.URL = "https://invalid.example/other"
	raw := render(t, r, "html", "all")
	doc := html.UnescapeString(raw)
	for _, want := range []string{
		`href="https://github.com/cedar/docs/blob/` + sha + `/container.yml#L8"`,
		`path=%2Fprod%2Fmain%20file%231.tf`, "version=GC" + sha,
		"path=%2Fversions.tf", "path=%2Fbuild.yml", "line=3&",
		"default-src 'none'", "base-uri 'none'", "form-action 'none'",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, repo := range r.Coverage[:2] {
		if strings.Count(doc, `href="`+repo.Repo.URL+`"`) != 2 {
			t.Errorf("missing repository in finding or coverage for %s", repo.Repo.Label())
		}
	}
	if strings.Contains(doc, "invalid.example") || strings.Contains(doc, "/cedar/security") ||
		strings.Count(doc, `href="https://`) != strings.Count(doc, `rel="noopener noreferrer"`) {
		t.Fatal("unvalidated or unprotected link")
	}
	for _, tag := range []string{"script", "style"} {
		_, after, _ := strings.Cut(raw, "<"+tag+">")
		body, _, ok := strings.Cut(after, "</"+tag+">")
		sum := sha256.Sum256([]byte(body))
		if !ok || !strings.Contains(doc, tag+"-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") || strings.Contains(doc, "unsafe-inline") {
			t.Errorf("CSP does not match %s content", tag)
		}
	}
	r.Coverage[0].Commit = ""
	r.Findings[1].Path = "../other.tf"
	doc = render(t, r, "html", "all")
	if strings.Contains(doc, "/blob/") || strings.Contains(doc, "version=GC") || !strings.Contains(doc, "main file#1.tf:9") {
		t.Fatal("unsafe or unavailable revision should leave source locations readable and unlinked")
	}
}

func TestWebTriageUsesOnlyGatingRowsInSelection(t *testing.T) {
	r := fixture()
	for _, d := range []string{"suppressed-untrusted", "gating", "accepted", "suppressed"} {
		f := r.Findings[0]
		f.Disposition = d
		f.Repo = r.Coverage[1].Repo
		r.Findings = append(r.Findings, f)
	}
	r.Summary.BySeverity["HIGH"] += 4
	r.Summary.Gating = 3
	doc := render(t, r, "html", "all")
	for _, want := range []string{
		`data-group="repo" value="gh:cedar/docs" disabled>gh:cedar/docs <b>2</b>`,
		`data-group="rule" value="LJ-MOD-001" disabled>LJ-MOD-001 <b>3</b>`,
		"3 gating", "exit 4",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(doc, `data-gating="true"`) != 3 || strings.Contains(doc, `value="LJ-IMG-003"`) ||
		strings.Index(doc, `value="gh:cedar/docs"`) > strings.Index(doc, `value="ado:acme/Platform/network"`) {
		t.Fatal("wrong gating groups or rank")
	}
	doc = render(t, Filter(r, model.Filter{Severity: "LOW"}), "html", "all")
	if strings.Contains(doc, `data-group="repo"`) || !strings.Contains(doc, "3 gating") || !strings.Contains(doc, "access denied") {
		t.Fatal("selection must change triage without changing the full decision or coverage")
	}
}
