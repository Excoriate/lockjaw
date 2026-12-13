package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"go.yaml.in/yaml/v3"
)

func put(t *testing.T, name, data string) string {
	t.Helper()
	if err := os.WriteFile(name, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return name
}
func TestInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--no-such-option", "."}, {"--format", "exe", "."}, {"--show", "info", "."}, {"--severity", "critical", "."}, {"--color", "yes", "."}, {"--rule", "LJ-NO-000", "."}, {"--ref", "main", "."}, {"--ref", "main", "gh:org/*"}, {"--login", "gh:org"}, {"--gh-host", "a@b", "."}, {"--ado-url", "http://example.org", "."}, {"--ado-url", "https://example.org/path", "."}, {"--concurrency", "0", "."}, {"--timeout", "-1s", "."}, {"--max-archive-mb", "0", "."}, {"--cache-max-mb", "0", "."}, {"--gh-batch", "1001", "."}, {"-qv", "."}, {"--include", "[", "."}, {"--exclude", "", "."}, {"--fail-on", "info", "."}, {"--compromise-window", "acme:2025-01-03..2024-12-01", "."}, {"--baseline", "absent", "."}, {"--config", "absent", "."},
	} {
		if _, err := parse("scan", args); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	for _, args := range [][]string{{"."}, {"gh:team", "-f", "json"}, {"--timeout", "0s", "gh:org"}} {
		if _, err := parse("auth", args); err == nil {
			t.Fatal(args)
		}
	}
	if _, err := parse("view", []string{"a", "b"}); err == nil {
		t.Fatal("extra input")
	}
	if _, err := parse("baseline", []string{"-f", "json", "."}); err == nil {
		t.Fatal("ambiguous baseline format")
	}
}
func TestPrecedenceAndScope(t *testing.T) {
	dir := t.TempDir()
	config := put(t, filepath.Join(dir, "config.yml"), "fail_on: medium\ntargets: [gh:team]\ninclude: [base]\nexclude: [vendor]\n")
	t.Setenv("LOCKJAW_FAIL_ON", "low")
	t.Setenv("LOCKJAW_NO_TUI", "1")
	o, err := parse("scan", []string{"--config", config})
	if err != nil || o.policy.Options.FailOn != "low" || o.targets[0].Text != "gh:team" || !o.noTUI || o.filters.Include[0] != "base" {
		t.Fatal(o, err)
	}
	o, err = parse("scan", []string{"--config", config, "--include", "now", "--fail-on=high", "ado:team", "--ado-url", "https://ado.example.net"})
	if err != nil || o.policy.Options.FailOn != "high" || o.targets[0].Text != "ado:team" || len(o.filters.Include) != 1 || o.filters.Include[0] != "now" || o.filters.Exclude[0] != "vendor" {
		t.Fatal(o, err)
	}
	inv := put(t, filepath.Join(dir, "required"), "gh:team/private\n")
	if _, err := parse("scan", []string{"--inventory", inv, "gh:else"}); err == nil {
		t.Fatal("required repository outside target")
	}
	o, err = parse("scan", []string{"--inventory", inv, "gh:team", "--gh-host", "enterprise.example.com"})
	if err != nil || len(o.expected) != 1 || o.ghHost != "https://enterprise.example.com/api/v3" {
		t.Fatal(o, err)
	}
	t.Setenv("LOCKJAW_GH_BATCH", "abc")
	if _, err := parse("scan", []string{"gh:team"}); err == nil {
		t.Fatal("invalid environment")
	}
}
func TestProtectInputs(t *testing.T) {
	dir := t.TempDir()
	src := put(t, filepath.Join(dir, "main.tf"), "# preserve\n")
	list := put(t, filepath.Join(t.TempDir(), "targets"), dir)
	for _, cmd := range [][]string{{"scan", dir, "-o", src}, {"scan", "@" + list, "-o", list}, {"baseline", "create", src, dir}} {
		if Main(cmd) != 2 {
			t.Fatal(cmd)
		}
	}
	if b, err := os.ReadFile(src); err != nil || string(b) != "# preserve\n" {
		t.Fatal(string(b), err)
	}
}
func TestSavedReportAndBaseline(t *testing.T) {
	dir := t.TempDir()
	src := t.TempDir()
	put(t, filepath.Join(src, ".terraform-version"), "latest")
	base := filepath.Join(dir, "baseline.json")
	if rc := Main([]string{"baseline", "create", base, src}); rc != 0 {
		t.Fatal(rc)
	}
	path := filepath.Join(dir, "audit.json")
	if rc := Main([]string{"scan", src, "--baseline", base, "-f", "json", "-o", path}); rc != 0 {
		t.Fatal(rc)
	}
	r, err := reopen(path)
	if err != nil || len(r.Findings) != 1 || r.Findings[0].Disposition != "accepted" {
		t.Fatal(r, err)
	}
	for _, ext := range []string{"txt", "tsv", "csv", "md", "sarif", "json", "html", "yaml"} {
		out := filepath.Join(dir, "export."+ext)
		if err := export(r, out); err != nil {
			t.Fatal(err)
		}
		if err := export(r, out); err == nil {
			t.Fatal("overwritten", out)
		}
		if stat, err := os.Stat(out); err != nil || stat.Size() == 0 || stat.Mode().Perm()&0077 != 0 {
			t.Fatal(out, err)
		}
		if ext == "yaml" {
			var d map[string]any
			b, err := os.ReadFile(out)
			if err != nil || yaml.Unmarshal(b, &d) != nil || d["schema"] != r.Schema {
				t.Fatal(err, d)
			}
		}
	}
	if err := export(r, filepath.Join(dir, "missing", "test.json")); err == nil || !strings.Contains(err.Error(), "existing folder") {
		t.Fatal("expected an actionable folder error", err)
	}
	if err := export(r, path+".unsupported"); err == nil {
		t.Fatal("unknown format")
	}
	if err := publish(path, []byte("lost"), false); err == nil {
		t.Fatal("overwritten")
	}
	if err := publish(dir, nil, true); err == nil {
		t.Fatal("overwrote directory")
	}
	if rc := Main([]string{"view", path, "-f", "html", "-o", filepath.Join(dir, "reopen.html")}); rc != 0 {
		t.Fatal(rc)
	}
	r.Summary.Gating = 4
	if consistent(r) {
		t.Fatal("impossible gating count")
	}
	put(t, path, "{}")
	if _, err := reopen(path); err == nil {
		t.Fatal("invalid report")
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }
func TestDeliveryAndCutoff(t *testing.T) {
	if !errors.Is(write(shortWriter{}, []byte("x")), io.ErrShortWrite) {
		t.Fatal("lost output")
	}
	if !json.Valid(schema) || strings.Contains(string(schema), "installation-all") {
		t.Fatal("stale schema")
	}
	for _, pre := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		s := interrupts{stop: cancel}
		var r model.Report
		if pre {
			s.interrupt()
		}
		s.cutoff(&r)
		s.interrupt()
		if (ctx.Err() != nil) != pre || (r.Summary.ExitCode == 130) != pre {
			t.Fatal(pre, r)
		}
		cancel()
	}
}
