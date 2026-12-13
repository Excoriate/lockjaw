package skills

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestBundle(t *testing.T) {
	if !slices.Equal(Names(), []string{"lockjaw-audit", "lockjaw-triage"}) {
		t.Fatal(Names())
	}
	for _, name := range Names() {
		b, err := Read(name)
		if err != nil {
			t.Fatal(err)
		}
		var metadata struct{ Name, Description string }
		if err := yaml.Unmarshal(b, &metadata); err != nil || metadata.Name != name || metadata.Description == "" || len(metadata.Description) > 1024 {
			t.Fatalf("invalid frontmatter in %s: %v", name, err)
		}
		if !bytes.Contains(b, []byte("--")) || !bytes.Contains(b, []byte("coverage_complete")) {
			t.Errorf("%s omits coverage handling", name)
		}
	}
	for _, name := range []string{"", "..", "../lockjaw-audit", "lockjaw-triage/../lockjaw-audit"} {
		if _, err := Read(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
}

func TestConcurrentInstall(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "with spaces")
	var wg sync.WaitGroup
	wins := make(chan bool, 8)
	for range cap(wins) {
		wg.Go(func() { wins <- Install(dir) == nil })
	}
	wg.Wait()
	close(wins)
	ok := false
	for success := range wins {
		ok = ok || success
	}
	if !ok {
		t.Fatal("no installer succeeded")
	}
	if err := Install(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range Names() {
		want, _ := Read(name)
		got, err := os.ReadFile(filepath.Join(dir, name, "SKILL.md"))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("partial %s: %v", name, err)
		}
		entries, err := os.ReadDir(filepath.Join(dir, name))
		if err != nil || len(entries) != 1 {
			t.Fatal("staging files left behind", err)
		}
	}
}

func TestPreserveEditsAndLinks(t *testing.T) {
	for _, kind := range []string{"edited", "file link", "directory link"} {
		t.Run(kind, func(t *testing.T) {
			dir, other := t.TempDir(), t.TempDir()
			second := filepath.Join(dir, "lockjaw-triage")
			outside := filepath.Join(other, "SKILL.md")
			if err := os.WriteFile(outside, []byte("mine"), 0600); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(second, "SKILL.md")
			if kind == "directory link" {
				if err := os.Symlink(other, second); err != nil {
					t.Skip(err)
				}
			} else {
				if err := os.Mkdir(second, 0700); err != nil {
					t.Fatal(err)
				}
				if kind == "file link" {
					if err := os.Symlink(outside, file); err != nil {
						t.Skip(err)
					}
				} else if err := os.WriteFile(file, []byte("mine"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := Install(dir); err == nil {
				t.Fatal("missed conflict")
			}
			if _, err := os.Lstat(filepath.Join(dir, "lockjaw-audit")); !os.IsNotExist(err) {
				t.Fatal("wrote before conflict check")
			}
			for _, p := range []string{file, outside} {
				if b, err := os.ReadFile(p); err != nil || string(b) != "mine" {
					t.Fatal("edited content changed")
				}
			}
		})
	}
}
