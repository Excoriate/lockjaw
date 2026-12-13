package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectUntrustedDestinations(t *testing.T) {
	for _, raw := range []string{"", "file:///tmp/x", "javascript:alert(1)", "https://github.com.invalid/x", "https://user@github.com/x", "https://github.com:1234/x", "https://dev.azure.com/x\n", "https://github.com/a\\b"} {
		if Open(raw) == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	d := t.TempDir()
	file := filepath.Join(d, "release.txt")
	if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{d, file, filepath.Join(d, "absent.html")} {
		if OpenReport(path) == nil {
			t.Error("accepted a non-report")
		}
	}
}

func TestReportURLResolvesSymlinksBeforeParentTraversal(t *testing.T) {
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, "physical", "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(d, "physical", "sub"), filepath.Join(d, "alias")); err != nil {
		t.Skip(err)
	}
	for _, dst := range []string{d, filepath.Join(d, "physical")} {
		if err := os.WriteFile(filepath.Join(dst, "a #1.html"), []byte("report"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := reportURL(d + "/alias/../a #1.html")
	if err != nil || !strings.HasSuffix(got, "/physical/a%20%231.html") {
		t.Fatal(got, err)
	}
}
