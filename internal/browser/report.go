package browser

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// OpenReport is only called on a successfully published HTML file. Never
// treat a path in a finding or an imported report as a launch target.
func OpenReport(name string) error {
	address, err := reportURL(name)
	if err != nil {
		return err
	}
	return launch(address)
}

func reportURL(name string) (string, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || !strings.EqualFold(filepath.Ext(name), ".html") {
		return "", errOpen
	}
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil {
		return "", errOpen
	}
	absolute, err := filepath.Abs(resolved)
	if err != nil {
		return "", errOpen
	}
	actual, err := os.Stat(absolute)
	if err != nil || !os.SameFile(info, actual) {
		return "", errOpen
	}
	path := filepath.ToSlash(absolute)
	if strings.HasPrefix(path, "//") {
		return "", errOpen
	}
	return (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(path, "/")}).String(), nil
}
