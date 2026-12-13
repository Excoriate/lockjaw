// Package skills ships the same instructions users can inspect in the source tree.
package skills

import (
	"bytes"
	"crypto/rand"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed */SKILL.md
var files embed.FS

func Names() []string {
	entries, _ := files.ReadDir(".") // The embed pattern requires a nonempty root.
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names
}

func Read(name string) ([]byte, error) {
	b, err := files.ReadFile(name + "/SKILL.md")
	if err != nil {
		return nil, errors.New("unknown skill, see 'lockjaw skills list'")
	}
	return b, nil
}

// Install checks for local edits before adding any files. Each new SKILL.md
// appears atomically. Retrying after a partial installation preserves prior work.
func Install(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	pending := make([]string, 0)
	for _, name := range Names() {
		present, err := installed(root, name)
		if err != nil {
			return err
		}
		if !present {
			pending = append(pending, name)
		}
	}
	for _, name := range pending {
		if err := add(root, name); err != nil {
			return err
		}
	}
	return nil
}

func installed(root *os.Root, name string) (bool, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%s must be a directory, not a link or file", name)
	}
	file := filepath.Join(name, "SKILL.md")
	info, err = root.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	want, _ := Read(name)
	if info.Mode().IsRegular() && info.Size() == int64(len(want)) {
		got, err := root.ReadFile(file)
		if err != nil {
			return false, err
		}
		if bytes.Equal(want, got) {
			return true, nil
		}
	}
	return false, fmt.Errorf("preserving existing %s, compare with 'lockjaw skills show %s'", file, name)
}

func add(root *os.Root, name string) error {
	if err := root.MkdirAll(name, 0700); err != nil {
		return err
	}
	folder, err := root.OpenRoot(name)
	if err != nil {
		return err
	}
	defer func() { _ = folder.Close() }()
	tmp := ".lockjaw-" + rand.Text()
	f, err := folder.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = folder.Remove(tmp) }()
	b, _ := Read(name)
	_, err = f.Write(b)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return folder.Link(tmp, "SKILL.md")
}
