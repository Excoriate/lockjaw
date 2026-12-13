// Package cache stores immutable Git blob bytes. Fresh trees determine which
// objects the caller may use. A cache miss or a failed write only costs time.
package cache

import (
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
)

var entry = regexp.MustCompile(`^lockjaw-v1-(ado|gh)-[a-f0-9]{40}\.blob$`)

func filename(platform, id string) string { return "lockjaw-v1-" + platform + "-" + id + ".blob" }

func open(dir string) (*os.Root, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("cache path must be a directory, not a symlink")
	}
	return os.OpenRoot(dir)
}

// Get bounds reads even for corrupt entries. The consumer verifies object ID
// and size at the same boundary as newly downloaded blobs.
func Get(dir, platform, id string, limit int64) ([]byte, bool) {
	name := filename(platform, id)
	if dir == "" || !entry.MatchString(name) {
		return nil, false
	}
	root, err := open(dir)
	if err != nil {
		return nil, false
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	return b, err == nil && int64(len(b)) <= limit
}

// Put publishes a single verified blob by atomic rename. Concurrent writers
// of one object publish identical bytes. No writer truncates an existing file.
func Put(dir, platform, id string, b []byte) {
	name := filename(platform, id)
	if dir == "" || !entry.MatchString(name) || os.MkdirAll(dir, 0700) != nil {
		return
	}
	root, err := open(dir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	if old, err := root.Lstat(name); err == nil && !old.Mode().IsRegular() {
		return
	}
	temp := ".lockjaw-" + rand.Text()
	f, err := root.OpenFile(temp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return
	}
	_, err = f.Write(b)
	if f.Close() != nil || err != nil || root.Rename(temp, name) != nil {
		_ = root.Remove(temp)
	}
}

// Prune evicts the oldest entries first. Ignore other files, directories,
// symlinks and in-flight writes, even when the caller supplied a shared path.
func Prune(dir string, maxBytes int64) error {
	if maxBytes < 0 {
		return errors.New("negative cache limit")
	}
	if dir == "" {
		return nil
	}
	root, err := open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	files, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	var owned []fs.FileInfo
	var total int64
	for _, f := range files {
		if !entry.MatchString(f.Name()) {
			continue
		}
		info, err := root.Lstat(f.Name())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		owned = append(owned, info)
		total += info.Size()
	}
	slices.SortFunc(owned, func(a, b fs.FileInfo) int {
		if d := a.ModTime().Compare(b.ModTime()); d != 0 {
			return d
		}
		return strings.Compare(a.Name(), b.Name())
	})
	for _, file := range owned {
		if maxBytes != 0 && total <= maxBytes {
			break
		}
		if err := root.Remove(file.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		total -= file.Size()
	}
	return nil
}
