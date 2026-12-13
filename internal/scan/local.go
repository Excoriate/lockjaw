package scan

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Excoriate/lockjaw/internal/extract"
	"github.com/Excoriate/lockjaw/internal/model"
)

func Selected(name string) bool {
	for dir := range strings.SplitSeq(name, "/") {
		if model.IgnoredDir(dir) {
			return false
		}
	}
	return extract.Input(name)
}

func localSnapshot(ctx context.Context, r model.Repo) model.Snapshot {
	s := model.Snapshot{Repo: r, Files: map[string][]byte{}}
	root, err := os.OpenRoot(r.ID)
	if err != nil {
		s.Reason = "cannot open directory"
		return s
	}
	defer func() { _ = root.Close() }()
	h := sha256.New()
	missing := func(name string) error {
		// Keep the remaining readable evidence, recording each missed input.
		s.Missing = append(s.Missing, name)
		return nil
	}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			return missing(name)
		}
		if d.IsDir() {
			if model.IgnoredDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && s.RootHints.Note(name) {
			// Bind the inference, not variable values, to this local read.
			_, _ = fmt.Fprintf(h, "hint:%d:%s:", len(name), name)
			return nil
		}
		if !Selected(name) {
			return nil
		}
		data, err := stableFile(root, filepath.FromSlash(name))
		if err != nil {
			return missing(name)
		}
		_, _ = fmt.Fprintf(h, "%d:%s:%d:", len(name), name, len(data))
		h.Write(data)
		s.Files[name] = data
		return nil
	})
	s.Commit = fmt.Sprintf("working-tree:%x", h.Sum(nil))
	if len(s.Missing) > 0 {
		s.Reason = "selected input inaccessible, changed, nonregular or over 16 MiB"
	}
	if err != nil {
		s.Reason = err.Error()
	}
	return s
}

// Only ordinary files inside the selected root can contribute evidence.
func stableFile(root *os.Root, name string) ([]byte, error) {
	const limit = 16 << 20
	for range 2 {
		before, err := root.Lstat(name)
		if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
			break
		}
		f, err := root.Open(name)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, limit+1))
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return nil, errors.Join(err, closeErr)
		}
		after, err := root.Lstat(name)
		if err == nil && os.SameFile(before, after) && before.Size() == int64(len(data)) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime()) {
			return data, nil
		}
	}
	return nil, errors.New("not a stable regular input")
}
