package cache

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const id = "398d4a3a2f746a9c5d3d6572dc7d7a413678a40f"

func TestIsolationAndBounds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "blobs")
	if err := Prune(dir, 0); err != nil {
		t.Fatal(err)
	}
	Put(dir, "ado", id, []byte("abc"))
	if b, ok := Get(dir, "ado", id, 3); !ok || string(b) != "abc" {
		t.Fatalf("round trip: %q, %t", b, ok)
	}
	if _, ok := Get(dir, "gh", id, 3); ok {
		t.Fatal("cross-platform reuse")
	}
	if _, ok := Get(dir, "ado", id, 2); ok {
		t.Fatal("oversized read")
	}
	if err := Prune(dir, -1); err == nil {
		t.Fatal("negative size accepted")
	}
	Put(dir, "ado", "../invalid", nil)
	Put(dir, "other", id, nil)
	Put("", "ado", id, nil)
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("unexpected files %v (%v)", files, err)
	}
	if runtime.GOOS != "windows" {
		st, err := files[0].Info()
		if err != nil || st.Mode().Perm()&0077 != 0 {
			t.Errorf("permissions %v (%v)", st, err)
		}
	}
}

func TestPruneOnlyOwned(t *testing.T) {
	dir := t.TempDir()
	keep := []string{"other", id + ".blob", ".lockjaw-unpublished", "lockjaw-v1-gh-bad.blob"}
	for _, name := range keep {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("user"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	folder := filepath.Join(dir, filename("gh", strings.Repeat("a", 40)))
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	Put(dir, "ado", id, []byte("old"))
	Put(dir, "gh", id, []byte("new"))
	old := time.Unix(1, 0)
	if err := os.Chtimes(filepath.Join(dir, filename("ado", id)), old, old); err != nil {
		t.Fatal(err)
	}
	if err := Prune(dir, 3); err != nil {
		t.Fatal(err)
	}
	if _, ok := Get(dir, "ado", id, 3); ok {
		t.Fatal("retained old blob")
	}
	if _, ok := Get(dir, "gh", id, 3); !ok {
		t.Fatal("deleted new blob")
	}
	Put(dir, "ado", id, nil)
	if err := Prune(dir, 0); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != len(keep)+1 {
		t.Fatalf("unexpected files %v (%v)", files, err)
	}
	for _, name := range keep {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(b) != "user" {
			t.Errorf("unrelated file %s: %q, %v", name, b, err)
		}
	}
	if _, err := os.Stat(folder); err != nil {
		t.Error(err)
	}
}

func TestConcurrentPublication(t *testing.T) {
	dir := t.TempDir()
	data := bytes.Repeat([]byte("immutable"), 16384)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 4 {
				Put(dir, "gh", id, data)
				if b, ok := Get(dir, "gh", id, int64(len(data))); ok && !bytes.Equal(b, data) {
					t.Error("torn read")
				}
			}
		})
	}
	wg.Wait()
	if b, ok := Get(dir, "gh", id, int64(len(data))); !ok || !bytes.Equal(b, data) {
		t.Fatal("missing or corrupted after concurrent writes")
	}
}

func TestSymlinkIsNotABlob(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(outside, []byte("user"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, filename("gh", id))
	if err := os.Symlink(outside, link); err != nil {
		t.Skip(err)
	}
	if _, ok := Get(dir, "gh", id, 4); ok {
		t.Error("read through symlink")
	}
	Put(dir, "gh", id, []byte("changed"))
	if err := Prune(dir, 0); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(link); err != nil || string(b) != "user" {
		t.Fatalf("modified link: %q (%v)", b, err)
	}
	root := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink(dir, root); err != nil {
		t.Fatal(err)
	}
	if err := Prune(root, 0); err == nil {
		t.Error("symlink root accepted")
	}
}
