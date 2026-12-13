package source

import (
	"context"
	"crypto/sha1" // Git object format on both platforms.
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/cache"
	"github.com/Excoriate/lockjaw/internal/model"
)

type file struct {
	path, id string
	size     int64 // -1 when the ADO items endpoint omits size
}

type tree struct {
	rootHints model.RootHints
	commit    string
	files     []file
	links     []string
	truncated bool
}

func objectID(s string) bool {
	if len(s) != 40 || s == "0000000000000000000000000000000000000000" {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (f file) matches(b []byte) bool {
	if len(b) > maxBlob || f.size >= 0 && int64(len(b)) != f.size {
		return false
	}
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)) == f.id
}

func validPath(p string) bool {
	return fs.ValidPath(p) && p != "." && !strings.ContainsAny(p, "\\\x00")
}

// List preserves all completed pages if a later page fails. Only an exhausted
// cursor can establish absence. The coordinator decides which rows to skip.
func (c *Client) List(ctx context.Context, org, project, exactName string) ([]model.Candidate, error) {
	if !segment(org) || project != "" && !segment(project) || exactName != "" && !segment(exactName) {
		return nil, errors.New("invalid repository identifier")
	}
	var rows []model.Candidate
	var err error
	switch c.opt.Platform {
	case "ado":
		rows, err = c.adoList(ctx, org, project)
	case "gh":
		rows, err = c.githubList(ctx, org, exactName)
	default:
		return nil, errors.New("unsupported platform")
	}
	seen := make(map[string]bool, len(rows))
	result := rows[:0]
	for _, row := range rows {
		repo := row.Repo
		if !segment(repo.ID) || !segment(repo.Name) || c.opt.Platform == "ado" && !segment(repo.Project) || seen[repo.Key()] {
			return result, errMalformed
		}
		seen[repo.Key()] = true
		if project != "" && !strings.EqualFold(repo.Project, project) {
			return result, errMalformed
		}
		if exactName == "" || strings.EqualFold(exactName, repo.Name) {
			result = append(result, row)
		}
	}
	if err == nil && exactName != "" && len(result) == 0 {
		err = errAbsent
	}
	return result, err
}

// Read always asks for a fresh tree. Content hashes become eligible for
// reuse only after this request proves access at the consumed commit.
func (c *Client) Read(ctx context.Context, candidate model.Candidate, ref string) model.Snapshot {
	r := candidate.Repo
	s := model.Snapshot{Repo: r, Files: make(map[string][]byte)}
	if r.Platform != c.opt.Platform || !segment(r.ID) || !segment(r.Org) || !segment(r.Name) ||
		r.Platform == "ado" && !segment(r.Project) {
		s.Reason = "invalid repository identifier"
		return s
	}
	var t tree
	var err error
	switch r.Platform {
	case "ado":
		t, err = c.adoTree(ctx, candidate, ref)
	case "gh":
		t, err = c.githubTree(ctx, candidate, ref)
	default:
		err = errors.New("unsupported platform")
	}
	s.Commit = t.commit
	s.RootHints = t.rootHints
	if err != nil {
		s.Reason = err.Error()
		return s
	}
	if !objectID(t.commit) {
		s.Reason = "unresolved commit"
		return s
	}

	want, err := t.distinct()
	if err != nil {
		s.Reason = err.Error()
		return s
	}
	c.fill(ctx, &s, t, want)
	for _, link := range t.links {
		delete(s.Files, link)
		s.Missing = append(s.Missing, link)
	}
	if len(t.links) > 0 && s.Reason == "" {
		s.Reason = "selected symbolic links are unsupported"
	}
	slices.Sort(s.Missing)
	return s
}

// One request per distinct blob, irrespective of how many paths need it.
// A path cannot be both an ordinary file and a link in one snapshot.
func (t tree) distinct() ([]file, error) {
	seen := make(map[string]bool, len(t.links)+len(t.files))
	for _, path := range t.links {
		if !validPath(path) || seen[path] {
			return nil, errMalformed
		}
		seen[path] = true
	}
	sizes := make(map[string]int64)
	var want []file
	for _, f := range t.files {
		if !validPath(f.path) || !objectID(f.id) || seen[f.path] {
			return nil, errMalformed
		}
		seen[f.path] = true
		if size, ok := sizes[f.id]; ok {
			if size != f.size {
				return nil, errMalformed
			}
			continue
		}
		sizes[f.id] = f.size
		want = append(want, f)
	}
	return want, nil
}

func (c *Client) fill(ctx context.Context, s *model.Snapshot, t tree, want []file) {
	if t.truncated && c.recover(ctx, s, t) == nil {
		return
	}
	got, err := c.blobs(ctx, s.Repo, want)
	if !t.truncated && errors.Is(err, errMismatch) && c.recover(ctx, s, t) == nil {
		return
	}
	for _, f := range t.files {
		if b, ok := got[f.id]; ok {
			s.Files[f.path] = b
		} else {
			s.Missing = append(s.Missing, f.path)
		}
	}
	if err != nil && s.Reason == "" {
		s.Reason = err.Error()
	}
}

var errMismatch = errors.New("missing or invalid blobs")

// Reconcile in tree order so hitting the same size limit does not select
// different evidence on warm and cold reads.
func (c *Client) blobs(ctx context.Context, r model.Repo, want []file) (map[string][]byte, error) {
	batch := c.opt.Batch
	if r.Platform == "ado" {
		batch = 1000
	}
	got := make(map[string][]byte)
	var total int64
	var problem error
	for group := range slices.Chunk(want, batch) {
		cached, pending := c.split(ctx, r.Platform, group, maxResponse-total)
		if err := ctx.Err(); err != nil {
			return got, err
		}
		var data map[string][]byte
		var err error
		if len(pending) > 0 {
			if r.Platform == "ado" {
				data, err = c.adoBatch(ctx, r, pending)
			} else {
				data, err = c.githubBatch(ctx, r, pending)
			}
		}
		for _, f := range group {
			if f.size > maxBlob {
				problem = errors.New("selected file exceeds 16 MiB")
				continue
			}
			b, hit := cached[f.id]
			if !hit {
				var ok bool
				b, ok = data[f.id]
				if !ok || !f.matches(b) {
					if problem == nil {
						problem = errMismatch
					}
					continue
				}
			}
			total += int64(len(b))
			if total > maxResponse {
				return got, errors.New("selected inputs exceed 64 MiB")
			}
			got[f.id] = b
			if hit {
				c.hits.Add(1)
			} else {
				cache.Put(c.opt.CacheDir, r.Platform, f.id, b)
			}
		}
		if err != nil {
			return got, err
		}
	}
	return got, problem
}

func (c *Client) split(ctx context.Context, platform string, group []file, remaining int64) (map[string][]byte, []file) {
	cached := make(map[string][]byte)
	var pending []file
	for _, f := range group {
		if ctx.Err() != nil {
			break
		}
		if f.size > maxBlob {
			continue
		}
		b, ok := cache.Get(c.opt.CacheDir, platform, f.id, maxBlob)
		if !ok || !f.matches(b) {
			pending = append(pending, f)
			continue
		}
		cached[f.id] = b
		remaining -= int64(len(b))
		if remaining < 0 {
			break
		}
	}
	return cached, pending
}
