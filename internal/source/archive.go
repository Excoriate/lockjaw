package source

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

// ZIP members are named by object ID. A broken or duplicate member cannot
// discharge a read obligation. Valid siblings still belong in a partial scan.
func zipBatch(b []byte, ids []string) map[string][]byte {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	result := make(map[string][]byte, len(ids))
	var total uint64
	for _, m := range z.File {
		id := strings.ToLower(m.Name)
		if !wanted[id] {
			delete(result, id)
			continue
		}
		delete(wanted, id)
		if !m.Mode().IsRegular() || m.UncompressedSize64 > maxBlob {
			continue
		}
		total += m.UncompressedSize64
		if total > maxResponse {
			break
		}
		f, err := m.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, int64(m.UncompressedSize64)+1))
		if f.Close() == nil && err == nil && uint64(len(data)) == m.UncompressedSize64 {
			result[id] = data
		}
	}
	return result
}

// The recovery result is all-or-nothing. The archive must decode in full,
// including unselected members and the checksum, and agree with every
// selected object already known from the original tree.
func (c *Client) recover(ctx context.Context, s *model.Snapshot, t tree) error {
	reason := "missing or invalid blobs"
	if t.truncated {
		reason = "tree truncated by platform"
	}
	limit := int64(c.opt.MaxArchiveMB) << 20
	r := s.Repo
	q := request{limit: limit}
	if r.Platform == "ado" {
		query := adoItems("commit", t.commit)
		query.Set("$format", "zip")
		q.url = c.adoRepo(r) + "/items?" + query.Encode()
		q.accept = "application/zip"
	} else {
		q.url = c.githubRepo(r) + "/tarball/" + t.commit
		q.accept = "application/vnd.github+json"
	}
	data, _, err := c.fetch(ctx, q)
	a := archive{selectPath: c.opt.Select, files: make(map[string][]byte), remaining: limit}
	if err == nil {
		if r.Platform == "ado" {
			err = a.zip(ctx, data)
		} else {
			err = a.tar(ctx, data, t.commit)
		}
	}
	if err == nil {
		for _, f := range t.files {
			if b, ok := a.files[f.path]; !ok || !f.matches(b) {
				err = errMalformed
				break
			}
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, errSize):
			s.Reason = fmt.Sprintf("%s, archive exceeds --max-archive-mb %d", reason, c.opt.MaxArchiveMB)
		case errors.Is(err, errMalformed):
			s.Reason = reason + ", archive corrupt or incomplete"
		default:
			s.Reason = reason + ", archive unavailable (" + err.Error() + ")"
		}
		return err
	}
	s.Files = a.files
	s.RootHints = a.rootHints
	s.Recovered = "archive"
	return nil
}

type archive struct {
	rootHints        model.RootHints
	selectPath       func(string) bool
	files            map[string][]byte
	remaining, total int64
}

// No archive is ever extracted onto the filesystem.
func (a *archive) member(name string, size int64, regular bool, r io.Reader) error {
	if !validPath(name) || size < 0 {
		return errMalformed
	}
	if size > a.remaining {
		return errSize
	}
	a.remaining -= size
	reader := io.LimitReader(r, size+1)
	if regular && a.rootHints.Note(name) || !a.selectPath(name) {
		if n, err := io.Copy(io.Discard, reader); err != nil || n != size {
			return errMalformed
		}
		return nil
	}
	if _, exists := a.files[name]; exists || !regular {
		return errMalformed
	}
	a.total += size
	if size > maxBlob || a.total > maxResponse {
		return errors.New("selected inputs exceed size limit")
	}
	b, err := io.ReadAll(reader)
	if err != nil || int64(len(b)) != size {
		return errMalformed
	}
	a.files[name] = b
	return nil
}

func (a *archive) zip(ctx context.Context, b []byte) error {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) == 0 {
		return errMalformed
	}
	for _, m := range z.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.FileInfo().IsDir() {
			if m.UncompressedSize64 != 0 || !validPath(strings.TrimSuffix(m.Name, "/")) {
				return errMalformed
			}
			continue
		}
		if m.UncompressedSize64 > uint64(a.remaining) {
			return errSize
		}
		f, err := m.Open()
		if err != nil {
			return errMalformed
		}
		err = a.member(m.Name, int64(m.UncompressedSize64), m.Mode().IsRegular(), f)
		if f.Close() != nil {
			return errMalformed
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (a *archive) tar(ctx context.Context, b []byte, commit string) error {
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return errMalformed
	}
	defer func() { _ = gz.Close() }()
	stream := &io.LimitedReader{R: gz, N: a.remaining + 1}
	tr := tar.NewReader(stream)
	var root string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if stream.N == 0 {
			return errSize
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return errMalformed
		}
		prefix, name, ok := strings.Cut(h.Name, "/")
		if !ok || !segment(prefix) {
			return errMalformed
		}
		if root == "" {
			root = prefix
			suffix := prefix[strings.LastIndexByte(prefix, '-')+1:]
			if len(suffix) < 7 || !strings.HasPrefix(commit, suffix) {
				return errMalformed
			}
		}
		if root != prefix {
			return errMalformed
		}
		if h.Typeflag == tar.TypeDir {
			if name != "" && !validPath(strings.TrimSuffix(name, "/")) {
				return errMalformed
			}
			continue
		}
		// The stream budget includes tar headers and padding. Preserve its
		// extra byte for detecting overflow before reading a member.
		if h.Size >= stream.N {
			return errSize
		}
		if err := a.member(name, h.Size, h.Typeflag == tar.TypeReg, tr); err != nil {
			return err
		}
	}
	// tar EOF alone can hide a truncated gzip footer. Read through the CRC.
	var trailer [4096]byte
	for {
		n, err := stream.Read(trailer[:])
		if stream.N == 0 {
			return errSize
		}
		if root == "" || !allZero(trailer[:n]) {
			return errMalformed
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errMalformed
		}
	}
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
