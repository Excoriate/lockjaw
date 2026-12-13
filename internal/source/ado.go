package source

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

type adoPage[T any] struct {
	Count             *int
	Value             []T
	ContinuationToken string
	Truncated         bool
}

func (p adoPage[T]) complete() bool {
	return p.Value != nil && p.Count != nil && *p.Count == len(p.Value) && !p.Truncated
}

type adoRepository struct {
	ID, Name, DefaultBranch string
	Project                 struct{ Name string }
	Size                    *int64
	IsDisabled, IsFork      bool
}

func (c *Client) adoRepos(org, project string) string {
	base := c.opt.BaseURL + pathParts(org)
	if project != "" {
		base += pathParts(project)
	}
	return base + "/_apis/git/repositories"
}

func (c *Client) adoRepo(r model.Repo) string { return c.adoRepos(r.Org, r.Project) + pathParts(r.ID) }

func adoPages[T any](ctx context.Context, c *Client, endpoint string, query url.Values) ([]T, error) {
	query.Set("api-version", "7.1")
	var rows []T
	seen := map[string]bool{}
	for {
		var page adoPage[T]
		h, err := c.getJSON(ctx, endpoint+"?"+query.Encode(), &page)
		if err != nil {
			return rows, err
		}
		rows = append(rows, page.Value...)
		if !page.complete() {
			return rows, errMalformed
		}
		next := h.Get("X-MS-ContinuationToken")
		if next == "" {
			next = page.ContinuationToken
		}
		if next == "" {
			return rows, nil
		}
		if seen[next] || len(page.Value) == 0 {
			return rows, errMalformed
		}
		seen[next] = true
		query.Set("continuationToken", next)
	}
}

func (c *Client) adoList(ctx context.Context, org, project string) ([]model.Candidate, error) {
	repos, err := adoPages[adoRepository](ctx, c, c.adoRepos(org, project), url.Values{"includeHidden": {"true"}})
	rows := make([]model.Candidate, 0, len(repos))
	for _, v := range repos {
		r := model.Repo{Platform: "ado", Org: org, Project: v.Project.Name, ID: v.ID, Name: v.Name, Branch: strings.TrimPrefix(v.DefaultBranch, "refs/heads/")}
		r.URL = c.opt.BaseURL + pathParts(org, r.Project, "_git", r.Name)
		rows = append(rows, model.Candidate{Repo: r, Empty: v.Size != nil && *v.Size == 0 && r.Branch == "", Disabled: v.IsDisabled, Fork: v.IsFork})
	}
	return rows, err
}

// Bare Git module refs can name either a tag or a branch. FilterContains
// narrows the listing but only an exact, unambiguous ref can pin a read.
func (c *Client) adoResolve(ctx context.Context, r model.Repo, ref string) (string, error) {
	type gitRef struct{ Name, ObjectID, PeeledObjectID string }
	q := url.Values{"filterContains": {ref}, "peelTags": {"true"}, "$top": {"1000"}}
	refs, err := adoPages[gitRef](ctx, c, c.adoRepo(r)+"/refs", q)
	if err != nil {
		return "", err
	}
	var id string
	for _, candidate := range refs {
		if candidate.Name != "refs/heads/"+ref && candidate.Name != "refs/tags/"+ref {
			continue
		}
		if id != "" {
			return "", errors.New("ambiguous git ref, specify refs/heads/ or refs/tags/")
		}
		id = candidate.ObjectID
		if candidate.PeeledObjectID != "" {
			id = candidate.PeeledObjectID
		}
		if !objectID(id) {
			return "", errMalformed
		}
	}
	if id == "" {
		return "", errAbsent
	}
	return id, nil
}

type adoItem struct {
	Path, ObjectID, GitObjectType, CommitID string
	Size                                    *int64
	IsFolder, IsSymLink                     bool
}

func adoItems(kind, version string) url.Values {
	return url.Values{"api-version": {"7.1"}, "recursionLevel": {"Full"}, "versionDescriptor.versionType": {kind}, "versionDescriptor.version": {version}}
}

// ADO items carry the resolved commit on each row. Pin subsequent archive
// requests to that commit and reject a tree mixing snapshots.
func (c *Client) adoTree(ctx context.Context, v model.Candidate, ref string) (tree, error) {
	var t tree
	kind := "branch"
	switch {
	case ref == "" && v.Head != "":
		kind, ref = "commit", v.Head
	case ref == "":
		ref = v.Repo.Branch
	case strings.HasPrefix(ref, "refs/tags/"):
		kind, ref = "tag", strings.TrimPrefix(ref, "refs/tags/")
	case strings.HasPrefix(ref, "refs/heads/"):
		ref = strings.TrimPrefix(ref, "refs/heads/")
	case objectID(ref):
		kind = "commit"
	default:
		id, err := c.adoResolve(ctx, v.Repo, ref)
		if err != nil {
			return t, err
		}
		kind, ref = "commit", id
	}
	if ref == "" {
		return t, errAbsent
	}
	if kind == "commit" {
		t.commit = strings.ToLower(ref)
	}
	var page adoPage[adoItem]
	h, err := c.getJSON(ctx, c.adoRepo(v.Repo)+"/items?"+adoItems(kind, ref).Encode(), &page)
	if err != nil {
		return t, err
	}
	t.truncated = !page.complete() || h.Get("X-MS-ContinuationToken") != "" || page.ContinuationToken != ""
	for _, item := range page.Value {
		id := strings.ToLower(item.CommitID)
		if t.commit == "" {
			t.commit = id
		}
		if !objectID(t.commit) || (kind != "commit" || id != "") && t.commit != id {
			return tree{}, errMalformed
		}
		if item.GitObjectType == "tree" || item.GitObjectType == "commit" {
			continue
		}
		if item.IsFolder || item.GitObjectType != "blob" || !strings.HasPrefix(item.Path, "/") {
			return tree{}, errMalformed
		}
		path := strings.TrimPrefix(item.Path, "/")
		if !item.IsSymLink && validPath(path) && t.rootHints.Note(path) {
			continue
		}
		if !c.opt.Select(path) {
			continue
		}
		if item.IsSymLink {
			t.links = append(t.links, path)
			continue
		}
		size := int64(-1)
		if item.Size != nil {
			size = *item.Size
			if size < 0 {
				return tree{}, errMalformed
			}
		}
		t.files = append(t.files, file{path, strings.ToLower(item.ObjectID), size})
	}
	return t, nil
}

func (c *Client) adoBatch(ctx context.Context, r model.Repo, group []file) (map[string][]byte, error) {
	ids := make([]string, len(group))
	for i, f := range group {
		ids[i] = f.id
	}
	body, _ := json.Marshal(ids)
	b, _, err := c.fetch(ctx, request{url: c.adoRepo(r) + "/blobs?api-version=7.1", accept: "application/zip", body: body})
	if err != nil {
		return nil, err
	}
	return zipBatch(b, ids), nil
}
