package source

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

func (c *Client) githubRepo(r model.Repo) string {
	return c.opt.BaseURL + pathParts("repos", r.Org, r.Name)
}

func (c *Client) githubURL(org, name string) string {
	host := strings.TrimSuffix(c.opt.BaseURL, "/api/v3")
	if host == "https://api.github.com" {
		host = "https://github.com"
	}
	return host + pathParts(org, name)
}

const listQuery = `query List($org: String!, $after: String) {
 organization: repositoryOwner(login: $org) {
  repositories(first: 100, after: $after, ownerAffiliations: [OWNER], orderBy: {field: NAME, direction: ASC}) {
   totalCount
   pageInfo { hasNextPage endCursor }
   nodes {
    databaseId name isEmpty isArchived isDisabled isFork
    defaultBranchRef { name target { oid } }
    repositoryTopics(first: 20) { nodes { topic { name } } }
   }
  }
 }
}`

type graphRepo struct {
	DatabaseID                              json.Number
	Name                                    string
	IsEmpty, IsArchived, IsDisabled, IsFork bool
	DefaultBranchRef                        struct {
		Name   string
		Target struct{ OID string }
	}
	RepositoryTopics struct {
		Nodes []struct{ Topic struct{ Name string } }
	}
}

var errGraph = errors.New("GitHub query failed")

func (c *Client) graph(ctx context.Context, query string, vars map[string]any, out any) error {
	body, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	endpoint := strings.TrimSuffix(c.opt.BaseURL, "/v3") + "/graphql"
	b, _, err := c.fetch(ctx, request{url: endpoint, body: body})
	if err != nil {
		return err
	}
	var envelope struct {
		Errors []struct{ Type string }
		Data   json.RawMessage
	}
	if json.Unmarshal(b, &envelope) != nil {
		return errMalformed
	}
	// GraphQL may return usable siblings alongside a per-repository error.
	if len(envelope.Data) > 0 && json.Unmarshal(envelope.Data, out) != nil {
		return errMalformed
	}
	failure := errGraph
	for _, e := range envelope.Errors {
		switch e.Type {
		case "RATE_LIMITED":
			c.opt.Budget.stop()
			return errRate
		case "FORBIDDEN":
			failure = errForbidden
		case "NOT_FOUND":
			failure = errAbsent
		}
	}
	if len(envelope.Errors) > 0 {
		return failure
	}
	if len(envelope.Data) == 0 {
		return errMalformed
	}
	return nil
}

func (c *Client) githubList(ctx context.Context, org, exact string) ([]model.Candidate, error) {
	if exact != "" || c.opt.Authorize == nil {
		return c.restList(ctx, org, exact)
	}
	var rows []model.Candidate
	vars := map[string]any{"org": org}
	seen := map[string]bool{}
	for {
		var data struct {
			Organization *struct {
				Repositories struct {
					TotalCount *int
					Nodes      []graphRepo
					PageInfo   struct {
						HasNextPage *bool
						EndCursor   string
					}
				}
			}
		}
		err := c.graph(ctx, listQuery, vars, &data)
		if err != nil {
			if len(rows) == 0 && graphUnavailable(err) {
				return c.restList(ctx, org, "")
			}
			return rows, err
		}
		if data.Organization == nil {
			return rows, errAbsent
		}
		page := data.Organization.Repositories
		for _, node := range page.Nodes {
			r := model.Repo{Platform: "gh", Org: org, Name: node.Name, Branch: node.DefaultBranchRef.Name, ID: node.DatabaseID.String(), URL: c.githubURL(org, node.Name)}
			v := model.Candidate{Repo: r, Head: node.DefaultBranchRef.Target.OID, Empty: node.IsEmpty, Archived: node.IsArchived, Disabled: node.IsDisabled, Fork: node.IsFork}
			for _, topic := range node.RepositoryTopics.Nodes {
				v.Topics = append(v.Topics, topic.Topic.Name)
			}
			rows = append(rows, v)
		}
		if page.Nodes == nil || page.PageInfo.HasNextPage == nil || page.TotalCount == nil {
			return rows, errMalformed
		}
		if !*page.PageInfo.HasNextPage {
			if len(rows) != *page.TotalCount {
				return rows, errMalformed
			}
			return rows, nil
		}
		cursor := page.PageInfo.EndCursor
		if cursor == "" || len(page.Nodes) == 0 || seen[cursor] {
			return rows, errMalformed
		}
		seen[cursor] = true
		vars["after"] = cursor
	}
}

func graphUnavailable(err error) bool {
	return errors.Is(err, errGraph) || errors.Is(err, errForbidden) || errors.Is(err, errAbsent)
}

type restRepo struct {
	ID                       json.Number
	Name                     string
	DefaultBranch            string `json:"default_branch"`
	Archived, Disabled, Fork bool
	Topics                   []string
	Owner                    struct{ Login string }
}

func (c *Client) restList(ctx context.Context, org, exact string) ([]model.Candidate, error) {
	var rows []model.Candidate
	for page := 1; ; page++ {
		var values []restRepo
		var h http.Header
		var err error
		if exact != "" {
			values = make([]restRepo, 1)
			_, err = c.getJSON(ctx, c.opt.BaseURL+pathParts("repos", org, exact), &values[0])
		} else {
			endpoint := c.opt.BaseURL + pathParts("orgs", org, "repos") + "?per_page=100&page=" + strconv.Itoa(page)
			h, err = c.getJSON(ctx, endpoint, &values)
		}
		if err != nil {
			return rows, err
		}
		if values == nil {
			return rows, errMalformed
		}
		for _, v := range values {
			if !strings.EqualFold(v.Owner.Login, org) {
				return rows, errMalformed
			}
			r := model.Repo{Platform: "gh", Org: org, ID: v.ID.String(), Name: v.Name, Branch: v.DefaultBranch, URL: c.githubURL(org, v.Name)}
			rows = append(rows, model.Candidate{Repo: r, Archived: v.Archived, Disabled: v.Disabled, Fork: v.Fork, Topics: v.Topics})
		}
		more, err := hasNextPage(h, page)
		if err != nil || !more {
			return rows, err
		}
		if len(values) == 0 {
			return rows, errMalformed
		}
	}
}

// Link headers are evidence of another page, never a new destination.
func hasNextPage(h http.Header, page int) (bool, error) {
	more := false
	last := page
	for _, line := range h.Values("Link") {
		for link := range strings.SplitSeq(line, ",") {
			target, relation, ok := strings.Cut(strings.TrimSpace(link), ">;")
			if !ok || !strings.HasPrefix(target, "<") {
				return false, errMalformed
			}
			switch strings.TrimSpace(relation) {
			case `rel="next"`:
				u, err := url.Parse(target[1:])
				if err != nil || u.Query().Get("page") != strconv.Itoa(page+1) || more {
					return false, errMalformed
				}
				more = true
			case `rel="prev"`, `rel="first"`:
			case `rel="last"`:
				u, err := url.Parse(target[1:])
				if err != nil {
					return false, errMalformed
				}
				last, err = strconv.Atoi(u.Query().Get("page"))
				if err != nil || last < page {
					return false, errMalformed
				}
			default:
				return false, errMalformed
			}
		}
	}
	if last > page && !more {
		return false, errMalformed
	}
	return more, nil
}

func (c *Client) githubTree(ctx context.Context, v model.Candidate, ref string) (tree, error) {
	var t tree
	if ref == "" {
		ref = v.Head
	}
	if ref == "" {
		ref = v.Repo.Branch
	}
	base := c.githubRepo(v.Repo)
	if objectID(ref) {
		t.commit = strings.ToLower(ref)
	} else {
		if !validPath(ref) {
			return t, errors.New("invalid or absent git ref")
		}
		var commit struct{ SHA string }
		if _, err := c.getJSON(ctx, base+pathParts("commits", ref)+"?per_page=1", &commit); err != nil {
			return t, err
		}
		if !objectID(commit.SHA) {
			return t, errMalformed
		}
		t.commit = strings.ToLower(commit.SHA)
	}
	var page struct {
		Truncated *bool
		Tree      []struct {
			Path, SHA, Type, Mode string
			Size                  *int64
		}
	}
	if _, err := c.getJSON(ctx, base+"/git/trees/"+t.commit+"?recursive=1", &page); err != nil {
		return t, err
	}
	if page.Truncated == nil || page.Tree == nil {
		return t, errMalformed
	}
	t.truncated = *page.Truncated
	for _, entry := range page.Tree {
		if entry.Type == "commit" || entry.Type == "tree" {
			continue
		}
		if entry.Type != "blob" || !validPath(entry.Path) {
			return t, errMalformed
		}
		if entry.Mode != "120000" && t.rootHints.Note(entry.Path) {
			continue
		}
		if !c.opt.Select(entry.Path) {
			continue
		}
		if entry.Mode == "120000" {
			t.links = append(t.links, entry.Path)
			continue
		}
		if entry.Size == nil || *entry.Size < 0 {
			return t, errMalformed
		}
		t.files = append(t.files, file{entry.Path, strings.ToLower(entry.SHA), *entry.Size})
	}
	return t, nil
}

type graphBlob struct {
	OID         string
	Text        *string
	IsTruncated *bool
	ByteSize    *int64
}

func (c *Client) githubBatch(ctx context.Context, r model.Repo, group []file) (map[string][]byte, error) {
	var objects map[string]*graphBlob
	useGraph := c.opt.Authorize != nil
	if useGraph {
		reply := c.queryBlobs(ctx, r, group)
		if reply.err != nil && !graphUnavailable(reply.err) {
			return nil, reply.err
		}
		useGraph = reply.err == nil
		objects = reply.objects
	}
	result := make(map[string][]byte)
	var total int
	for i, f := range group {
		if useGraph {
			obj := objects["f"+strconv.Itoa(i)]
			if obj == nil || obj.OID != f.id || obj.ByteSize == nil || *obj.ByteSize != f.size || obj.IsTruncated == nil {
				continue
			}
			if !*obj.IsTruncated {
				if obj.Text != nil {
					result[f.id] = []byte(*obj.Text)
				}
				continue
			}
		}
		b, _, err := c.fetch(ctx, request{url: c.githubRepo(r) + "/git/blobs/" + f.id, accept: "application/vnd.github.raw+json", limit: maxBlob})
		if err != nil {
			return result, err
		}
		total += len(b)
		if total > maxResponse {
			return result, errSize
		}
		result[f.id] = b
	}
	return result, nil
}
