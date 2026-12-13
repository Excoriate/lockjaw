package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hashicorp/go-version"

	"github.com/Excoriate/lockjaw/internal/rules"
)

type observation struct {
	releases []release
	detail   string // Terraform v1 serves dates separately from the version list.
	err      error
}

type date struct {
	published time.Time
	err       error
}

func (c *Client) lookup(ctx context.Context, input rules.Selection) (release, error) {
	host, name, err := source(input)
	if err != nil {
		return release{}, err
	}
	list, ok := c.sources[input.Source]
	if ok {
		c.stats.CacheHits++
	} else {
		switch host {
		case github:
			list.releases, list.err = c.binaries(ctx, name)
		case terraform:
			list.releases, list.err = c.providers(ctx, name)
			if errors.Is(list.err, errInvalid) || errors.Is(list.err, errUnsupported) {
				list.releases, list.err = c.versions(ctx, host, name)
				list.detail = "/v1/providers/" + name + "/"
			}
		case openTofu:
			list.releases, list.err = c.tofu(ctx, name)
		}
		c.sources[input.Source] = list
	}
	if list.err != nil {
		return release{}, list.err
	}
	r, err := resolve(list.releases, input)
	if err != nil {
		return release{}, err
	}
	if list.detail != "" {
		path := list.detail + r.version.String()
		d, ok := c.dates[path]
		if ok {
			c.stats.CacheHits++
		} else {
			d = c.terraformDate(ctx, path, r.version.String())
			c.dates[path] = d
		}
		return release{r.version, d.published}, d.err
	}
	if r.published.IsZero() {
		return r, errors.New("publication timestamp missing")
	}
	return r, nil
}

var errSource = errors.New("unsupported release source")

func source(input rules.Selection) (host, name string, err error) {
	if input.Binary {
		name = strings.ToLower(input.Publisher) + "/" + input.Source
		switch name {
		case "hashicorp/terraform", "opentofu/opentofu", "gruntwork-io/terragrunt":
			return github, name, nil
		}
		return "", "", errSource
	}
	host, name, _ = strings.Cut(input.Source, "/")
	owner, provider, _ := strings.Cut(name, "/")
	if (host != terraform && host != openTofu) || !label.MatchString(owner) || !label.MatchString(provider) || !strings.EqualFold(input.Publisher, owner) {
		return "", "", errSource
	}
	return host, name, nil
}

// Validate every row before publication. Duplicate versions can indicate
// that a page shifted during collection.
func index(rows []record, dated bool) ([]release, error) {
	if len(rows) == 0 || len(rows) > 10000 {
		return nil, errInvalid
	}
	seen := make(map[string]bool, len(rows))
	list := make([]release, 0, len(rows))
	for _, row := range rows {
		v, err := version.NewVersion(row.Version)
		if err != nil || seen[v.String()] || dated && row.Published.IsZero() {
			return nil, errInvalid
		}
		seen[v.String()] = true
		list = append(list, release{v, row.Published})
	}
	return list, nil
}

type record struct {
	Version   string    `json:"version"`
	Published time.Time `json:"published-at"`
}

type pagination struct {
	Links struct {
		Next any `json:"next"`
	} `json:"links"`
	Meta struct {
		Pagination struct {
			Next  *int `json:"next-page"`
			Total *int `json:"total-count"`
		} `json:"pagination"`
	} `json:"meta"`
}

func (p pagination) complete(count int) bool {
	meta := p.Meta.Pagination
	return p.Links.Next == nil && meta.Next == nil && (meta.Total == nil || *meta.Total == count)
}

func (c *Client) providers(ctx context.Context, name string) ([]release, error) {
	var body struct {
		pagination
		Data struct {
			Relationships struct {
				Versions struct {
					Data []struct {
						ID string `json:"id"`
					} `json:"data"`
				} `json:"provider-versions"`
			} `json:"relationships"`
		} `json:"data"`
		Included []struct {
			ID         string `json:"id"`
			Type       string `json:"type"`
			Attributes record `json:"attributes"`
		} `json:"included"`
	}
	h, err := c.get(ctx, terraform, "/v2/providers/"+name+"?include=provider-versions", &body)
	if err != nil {
		return nil, err
	}
	refs := body.Data.Relationships.Versions.Data
	ids := make(map[string]bool, len(refs))
	for _, ref := range refs {
		ids[ref.ID] = true
	}
	var rows []record
	for _, item := range body.Included {
		if item.Type == "" {
			return nil, errInvalid
		}
		if item.Type != "provider-versions" {
			continue
		}
		if refs != nil && (item.ID == "" || !ids[item.ID]) {
			return nil, errInvalid
		}
		delete(ids, item.ID)
		rows = append(rows, item.Attributes)
	}
	if (refs != nil && len(refs) != len(rows)) || !body.complete(len(rows)) || hasNext(h) {
		return nil, errInvalid
	}
	return index(rows, true)
}

func (c *Client) versions(ctx context.Context, host, name string) ([]release, error) {
	var body struct {
		pagination
		Versions []record `json:"versions"`
	}
	h, err := c.get(ctx, host, "/v1/providers/"+name+"/versions", &body)
	if err != nil {
		return nil, err
	}
	if !body.complete(len(body.Versions)) || hasNext(h) {
		return nil, errInvalid
	}
	return index(body.Versions, false)
}

func (c *Client) terraformDate(ctx context.Context, path, v string) date {
	var body struct {
		Version   string    `json:"version"`
		Published time.Time `json:"published_at"`
	}
	_, err := c.get(ctx, terraform, path, &body)
	if err == nil && (body.Version != v || body.Published.IsZero()) {
		err = errInvalid
	}
	return date{body.Published, err}
}

// OpenTofu's documentation index can lag its installation protocol. Resolve
// versions from the protocol list and join dates by version, never by order.
func (c *Client) tofu(ctx context.Context, name string) ([]release, error) {
	list, err := c.versions(ctx, openTofu, name)
	if err != nil {
		return nil, err
	}
	var docs struct {
		pagination
		Versions []struct {
			ID        string    `json:"id"`
			Published time.Time `json:"published"`
		} `json:"versions"`
	}
	h, err := c.get(ctx, tofuDocs, "/registry/docs/providers/"+name+"/index.json", &docs)
	if err != nil {
		return nil, err
	}
	if !docs.complete(len(docs.Versions)) || hasNext(h) {
		return nil, errInvalid
	}
	byVersion := make(map[string]time.Time, len(docs.Versions))
	for _, doc := range docs.Versions {
		key := strings.TrimPrefix(doc.ID, "v")
		if _, ok := byVersion[key]; ok {
			return nil, errInvalid
		}
		byVersion[key] = doc.Published
	}
	for i, r := range list {
		list[i].published = byVersion[r.version.String()]
	}
	return list, nil
}

func hasNext(h http.Header) bool {
	for _, link := range h.Values("Link") {
		link = strings.ToLower(link)
		if strings.Contains(link, `rel="next"`) || strings.Contains(link, "rel=next") {
			return true
		}
	}
	return false
}

func (c *Client) binaries(ctx context.Context, name string) ([]release, error) {
	const pageSize = 50
	var rows []record
	for page := 1; page <= 40; page++ {
		var batch []struct {
			Tag       string    `json:"tag_name"`
			Published time.Time `json:"published_at"`
			Draft     bool      `json:"draft"`
		}
		path := fmt.Sprintf("/repos/%s/releases?per_page=%d&page=%d", name, pageSize, page)
		h, err := c.get(ctx, github, path, &batch)
		if err != nil {
			return nil, err
		}
		if batch == nil || len(batch) > pageSize {
			return nil, errInvalid
		}
		for _, row := range batch {
			if !row.Draft {
				rows = append(rows, record{row.Tag, row.Published})
			}
		}
		if !hasNext(h) && len(batch) < pageSize {
			return index(rows, true)
		}
	}
	return nil, errLimit
}
