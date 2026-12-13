package source

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func graphRequest(t *testing.T, r *http.Request) (string, map[string]any) {
	t.Helper()
	var body struct {
		Query     string
		Variables map[string]any
	}
	if r.Method != http.MethodPost || r.URL.Path != "/graphql" || json.NewDecoder(r.Body).Decode(&body) != nil || !strings.HasPrefix(body.Query, "query ") || strings.Contains(body.Query, "mutation") {
		t.Errorf("unexpected GraphQL request %v", r.URL)
	}
	return body.Query, body.Variables
}

func TestGitHubGraphInventory(t *testing.T) {
	for _, tc := range []struct {
		end string
		err error
	}{
		{`{"hasNextPage":false}`, nil},
		{`{}`, errMalformed},
		{`{"hasNextPage":true,"endCursor":"cursor-1"}`, errMalformed},
	} {
		c := serve(t, Options{Platform: "gh", Authorize: authorize}, func(w http.ResponseWriter, r *http.Request) {
			query, vars := graphRequest(t, r)
			if !strings.Contains(query, "defaultBranchRef") || vars["org"] != "org" {
				t.Errorf("unexpected query %s", query)
			}
			if vars["after"] == nil {
				_, _ = fmt.Fprintf(w, `{"data":{"organization":{"repositories":{"totalCount":2,"pageInfo":{"hasNextPage":true,"endCursor":"cursor-1"},"nodes":[{"databaseId":17,"name":"repo","defaultBranchRef":{"name":"main","target":{"oid":%q}},"repositoryTopics":{"nodes":[{"topic":{"name":"infra"}}]}}]}}}}`, commit)
			} else {
				if vars["after"] != "cursor-1" {
					t.Errorf("lost cursor %v", vars)
				}
				_, _ = fmt.Fprintf(w, `{"data":{"organization":{"repositories":{"totalCount":2,"pageInfo":%s,"nodes":[{"databaseId":18,"name":"old","isArchived":true,"isFork":true}]}}}}`, tc.end)
			}
		})
		rows, err := c.List(t.Context(), "org", "", "")
		if !errors.Is(err, tc.err) || len(rows) != 2 || rows[0].Head != commit || rows[0].Repo.ID != "17" || !slices.Equal(rows[0].Topics, []string{"infra"}) || !rows[1].Archived || !rows[1].Fork || c.Stats().Calls != 2 {
			t.Fatalf("rows %v err %v", rows, err)
		}
	}
}

func restRow(id int) string {
	return fmt.Sprintf(`{"name":"repo","id":%d,"owner":{"login":"org"},"default_branch":"main","topics":["infra"]}`, id)
}

func TestGitHubRESTInventory(t *testing.T) {
	for _, mode := range []string{"anonymous", "graph fallback", "second page denied", "bad cursor", "exact"} {
		t.Run(mode, func(t *testing.T) {
			o := Options{Platform: "gh"}
			if mode == "graph fallback" {
				o.Authorize = authorize
			}
			c := serve(t, o, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/graphql":
					w.WriteHeader(http.StatusForbidden)
				case "/repos/org/repo":
					_, _ = io.WriteString(w, restRow(17))
				case "/orgs/org/repos":
					if r.URL.Query().Get("page") == "1" {
						next := 2
						if mode == "bad cursor" {
							next = 3
						}
						w.Header().Set("Link", fmt.Sprintf(`<https://elsewhere.invalid/repos?page=%d>; rel="next"`, next))
						_, _ = io.WriteString(w, "["+restRow(17)+"]")
					} else {
						if mode == "second page denied" {
							w.WriteHeader(http.StatusForbidden)
							return
						}
						w.Header().Set("Link", `<https://elsewhere.invalid/repos?page=1>; rel="prev"`)
						_, _ = io.WriteString(w, "["+strings.Replace(restRow(18), "repo", "other", 1)+"]")
					}
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
			})
			name := ""
			if mode == "exact" {
				name = "repo"
			}
			rows, err := c.List(t.Context(), "org", "", name)
			switch mode {
			case "second page denied", "bad cursor":
				if err == nil || len(rows) != 1 {
					t.Errorf("lost page failure %v %v", rows, err)
				}
			case "exact":
				if err != nil || len(rows) != 1 || rows[0].Repo.ID != "17" || c.Stats().Calls != 1 {
					t.Errorf("exact lookup %v %v", rows, err)
				}
			default:
				if err != nil || len(rows) != 2 || rows[0].Repo.Branch != "main" || rows[1].Repo.ID != "18" {
					t.Errorf("listing %v %v", rows, err)
				}
			}
		})
	}
}

func entry(name, s string) string {
	return fmt.Sprintf(`{"type":"blob","path":%q,"sha":%q,"size":%d}`, name, blob(s), len(s))
}
func gitTree(truncated bool, files ...string) string {
	return fmt.Sprintf(`{"truncated":%t,"tree":[%s]}`, truncated, strings.Join(files, ","))
}
func graphMember(text string) string {
	return fmt.Sprintf(`{"text":%q,"oid":%q,"byteSize":%d,"isTruncated":false}`, text, blob(text), len(text))
}

func TestGitHubReadByObjectID(t *testing.T) {
	c := serve(t, Options{Platform: "gh", Authorize: authorize, Select: selected}, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/org/repo/git/trees/" + commit:
			if r.URL.Query().Get("recursive") != "1" {
				t.Error("missing recursive")
			}
			_, _ = io.WriteString(w, gitTree(false, entry("a.tf", "ok"), entry("b.tf", "ok"), entry("c.tf", "raw"), entry("empty.tf", ""), entry("d.md", "ignored"), entry("terraform.tfvars", "ignored")))
		case "/graphql":
			q, vars := graphRequest(t, r)
			if vars["owner0"] != "org" || vars["name0"] != "repo" || strings.Count(q, "object(") != 3 || strings.Contains(q, ".tf") || strings.Contains(q, blob("ignored")) || !strings.Contains(q, blob("raw")) {
				t.Errorf("bad aliases %s", q)
			}
			_, _ = fmt.Fprintf(w, `{"data":{"r0":{"f0":%s,"f1":{"oid":%q,"isTruncated":true,"byteSize":3},"f2":%s}}}`, graphMember("ok"), blob("raw"), graphMember(""))
		case "/repos/org/repo/git/blobs/" + blob("raw"):
			if !strings.Contains(r.Header.Get("Accept"), "raw") {
				t.Error("wrong media type")
			}
			_, _ = io.WriteString(w, "raw")
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})
	v := repo("gh")
	v.Head = commit
	s := c.Read(t.Context(), v, "")
	if !s.RootHints["."] || s.Reason != "" || len(s.Files) != 4 || string(s.Files["b.tf"]) != "ok" || string(s.Files["c.tf"]) != "raw" || s.Commit != commit || c.Stats().Calls != 3 {
		t.Fatalf("snapshot: %+v", s)
	}
}

func TestGitHubPartialBatch(t *testing.T) {
	c := serve(t, Options{Platform: "gh", Batch: 1, Authorize: authorize}, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/org/repo/commits/release/v2":
			_, _ = fmt.Fprintf(w, `{"sha":%q}`, commit)
		case "/repos/org/repo/git/trees/" + commit:
			_, _ = io.WriteString(w, gitTree(false, entry("a.tf", "a"), entry("b.tf", "b"), entry("c.tf", "c")))
		case "/graphql":
			q, _ := graphRequest(t, r)
			if strings.Contains(q, blob("b")) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = fmt.Fprintf(w, `{"data":{"r0":{"f0":%s}}}`, graphMember("a"))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})
	v := repo("gh")
	v.Head = other
	s := c.Read(t.Context(), v, "release/v2")
	if s.Commit != commit || s.Reason != ErrAuth.Error() || !slices.Equal(s.Missing, []string{"b.tf", "c.tf"}) || string(s.Files["a.tf"]) != "a" || c.Stats().Calls != 4 {
		t.Fatalf("snapshot: %+v", s)
	}
}

func TestGitHubMalformedBlob(t *testing.T) {
	for _, bad := range []string{
		"null",
		strings.Replace(graphMember("ok"), `"ok"`, "null", 1),
		strings.Replace(graphMember("ok"), `"byteSize":2`, `"byteSize":3`, 1),
		strings.Replace(graphMember("ok"), `"ok"`, `"no"`, 1),
		strings.Replace(graphMember("ok"), `,"isTruncated":false`, "", 1),
		graphMember("no"),
	} {
		c := serve(t, Options{Platform: "gh", Authorize: authorize}, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/org/repo/git/trees/" + commit:
				_, _ = io.WriteString(w, gitTree(false, entry("a.tf", "ok"), entry("b.tf", "ok")))
			case "/graphql":
				_, _ = fmt.Fprintf(w, `{"data":{"r0":{"f0":%s}}}`, bad)
			case "/repos/org/repo/tarball/" + commit:
				w.WriteHeader(http.StatusForbidden)
			default:
				t.Errorf("unexpected path %s", r.URL.Path)
			}
		})
		s := c.Read(t.Context(), repo("gh"), commit)
		if !strings.Contains(s.Reason, "invalid blobs") || len(s.Files) != 0 || !slices.Equal(s.Missing, []string{"a.tf", "b.tf"}) {
			t.Fatalf("bad blob %s passed %+v", bad, s)
		}
	}
}

func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	for name, text := range files {
		if err := w.WriteHeader(&tar.Header{Name: "org-repo-" + commit[:7] + "/" + name, Size: int64(len(text)), Mode: 0600}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, text); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestGitHubTruncationRecovery(t *testing.T) {
	valid := tgz(t, map[string]string{"a.tf": "a", "new.tf": "new", "readme": "ignored", "terraform.tfvars.json": "ignored"})
	for _, tc := range []struct {
		name    string
		archive []byte
		reason  string
	}{
		{"complete", valid, ""},
		{"wrong content", tgz(t, map[string]string{"a.tf": "b"}), "corrupt"},
		{"omission", tgz(t, map[string]string{"new.tf": "new"}), "corrupt"},
		{"traversal", tgz(t, map[string]string{"../bad": "no", "a.tf": "a"}), "corrupt"},
		{"truncated checksum", valid[:len(valid)-1], "corrupt"},
		{"compressed limit", make([]byte, 1<<20+1), "exceeds"},
		{"first member exceeds stream budget", tgz(t, map[string]string{"other": strings.Repeat("x", 1<<20)}), "exceeds"},
		{"expanded limit", tgz(t, map[string]string{"a.tf": "a", "other": strings.Repeat("x", 1<<20)}), "exceeds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := serve(t, Options{Platform: "gh", Select: selected, MaxArchiveMB: 1}, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repos/org/repo/git/trees/" + commit:
					_, _ = io.WriteString(w, gitTree(true, entry("a.tf", "a")))
				case "/repos/org/repo/tarball/" + commit:
					_, _ = w.Write(tc.archive)
				case "/repos/org/repo/git/blobs/" + blob("a"):
					_, _ = io.WriteString(w, "a")
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
			})
			s := c.Read(t.Context(), repo("gh"), commit)
			if tc.reason == "" {
				if s.Reason != "" || s.Recovered != "archive" || !s.RootHints["."] || len(s.Files) != 2 || string(s.Files["new.tf"]) != "new" {
					t.Fatalf("recovery %+v", s)
				}
			} else if !strings.Contains(s.Reason, tc.reason) || !strings.Contains(s.Reason, "truncated") || len(s.Files) != 1 || string(s.Files["a.tf"]) != "a" || s.Recovered != "" {
				t.Fatalf("partial %+v", s)
			}
		})
	}
}

func TestGitHubTreeRequiresCompletion(t *testing.T) {
	for _, body := range []string{`{}`, `{"tree":[]}`, `{"truncated":false}`, `{"tree":null,"truncated":false}`, gitTree(false, `{"type":"blob","path":"a.tf"}`)} {
		c := serve(t, Options{Platform: "gh"}, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) })
		if s := c.Read(t.Context(), repo("gh"), commit); s.Reason == "" {
			t.Fatalf("accepted %s", body)
		}
	}
}
