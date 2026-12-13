package source

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

const commit = "abcdef1234567890abcdef1234567890abcdef12"
const other = "0000000000000000000000000000000000000001"

func authorize(_ context.Context, r *http.Request) error {
	r.Header.Set("Authorization", "synthetic")
	return nil
}

func repo(platform string) model.Candidate {
	r := model.Repo{Platform: platform, Org: "org", Name: "repo", ID: "17", Branch: "main"}
	if platform == "ado" {
		r.Project = "Project One"
	}
	return model.Candidate{Repo: r}
}

func serve(t *testing.T, o Options, fn http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o.Authorize != nil && r.Header.Get("Authorization") != "synthetic" {
			t.Error("missing auth")
		}
		readPOST := r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/blobs") || r.URL.Path == "/graphql")
		if r.Method != http.MethodGet && !readPOST {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fn(w, r)
	}))
	t.Cleanup(s.Close)
	o.BaseURL = s.URL
	return New(o)
}

func blob(s string) string {
	return fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(s), s))))
}

func zipFile(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for path, s := range files {
		w, err := z.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func adoPageJSON(id, project string) string {
	return fmt.Sprintf(`{"count":1,"value":[{"name":"repo","id":%q,"project":{"name":%q},"defaultBranch":"refs/heads/main","unknown":99}]}`, id, project)
}

func TestADOInventory(t *testing.T) {
	for _, tc := range []struct {
		name   string
		page2  int
		filter string
		count  int
		expect error
	}{
		{"same name in two projects", 200, "", 2, nil},
		{"failed second page", 403, "", 1, errForbidden},
		{"same cursor", 200, "", 2, errMalformed},
		{"missing explicit", 200, "absent", 0, errAbsent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := serve(t, Options{Platform: "ado", Authorize: authorize}, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/org/_apis/git/repositories" || r.URL.Query().Get("api-version") != "7.1" {
					t.Errorf("path %s", r.URL)
				}
				switch r.URL.Query().Get("continuationToken") {
				case "":
					w.Header().Set("X-MS-ContinuationToken", "a+b ?")
					_, _ = io.WriteString(w, adoPageJSON("17", "one"))
				case "a+b ?":
					if tc.name == "same cursor" {
						w.Header().Set("X-MS-ContinuationToken", "a+b ?")
					}
					w.WriteHeader(tc.page2)
					_, _ = io.WriteString(w, adoPageJSON("18", "two"))
				default:
					t.Error("cursor lost")
				}
			})
			rows, err := c.List(t.Context(), "org", "", tc.filter)
			if len(rows) != tc.count || !errors.Is(err, tc.expect) || c.Stats().Calls != 2 {
				t.Fatalf("rows %v, error %v", rows, err)
			}
			if len(rows) == 2 && rows[0].Repo.Key() == rows[1].Repo.Key() {
				t.Fatal("identity collision")
			}
		})
	}
}

func item(name, s string) string {
	return fmt.Sprintf(`{"path":"/%s","objectId":%q,"commitId":%q,"gitObjectType":"blob"}`, name, blob(s), commit)
}
func items(names ...string) string {
	return fmt.Sprintf(`{"count":%d,"value":[%s]}`, len(names), strings.Join(names, ","))
}
func selected(s string) bool { return strings.HasSuffix(s, ".tf") }

func TestADOFanOutAndCache(t *testing.T) {
	dir := t.TempDir()
	var denied atomic.Bool
	data := zipFile(t, map[string]string{blob("ok"): "ok", blob(""): ""})
	c := serve(t, Options{Platform: "ado", Authorize: authorize, CacheDir: dir, Select: selected}, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.EscapedPath(), "/org/Project%20One/_apis/git/repositories/17/") {
			t.Errorf("path %s", r.URL.EscapedPath())
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/items"):
			if denied.Load() {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			q := r.URL.Query()
			if q.Get("versionDescriptor.version") != "main" || q.Get("versionDescriptor.versionType") != "branch" || q.Get("recursionLevel") != "Full" {
				t.Errorf("wrong branch: %v", q)
			}
			_, _ = io.WriteString(w, items(item("a.tf", "ok"), item("b.tf", "ok"), item("nested/c.tf", "ok"), item("empty.tf", ""), item("outside.md", "secret"), item("nested/terraform.tfstate", "unselected")))
		case strings.HasSuffix(r.URL.Path, "/blobs"):
			var ids []string
			if r.Method != http.MethodPost || r.Header.Get("Accept") != "application/zip" || json.NewDecoder(r.Body).Decode(&ids) != nil || len(ids) > 2 || !slices.Contains(ids, blob("ok")) {
				t.Errorf("bad zip request %v", ids)
			}
			_, _ = w.Write(data)
		default:
			t.Errorf("unexpected request %s", r.URL)
		}
	})
	for i := range 3 {
		if i == 2 {
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 2 {
				t.Fatalf("cache entries %v %v", files, err)
			}
			for _, f := range files {
				if strings.Contains(f.Name(), blob("ok")) {
					if err := os.WriteFile(filepath.Join(dir, f.Name()), []byte("xx"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		s := c.Read(t.Context(), repo("ado"), "")
		if len(s.RootHints) != 1 || !s.RootHints["nested"] || len(s.Files) != 4 || string(s.Files["nested/c.tf"]) != "ok" || s.Commit != commit || s.Reason != "" || len(s.Missing) > 0 {
			t.Fatalf("round %d: %+v", i, s)
		}
	}
	if st := c.Stats(); st.CacheHits != 3 || st.Calls != 5 || st.Bytes <= 0 {
		t.Errorf("stats %+v", st)
	}
	denied.Store(true)
	if s := c.Read(t.Context(), repo("ado"), ""); len(s.Files) != 0 || s.Reason != errForbidden.Error() || c.Stats().CacheHits != 3 {
		t.Fatalf("warm authorization bypass %+v", s)
	}
}

func TestADOReconciliation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    []byte
		archive map[string]string
		reason  string
	}{
		{"archive", zipFile(t, map[string]string{blob("ok"): "ok"}), map[string]string{"a.tf": "ok", "b.tf": "two", "c.tf": "two", "extra.md": "ignored"}, ""},
		{"omission", zipFile(t, map[string]string{blob("ok"): "ok"}), nil, "archive unavailable"},
		{"hash", zipFile(t, map[string]string{blob("ok"): "ok", blob("two"): "bad"}), map[string]string{"a.tf": "ok", "b.tf": "two", "c.tf": "bad"}, "archive corrupt"},
		{"corrupt zip", []byte("not zip"), map[string]string{"a.tf": "ok", "b.tf": "two", "c.tf": "two", "../bad": "no"}, "archive corrupt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := zipFile(t, tc.archive)
			c := serve(t, Options{Platform: "ado", Select: selected}, func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				switch {
				case r.Method == http.MethodPost:
					_, _ = w.Write(tc.body)
				case q.Get("$format") == "zip":
					if q.Get("versionDescriptor.version") != commit || q.Get("versionDescriptor.versionType") != "commit" {
						t.Error("archive not pinned")
					}
					if tc.archive == nil {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					_, _ = w.Write(archive)
				default:
					if q.Get("versionDescriptor.version") != "v2" || q.Get("versionDescriptor.versionType") != "tag" {
						t.Error("tag not resolved")
					}
					_, _ = io.WriteString(w, items(item("a.tf", "ok"), item("b.tf", "two"), item("c.tf", "two")))
				}
			})
			s := c.Read(t.Context(), repo("ado"), "refs/tags/v2")
			if c.Stats().Calls != 3 {
				t.Fatalf("calls %+v", c.Stats())
			}
			if tc.reason == "" {
				if s.Reason != "" || s.Recovered != "archive" || len(s.Files) != 3 || len(s.Missing) != 0 {
					t.Fatalf("recovery %+v", s)
				}
			} else if !strings.Contains(s.Reason, tc.reason) || !slices.Contains(s.Missing, "b.tf") || !slices.Contains(s.Missing, "c.tf") || s.Recovered != "" {
				t.Fatalf("missing %+v", s)
			}
			if tc.name == "omission" && string(s.Files["a.tf"]) != "ok" {
				t.Fatal("lost good sibling")
			}
		})
	}
}

func TestADOIncompleteTreeAndMixedCommit(t *testing.T) {
	for _, body := range []string{
		`{"count":2,"value":[` + item("a.tf", "ok") + `]}`,
		`{"value":[` + item("a.tf", "ok") + `]}`,
		items(item("a.tf", "ok"), strings.Replace(item("b.tf", "ok"), commit, other, 1)),
		items(item("a.tf", "ok"), item("a.tf", "ok")),
		items(item("a.tf", "ok")),
	} {
		c := serve(t, Options{Platform: "ado"}, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost || r.URL.Query().Get("$format") == "zip" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, body)
		})
		s := c.Read(t.Context(), repo("ado"), commit)
		if s.Reason == "" || len(s.Files) > 0 {
			t.Fatalf("incomplete accepted %+v", s)
		}
	}
}

func TestADOBareRef(t *testing.T) {
	for _, tc := range []struct {
		name, kind, peeled string
		failure            bool
	}{
		{"bare tag", "tags", "", false},
		{"annotated tag", "tags", commit, false},
		{"bare branch", "heads", "", false},
		{"similar ref only", "none", "", true},
		{"branch and tag", "both", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := zipFile(t, map[string]string{blob("other"): "other"})
			c := serve(t, Options{Platform: "ado"}, func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				switch {
				case strings.HasSuffix(r.URL.Path, "/blobs"):
					_, _ = w.Write(payload)
				case strings.HasSuffix(r.URL.Path, "/refs"):
					if q.Get("filterContains") != "v2.0.0" || q.Get("peelTags") != "true" {
						t.Errorf("bad filter %s", r.URL)
					}
					if q.Get("continuationToken") == "next" {
						_, _ = fmt.Fprintf(w, `{"count":1,"value":[{"name":"refs/tags/v2.0.0","objectId":%q}]}`, other)
						return
					}
					kind := tc.kind
					if tc.kind == "both" {
						kind = "heads"
						w.Header().Set("X-MS-ContinuationToken", "next")
					}
					id := commit
					if tc.peeled != "" {
						id = other
					}
					_, _ = fmt.Fprintf(w, `{"count":2,"value":[{"name":"refs/tags/v2.0.0-beta","objectId":%q},{"name":"refs/%s/v2.0.0","objectId":%q,"peeledObjectId":%q}]}`, other, kind, id, tc.peeled)
				case strings.HasSuffix(r.URL.Path, "/items"):
					if tc.failure || q.Get("versionDescriptor.versionType") != "commit" || q.Get("versionDescriptor.version") != commit {
						t.Error("wrong resolved commit")
					}
					_, _ = io.WriteString(w, items(item("readme", "other")))
				default:
					t.Errorf("unexpected %s", r.URL)
				}
			})
			v := repo("ado")
			v.Head = other
			got := c.Read(t.Context(), v, "v2.0.0")
			if tc.failure != (got.Reason != "") || !tc.failure && (got.Commit != commit || string(got.Files["readme"]) != "other") {
				t.Fatalf("resolution %+v", got)
			}
			if tc.kind == "both" && !strings.Contains(got.Reason, "ambiguous") {
				t.Fatal(got.Reason)
			}
		})
	}
}
