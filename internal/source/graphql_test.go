package source

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Excoriate/lockjaw/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func TestGraphBatchIsolation(t *testing.T) {
	for _, mode := range []string{"partial", "first cancelled", "both cancelled", "before admission", "size cap"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := New(Options{Platform: "gh", Authorize: authorize, Batch: 2})
				if mode == "size cap" {
					c.opt.Batch = 1
				}
				first, stopFirst := context.WithCancel(t.Context())
				second, stopSecond := context.WithCancel(t.Context())
				defer stopFirst()
				defer stopSecond()
				active := make(chan struct{}, 2)
				release := make(chan struct{})
				c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.Method == http.MethodGet {
						if strings.Contains(r.URL.Path, "/git/trees/") {
							return response(200, gitTree(false, entry("main.tf", "ok"))), nil
						}
						if mode == "partial" && r.URL.Path == "/repos/org/b/git/blobs/"+blob("ok") {
							return response(403, ""), nil
						}
						t.Errorf("unknown read %s", r.URL.Path)
						return response(400, ""), nil
					}
					q, vars := graphRequest(t, r)
					active <- struct{}{}
					if mode == "before admission" || mode == "size cap" {
						if len(vars) != 2 || mode == "before admission" && vars["name0"] != "b" {
							t.Errorf("unexpected variables %v", vars)
						}
						return response(200, fmt.Sprintf(`{"data":{"r0":{"f0":%s}}}`, graphMember("ok"))), nil
					}
					if vars["name0"] != "a" || vars["name1"] != "b" || strings.Count(q, "object(") != 2 {
						t.Errorf("bad join %v %s", vars, q)
					}
					if mode == "partial" {
						return response(200, fmt.Sprintf(`{"data":{"r0":{"f0":%s},"r1":null},"errors":[{"type":"FORBIDDEN","path":["r1"]}]}`, graphMember("ok"))), nil
					}
					select {
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-release:
						return response(200, fmt.Sprintf(`{"data":{"r0":{"f0":%s},"r1":{"f0":%s}}}`, graphMember("ok"), graphMember("ok"))), nil
					}
				})
				read := func(ctx context.Context, name string) <-chan model.Snapshot {
					ch := make(chan model.Snapshot, 1)
					v := repo("gh")
					v.Repo.Name = name
					v.Repo.ID = name
					go func() { ch <- c.Read(ctx, v, commit) }()
					synctest.Wait()
					return ch
				}
				a := read(first, "a")
				if mode == "before admission" {
					stopFirst()
				}
				b := read(second, "b")
				<-active
				switch mode {
				case "first cancelled":
					stopFirst()
					synctest.Wait()
					close(release)
				case "both cancelled":
					stopFirst()
					stopSecond()
				}
				left, right := <-a, <-b
				switch mode {
				case "partial":
					if left.Reason != "" || string(left.Files["main.tf"]) != "ok" || right.Reason != errForbidden.Error() || len(right.Missing) != 1 {
						t.Fatalf("failure crossed repositories: %+v %+v", left, right)
					}
				case "size cap":
					if left.Reason != "" || right.Reason != "" || c.Stats().Calls != 4 {
						t.Fatalf("batch limit: %+v %+v", left, right)
					}
				default:
					if left.Reason != context.Canceled.Error() || (mode == "both cancelled") != (right.Reason == context.Canceled.Error()) {
						t.Fatalf("cancellation %+v %+v", left, right)
					}
					if mode != "both cancelled" && string(right.Files["main.tf"]) != "ok" {
						t.Fatalf("cancelled sibling %+v", right)
					}
					if c.Stats().Calls != 3 {
						t.Fatalf("calls %+v", c.Stats())
					}
				}
			})
		})
	}
}

func TestRetryClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(Options{Platform: "ado"})
		c.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { return response(503, ""), nil })
		start := time.Now()
		_, err := c.List(t.Context(), "org", "", "")
		if err == nil || c.Stats().Calls != 5 || time.Since(start) != 15*time.Second {
			t.Fatalf("retry budget %v %v, stats %+v", err, time.Since(start), c.Stats())
		}
	})
}
