package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthRedaction(t *testing.T) {
	const sentinel = "REDACT_ME"
	for _, status := range []int{203, 302, 401, 403, 404} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			c := serve(t, Options{Platform: "ado", Authorize: authorize}, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-TFS-FedAuthRedirect") != "Suppress" {
					t.Error("interactive auth allowed")
				}
				if status == 302 {
					w.Header().Set("Location", "/denied?value="+sentinel)
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, sentinel)
			})
			_, err := c.List(t.Context(), "org", "", "")
			if err == nil || strings.Contains(err.Error(), sentinel) || (status <= 401) != errors.Is(err, ErrAuth) || c.Stats().Calls != 1 {
				t.Errorf("status %d got %v stats %+v", status, err, c.Stats())
			}
		})
	}
	c := serve(t, Options{Platform: "gh", Authorize: func(context.Context, *http.Request) error { return errors.New(sentinel) }}, func(w http.ResponseWriter, r *http.Request) { t.Error("unauthorized request sent") })
	if _, err := c.List(t.Context(), "org", "", ""); !errors.Is(err, ErrAuth) || c.Stats().Calls != 0 {
		t.Errorf("auth callback failure %v", err)
	}
}

func TestRateSignals(t *testing.T) {
	now := time.Unix(10000000, 0)
	for _, tc := range []struct {
		after, delay, reset string
		duration            time.Duration
		exhausted           bool
	}{
		{"3", "", "", 3 * time.Second, false},
		{"2", "3.25", "", 3250 * time.Millisecond, false},
		{now.Add(8 * time.Second).UTC().Format(http.TimeFormat), "", "", 8 * time.Second, false},
		{"", "", "10000004", 4 * time.Second, false},
		{"90", "", "", 0, true},
		{"", "", "10003600", time.Hour, true},
		{"", "", "unknown", 0, true},
	} {
		h := make(http.Header)
		h.Set("Retry-After", tc.after)
		h.Set("X-RateLimit-Delay", tc.delay)
		if tc.reset != "" {
			h.Set("X-RateLimit-Remaining", "0")
			h.Set("X-RateLimit-Reset", tc.reset)
		}
		if duration, exhausted := throttle(h, 429, now); duration != tc.duration || exhausted != tc.exhausted {
			t.Errorf("%+v => %v, %v", tc, duration, exhausted)
		}
	}
}

func TestRateLimitSharedByWorkers(t *testing.T) {
	c := serve(t, Options{Platform: "ado"}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	if _, err := c.List(t.Context(), "org", "", ""); !errors.Is(err, errRate) {
		t.Fatal(err)
	}
	peer := New(c.opt)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := peer.List(t.Context(), "org", "", ""); !errors.Is(err, errRate) {
				t.Error(err)
			}
			c.Stats()
		})
	}
	wg.Wait()
	if calls := c.Stats().Calls + peer.Stats().Calls; calls != 1 {
		t.Errorf("continued after exhaustion: %d calls", calls)
	}
}

func TestSuccessfulResponseCanThrottleNextCall(t *testing.T) {
	c := serve(t, Options{Platform: "ado"}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Delay", "45")
		_, _ = io.WriteString(w, adoPageJSON("17", "one"))
	})
	if _, err := c.List(t.Context(), "org", "", ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := c.List(ctx, "org", "", ""); !errors.Is(err, context.DeadlineExceeded) || c.Stats().Calls != 1 {
		t.Errorf("expected budget timeout, got %v", err)
	}
}

func TestRetryBudget(t *testing.T) {
	for _, status := range []int{503, 429, 403} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int64
			c := serve(t, Options{Platform: "ado"}, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 3 && status == 429 {
					_, _ = io.WriteString(w, adoPageJSON("17", "one"))
					return
				}
				w.Header().Set("Retry-After", "0.001")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "synthetic")
			})
			rows, err := c.List(t.Context(), "org", "", "")
			st := c.Stats()
			if status == 429 {
				if err != nil || len(rows) != 1 || st.Calls != 3 || st.Retries != 2 {
					t.Fatalf("recovery %v %+v", err, st)
				}
			} else if err == nil || st.Calls != 5 || st.Retries != 4 || st.Bytes != 45 {
				t.Fatalf("retry ceiling %v %+v", err, st)
			}
		})
	}
}

func TestArchiveRedirect(t *testing.T) {
	c := New(Options{Platform: "gh"})
	via := []*http.Request{httptest.NewRequest(http.MethodGet, "https://api.github.com/repos/org/repo/tarball/"+commit, nil)}
	for _, host := range []string{"https://codeload.github.com", "https://codeload.github.com.evil.invalid", "http://codeload.github.com", "https://user@codeload.github.com"} {
		req := httptest.NewRequest(http.MethodGet, host+"/org/repo", nil)
		req.Header.Set("Authorization", "synthetic")
		req.Header.Set("Referer", "sensitive")
		err := c.archiveRedirect(req, via)
		if host == "https://codeload.github.com" {
			if err != nil || len(req.Header) != 0 {
				t.Errorf("credential forwarded %v", err)
			}
		} else if !errors.Is(err, http.ErrUseLastResponse) {
			t.Errorf("unexpected redirect %s", host)
		}
	}
}

func TestContextCancellation(t *testing.T) {
	c := serve(t, Options{Platform: "ado"}, func(w http.ResponseWriter, r *http.Request) { t.Error("request after cancellation") })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.List(ctx, "org", "", ""); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if s := c.Read(ctx, repo("ado"), ""); s.Reason != context.Canceled.Error() {
		t.Fatalf("cancelled snapshot %+v", s)
	}
}

func FuzzBatchIntegrity(f *testing.F) {
	f.Add("example", uint8(3))
	f.Add("", uint8(0))
	f.Fuzz(func(t *testing.T, s string, n uint8) {
		if len(s) > 4096 {
			t.Skip()
		}
		count := int(n%8) + 1
		files := make([]string, count)
		for i := range files {
			files[i] = item(fmt.Sprintf("root%d/vars.tf", i), s)
		}
		payload := zipFile(t, map[string]string{blob(s): s})
		c := serve(t, Options{Platform: "ado"}, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_, _ = w.Write(payload)
				return
			}
			_, _ = io.WriteString(w, items(files...))
		})
		snapshot := c.Read(t.Context(), repo("ado"), commit)
		if snapshot.Reason != "" || len(snapshot.Files) != count || len(snapshot.Missing) > 0 || c.Stats().Calls != 2 {
			t.Fatalf("lost fan-out: %+v", snapshot)
		}
		for _, b := range snapshot.Files {
			if string(b) != s {
				t.Fatal("changed bytes")
			}
		}
	})
}

func TestSelectedSymlinksRemainMissing(t *testing.T) {
	for _, platform := range []string{"ado", "gh"} {
		t.Run(platform, func(t *testing.T) {
			c := serve(t, Options{Platform: platform}, func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/items") {
					_, _ = io.WriteString(w, items(strings.Replace(item("a.tf", "other"), "{", `{"isSymLink":true,`, 1)))
					return
				}
				if strings.Contains(r.URL.Path, "/git/trees/") {
					_, _ = io.WriteString(w, gitTree(false, strings.Replace(entry("a.tf", "other"), "{", `{"mode":"120000",`, 1)))
					return
				}
				t.Errorf("unexpected request %s", r.URL.Path)
			})
			s := c.Read(t.Context(), repo(platform), commit)
			if len(s.Files) != 0 || len(s.Missing) != 1 || s.Missing[0] != "a.tf" || s.Reason == "" {
				t.Fatalf("unresolved symbolic link %+v", s)
			}
		})
	}
}

func TestGraphLimitsDoNotTriggerREST(t *testing.T) {
	for _, status := range []int{200, 403, 429} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			c := serve(t, Options{Platform: "gh", Authorize: authorize}, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/graphql" {
					t.Error("rate limit triggered REST fallback")
				}
				w.WriteHeader(status)
				if status == 200 {
					_, _ = io.WriteString(w, `{"errors":[{"type":"FORBIDDEN"},{"type":"RATE_LIMITED"}]}`)
				} else {
					_, _ = io.WriteString(w, `{"message":"You have exceeded a secondary rate limit."}`)
				}
			})
			_, err := c.List(t.Context(), "org", "", "")
			if !errors.Is(err, errRate) || c.Stats().Calls != 1 {
				t.Errorf("status %d: %v, stats %+v", status, err, c.Stats())
			}
		})
	}
}
