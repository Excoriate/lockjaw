// Package source reads immutable snapshots from Azure DevOps and GitHub.
// A client is shared by all workers using one credential in one run.
package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Excoriate/lockjaw/internal/model"
)

type Options struct {
	Platform, BaseURL, CacheDir string
	Batch, MaxArchiveMB         int
	Select                      func(string) bool
	Authorize                   func(context.Context, *http.Request) error
	Budget                      *Budget
}

type Client struct {
	opt                            Options
	http                           *http.Client
	calls, received, hits, retries atomic.Int64
	batchMu                        sync.Mutex
	pending                        *blobBatch
}

// Budget is shared by clients borrowing the same credential during one run.
// Its zero value admits requests immediately. Statistics remain per client.
type Budget struct {
	mu      sync.Mutex
	resume  time.Time
	stopped error
}

var (
	ErrAuth      = errors.New("credential missing, expired or rejected")
	errForbidden = errors.New("forbidden (403)")
	errAbsent    = errors.New("not found or not visible to this credential")
	errRate      = errors.New("rate limit exceeded")
	errMalformed = errors.New("incomplete or invalid platform response")
	errSize      = errors.New("response exceeds size limit")
)

const (
	maxResponse = 64 << 20
	maxBlob     = 16 << 20
	maxAttempts = 5
)

func New(o Options) *Client {
	if o.BaseURL == "" {
		if o.Platform == "ado" {
			o.BaseURL = "https://dev.azure.com"
		} else {
			o.BaseURL = "https://api.github.com"
		}
	}
	o.BaseURL = strings.TrimRight(o.BaseURL, "/")
	if o.Batch < 1 {
		o.Batch = 100
	}
	if o.MaxArchiveMB < 1 {
		o.MaxArchiveMB = 200
	}
	if o.Select == nil {
		o.Select = func(string) bool { return true }
	}
	if o.Budget == nil {
		o.Budget = &Budget{}
	}
	c := &Client{opt: o, http: &http.Client{Timeout: 90 * time.Second}}
	c.http.CheckRedirect = c.archiveRedirect
	return c
}

// GitHub archive URLs are short-lived capabilities. Only the public API may
// redirect to codeload. Never send credentials or the referring URL there.
func (c *Client) archiveRedirect(req *http.Request, via []*http.Request) error {
	if len(via) != 1 || via[0].Method != http.MethodGet || via[0].URL.Host != "api.github.com" ||
		!strings.Contains(via[0].URL.Path, "/tarball/") || req.URL.Host != "codeload.github.com" ||
		req.URL.Scheme != "https" || req.URL.User != nil {
		return http.ErrUseLastResponse
	}
	req.Header = make(http.Header)
	c.calls.Add(1)
	return nil
}

func (c *Client) Stats() model.Stats {
	return model.Stats{Calls: c.calls.Load(), Bytes: c.received.Load(), CacheHits: c.hits.Load(), Retries: c.retries.Load()}
}

type request struct {
	url    string
	accept string
	body   []byte // Only read-only GraphQL queries and ADO blob ZIPs use POST.
	limit  int64
}

func (c *Client) getJSON(ctx context.Context, endpoint string, out any) (http.Header, error) {
	data, h, err := c.fetch(ctx, request{url: endpoint})
	if err == nil && json.Unmarshal(data, out) != nil {
		err = errMalformed
	}
	return h, err
}

func (c *Client) fetch(ctx context.Context, q request) ([]byte, http.Header, error) {
	if q.limit == 0 {
		q.limit = maxResponse
	}
	if q.accept == "" {
		q.accept = "application/json"
	}
	method := http.MethodGet
	if q.body != nil {
		method = http.MethodPost
	}
	for attempt := 0; ; attempt++ {
		if err := c.opt.Budget.admit(ctx); err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, q.url, bytes.NewReader(q.body))
		if err != nil || req.URL.User != nil || req.URL.Host == "" {
			return nil, nil, errors.New("invalid platform endpoint")
		}
		req.Header.Set("Accept", q.accept)
		req.Header.Set("User-Agent", "lockjaw")
		if q.body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.opt.Platform == "ado" {
			req.Header.Set("X-TFS-FedAuthRedirect", "Suppress")
		}
		if authorize := c.opt.Authorize; authorize != nil {
			if err := authorize(ctx, req); err != nil {
				if ctx.Err() != nil {
					return nil, nil, ctx.Err()
				}
				return nil, nil, ErrAuth
			}
		}
		if attempt > 0 {
			c.retries.Add(1)
		}
		c.calls.Add(1)
		data, h, status, err := c.roundTrip(req, q.limit)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		delay := time.Second << attempt
		wait, exhausted := throttle(h, status, time.Now())
		if exhausted || attempt+1 == maxAttempts && errors.Is(err, errRate) {
			c.opt.Budget.stop()
		} else if wait > 0 || errors.Is(err, errRate) {
			if wait <= 0 {
				wait = delay
			}
			c.opt.Budget.deferUntil(time.Now().Add(wait))
		}
		if err == nil {
			return data, h, nil
		}
		retryRate := errors.Is(err, errRate)
		if attempt+1 == maxAttempts || exhausted || (!retryRate && status != 0 && status != 408 && status < 500) {
			return nil, h, err
		}
		if !retryRate && wait <= 0 {
			if err := pause(ctx, delay); err != nil {
				return nil, nil, err
			}
		}
	}
}

func (b *Budget) deferUntil(resume time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if resume.After(b.resume) {
		b.resume = resume
	}
}

func (b *Budget) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = errRate
}

// A successful ADO response can also ask callers to slow down. Every worker
// checks the shared deadline again after sleeping in case a peer extended it.
func (b *Budget) admit(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.mu.Lock()
		stopped, remaining := b.stopped, time.Until(b.resume)
		b.mu.Unlock()
		if stopped != nil || remaining <= 0 {
			return stopped
		}
		if err := pause(ctx, remaining); err != nil {
			return err
		}
	}
}

func pause(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func throttle(h http.Header, status int, now time.Time) (time.Duration, bool) {
	var wait time.Duration
	for _, key := range []string{"Retry-After", "X-RateLimit-Delay"} {
		raw := h.Get(key)
		if d, err := strconv.ParseFloat(raw, 64); err == nil && d > 0 {
			if d > 60 {
				return 0, true
			}
			wait = max(wait, time.Duration(d*float64(time.Second)))
		} else if when, err := http.ParseTime(raw); err == nil {
			wait = max(wait, when.Sub(now))
		}
	}
	if h.Get("X-RateLimit-Remaining") == "0" {
		reset, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)
		if err != nil && wait == 0 {
			return 0, true
		}
		wait = max(wait, time.Unix(reset, 0).Sub(now))
	}
	if status == 429 && wait == 0 && h.Get("X-RateLimit-Remaining") == "0" {
		return 0, true
	}
	return wait, wait > 60*time.Second
}

// Errors never contain response bodies, redirect locations, request URLs,
// transport diagnostics or provider-supplied messages.
func (c *Client) roundTrip(req *http.Request, limit int64) ([]byte, http.Header, int, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, nil, 0, errors.New("platform request timed out")
		}
		return nil, nil, 0, errors.New("platform unavailable")
	}
	defer func() { _ = resp.Body.Close() }()
	status, h := resp.StatusCode, resp.Header
	if status != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		c.received.Add(int64(len(body)))
		// GitHub may omit the reset headers for secondary limits. Avoid
		// treating that denial as permission to fan out through REST.
		if c.opt.Platform == "gh" && (status == 403 || status == 429) && h.Get("Retry-After") == "" && bytes.Contains(bytes.ToLower(body), []byte("secondary rate limit")) {
			c.opt.Budget.stop()
			return nil, h, status, errRate
		}
		switch {
		case status == 401 || c.opt.Platform == "ado" && (status == 302 || status == 203):
			err = ErrAuth
		case status == 429 || status == 403 && (h.Get("Retry-After") != "" || h.Get("X-RateLimit-Remaining") == "0"):
			err = errRate
		case status == 403:
			err = errForbidden
		case status == 404:
			err = errAbsent
		default:
			err = fmt.Errorf("platform returned HTTP %d", status)
		}
		return nil, h, status, err
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	c.received.Add(int64(len(b)))
	if int64(len(b)) > limit {
		return nil, h, status, errSize
	}
	if err != nil {
		return nil, h, 0, errors.New("platform response interrupted")
	}
	return b, h, status, nil
}

func segment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\\x00\r\n")
}

func pathParts(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(p))
	}
	return b.String()
}
