package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Excoriate/lockjaw/internal/model"
)

const (
	github    = "api.github.com"
	terraform = "registry.terraform.io"
	openTofu  = "registry.opentofu.org"
	tofuDocs  = "api.opentofu.org"

	maxRequests = 128
	maxRunBytes = 256 << 20
	maxBody     = 24 << 20
)

type Client struct {
	window          Window
	http            *http.Client
	authorizeGitHub func(context.Context, *http.Request) error
	stats           model.Stats
	stopped         map[string]bool
	sources         map[string]observation
	dates           map[string]date
}

// New borrows the GitHub authorizer for public binary release listings only.
// A nil authorizer requests those listings anonymously.
func New(w Window, authorizeGitHub func(context.Context, *http.Request) error) *Client {
	return &Client{
		window: w,
		http: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		authorizeGitHub: authorizeGitHub,
		stopped:         make(map[string]bool),
		sources:         make(map[string]observation),
		dates:           make(map[string]date),
	}
}

func (c *Client) Stats() model.Stats { return c.stats }

var (
	errUnsupported = errors.New("unsupported registry endpoint")
	errLimit       = errors.New("release lookup budget exhausted")
	errInvalid     = errors.New("invalid or incomplete release list")
	errRate        = errors.New("release service rate limited")
)

// Paths come from vendor-specific builders. Neither registry links nor
// redirect destinations are used to construct requests.
func (c *Client) get(ctx context.Context, host, path string, out any) (http.Header, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.stopped[host] {
		return nil, errRate
	}
	limit := min(maxBody, maxRunBytes-c.stats.Bytes)
	if c.stats.Calls >= maxRequests || limit <= 0 {
		return nil, errLimit
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil || req.URL.Host != host || req.URL.User != nil {
		return nil, errors.New("invalid release endpoint")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lockjaw")
	if host == github && c.authorizeGitHub != nil {
		if err := c.authorizeGitHub(ctx, req); err != nil {
			return nil, errors.New("GitHub release authorization failed")
		}
	}
	c.stats.Calls++
	res, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("release service unavailable")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusTooManyRequests || res.Header.Get("X-RateLimit-Remaining") == "0" || res.Header.Get("Retry-After") != "" {
		c.stopped[host] = true
		if res.StatusCode != http.StatusOK {
			return nil, errRate
		}
	}
	switch res.StatusCode {
	case http.StatusNotFound, http.StatusBadRequest, http.StatusGone, http.StatusUnprocessableEntity:
		return nil, fmt.Errorf("%w (HTTP %d)", errUnsupported, res.StatusCode)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned HTTP %d", host, res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	c.stats.Bytes += int64(len(body))
	if int64(len(body)) > limit {
		return nil, errLimit
	}
	if err != nil || json.Unmarshal(body, out) != nil {
		return nil, errInvalid
	}
	return res.Header, nil
}
