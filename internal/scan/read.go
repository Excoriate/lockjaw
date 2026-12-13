package scan

import (
	"cmp"
	"context"
	"sync"

	"github.com/Excoriate/lockjaw/internal/extract"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
)

type observation struct {
	coverage   model.Coverage
	facts      *extract.Facts
	exceptions []policy.Exception
}

func observe(ctx context.Context, s model.Snapshot, known map[string]bool) observation {
	c := model.Coverage{Repo: s.Repo, Read: "complete", Commit: s.Commit, Analysis: "pending", Gaps: []model.Gap{}, Recovered: s.Recovered, Missing: s.Missing, Reason: s.Reason}
	if s.Commit == "" && c.Reason == "" {
		c.Reason = "source returned no revision"
	}
	if len(c.Missing) > 0 && c.Reason == "" {
		c.Reason = "selected inputs missing"
	}
	if c.Reason != "" {
		c.Reason = reason(ctx, c.Reason)
		if len(s.Files) == 0 || ctx.Err() == context.Canceled {
			c.Read = "failed"
			c.Analysis = "not-applicable"
			return observation{coverage: c}
		}
		c.Read = "partial"
	}
	c.NoInputs = c.Read == "complete" && len(s.Files) == 0
	v, gaps := policy.Exceptions(s, known)
	c.Gaps = append(c.Gaps, gaps...)
	facts := extract.Extract(s)
	return observation{c, &facts, v}
}

func (p Plan) read(ctx context.Context, c model.Candidate, ref string, known map[string]bool) observation {
	var s model.Snapshot
	switch {
	case ctx.Err() != nil:
		s = model.Snapshot{Repo: c.Repo, Reason: reason(ctx, "")}
	case c.Repo.Platform == "local":
		s = localSnapshot(ctx, c.Repo)
	default:
		s = p.Remotes[Account(c.Repo.Platform, c.Repo.Org)].Reader.Read(ctx, c, ref)
	}
	return observe(ctx, s, known)
}

func (p Plan) stats() model.Stats {
	var s model.Stats
	for _, remote := range p.Remotes {
		if remote.Reader != nil {
			addStats(&s, remote.Reader.Stats())
		}
	}
	return s
}

func addStats(s *model.Stats, more model.Stats) {
	s.Calls += more.Calls
	s.Bytes += more.Bytes
	s.Retries += more.Retries
	s.CacheHits += more.CacheHits
}

func (p Plan) workers(platform string) int {
	if platform == "gh" {
		return cmp.Or(p.Concurrency, 8)
	}
	return cmp.Or(p.Concurrency, 4)
}

// Each platform drains its own ordered queue. Only the receiver publishes
// observations. A cancelled queue still emits a failure for every reserved row.
func (p Plan) readAll(ctx context.Context, inv Inventory, known map[string]bool, notify func(model.Progress)) map[string]observation {
	queues := map[string][]model.Candidate{}
	seen := map[string]bool{}
	for _, row := range inv.Rows {
		k := row.Repo.Key()
		if row.Read != "pending" || seen[k] {
			continue
		}
		seen[k] = true
		queues[row.Repo.Platform] = append(queues[row.Repo.Platform], inv.Candidates[k])
	}
	done := make(chan observation)
	var wg sync.WaitGroup
	total := 0
	for platform, work := range queues {
		total += len(work)
		jobs := make(chan model.Candidate, len(work))
		for _, c := range work {
			jobs <- c
		}
		close(jobs)
		n := p.workers(platform)
		for range min(n, len(work)) {
			wg.Go(func() {
				for c := range jobs {
					done <- p.read(ctx, c, p.Ref, known)
				}
			})
		}
	}
	go func() { wg.Wait(); close(done) }()
	results := make(map[string]observation, total)
	for v := range done {
		c := v.coverage
		results[c.Repo.Key()] = v
		notify(model.Progress{Stage: "Reading", Platform: c.Repo.Platform, Name: c.Repo.Display(), Done: len(results), Total: total, Calls: p.stats().Calls, Coverage: &c})
	}
	return results
}
