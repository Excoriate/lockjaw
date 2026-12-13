package scan

import (
	"context"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/Excoriate/lockjaw/internal/extract"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/rules"
)

type location struct {
	account       Scope
	project, name string
}

func at(platform, org, project, name string) location {
	return location{Account(platform, org), strings.ToLower(project), strings.ToLower(name)}
}

type revision struct {
	location
	ref string
}

// Breadth first traversal gives every referenced commit the shortest available
// route. The rules still check depth and cycles for each individual caller.
func (p Plan) resolve(ctx context.Context, inv Inventory, reads map[string]observation, notify func(model.Progress)) rules.Index {
	repos := map[location]model.Candidate{}
	for _, c := range inv.Candidates {
		r := c.Repo
		repos[at(r.Platform, r.Org, r.Project, r.Name)] = c
	}
	var level []extract.Ref
	index := rules.Index{}
	enqueue := func(f *extract.Facts, refs []extract.Ref) {
		for _, edge := range refs {
			if _, seen := index[edge]; seen {
				continue
			}
			entry := rules.Resolution{Caller: f.Repo}
			switch {
			case f.Repo.Platform != "local":
				level = append(level, edge)
			case rules.PinnedAction(edge) && dependencyPath(edge.File):
				entry.PinOnly = true
			default:
				entry.Reason = "external reference unavailable in offline working tree"
			}
			index[edge] = entry
		}
	}
	for _, k := range slices.Sorted(maps.Keys(reads)) {
		if f := reads[k].facts; f != nil {
			enqueue(f, f.Refs)
		}
	}
	type entryPoint struct {
		facts      *extract.Facts
		kind, file string
	}
	expanded := map[entryPoint]bool{}
	memo := map[revision]rules.Resolution{}
	for depth := 0; depth < 5 && len(level) > 0; depth++ {
		p.resolveLevel(ctx, level, repos, memo, notify)
		current := level
		level = nil
		for _, edge := range current {
			result := memo[requested(edge)]
			result.Caller = index[edge].Caller
			index[edge] = result
			key := entryPoint{result.Facts, edge.Kind, edge.File}
			if result.Facts != nil && !expanded[key] {
				expanded[key] = true
				enqueue(result.Facts, consumedRefs(result.Facts, edge))
			}
		}
	}
	return index
}

func requested(e extract.Ref) revision {
	// The pipeline resource default is independent of the repository's HEAD.
	// Keep Raw empty so an implicit ref never satisfies a declared-pin check.
	ref := e.Raw
	if e.AzureResource && ref == "" {
		ref = "refs/heads/main"
	}
	return revision{at(e.Platform, e.Org, e.Project, e.Name), ref}
}

// A worker owns every revision of one repository in this wave. It can reuse
// the listing without sharing a writable map. Only the receiver updates memo.
func (p Plan) resolveLevel(ctx context.Context, edges []extract.Ref, repos map[location]model.Candidate, memo map[revision]rules.Resolution, notify func(model.Progress)) {
	type batch struct {
		loc     location
		repo    model.Candidate
		refs    []extract.Ref
		answers []rules.Resolution
	}
	batches := map[location]*batch{}
	work := map[string][]*batch{}
	for _, e := range edges {
		rev := requested(e)
		if _, found := memo[rev]; found {
			continue
		}
		memo[rev] = rules.Resolution{}
		b := batches[rev.location]
		if b == nil {
			b = &batch{loc: rev.location, repo: repos[rev.location]}
			batches[rev.location] = b
			work[e.Platform] = append(work[e.Platform], b)
		}
		b.refs = append(b.refs, e)
	}
	done := make(chan *batch)
	var wg sync.WaitGroup
	for platform, group := range work {
		jobs := make(chan *batch, len(group))
		for _, b := range group {
			jobs <- b
		}
		close(jobs)
		for range min(p.workers(platform), len(group)) {
			wg.Go(func() {
				for b := range jobs {
					for _, e := range b.refs {
						res := p.resolveOne(ctx, e, b.loc, &b.repo)
						b.answers = append(b.answers, res)
					}
					done <- b
				}
			})
		}
	}
	go func() { wg.Wait(); close(done) }()
	n := 0
	for b := range done {
		if b.repo.Repo.ID != "" {
			repos[b.loc] = b.repo
		}
		for i, e := range b.refs {
			memo[requested(e)] = b.answers[i]
		}
		n++
		notify(model.Progress{Stage: "Resolving", Name: b.loc.name, Platform: b.loc.account.Platform, Done: n, Total: len(batches), Calls: p.stats().Calls})
	}
}

// A caller consumes a file or module in a dependency. The dependency's own
// release workflows, example modules and other entry points are out of scope.
// Walk local includes first and select only validated outbound references.
func consumedRefs(f *extract.Facts, root extract.Ref) []extract.Ref {
	if root.Kind == "checkout" {
		return nil
	}
	seen := map[string]bool{}
	todo := []string{root.File}
	for len(todo) > 0 {
		file := todo[0]
		todo = todo[1:]
		if seen[file] {
			continue
		}
		seen[file] = true
		if root.Kind == "module" {
			if dir := f.Dirs[file]; dir != nil {
				for _, m := range dir.Modules {
					if strings.HasPrefix(m.Source, "./") || strings.HasPrefix(m.Source, "../") {
						todo = append(todo, path.Join(file, m.Source))
					}
				}
			}
			continue
		}
		pipeline, ok := f.Pipelines[file]
		if !ok && path.Base(file) == "action.yml" {
			todo = append(todo, strings.TrimSuffix(file, ".yml")+".yaml")
		}
		for _, job := range pipeline.Jobs {
			for _, step := range job.Steps {
				if step.Ref.Platform == "" && step.Ref.File != "" {
					todo = append(todo, step.Ref.File)
				}
			}
		}
	}
	var refs []extract.Ref
	for _, r := range f.Refs {
		if root.Kind == "module" {
			if r.Kind == "module" && seen[path.Dir(r.Path)] {
				refs = append(refs, r)
			}
		} else if seen[r.Path] {
			refs = append(refs, r)
		}
	}
	return refs
}

func (p Plan) resolveOne(ctx context.Context, e extract.Ref, loc location, c *model.Candidate) rules.Resolution {
	if ctx.Err() != nil {
		return rules.Resolution{Reason: reason(ctx, "")}
	}
	remote := p.Remotes[loc.account]
	// GitHub actions often live outside the caller's organization. Public reads
	// are allowed there only through the GitHub client selected by the caller.
	if remote.Reader == nil && e.Platform == "gh" {
		remote = p.Remotes[Scope{Platform: "gh"}]
	}
	if remote.Reader == nil || remote.Err != nil {
		return rules.Resolution{Reason: "reference outside the selected source or credential scope"}
	}
	if c.Repo.ID == "" {
		matches, err := remote.Reader.List(ctx, e.Org, e.Project, e.Name)
		if err != nil || len(matches) != 1 {
			return rules.Resolution{Reason: "cannot identify referenced repository"}
		}
		*c = matches[0]
	}
	s := remote.Reader.Read(ctx, *c, requested(e).ref)
	if s.Reason != "" && len(s.Files) == 0 {
		return rules.Resolution{Reason: "cannot read consumed revision"}
	}
	if s.Commit == "" {
		return rules.Resolution{Reason: "missing revision identity"}
	}
	f := extract.Extract(s)
	result := rules.Resolution{Facts: &f}
	if s.Reason != "" || len(s.Missing) > 0 {
		result.Reason = "incomplete read of consumed revision"
	}
	return result
}
