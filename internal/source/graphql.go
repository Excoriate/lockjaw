package source

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Excoriate/lockjaw/internal/model"
)

// One pending query per GitHub client. The first caller opens a short window
// for other workers. No permanent dispatcher or background worker is needed.
type blobBatch struct {
	reads   []blobRead
	aliases int
	bytes   int64
}

type blobRead struct {
	ctx   context.Context
	repo  model.Repo
	files []file
	reply chan blobReply
}

type blobReply struct {
	objects map[string]*graphBlob
	err     error
}

func (c *Client) queryBlobs(ctx context.Context, r model.Repo, files []file) blobReply {
	var size int64
	for _, f := range files {
		size += f.size
	}
	read := blobRead{ctx, r, files, make(chan blobReply, 1)}
	if len(files) >= c.opt.Batch || size >= maxBlob {
		c.sendBlobs([]blobRead{read})
	} else {
		c.batchMu.Lock()
		batch := c.pending
		if batch == nil || batch.aliases+len(files) > c.opt.Batch || batch.bytes+size > maxBlob {
			batch = &blobBatch{}
			c.pending = batch
			time.AfterFunc(2*time.Millisecond, func() {
				c.batchMu.Lock()
				if c.pending == batch {
					c.pending = nil
				}
				c.batchMu.Unlock()
				c.sendBlobs(batch.reads)
			})
		}
		batch.reads = append(batch.reads, read)
		batch.aliases += len(files)
		batch.bytes += size
		c.batchMu.Unlock()
	}
	select {
	case <-ctx.Done():
		return blobReply{err: ctx.Err()}
	case reply := <-read.reply:
		return reply
	}
}

// Each caller can leave immediately. Stop the shared HTTP request only when
// the last active caller has cancelled. Buffered replies never strand a sender.
func (c *Client) sendBlobs(reads []blobRead) {
	active := reads[:0]
	for _, r := range reads {
		if r.ctx.Err() == nil {
			active = append(active, r)
		}
	}
	if len(active) == 0 {
		return
	}
	ctx := active[0].ctx
	if len(active) > 1 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		var left atomic.Int64
		left.Store(int64(len(active)))
		for _, read := range active {
			stop := context.AfterFunc(read.ctx, func() {
				if left.Add(-1) == 0 {
					cancel()
				}
			})
			defer stop()
		}
	}
	q, vars := blobQuery(active)
	var results map[string]map[string]*graphBlob
	err := c.graph(ctx, q, vars, &results)
	for i, r := range active {
		objects := results["r"+strconv.Itoa(i)]
		failure := err
		if objects != nil && graphUnavailable(err) {
			failure = nil
		}
		r.reply <- blobReply{objects, failure}
	}
}

// Only validated object IDs enter the query. Variables keep names out of
// GraphQL syntax. The outer alias identifies a caller, the inner one a blob.
func blobQuery(reads []blobRead) (string, map[string]any) {
	vars := make(map[string]any, 2*len(reads))
	var params, body strings.Builder
	for i, r := range reads {
		fmt.Fprintf(&params, "$owner%d:String! $name%d:String! ", i, i)
		vars["owner"+strconv.Itoa(i)] = r.repo.Org
		vars["name"+strconv.Itoa(i)] = r.repo.Name
		fmt.Fprintf(&body, " r%d:repository(owner:$owner%d name:$name%d){", i, i, i)
		for j, f := range r.files {
			fmt.Fprintf(&body, " f%d: object(oid:%q) { ... on Blob { oid text byteSize isTruncated } }", j, f.id)
		}
		body.WriteByte('}')
	}
	return "query Blobs(" + params.String() + "){" + body.String() + "}", vars
}
