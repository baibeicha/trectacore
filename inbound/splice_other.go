//go:build !linux

package inbound

import (
	"context"
	"io"
	"sync/atomic"
	"time"
)

// SpliceRelayChunked copies from src to dst in 1 MiB chunks, draining any
// buffered bytes first and updating read/write deadlines per chunk.
func SpliceRelayChunked(ctx context.Context, dst io.Writer, src io.Reader, idleTimeout time.Duration, counter *atomic.Int64) (int64, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}

	total, err := drainBufferedIfAny(dst, src, idleTimeout, counter)
	if err != nil {
		return total, err
	}

	n, copyErr := copyChunkedBuffered(ctx, dst, src, idleTimeout, counter)
	return total + n, copyErr
}
