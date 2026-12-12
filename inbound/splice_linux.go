//go:build linux

package inbound

import (
	"context"
	"io"
	"sync/atomic"
	"time"
)

// SpliceRelayChunked copies from src to dst in 1 MiB chunks, draining any
// buffered bytes first and unwrapping both sides to *net.TCPConn when possible
// so Linux splice(2) via (*net.TCPConn).ReadFrom is preserved. Falls back to
// pooled io.CopyBuffer for TLS or wrapped connections.
func SpliceRelayChunked(ctx context.Context, dst io.Writer, src io.Reader, idleTimeout time.Duration, counter *atomic.Int64) (int64, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}

	total, err := drainBufferedIfAny(dst, src, idleTimeout, counter)
	if err != nil {
		return total, err
	}

	dstTCP, dstOK := unwrapTCPConn(dst)
	srcTCP, srcOK := unwrapTCPConn(src)
	if !dstOK || !srcOK {
		n, copyErr := copyChunkedBuffered(ctx, dst, src, idleTimeout, counter)
		return total + n, copyErr
	}

	for {
		if ctx != nil && ctx.Err() != nil {
			return total, ctx.Err()
		}
		if idleTimeout > 0 {
			deadline := time.Now().Add(idleTimeout)
			_ = srcTCP.SetReadDeadline(deadline)
			_ = dstTCP.SetWriteDeadline(deadline)
		}
		lr := io.LimitedReader{R: srcTCP, N: spliceChunkSize}
		n, err := io.Copy(dstTCP, &lr)
		if n > 0 {
			total += n
			if counter != nil {
				counter.Add(n)
			}
		}
		if err != nil {
			return total, err
		}
		if lr.N > 0 {
			_ = dstTCP.CloseWrite()
			return total, nil
		}
	}
}
