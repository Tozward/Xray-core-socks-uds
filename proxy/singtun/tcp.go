//go:build with_sing_tun

package singtun

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"

	stun "github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common/buf"
)

// tcpConn permits independent native handoffs once Xray has committed each
// direction's framing. It never interprets a proxy protocol; Xray's existing
// Vision state machine owns readiness, and ordinary IO remains the fallback.
type tcpConn struct {
	*stun.GoConn
	source      net.Addr
	destination net.Addr
	readVec     [8][]byte
	readBytes   int64
}

func (c *tcpConn) StreamSpliceSource() buf.RawStreamSource {
	return buf.RawStreamSource{Splicer: c}
}

func (c *tcpConn) StreamSpliceSink() buf.RawStreamSink {
	return buf.RawStreamSink{Splicer: c}
}

// streamSpliceSocket leaves the original open if GoConn declines. After a
// successful install, the engine removes the Go netpoll FD and owns its duplicate.
type streamSpliceSocket struct{ *net.TCPConn }

func (s *streamSpliceSocket) Attach(io.Closer) (io.Closer, bool) { return s.TCPConn, true }
func (*streamSpliceSocket) Detach()                              {}

func (c *tcpConn) SpliceStream(ctx context.Context, options buf.RawStreamOptions) (bool, error) {
	if options.Socket == nil || !c.GoConn.SupportsDirectionalSplice() {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if options.DrainCached != nil {
		if err := options.DrainCached(); err != nil {
			return true, err
		}
	}
	done := make(chan error, 1)
	native := stun.SpliceOptions{OnClose: func(err error) { done <- err }}
	if options.Uplink != nil {
		native.ReadCounters = []N.CountFunc{options.Uplink}
	}
	if options.Downlink != nil {
		native.WriteCounters = []N.CountFunc{options.Downlink}
	}
	if !c.GoConn.Splice(&streamSpliceSocket{TCPConn: options.Socket}, native) {
		// The prefix, if any, was already forwarded once by the normal writer.
		return false, nil
	}
	stop := context.AfterFunc(ctx, func() { _ = c.GoConn.Close() })
	defer stop()
	err := <-done
	if errors.Is(err, io.EOF) {
		return true, nil
	}
	if errors.Is(err, net.ErrClosed) && ctx.Err() != nil {
		return true, ctx.Err()
	}
	return true, err
}

func (c *tcpConn) LocalAddr() net.Addr  { return c.destination }
func (c *tcpConn) RemoteAddr() net.Addr { return c.source }

// ReadMultiBuffer grows its read batch based on total bytes read. The caller
// must serialize reads, as with GoConn.ReadVector.
func (c *tcpConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	batch := readBatchForBytes(c.readBytes)
	var owned [8]*buf.Buffer
	for i := 0; i < batch; i++ {
		owned[i] = buf.New()
		c.readVec[i] = owned[i].Extend(buf.Size)
	}
	n, err := c.GoConn.ReadVector(c.readVec[:batch])
	clear(c.readVec[:batch])
	// Saturate the cumulative count once the largest batch is reached.
	if n > 0 && c.readBytes < 512<<10 {
		c.readBytes = min(c.readBytes+int64(n), 512<<10)
	}
	used := 0
	for n > 0 {
		size := min(n, buf.Size)
		owned[used].Resize(0, int32(size))
		n -= size
		used++
	}
	for i := used; i < batch; i++ {
		owned[i].Release()
		owned[i] = nil
	}
	if used == 0 {
		return nil, err
	}
	return owned[:used], err
}

func readBatchForBytes(n int64) int {
	if n < 64<<10 {
		return 2
	}
	if n < 512<<10 {
		return 4
	}
	return 8
}

func (c *tcpConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	var storage [32][]byte
	segments := storage[:0]
	if len(mb) > cap(segments) {
		segments = make([][]byte, 0, len(mb))
	}
	for _, buffer := range mb {
		if !buffer.IsEmpty() {
			segments = append(segments, buffer.Bytes())
		}
	}
	if len(segments) == 0 {
		return nil
	}
	_, err := c.GoConn.WriteVector(segments)
	return err
}

func (c *tcpConn) ReadFromRaw(ctx context.Context, source net.Conn, progress func(int64)) (int64, bool, error) {
	return c.spliceDirection(ctx, source, progress, false)
}

func (c *tcpConn) WriteToRaw(ctx context.Context, target net.Conn, progress func(int64)) (int64, bool, error) {
	return c.spliceDirection(ctx, target, progress, true)
}

func (c *tcpConn) spliceDirection(ctx context.Context, source net.Conn, progress func(int64), upload bool) (int64, bool, error) {
	var peer syscall.Conn
	switch source := source.(type) {
	case *net.TCPConn:
		peer = source
	case *net.UnixConn:
		if address := source.RemoteAddr(); address != nil && address.Network() == "unix" {
			peer = source
		}
	}
	if peer == nil {
		return 0, false, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, true, err
	}
	done := make(chan error, 1)
	var transferred int64
	counters := []N.CountFunc{func(n int64) {
		transferred += n
		if progress != nil {
			progress(n)
		}
	}}
	complete := func(err error) { done <- err }
	var accepted bool
	// Vision's two raw copy paths hand off the same TCP socket independently.
	// Use the optional ownership contract only when the Sing dependency
	// supports both directions; older versions retain the original socket.
	owned, supportsOwnership := any(c.GoConn).(interface {
		SpliceUploadOwned(syscall.Conn, stun.UploadSpliceOptions) bool
		SpliceDownloadOwned(syscall.Conn, stun.DownloadSpliceOptions) bool
	})
	if _, tcp := peer.(*net.TCPConn); !tcp || !buf.RawSocketOwnership(ctx) {
		supportsOwnership = false
	}
	if upload {
		options := stun.UploadSpliceOptions{ReadCounters: counters, OnWriteDone: complete}
		if supportsOwnership {
			accepted = owned.SpliceUploadOwned(peer, options)
		} else {
			accepted = c.GoConn.SpliceUpload(peer, options)
		}
	} else {
		options := stun.DownloadSpliceOptions{WriteCounters: counters, OnReadDone: complete}
		if supportsOwnership {
			accepted = owned.SpliceDownloadOwned(peer, options)
		} else {
			accepted = c.GoConn.SpliceDownload(peer, options)
		}
	}
	if !accepted {
		return 0, false, nil
	}
	// Cancellation closes this owned native stream, not the original source
	// socket still used by Xray's independent protocol task. Wait for completion
	// so counter callbacks cannot outlive their owning dispatcher invocation.
	stop := context.AfterFunc(ctx, func() { _ = c.GoConn.Close() })
	defer stop()
	err := <-done
	return transferred, true, err
}
