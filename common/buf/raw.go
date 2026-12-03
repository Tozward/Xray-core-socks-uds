package buf

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/xtls/xray-core/features/stats"
)

// RawStreamSplicer owns both ends of a native TCP handoff. A declined
// handoff leaves the original socket usable by the ordinary copy path.
type RawStreamSplicer interface {
	SpliceStream(context.Context, RawStreamOptions) (bool, error)
}

type RawStreamOptions struct {
	Socket      *net.TCPConn
	DrainCached func() error
	Uplink      func(int64)
	Downlink    func(int64)
}

type RawStreamSource struct {
	Splicer     RawStreamSplicer
	Count       func(int64)
	DrainCached func(Writer) error
}

type RawStreamSink struct {
	Splicer RawStreamSplicer
	Count   func(int64)
}

type RawStreamReader interface {
	StreamSpliceSource() RawStreamSource
}

type RawStreamWriter interface {
	StreamSpliceSink() RawStreamSink
}

func AddStreamCounter(next func(int64), counter stats.Counter) func(int64) {
	if counter == nil {
		return next
	}
	return func(n int64) {
		counter.Add(n)
		if next != nil {
			next(n)
		}
	}
}

func (r *TimeoutWrapperReader) StreamSpliceSource() RawStreamSource {
	// The dispatcher has finished reading. A timed-out sniff may still
	// own a pending goroutine or its result, so the caller must copy normally.
	reader, ok := r.Reader.(RawStreamReader)
	if !ok || r.done != nil {
		return RawStreamSource{}
	}
	source := reader.StreamSpliceSource()
	source.Count = AddStreamCounter(source.Count, r.Counter)
	return source
}

// RawPacketSplicer is an optional bidirectional handoff for a packet link.
// If it declines, the caller still owns the socket and may use ordinary IO.
type RawPacketSplicer interface {
	SplicePackets(context.Context, RawPacketOptions) (bool, error)
}

type RawPacketOptions struct {
	Socket      *net.UDPConn
	Destination netip.AddrPort
	Redirect    bool
	Rewritten   bool
	Timeout     time.Duration
	Uplink      func(int64)
	Downlink    func(int64)
	// DrainCached forwards the sniffed prefix after preflight succeeds.
	DrainCached func() error
}

type RawPacketSource struct {
	Splicer     RawPacketSplicer
	Rewritten   bool
	Count       func(int64)
	DrainCached func(Writer) error
}

type RawPacketReader interface {
	PacketSpliceSource() RawPacketSource
}

type RawPacketSink struct {
	Splicer RawPacketSplicer
	Count   func(int64)
}

type RawPacketWriter interface {
	PacketSpliceSink() RawPacketSink
}

func (r *TimeoutWrapperReader) PacketSpliceSource() RawPacketSource {
	reader, ok := r.Reader.(RawPacketReader)
	if !ok || r.done != nil {
		return RawPacketSource{}
	}
	source := reader.PacketSpliceSource()
	if r.Counter != nil && source.Splicer != nil {
		count := source.Count
		source.Count = func(n int64) {
			r.Counter.Add(n)
			if count != nil {
				count(n)
			}
		}
	}
	return source
}

// RawReaderFrom is an optional native stream handoff after protocol framing
// and cached bytes have been consumed. A false result guarantees no bytes or
// connection ownership were taken. The original source remains caller-owned.
// Progress reports bytes accepted by the target; implementations finish the
// read direction without closing the source's independent write direction.
type RawReaderFrom interface {
	ReadFromRaw(context.Context, net.Conn, func(int64)) (int64, bool, error)
}

// RawWriterTo optionally hands the read direction to a protocol-ready socket.
// The caller must finish writing every previously read buffer first. A false
// result consumes nothing; an accepted call returns at upload EOF or error,
// retaining the target's original descriptor and independent read direction.
type RawWriterTo interface {
	WriteToRaw(context.Context, net.Conn, func(int64)) (int64, bool, error)
}

func (r *SingleReader) WriteToRaw(ctx context.Context, target net.Conn, progress func(int64)) (int64, bool, error) {
	writer, ok := r.Reader.(RawWriterTo)
	if !ok {
		return 0, false, nil
	}
	return writer.WriteToRaw(ctx, target, progress)
}

func (r *TimeoutWrapperReader) WriteToRaw(ctx context.Context, target net.Conn, progress func(int64)) (int64, bool, error) {
	// A timed read may have consumed native bytes that have not reached the
	// caller yet. The ordinary reader must drain it before any handoff.
	if r.done != nil {
		return 0, false, nil
	}
	writer, ok := r.Reader.(RawWriterTo)
	if !ok {
		return 0, false, nil
	}
	return writer.WriteToRaw(ctx, target, func(n int64) {
		if r.Counter != nil {
			r.Counter.Add(n)
		}
		if progress != nil {
			progress(n)
		}
	})
}
