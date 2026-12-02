package buf

import (
	"context"
	"net"
	"net/netip"
	"time"
)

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
