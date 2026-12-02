package proxy

import (
	"context"
	"io"
	"net"
	"runtime"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
)

// CopyRawUplink keeps the ordinary copier until the protocol permits raw writes
// and a complete read/write batch has finished. Only native single-outbound TCP
// streams opt in. ready runs in this uploader goroutine, never in the downloader.
func CopyRawUplink(ctx context.Context, reader buf.Reader, writer buf.Writer, timer *signal.ActivityTimer, ready func() net.Conn) error {
	inbound := nativeRawUplinkInbound(ctx, reader)
	if inbound == nil {
		return buf.Copy(reader, writer, buf.UpdateActivity(timer))
	}
	return buf.Copy(&rawUplinkReader{
		Reader: reader, stream: reader.(buf.RawWriterTo), ctx: ctx, timer: timer, inboundTimer: inbound.Timer, ready: ready,
	}, writer, buf.UpdateActivity(timer))
}

func nativeRawUplinkInbound(ctx context.Context, reader buf.Reader) *session.Inbound {
	inbound := session.InboundFromContext(ctx)
	var native bool
	if inbound != nil {
		_, native = inbound.Conn.(buf.RawWriterTo)
	}
	_, capable := reader.(buf.RawWriterTo)
	// Other inbounds may change their readiness in the downloader. Do not read
	// that state at all unless this is the native TUN's fixed ready marker.
	if !native || !capable || inbound.CanSpliceCopy != 1 || len(session.OutboundsFromContext(ctx)) != 1 ||
		(runtime.GOOS != "linux" && runtime.GOOS != "android" && runtime.GOOS != "darwin") {
		return nil
	}
	if device, ok := inbound.Conn.(interface{ SupportsDirectionalSplice() bool }); ok && !device.SupportsDirectionalSplice() {
		return nil
	}
	return inbound
}

type rawUplinkReader struct {
	buf.Reader
	stream       buf.RawWriterTo
	ctx          context.Context
	timer        *signal.ActivityTimer
	inboundTimer *signal.ActivityTimer
	ready        func() net.Conn
	readBatch    bool
	disabled     bool
}

func (r *rawUplinkReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.disabled {
		return r.Reader.ReadMultiBuffer()
	}
	// Starting at a post-write checkpoint also drains the common initial sniff
	// cache. Wrappers still decline if a later timed read remains pending.
	if r.readBatch {
		// nil means that protocol framing is still active. Once ready supplies
		// its final socket, an unsupported type cannot become eligible later.
		if target := r.ready(); target != nil {
			if !rawUplinkSocket(target) {
				r.disabled = true
				return r.Reader.ReadMultiBuffer()
			}
			raw, _, writeCounter := UnwrapRawConn(target)
			_, handled, err := r.stream.WriteToRaw(r.ctx, raw, func(n int64) {
				if writeCounter != nil {
					writeCounter.Add(n)
				}
				r.timer.Update()
				if r.inboundTimer != nil && r.inboundTimer != r.timer {
					r.inboundTimer.Update()
				}
			})
			if handled {
				if err == nil || errors.Cause(err) == io.EOF {
					return nil, io.EOF
				}
				return nil, err
			}
		}
	}
	buffer, err := r.Reader.ReadMultiBuffer()
	if err == nil && !buffer.IsEmpty() {
		r.readBatch = true
	}
	return buffer, err
}
