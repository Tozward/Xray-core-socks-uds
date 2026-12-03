//go:build with_sing_tun

package singtun

import (
	"context"
	"errors"
	"io"
	"net"

	stun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common/buf"
)

func (c *packetConn) PacketSpliceSource() buf.RawPacketSource {
	return buf.RawPacketSource{Splicer: c}
}

func (c *packetConn) PacketSpliceSink() buf.RawPacketSink {
	return buf.RawPacketSink{Splicer: c}
}

// The owner is private to a single handoff. Cancellation closes the NAT
// connection, which releases the attached descriptor on the native engine.
type packetSpliceSocket struct{ *net.UDPConn }

func (s packetSpliceSocket) Attach(io.Closer) (io.Closer, bool) { return s.UDPConn, true }
func (packetSpliceSocket) Detach()                              {}

// Try smaller socket buffers on systems with a lower kernel limit. Buffer
// sizing is best-effort and must not prevent the packet handoff.
func setPacketSocketBuffer(set func(int) error) {
	for size := 8 << 20; size >= 1<<20; size >>= 1 {
		if set(size) == nil {
			return
		}
	}
}

func (c *packetConn) SplicePackets(ctx context.Context, options buf.RawPacketOptions) (bool, error) {
	native, ok := c.PacketConn.(*stun.UDPNatConn)
	if !ok || options.Socket == nil || ctx.Err() != nil {
		return false, nil
	}
	original := M.SocksaddrFrom(M.AddrFromIP(c.destination.Address.IP()).Unmap(), uint16(c.destination.Port))
	target := M.SocksaddrFromNetIP(options.Destination).Unwrap()
	if !original.IsIP() || !target.IsIP() {
		return false, nil
	}
	var nat stun.PacketNAT
	if c.fakeIP || options.Redirect || options.Rewritten {
		// Explicit redirects, like FakeDNS, must pin the reply to the full
		// original tuple. Ordinary dispatcher rewrites preserve Full-Cone.
		nat = stun.PacketNAT{Origin: original, Destination: target, FakeIP: c.fakeIP || options.Redirect}
	} else if target != original {
		return false, nil
	}

	c.writeMu.Lock()
	if c.outboundError != nil {
		c.writeMu.Unlock()
		return false, nil
	}
	if options.DrainCached != nil {
		c.writeMu.Unlock()
		if err := options.DrainCached(); err != nil {
			return true, err
		}
		c.writeMu.Lock()
		err := c.outboundError
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			c.writeMu.Unlock()
			return true, err
		}
	}
	done := make(chan error, 1)
	counters := stun.SpliceOptions{OnClose: func(err error) { done <- err }}
	if options.Uplink != nil {
		counters.ReadCounters = []N.CountFunc{options.Uplink}
	}
	if options.Downlink != nil {
		counters.WriteCounters = []N.CountFunc{options.Downlink}
	}
	setPacketSocketBuffer(options.Socket.SetReadBuffer)
	setPacketSocketBuffer(options.Socket.SetWriteBuffer)
	attached := native.Splice(packetSpliceSocket{options.Socket}, stun.SplicePacketOptions{
		SpliceOptions: counters,
		NAT:           nat,
		Timeout:       options.Timeout,
	})
	var handshakeErr error
	if attached && !c.handshakeDone {
		c.handshakeDone = true
		handshakeErr = N.ReportHandshakeSuccess(native)
	}
	c.writeMu.Unlock()
	if !attached {
		return false, nil
	}
	if handshakeErr != nil {
		_ = native.Close()
	}
	stop := context.AfterFunc(ctx, func() { _ = native.Close() })
	defer stop()
	err := <-done
	if handshakeErr != nil {
		return true, handshakeErr
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.EOF) {
		err = nil
	}
	return true, err
}
