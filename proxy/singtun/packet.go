//go:build with_sing_tun

package singtun

import (
	"context"
	goerrors "errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"

	sbuf "github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

const packetBatchSize = 32 // Matches the sing-tun packet engine's batch size.

// packetConn adapts packet ownership and addressing, without a socket or pipe.
// Xray may retain a Reader's buffers, so borrowed native receive buffers must
// be copied once before being released to sing-tun's independent allocator.
type packetConn struct {
	N.PacketConn
	waiter        N.PacketReadWaiter
	batchRead     N.PacketBatchReadWaiter
	batch         N.PacketBatchWriter
	source        xnet.Destination
	destination   xnet.Destination
	fakeIP        bool // Downlink keeps the original address and port for FakeDNS flows.
	headroom      int
	maxBorrowed   int
	writeMu       sync.Mutex
	asyncManaged  bool
	asyncOwned    atomic.Bool
	closeOnce     sync.Once
	asyncMu       sync.Mutex
	asyncFinished bool
	asyncErr      error
	onClose       N.CloseHandlerFunc
	// The existing write lock orders the initial reply against outbound failure.
	// An upstream reply must never race a rejection of its original request.
	handshakeDone bool
	outboundError error
	errorContext  context.Context
	// Most Xray packet writers submit one datagram at a time. Reuse only this
	// small slice backing storage; larger batches allocate bounded scratch.
	writePacket      [1]*sbuf.Buffer
	writeDestination [1]M.Socksaddr
}

// PacketSpliceAsync indicates that this flow has a lifecycle callback which
// can be handed to the native engine. Other packet adapters stay synchronous.
func (c *packetConn) PacketSpliceAsync() bool { return c.asyncManaged }

func (c *packetConn) finish(err error) {
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose(err)
		}
	})
}

func (c *packetConn) completeAsync(err error) {
	c.asyncMu.Lock()
	if c.asyncFinished {
		c.asyncMu.Unlock()
		return
	}
	c.asyncFinished, c.asyncErr = true, err
	owned := c.asyncOwned.Load()
	c.asyncMu.Unlock()
	if owned {
		go c.finish(err)
	}
}

func (c *packetConn) acceptAsync() error {
	c.asyncMu.Lock()
	if c.asyncFinished && c.asyncErr != nil {
		err := c.asyncErr
		c.asyncMu.Unlock()
		return err
	}
	c.asyncOwned.Store(true)
	finished, err := c.asyncFinished, c.asyncErr
	c.asyncMu.Unlock()
	if finished {
		go c.finish(err)
	}
	return nil
}

// The engine owns the native session after a successful asynchronous handoff.
// The TUN dispatcher's deferred Close must not tear down that session.
func (c *packetConn) Close() error {
	if c.asyncOwned.Load() {
		return nil
	}
	return c.PacketConn.Close()
}

func newPacketConn(conn N.PacketConn, source, destination M.Socksaddr, mtu int) (*packetConn, error) {
	var batchRead N.PacketBatchReadWaiter
	if creator, ok := conn.(N.PacketBatchReadWaitCreator); ok {
		if reader, supported := creator.CreatePacketBatchReadWaiter(); supported {
			batchRead = reader
		}
	}
	var waiter N.PacketReadWaiter
	if batchRead != nil {
		batchRead.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: packetBatchSize})
	} else {
		var ok bool
		waiter, ok = conn.(N.PacketReadWaiter)
		if !ok {
			return nil, errors.New("sing-tun: packet read waiter is unavailable")
		}
		waiter.InitializeReadWaiter(N.ReadWaitOptions{})
	}
	batch, _ := bufio.CreatePacketBatchWriter(conn)
	ipHeader := 40
	if source.IsIPv4() {
		ipHeader = 20
	}
	return &packetConn{
		PacketConn: conn, waiter: waiter, batchRead: batchRead, batch: batch,
		source:      toDestination(source, xnet.Network_UDP),
		destination: toDestination(destination, xnet.Network_UDP),
		headroom:    N.CalculateFrontHeadroom(conn), maxBorrowed: mtu - ipHeader - 8,
	}, nil
}

func (c *packetConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if c.batchRead != nil {
		return c.readPacketBatch()
	}
	for {
		packet, destination, err := c.waiter.WaitReadPacket()
		if err != nil {
			packet.Release()
			return nil, err
		}
		if payload := copyNativePacket(packet, destination); payload != nil {
			return buf.MultiBuffer{payload}, nil
		}
	}
}

func (c *packetConn) readPacketBatch() (buf.MultiBuffer, error) {
	for {
		packets, destinations, err := c.batchRead.WaitReadPackets()
		if err != nil {
			sbuf.ReleaseMulti(packets)
			return nil, err
		}
		if len(packets) != len(destinations) || len(packets) > packetBatchSize {
			sbuf.ReleaseMulti(packets)
			return nil, errors.New("sing-tun: invalid packet read batch")
		}
		var result buf.MultiBuffer
		for index, packet := range packets {
			if payload := copyNativePacket(packet, destinations[index]); payload != nil {
				if result == nil {
					result = make(buf.MultiBuffer, 0, len(packets))
				}
				result = append(result, payload)
			}
		}
		if len(result) != 0 {
			return result, nil
		}
	}
}

func copyNativePacket(packet *sbuf.Buffer, destination M.Socksaddr) *buf.Buffer {
	if packet == nil || packet.IsEmpty() {
		// Existing Xray copy paths do not carry zero-length UDP datagrams.
		packet.Release()
		return nil
	}
	var payload *buf.Buffer
	if packet.Len() <= buf.Size {
		payload = buf.New()
	} else {
		payload = buf.NewWithSize(int32(packet.Len()))
	}
	_, _ = payload.Write(packet.Bytes())
	packet.Release()
	// EndpointOverrideReader may rewrite this value. Never let it alias the
	// connection's original destination or another packet's metadata.
	target := toDestination(destination, xnet.Network_UDP)
	payload.UDP = &target
	return payload
}

func (c *packetConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	defer buf.ReleaseMulti(mb)
	if c.outboundError != nil {
		return c.outboundError
	}
	if !c.handshakeDone && !mb.IsEmpty() {
		// Receiving upstream data establishes the outbound, before local delivery.
		// Match Sing's handshake contract and retain the original batch writes.
		c.handshakeDone = true
		if err := N.ReportHandshakeSuccess(c.PacketConn); err != nil {
			c.outboundError = err
			return err
		}
	}
	for len(mb) > 0 {
		count := min(len(mb), packetBatchSize)
		var err error
		if count == 1 {
			err = c.writePackets(mb[:1], c.writePacket[:], c.writeDestination[:])
		} else {
			var packets [packetBatchSize]*sbuf.Buffer
			var destinations [packetBatchSize]M.Socksaddr
			err = c.writePackets(mb[:count], packets[:count], destinations[:count])
		}
		if err != nil {
			return err
		}
		mb = mb[count:]
	}
	return nil
}

// SubmitError receives Xray's existing outbound error feedback. Only an initial
// failure reports Sing's retained request snapshot; ordinary shutdown and errors
// after a successful reply must not generate an ICMP rejection.
func (c *packetConn) SubmitError(err error) {
	if err == nil {
		return
	}
	c.writeMu.Lock()
	if c.outboundError == nil {
		c.outboundError = err
	}
	if !c.handshakeDone {
		c.handshakeDone = true
		closed := goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) ||
			goerrors.Is(err, net.ErrClosed) || goerrors.Is(err, os.ErrClosed) ||
			goerrors.Is(err, context.Canceled)
		if !closed && (c.errorContext == nil || c.errorContext.Err() == nil) {
			// ICMP delivery is secondary; retain the authoritative outbound error.
			_ = N.ReportHandshakeFailure(c.PacketConn, err)
		}
	}
	c.writeMu.Unlock()
	// Preserve an originator's existing tracker, outside our IO lock: it may
	// cancel the flow or perform its own cleanup in response to this callback.
	if c.errorContext != nil {
		session.SubmitOutboundErrorToOriginator(c.errorContext, err)
	}
}

func (c *packetConn) dispatchError() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.outboundError
}

func (c *packetConn) writePackets(mb buf.MultiBuffer, packets []*sbuf.Buffer, destinations []M.Socksaddr) error {
	defer func() {
		// Native writers synchronously consume the buffers, including on error.
		// Never keep a borrowed payload or reply address in reusable scratch.
		clear(packets)
		clear(destinations)
	}()
	family := c.destination.Address.Family()
	for index, payload := range mb {
		destination := c.destination
		// A reply on a FakeDNS flow must use its original synthetic tuple. For
		// other flows retain full-cone replies only when the IP family fits the
		// native flow; its packet writer cannot encode a cross-family reply.
		if !c.fakeIP && payload.UDP != nil && payload.UDP.Address != nil && payload.UDP.Address.Family() == family {
			destination = *payload.UDP
		}
		destinations[index] = M.SocksaddrFrom(M.AddrFromIP(destination.Address.IP()).Unmap(), uint16(destination.Port))
		if c.batch != nil && int(payload.Len()) <= c.maxBorrowed {
			// Native batch writes synchronously consume payload views and build
			// their headers separately. No Xray buffer escapes this call.
			packets[index] = sbuf.As(payload.Bytes())
		} else {
			// Both fallback and fragmented writes prepend native headers. A
			// borrowed view has no headroom and would panic on this path.
			packet := sbuf.NewSize(c.headroom + int(payload.Len()))
			packet.Resize(c.headroom, 0)
			_, _ = packet.Write(payload.Bytes())
			packets[index] = packet
		}
	}
	if c.batch != nil {
		return c.batch.WritePacketBatch(packets, destinations)
	}
	for index, packet := range packets {
		if err := c.PacketConn.WritePacket(packet, destinations[index]); err != nil {
			sbuf.ReleaseMulti(packets[index+1:])
			return err
		}
	}
	return nil
}

// Native Handler uses only the MultiBuffer methods. The net.Conn shape supplies
// the same addresses and close/deadline contract as the existing TUN backend.
func (c *packetConn) LocalAddr() net.Addr  { return c.destination.RawNetAddr() }
func (c *packetConn) RemoteAddr() net.Addr { return c.source.RawNetAddr() }
func (c *packetConn) Read([]byte) (int, error) {
	return 0, errors.New("sing-tun UDP requires packet reads")
}

func (c *packetConn) Write([]byte) (int, error) {
	return 0, errors.New("sing-tun UDP requires packet writes")
}

var (
	_ net.Conn   = (*packetConn)(nil)
	_ buf.Reader = (*packetConn)(nil)
	_ buf.Writer = (*packetConn)(nil)
)
