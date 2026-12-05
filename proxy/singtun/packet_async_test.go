//go:build with_sing_tun && (darwin || linux)

package singtun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	stun "github.com/sagernet/sing-tun"
	sbuf "github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common/session"
)

type packetAsyncObservedFlow struct {
	*flowHandler
	count atomic.Int32
	done  chan struct{}
}

type packetAsyncCloseProbe struct {
	*nativePacketTestConn
	closed atomic.Int32
}

func (p *packetAsyncCloseProbe) Close() error { p.closed.Add(1); return nil }

func TestPacketAsyncCloseOwnership(t *testing.T) {
	base := &packetAsyncCloseProbe{nativePacketTestConn: &nativePacketTestConn{}}
	c := &packetConn{PacketConn: base}
	if err := c.Close(); err != nil || base.closed.Load() != 1 {
		t.Fatal("ordinary close must close native packet connection")
	}
	c.asyncOwned.Store(true)
	if err := c.Close(); err != nil || base.closed.Load() != 1 {
		t.Fatal("transferred close must leave native ownership intact")
	}
}

func (f *packetAsyncObservedFlow) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, closeFn N.CloseHandlerFunc) {
	f.flowHandler.NewPacketConnectionEx(ctx, conn, source, destination, func(err error) {
		if f.count.Add(1) == 1 {
			close(f.done)
		}
		if closeFn != nil {
			closeFn(err)
		}
	})
}

// startObservedMemoryUDP builds a real Go packet engine over in-memory TUNs.
// It never creates a kernel network interface or changes system routing.
func startObservedMemoryUDP(t *testing.T) (*Handler, *stun.Go, *packetAsyncObservedFlow) {
	t.Helper()
	_, handler := memoryCore(t, memoryCoreConfig(nil), session.SniffingRequest{})
	var clientDevice, serverDevice *stun.MemoryTun
	link := func(peer **stun.MemoryTun) func([]*sbuf.Buffer) {
		return func(packets []*sbuf.Buffer) {
			for _, packet := range packets {
				_, _ = (*peer).Write(packet.Bytes())
				packet.Release()
			}
		}
	}
	clientDevice = stun.NewMemoryTun(stun.MemoryTunOptions{MTU: 1500, Outbound: link(&serverDevice)})
	serverDevice = stun.NewMemoryTun(stun.MemoryTunOptions{MTU: 1500, Outbound: link(&clientDevice)})
	ctx, cancel := context.WithCancel(context.Background())
	flows := &flowHandler{native: handler.native, mtu: int(handler.config.Mtu), policy: handler.policy}
	observer := &packetAsyncObservedFlow{flowHandler: flows, done: make(chan struct{})}
	server, err := stun.NewGo(stun.StackOptions{Context: ctx, Tun: serverDevice, TunOptions: handler.options(), Handler: observer, Logger: logger.NOP(), UDPTimeout: 250 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := serverDevice.Start(); err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	handler.run = &stackSession{stack: server, device: serverDevice, flows: flows, cancel: cancel}
	client, err := stun.NewGo(stun.StackOptions{Context: ctx, Tun: clientDevice, TunOptions: handler.options(), Logger: logger.NOP()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handler.Close(); _ = client.Close(); _ = clientDevice.Close(); cancel() })
	return handler, client, observer
}

func TestPacketAsyncNativeReleaseLifecycle(t *testing.T) {
	for _, reason := range []string{"timeout", "stack_close"} {
		t.Run(reason, func(t *testing.T) {
			handler, client, observer := startObservedMemoryUDP(t)
			server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			peer := make(chan *net.UDPAddr, 1)
			go func() {
				b := make([]byte, 128)
				n, a, e := server.ReadFromUDP(b)
				if e == nil {
					peer <- a
					_, _ = server.WriteToUDP(b[:n], a)
				}
			}()
			udp, err := client.DialUDP(netip.MustParseAddrPort("10.10.14.1:0"), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), uint16(server.LocalAddr().(*net.UDPAddr).Port)))
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = udp.Write([]byte("lifecycle")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 128)
			n, err := udp.Read(b)
			if err != nil || string(b[:n]) != "lifecycle" {
				t.Fatalf("echo %q: %v", b[:n], err)
			}
			addr := <-peer
			if reason == "stack_close" {
				if err = handler.Close(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-observer.done:
			case <-time.After(5 * time.Second):
				t.Fatal("no onClose")
			}
			// A second close can be harmless; the callback still runs exactly once.
			_ = handler.Close()
			time.Sleep(25 * time.Millisecond)
			if observer.count.Load() != 1 {
				t.Fatalf("onClose count %d", observer.count.Load())
			}
			bound, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: addr.Port})
			if err != nil {
				t.Fatalf("remote source UDP socket still bound after callback: %v", err)
			}
			_ = bound.Close()
		})
	}
}

func TestPacketAsyncCompletionBeforeOrAfterAcceptance(t *testing.T) {
	for _, early := range []bool{true, false} {
		for i := 0; i < 200; i++ {
			var calls atomic.Int32
			c := &packetConn{asyncManaged: true, onClose: func(error) { calls.Add(1) }}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				if early {
					time.Sleep(time.Microsecond)
				}
				_ = c.acceptAsync()
			}()
			go func() {
				defer wg.Done()
				if !early {
					time.Sleep(time.Microsecond)
				}
				c.completeAsync(nil)
			}()
			wg.Wait()
			for j := 0; j < 4; j++ {
				c.completeAsync(nil)
			}
			c.finish(nil)
			if calls.Load() != 1 {
				t.Fatalf("completion callback count=%d", calls.Load())
			}
		}
	}
}

func TestPacketAsyncEarlyFailureAndBlockedCallback(t *testing.T) {
	want := errors.New("engage failed")
	c := &packetConn{asyncManaged: true}
	c.completeAsync(want)
	if got := c.acceptAsync(); !errors.Is(got, want) || c.asyncOwned.Load() {
		t.Fatal("early failure was reported as accepted")
	}

	entered, release := make(chan struct{}), make(chan struct{})
	c = &packetConn{asyncManaged: true, onClose: func(error) { close(entered); <-release }}
	if err := c.acceptAsync(); err != nil {
		t.Fatal(err)
	}
	returned := make(chan struct{})
	go func() { c.completeAsync(nil); close(returned) }()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("completion blocked on user callback")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("callback did not start")
	}
	close(release)
}

func TestPacketSpliceSocketCloseOnce(t *testing.T) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &packetSpliceSocket{UDPConn: u}
	owner, ok := s.Attach(nil)
	if !ok {
		t.Fatal("attach failed")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := u.WriteToUDP([]byte{1}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}); err == nil {
		t.Fatal("UDP owner remained usable")
	}
}

// MemoryTun exercises real native UDP splice without creating a kernel TUN.
func TestPacketAsyncMemoryTunDirectUDP(t *testing.T) {
	_, handler := memoryCore(t, memoryCoreConfig(nil), session.SniffingRequest{})
	client := memoryPeer(t, handler)
	port := echoUDP(t)
	udp, err := client.DialUDP(netip.MustParseAddrPort("10.10.14.1:0"), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), uint16(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if err := udp.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{"one", "two", "three"} {
		if _, err := udp.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 64)
		n, err := udp.Read(b)
		if err != nil || string(b[:n]) != payload {
			t.Fatalf("UDP echo %q: %v", b[:n], err)
		}
	}
	// The flow must remain usable after its request context has returned.
	time.Sleep(30 * time.Millisecond)
	stack := make([]byte, 1<<20)
	n := runtime.Stack(stack, true)
	if strings.Contains(string(stack[:n]), "(*packetConn).SplicePackets(") {
		t.Fatal("native handoff left a packet splice waiter")
	}
	if strings.Contains(string(stack[:n]), "proxy/freedom.(*Handler).Process(") {
		t.Fatal("native handoff left an outbound handler waiting")
	}
	if _, err := udp.Write([]byte("after-return")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, err = udp.Read(b)
	if err != nil || string(b[:n]) != "after-return" {
		t.Fatalf("UDP after dispatch returned: %q %v", b[:n], err)
	}
	if err := handler.Close(); err != nil {
		t.Fatal(err)
	}
}
