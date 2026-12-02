//go:build with_sing_tun

package singtun

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	stun "github.com/sagernet/sing-tun"
	sbuf "github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// Embedding the actual adapter preserves its vector reader, unlike the
// deliberately frozen SingleReader controls in the performance harness.
type visionHandoffConn struct {
	*tcpConn
	probe *visionHandoffProbe
}

type visionHandoffProbe struct {
	*flowHandler
	uploadAttempts atomic.Uint64
	rawUpload      atomic.Int64
	rawDownload    atomic.Int64
}

func (c *visionHandoffConn) WriteToRaw(ctx context.Context, target net.Conn, progress func(int64)) (int64, bool, error) {
	c.probe.uploadAttempts.Add(1)
	return c.tcpConn.WriteToRaw(ctx, target, func(n int64) {
		c.probe.rawUpload.Add(n)
		if progress != nil {
			progress(n)
		}
	})
}

func (c *visionHandoffConn) ReadFromRaw(ctx context.Context, source net.Conn, progress func(int64)) (int64, bool, error) {
	return c.tcpConn.ReadFromRaw(ctx, source, func(n int64) {
		c.probe.rawDownload.Add(n)
		if progress != nil {
			progress(n)
		}
	})
}

func (h *visionHandoffProbe) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !h.begin() {
		rejectConnection(conn, onClose)
		return
	}
	err := N.ReportHandshakeSuccess(conn)
	if err == nil {
		if native, ok := conn.(*stun.GoConn); ok {
			wrapped := &visionHandoffConn{
				tcpConn: &tcpConn{GoConn: native, source: source.TCPAddr(), destination: destination.TCPAddr()},
				probe:   h,
			}
			h.native.HandleConnectionContext(ctx, wrapped, toDestination(destination, xnet.Network_TCP))
		} else {
			err = fmt.Errorf("Vision test received %T instead of GoConn", conn)
		}
	}
	if err != nil {
		_ = conn.Close()
	}
	if onClose != nil {
		onClose(err)
	}
}

func visionLargeFirstExchange(t *testing.T, raw net.Conn, fixture *visionFixture, probe *visionHandoffProbe, size int) {
	t.Helper()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	config := fixture.ClientTLS.Clone()
	// Make this a full TLS application record, not a small adaptive record
	// that would implicitly warm up Vision before the bulk application write.
	config.DynamicRecordSizingDisabled = true
	conn := tls.Client(raw, config)
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	transfer := func(size int, value byte) {
		t.Helper()
		payload := bytes.Repeat([]byte{value}, size)
		written := make(chan error, 1)
		go func() { _, err := conn.Write(payload); written <- err }()
		actual := make([]byte, size)
		if _, err := io.ReadFull(conn, actual); err != nil || !bytes.Equal(actual, payload) {
			t.Fatalf("Vision payload %d: %v", size, err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	}
	transfer(size, 0x41)

	if runtime.GOOS != "linux" && runtime.GOOS != "android" && runtime.GOOS != "darwin" {
		transfer(64<<10, 0x42)
		if attempts, rawBytes := probe.uploadAttempts.Load(), probe.rawUpload.Load(); attempts != 0 || rawBytes != 0 {
			t.Fatalf("expected ordinary Vision upload fallback, got %d handoff attempts and %d raw bytes", attempts, rawBytes)
		}
		return
	}

	// The first payload must itself allow the uploader to publish command-2
	// readiness. A second bulk write then proves the handoff carries data.
	// Download is independently verified by TestNativeKernelVisionRawHandoff.
	until := time.Now().Add(time.Second)
	for probe.uploadAttempts.Load() == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if probe.uploadAttempts.Load() == 0 {
		t.Fatal("first TLS application write did not reach Vision command-2 upload readiness")
	}
	transfer(64<<10, 0x42)
	if probe.rawUpload.Load() == 0 {
		t.Fatal("no application data took the native Vision upload path")
	}
}

// Exercise the same real Vision node without needing privileges; the Linux
// regression below also covers a real interface delivering ordinary MTU frames.
func TestVisionLargeFirstWriteOverMemoryTun(t *testing.T) {
	for _, size := range []int{16 << 10, 128 << 10} {
		t.Run(fmt.Sprintf("%d", size), func(t *testing.T) {
			fixture := visionCoreConfig(t)
			_, handler := memoryCore(t, fixture.Config, session.SniffingRequest{})
			probe := &visionHandoffProbe{flowHandler: &flowHandler{native: handler.native, mtu: 1500}}
			var clientDev, serverDev *stun.MemoryTun
			link := func(peer **stun.MemoryTun) func([]*sbuf.Buffer) {
				return func(packets []*sbuf.Buffer) {
					for _, packet := range packets {
						_, _ = (*peer).Write(packet.Bytes())
						packet.Release()
					}
				}
			}
			clientDev = stun.NewMemoryTun(stun.MemoryTunOptions{MTU: 1500, Outbound: link(&serverDev)})
			serverDev = stun.NewMemoryTun(stun.MemoryTunOptions{MTU: 1500, Outbound: link(&clientDev)})
			t.Cleanup(func() { _ = clientDev.Close(); _ = serverDev.Close() })
			newStack := func(dev *stun.MemoryTun, callbacks stun.Handler) *stun.Go {
				stack, err := stun.NewGo(stun.StackOptions{
					Context: handler.ctx, Tun: dev, TunOptions: handler.options(), Handler: callbacks, Logger: logger.NOP(),
					UDPTimeout: time.Minute, ICMPTimeout: 10 * time.Second,
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = stack.Close() })
				if err := stack.Start(); err != nil {
					t.Fatal(err)
				}
				return stack
			}
			newStack(serverDev, probe)
			client := newStack(clientDev, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			raw, err := client.DialTCP(ctx, netip.MustParseAddr("10.10.14.1"), fixture.Target)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			visionLargeFirstExchange(t, raw, fixture, probe, size)
		})
	}
}
