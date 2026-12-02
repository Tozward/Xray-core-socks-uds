//go:build with_sing_tun && darwin && !ios

package singtun

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	stun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type streamPlainConn struct {
	net.Conn
	native *tcpConn
}

func (c *streamPlainConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return c.native.WriteMultiBuffer(mb)
}

type streamRawConn struct {
	*streamPlainConn
	owner *streamForwarder
}

func (c *streamRawConn) ReadFromRaw(ctx context.Context, source net.Conn, progress func(int64)) (int64, bool, error) {
	return c.native.ReadFromRaw(ctx, source, func(n int64) { c.owner.download.Add(n); progress(n) })
}

func (c *streamRawConn) WriteToRaw(ctx context.Context, target net.Conn, progress func(int64)) (int64, bool, error) {
	return c.native.WriteToRaw(ctx, target, func(n int64) { c.owner.upload.Add(n); progress(n) })
}

type streamForwarder struct {
	*flowHandler
	raw         bool
	connections atomic.Int32
	upload      atomic.Int64
	download    atomic.Int64
}

func (h *streamForwarder) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !h.begin() {
		rejectConnection(conn, onClose)
		return
	}
	err := N.ReportHandshakeSuccess(conn)
	if err == nil {
		stream, ok := conn.(*stun.GoConn)
		if !ok {
			err = fmt.Errorf("stream fixture did not receive a native GoConn")
		} else {
			native := &tcpConn{GoConn: stream, source: source.TCPAddr(), destination: destination.TCPAddr()}
			plain := &streamPlainConn{Conn: native, native: native}
			var wrapped net.Conn = plain
			if h.raw {
				wrapped = &streamRawConn{streamPlainConn: plain, owner: h}
			}
			h.connections.Add(1)
			h.native.HandleConnectionContext(ctx, wrapped, toDestination(destination, xnet.Network_TCP))
		}
	}
	if err != nil {
		_ = conn.Close()
	}
	if onClose != nil {
		onClose(err)
	}
}

// TestNativeDarwinVisionHTTP2SSE uses only a disposable utun and one /32 route
// to its reserved test destination. It never changes default routes or DNS.
// Root execution is explicit; ordinary test runs skip before creating a device.
func TestNativeDarwinVisionHTTP2SSE(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("XRAY_REQUIRE_NATIVE_TUN_TESTS") != "1" {
		t.Skip("explicit privileged Darwin fixture with XRAY_REQUIRE_NATIVE_TUN_TESTS=1 required")
	}
	for index, raw := range []bool{false, true} {
		t.Run(map[bool]string{false: "no_raw", true: "native_raw"}[raw], func(t *testing.T) {
			application := newHTTP2StreamFixture(t)
			vision := visionCoreConfig(t)
			_, handler := memoryCore(t, vision.Config, session.SniffingRequest{})
			forwarder := &streamForwarder{flowHandler: &flowHandler{native: handler.native, mtu: 9000}, raw: raw}
			ip := startDarwinStreamStack(t, handler.ctx, forwarder, byte(index+1))
			_, port, err := net.SplitHostPort(application.address)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialTimeout("tcp4", net.JoinHostPort(ip.String(), port), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			exerciseHTTP2Stream(t, application, conn)
			if got := forwarder.connections.Load(); got != 1 {
				t.Fatalf("native adapter accepted %d TCP connections", got)
			}
			up, down := forwarder.upload.Load(), forwarder.download.Load()
			if (up > 0) != raw || (down > 0) != raw {
				t.Fatalf("actual raw progress: enabled=%t upload=%d download=%d", raw, up, down)
			}
			t.Logf("MTU9000 raw=%t actual_raw_upload=%d actual_raw_download=%d", raw, up, down)
		})
	}
}

func startDarwinStreamStack(t *testing.T, parent context.Context, forwarder *streamForwarder, index byte) netip.Addr {
	t.Helper()
	local := netip.AddrFrom4([4]byte{198, 19, 246, index*4 + 1})
	target := local.Next()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Contains(target) {
			t.Fatal("reserved stream test subnet is already owned by another interface")
		}
	}
	options := stun.Options{
		MTU: 9000, DNSMode: stun.DNSModeDisabled, EXP_ExternalConfiguration: true,
		Logger: logger.NOP(), Inet4Address: []netip.Prefix{netip.PrefixFrom(local, 30)},
	}
	for unit := 420; unit < 440; unit++ {
		options.Name = fmt.Sprintf("utun%d", unit)
		if _, err := net.InterfaceByName(options.Name); err != nil {
			break
		}
	}
	if _, err := net.InterfaceByName(options.Name); err == nil {
		t.Fatal("no unused reserved stream fixture utun")
	}
	device, err := stun.New(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	owned, err := net.InterfaceByName(options.Name)
	if err != nil {
		t.Fatal("cannot identify isolated stream fixture interface:", err)
	}
	if err := exec.Command("/sbin/ifconfig", options.Name, "inet", local.String(), local.String(), "netmask", "255.255.255.252", "mtu", "9000", "up").Run(); err != nil {
		t.Fatal("cannot configure isolated stream fixture interface:", err)
	}
	if err := exec.Command("/sbin/route", "-n", "add", "-host", target.String(), "-interface", options.Name).Run(); err != nil {
		t.Fatal("cannot add isolated stream fixture host route:", err)
	}
	t.Cleanup(func() {
		current, err := net.InterfaceByName(options.Name)
		if err != nil || current.Index != owned.Index {
			t.Error("stream fixture interface ownership changed; route deletion skipped")
			return
		}
		route, err := exec.Command("/sbin/route", "-n", "get", target.String()).Output()
		if err != nil || !darwinStreamRouteOwned(string(route), target.String(), options.Name) {
			t.Error("stream fixture host route ownership changed; route deletion skipped")
			return
		}
		if err := exec.Command("/sbin/route", "-n", "delete", "-host", target.String(), "-interface", options.Name).Run(); err != nil {
			t.Error("cannot remove isolated stream fixture host route:", err)
		}
	})
	ctx, cancel := context.WithCancel(parent)
	stack, err := stun.NewGo(darwinStreamStackOptions(ctx, device, options, forwarder))
	t.Cleanup(func() {
		forwarder.stop()
		cancel()
		if stack != nil {
			_ = stack.Close()
		}
	})
	if err == nil {
		err = device.Start()
	}
	if err == nil {
		err = stack.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func darwinStreamStackOptions(ctx context.Context, device stun.Tun, options stun.Options, handler stun.Handler) stun.StackOptions {
	return stun.StackOptions{
		Context: ctx, Tun: device, TunOptions: options,
		Handler: handler, Logger: options.Logger, UDPTimeout: time.Minute, ICMPTimeout: 10 * time.Second,
		UDPMapping: stun.NATMappingAddressAndPortDependent, TCPLocalJumbo: true,
	}
}

// Construct/start/close the exact fixture options without a privileged device.
// This catches required native constructor inputs before the explicit utun run.
func TestDarwinStreamStackLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	device := stun.NewMemoryTun(stun.MemoryTunOptions{MTU: 9000})
	stack, err := stun.NewGo(darwinStreamStackOptions(ctx, device, stun.Options{MTU: 9000, Logger: logger.NOP()}, nil))
	if err != nil {
		cancel()
		_ = device.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		if err := stack.Close(); err != nil {
			t.Error(err)
		}
		if err := device.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := device.Start(); err != nil {
		t.Fatal(err)
	}
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
}

func darwinStreamRouteOwned(output, target, name string) bool {
	fields := make(map[string]string)
	for line := range strings.SplitSeq(output, "\n") {
		if key, value, ok := strings.Cut(line, ":"); ok {
			fields[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	if fields["destination"] != target || fields["interface"] != name {
		return false
	}
	for flag := range strings.SplitSeq(strings.Trim(fields["flags"], "<>"), ",") {
		if flag == "HOST" {
			return true
		}
	}
	return false
}

func TestDarwinStreamRouteOwnership(t *testing.T) {
	for _, test := range []struct {
		output string
		owned  bool
	}{
		{"destination: 198.19.246.6\ninterface: utun420\nflags: <UP,HOST,DONE,STATIC>\n", true},
		{"destination: 198.19.246.4\ninterface: utun420\nflags: <UP,DONE,STATIC>\n", false},
		{"destination: 198.19.246.6\ninterface: utun421\nflags: <UP,HOST,DONE,STATIC>\n", false},
		{"destination: 198.19.246.6\ninterface: utun420\nflags: <UP,DONE,STATIC>\n", false},
	} {
		if got := darwinStreamRouteOwned(test.output, "198.19.246.6", "utun420"); got != test.owned {
			t.Fatalf("route ownership=%t, expected %t", got, test.owned)
		}
	}
}
