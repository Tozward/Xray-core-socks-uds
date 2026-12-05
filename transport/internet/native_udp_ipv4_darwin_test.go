//go:build darwin

package internet

import (
	"context"
	stdnet "net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"golang.org/x/sys/unix"
)

func TestNativeUDPIPv4DarwinBindsLoopback(t *testing.T) {
	iface, err := stdnet.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	target := xnet.UDPDestination(xnet.ParseAddress("127.0.0.1"), 5353)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Name: "freedom"}})
	ctx = session.ContextWithNativeUDPIPv4Dial(ctx, target)
	conn, err := (&DefaultSystemDialer{}).Dial(ctx, nil, target, &SocketConfig{Interface: "lo0"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	wrapper, ok := conn.(*xnet.PacketConnWrapper)
	if !ok {
		t.Fatalf("unexpected wrapper %T", conn)
	}
	udp, ok := wrapper.PacketConn.(*stdnet.UDPConn)
	if !ok {
		t.Fatalf("unexpected packet connection %T", wrapper.PacketConn)
	}
	if addr, ok := udp.LocalAddr().(*stdnet.UDPAddr); !ok || addr.IP.To4() == nil {
		t.Fatalf("expected IPv4 socket, got %v", udp.LocalAddr())
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var index int
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		index, socketErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF)
	}); err != nil {
		t.Fatal(err)
	}
	if socketErr != nil {
		t.Fatal(socketErr)
	}
	if index != iface.Index {
		t.Fatalf("IP_BOUND_IF=%d, want lo0 index %d", index, iface.Index)
	}
}

func TestNativeUDPIPv4DarwinBindsEn0AndEcho(t *testing.T) {
	iface, err := stdnet.InterfaceByName("en0")
	if err != nil {
		t.Skipf("en0 unavailable: %v", err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var local stdnet.IP
	for _, addr := range addrs {
		ip, _, parseErr := stdnet.ParseCIDR(addr.String())
		if parseErr == nil && ip.To4() != nil && !ip.IsLoopback() {
			local = ip.To4()
			break
		}
	}
	if local == nil {
		t.Skip("en0 has no IPv4 address")
	}
	server, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: local})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	serverAddr := server.LocalAddr().(*stdnet.UDPAddr)
	target := xnet.UDPDestination(xnet.IPAddress(local), xnet.Port(serverAddr.Port))
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Name: "freedom"}})
	ctx = session.ContextWithNativeUDPIPv4Dial(ctx, target)
	conn, err := (&DefaultSystemDialer{}).Dial(ctx, nil, target, &SocketConfig{Interface: "en0"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	wrapper, ok := conn.(*xnet.PacketConnWrapper)
	if !ok {
		t.Fatalf("unexpected wrapper %T", conn)
	}
	udp, ok := wrapper.PacketConn.(*stdnet.UDPConn)
	if !ok {
		t.Fatalf("unexpected packet connection %T", wrapper.PacketConn)
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var index int
	var socketErr error
	if err := raw.Control(func(fd uintptr) { index, socketErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF) }); err != nil {
		t.Fatal(err)
	}
	if socketErr != nil {
		t.Fatal(socketErr)
	}
	if index != iface.Index {
		t.Fatalf("IP_BOUND_IF=%d, want en0 index %d", index, iface.Index)
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := server.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("local-udp4-probe")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, peer, err := server.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.WriteToUDP(buf[:n], peer); err != nil {
		t.Fatal(err)
	}
	n, err = conn.Read(buf)
	if err != nil || string(buf[:n]) != "local-udp4-probe" {
		t.Fatalf("echo %q: %v", buf[:n], err)
	}
}
