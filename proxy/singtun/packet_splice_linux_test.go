//go:build with_sing_tun && linux && !android

package singtun

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	dnsfeature "github.com/xtls/xray-core/features/dns"
	statsfeature "github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy/freedom"
)

func TestNativeKernelDirectUDPSplice(t *testing.T) {
	t.Run("concurrent-targets-stats-and-close", func(t *testing.T) {
		testKernelDirectUDPSplice(t, 30, false)
	})
	t.Run("fakedns-redirect-idle", func(t *testing.T) {
		testKernelDirectUDPSplice(t, 1, true)
	})
}

func testKernelDirectUDPSplice(t *testing.T, idleSeconds uint32, fake bool) {
	t.Helper()
	_, name, ip4, ip6 := kernelDevice(t)
	const firstPort, secondPort = 45001, 45002
	ports := []uint32{firstPort, secondPort}
	config := memoryCoreConfig([]*router.RoutingRule{{
		TargetTag: &router.RoutingRule_Tag{Tag: "second"},
		Networks:  []xnet.Network{xnet.Network_UDP},
		PortList:  &xnet.PortList{Range: []*xnet.PortRange{{From: secondPort, To: secondPort}}},
	}})
	for index, app := range config.App {
		switch app.Type {
		case "xray.app.policy.Config":
			message, err := app.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			settings := message.(*policy.Config)
			settings.Level = map[uint32]*policy.Policy{7: {
				Timeout: &policy.Policy_Timeout{ConnectionIdle: &policy.Second{Value: idleSeconds}},
			}}
			config.App[index] = serial.ToTypedMessage(settings)
		case "xray.app.dns.fakedns.FakeDnsPoolMulti":
			pool := "192.0.2.0/30"
			if fake {
				pool = netip.PrefixFrom(ip4, 30).Masked().String()
			}
			config.App[index] = serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{
				Pools: []*fakedns.FakeDnsPool{{IpPool: pool, LruSize: 1}},
			})
		}
	}

	var endpoints []*net.UDPConn
	tags := []string{"first", "second"}
	config.Outbound = nil
	for _, tag := range tags {
		server := listenSpliceUDP(t, "udp4", "127.0.0.1")
		endpoints = append(endpoints, server)
		config.Outbound = append(config.Outbound, &core.OutboundHandlerConfig{
			Tag: tag,
			ProxySettings: serial.ToTypedMessage(&freedom.Config{
				UserLevel: 7,
				DestinationOverride: &freedom.DestinationOverride{Server: &protocol.ServerEndpoint{
					Address: xnet.NewIPOrDomain(xnet.LocalHostIP), Port: uint32(server.LocalAddr().(*net.UDPAddr).Port),
				}},
				FinalRules: []*freedom.FinalRuleConfig{{Action: freedom.RuleAction_Allow}},
			}),
		})
	}
	var sniff *proxyman.SniffingConfig
	if fake {
		sniff = &proxyman.SniffingConfig{Enabled: true, MetadataOnly: true, DestinationOverride: []string{"fakedns"}}
	}
	instance := kernelCoreWithSniffing(t, config, name, ip4, ip6, 1500, sniff)
	if fake {
		engine := instance.GetFeature((*dnsfeature.FakeDNSEngine)(nil)).(dnsfeature.FakeDNSEngine)
		for index := 0; ; index++ {
			mapping := engine.GetFakeIPForDomain("udp-splice-" + strconv.Itoa(index) + ".test")
			if len(mapping) == 1 && mapping[0].String() == ip4.Next().String() {
				break
			}
			if index == 50 {
				t.Fatalf("could not map the routed FakeDNS address: %v", mapping)
			}
			time.Sleep(time.Millisecond)
		}
	}
	client := listenSpliceUDP(t, "udp4", "0.0.0.0")
	alternate4 := listenSpliceUDP(t, "udp4", "127.0.0.2")
	alternate6 := listenSpliceUDP(t, "udp6", "::1")
	deadline := time.Now().Add(4 * time.Second)
	_ = client.SetDeadline(deadline)
	for index, port := range ports {
		destination := netip.AddrPortFrom(ip4.Next(), uint16(port))
		if _, err := client.WriteToUDPAddrPort([]byte(tags[index]), destination); err != nil {
			t.Fatal(err)
		}
	}
	peers := make([]netip.AddrPort, len(endpoints))
	for index, server := range endpoints {
		_ = server.SetDeadline(deadline)
		var packet [128]byte
		n, peer, err := server.ReadFromUDPAddrPort(packet[:])
		if err != nil || string(packet[:n]) != tags[index] {
			t.Fatalf("endpoint %s received %q: %v", tags[index], packet[:n], err)
		}
		peers[index] = peer
	}
	// All endpoint requests arrived: now require the asynchronous handoffs to
	// retire before replying. If fallback forwarding is still running its
	// freedom handler remains blocked and the following check fails.
	waitKernelUDPAsyncReturned(t, 350*time.Millisecond)
	assertKernelUDPPeersBound(t, peers)

	replies := make(map[string]netip.AddrPort)
	for index, server := range endpoints {
		peer := peers[index]
		for _, reply := range []struct {
			conn *net.UDPConn
			peer netip.AddrPort
			body string
		}{
			{server, peer, tags[index] + "-real"},
			{alternate4, peer, tags[index] + "-alternate-v4"},
			{alternate6, netip.AddrPortFrom(netip.IPv6Loopback(), peer.Port()), tags[index] + "-alternate-v6"},
		} {
			if _, err := reply.conn.WriteToUDPAddrPort([]byte(reply.body), reply.peer); err != nil {
				t.Fatal(err)
			}
			replies[reply.body] = netip.AddrPortFrom(ip4.Next(), uint16(ports[index]))
		}
	}
	for range len(replies) {
		var packet [128]byte
		n, source, err := client.ReadFromUDPAddrPort(packet[:])
		body := string(packet[:n])
		if want, ok := replies[body]; err != nil || !ok || source != want {
			t.Fatalf("reply %q from %v (want %v): %v", body, source, want, err)
		}
		delete(replies, body)
	}

	manager := instance.GetFeature(statsfeature.ManagerType()).(statsfeature.Manager)
	var totalUp, totalDown int64
	for _, tag := range tags {
		up := int64(len(tag))
		down := int64(len(tag+"-real") + len(tag+"-alternate-v4") + len(tag+"-alternate-v6"))
		assertSpliceCounter(t, manager, "outbound>>>"+tag+">>>traffic>>>uplink", up)
		assertSpliceCounter(t, manager, "outbound>>>"+tag+">>>traffic>>>downlink", down)
		totalUp += up
		totalDown += down
	}
	assertSpliceCounter(t, manager, "inbound>>>"+integrationTag+">>>traffic>>>uplink", totalUp)
	assertSpliceCounter(t, manager, "inbound>>>"+integrationTag+">>>traffic>>>downlink", totalDown)

	if idleSeconds == 1 {
		waitKernelUDPPeersReleased(t, peers, 4*time.Second)
		waitKernelUDPAsyncReturned(t, 4*time.Second)
	} else {
		closed := make(chan error, 1)
		go func() { closed <- instance.Close() }()
		select {
		case err := <-closed:
			if err != nil && !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("Core.Close blocked on active native UDP dispatch")
		}
		waitKernelUDPPeersReleased(t, peers, 4*time.Second)
		waitKernelUDPAsyncReturned(t, 4*time.Second)
	}
}

func listenSpliceUDP(t *testing.T, network, address string) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(address)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// On Linux a dual-stack wildcard UDP socket reserves its port against an
// exclusive IPv4 bind. Check this while active, then wait until both ports
// can be reserved together after idle expiration or stack close. This checks
// actual socket ownership, not just the absence of blocked goroutines.
func assertKernelUDPPeersBound(t *testing.T, peers []netip.AddrPort) {
	t.Helper()
	for _, peer := range peers {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(peer.Port())})
		if err == nil {
			_ = conn.Close()
			t.Fatalf("peer port %d was not held after async handoff", peer.Port())
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("peer port %d: unexpected bind error: %v", peer.Port(), err)
		}
	}
}

func waitKernelUDPPeersReleased(t *testing.T, peers []netip.AddrPort, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		var held []*net.UDPConn
		var blocked error
		for _, peer := range peers {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(peer.Port())})
			if err != nil {
				blocked = err
				break
			}
			held = append(held, conn)
		}
		for _, conn := range held {
			_ = conn.Close()
		}
		if blocked == nil {
			return
		}
		if !errors.Is(blocked, syscall.EADDRINUSE) || time.Now().After(deadline) {
			t.Fatalf("native UDP peer sockets not released: %v", blocked)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Returning handlers plus subsequent verified replies establish the async
// handoff behavior. This remains an indirect observation of splice selection;
// the sing-tun public API does not expose per-flow splice counters.
func waitKernelUDPAsyncReturned(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	stack := make([]byte, 1<<20)
	for {
		n := runtime.Stack(stack, true)
		traces := string(stack[:n])
		goroutines := strings.Split(traces, "\n\n")
		udpHandlers, otherFreedom := 0, 0
		for _, goroutine := range goroutines {
			udp := strings.Contains(goroutine, "(*packetConn).SplicePackets(") || strings.Contains(goroutine, "(*flowHandler).NewPacketConnectionEx(")
			if udp {
				udpHandlers++
			} else if strings.Contains(goroutine, "proxy/freedom.(*Handler).Process(") {
				otherFreedom++
			}
		}
		if udpHandlers == 0 && n < len(stack) {
			if otherFreedom != 0 {
				t.Logf("unrelated freedom handlers still running: %d", otherFreedom)
			}
			return
		}
		if time.Now().After(deadline) {
			for _, goroutine := range goroutines {
				if strings.Contains(goroutine, "(*packetConn).SplicePackets(") || strings.Contains(goroutine, "(*flowHandler).NewPacketConnectionEx(") || strings.Contains(goroutine, "proxy/freedom.(*Handler).Process(") {
					t.Logf("native UDP handoff diagnostic goroutine:\n%s", goroutine)
				}
			}
			if n == len(stack) {
				t.Log("native UDP handoff diagnostic: stack capture may be truncated")
			}
			t.Fatalf("native UDP handoff did not return: UDP handlers=%d, other freedom handlers=%d", udpHandlers, otherFreedom)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func assertSpliceCounter(t *testing.T, manager statsfeature.Manager, name string, want int64) {
	t.Helper()
	counter := manager.GetCounter(name)
	if counter == nil {
		t.Fatalf("counter %s not registered", name)
	}
	deadline := time.Now().Add(time.Second)
	for counter.Value() < want && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := counter.Value(); got != want {
		t.Fatalf("counter %s = %d, want %d", name, got, want)
	}
}
