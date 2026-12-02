//go:build with_sing_tun

package singtun

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	stun "github.com/sagernet/sing-tun"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

func TestHostFamilyAdmission(t *testing.T) {
	for _, ipv4Only := range []bool{false, true} {
		h := &flowHandler{policy: HostPolicy{IPv4Only: ipv4Only}}
		for _, item := range []struct {
			protocol uint8
			address  string
			accept   bool
		}{
			{6, "192.0.2.1:443", true},
			{17, "192.0.2.1:443", true},
			{6, "[2001:db8::1]:443", !ipv4Only},
			{17, "[2001:db8::1]:443", !ipv4Only},
			{6, "[2001:db8::53]:53", true},
			{17, "[2001:db8::53]:53", true},
			{1, "192.0.2.1:53", false},
			{58, "[2001:db8::1]:53", false},
		} {
			verdict := h.JudgeFlow(item.protocol, netip.AddrPort{}, netip.MustParseAddrPort(item.address), nil)
			if (verdict.Action == stun.ActionAccept) != item.accept {
				t.Fatal(ipv4Only, item, verdict)
			}
		}
	}
}

func TestHostPolicySurvivesNativeConstruction(t *testing.T) {
	ctx := ContextWithHostPolicy(context.Background(), HostPolicy{IPv4Only: true})
	instance, err := core.NewWithContext(ctx, memoryCoreConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	object, err := core.CreateObject(instance, &Config{Name: "memory0", Mtu: 1500, Address: []string{"10.10.14.1/30"}})
	if err != nil {
		t.Fatal(err)
	}
	handler := object.(*Handler)
	defer handler.Close()
	if !handler.policy.IPv4Only {
		t.Fatal("host policy lost before native construction")
	}
}

func TestHostRejectsIPv6BeforeTCPHandshake(t *testing.T) {
	_, handler := memoryCore(t, memoryCoreConfig(nil), session.SniffingRequest{})
	handler.policy = HostPolicy{IPv4Only: true}
	client := memoryPeer(t, handler)
	port := uint16(echoTCP(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := client.DialTCP(ctx, netip.MustParseAddr("fc00::1"), netip.AddrPortFrom(netip.MustParseAddr("2001:db8::10"), port))
	if conn != nil {
		conn.Close()
	}
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("IPv6 was accepted or silently dropped instead of rejecting its handshake", err)
	}
	conn, err = client.DialTCP(ctx, netip.MustParseAddr("10.10.14.1"), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("v4")); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "v4" {
		t.Fatal(reply, err)
	}
}
