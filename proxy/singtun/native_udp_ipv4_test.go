//go:build with_sing_tun

package singtun

import (
	"net/netip"
	"testing"

	stun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
)

func TestNativeUDPIPv4InboundEligibility(t *testing.T) {
	ipv4 := M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), 1234)
	ipv6 := M.SocksaddrFrom(netip.MustParseAddr("2001:db8::1"), 1234)
	any := M.SocksaddrFrom(netip.MustParseAddr("0.0.0.0"), 1234)
	conn := &stun.UDPNatConn{}
	cases := []struct {
		name, platform      string
		single, fake        bool
		source, destination M.Socksaddr
		want                bool
	}{
		{"fixed_ipv4", "darwin", true, false, ipv4, ipv4, true},
		{"linux", "linux", true, false, ipv4, ipv4, false},
		{"windows", "windows", true, false, ipv4, ipv4, false},
		{"nonfixed_nat", "darwin", false, false, ipv4, ipv4, false},
		{"fake_dns", "darwin", true, true, ipv4, ipv4, false},
		{"ipv6_source", "darwin", true, false, ipv6, ipv4, false},
		{"ipv6_target", "darwin", true, false, ipv4, ipv6, false},
		{"unspecified_target", "darwin", true, false, ipv4, any, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeUDPIPv4InboundEligible(tc.platform, tc.single, tc.fake, conn, tc.source, tc.destination); got != tc.want {
				t.Fatalf("eligible=%t, want %t", got, tc.want)
			}
		})
	}
	if nativeUDPIPv4InboundEligible("darwin", true, false, nil, ipv4, ipv4) {
		t.Fatal("non-native connection accepted")
	}
}
