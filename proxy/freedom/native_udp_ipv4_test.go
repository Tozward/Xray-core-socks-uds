package freedom

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func TestNativeUDPIPv4DialEligibility(t *testing.T) {
	original := net.UDPDestination(net.ParseAddress("192.0.2.1"), 443)
	redirect := net.UDPDestination(net.ParseAddress("127.0.0.1"), 5353)
	v6 := net.UDPDestination(net.ParseAddress("2001:db8::1"), 443)
	domain := net.UDPDestination(net.ParseAddress("example.invalid"), 443)
	other := net.UDPDestination(net.ParseAddress("192.0.2.2"), 443)
	ctx := session.ContextWithNativeUDPIPv4Inbound(context.Background(), original)
	valid := []*session.Outbound{{OriginalTarget: original, Target: original}}
	empty := net.UDPDestination(nil, 0)
	cases := []struct {
		name           string
		ctx            context.Context
		h              Handler
		out            []*session.Outbound
		dest, override net.Destination
		want           bool
	}{
		{"direct", ctx, Handler{}, valid, original, empty, true},
		{"fixed_ipv4_redirect", ctx, Handler{}, valid, redirect, redirect, true},
		{"port_only_redirect", ctx, Handler{}, valid, net.UDPDestination(original.Address, 5353), net.UDPDestination(nil, 5353), true},
		{"missing_provenance", context.Background(), Handler{}, valid, original, empty, false},
		{"other_outbounds", ctx, Handler{}, append(valid, &session.Outbound{}), original, empty, false},
		{"dialer_proxy", ctx, Handler{usesDialerProxy: true}, valid, original, empty, false},
		{"udp_finalmask", ctx, Handler{usesUDPFinalMask: true}, valid, original, empty, false},
		{"target_rewritten", ctx, Handler{}, []*session.Outbound{{OriginalTarget: original, Target: other}}, original, empty, false},
		{"original_domain", ctx, Handler{}, []*session.Outbound{{OriginalTarget: domain, Target: original}}, original, empty, false},
		{"rewritten_domain", ctx, Handler{}, []*session.Outbound{{OriginalTarget: original, Target: domain}}, original, empty, false},
		{"ipv6_redirect", ctx, Handler{}, valid, v6, v6, false},
		{"domain_redirect", ctx, Handler{}, valid, domain, domain, false},
		{"unannounced_address_change", ctx, Handler{}, valid, other, empty, false},
		{"unannounced_port_change", ctx, Handler{}, valid, redirect, empty, false},
		{"unspecified", ctx, Handler{}, valid, net.UDPDestination(net.AnyIP, 443), empty, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeUDPIPv4DialEligible(tc.ctx, &tc.h, tc.out, tc.dest, tc.override); got != tc.want {
				t.Fatalf("eligible=%t, want %t", got, tc.want)
			}
		})
	}
}
