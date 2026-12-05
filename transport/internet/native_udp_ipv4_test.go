package internet

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func TestNativeUDPIPv4FinalDialEligibility(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("192.0.2.1"), 53)
	v6 := net.UDPDestination(net.ParseAddress("2001:db8::1"), 53)
	other := net.UDPDestination(net.ParseAddress("192.0.2.2"), 53)
	resolved := &net.UDPAddr{IP: target.Address.IP(), Port: 53}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Name: "freedom"}})
	ctx = session.ContextWithNativeUDPIPv4Dial(ctx, target)
	cases := []struct {
		name     string
		ctx      context.Context
		src      net.Address
		dest     net.Destination
		resolved *net.UDPAddr
		sockopt  *SocketConfig
		want     bool
	}{
		{"wildcard", ctx, nil, target, resolved, nil, true},
		{"ipv4_source", ctx, net.ParseAddress("192.0.2.10"), target, resolved, nil, true},
		{"ipv6_source", ctx, net.ParseAddress("2001:db8::10"), target, resolved, nil, false},
		{"ipv6_destination", ctx, nil, v6, resolved, nil, false},
		{"changed_target", ctx, nil, other, resolved, nil, false},
		{"changed_resolution", ctx, nil, target, &net.UDPAddr{IP: other.Address.IP(), Port: 53}, nil, false},
		{"unspecified_resolution", ctx, nil, target, &net.UDPAddr{IP: net.ParseAddress("0.0.0.0").IP(), Port: 53}, nil, false},
		{"dialer_proxy", ctx, nil, target, resolved, &SocketConfig{DialerProxy: "proxy"}, false},
		{"missing_scope", context.Background(), nil, target, resolved, nil, false},
		{"wireguard", session.ContextWithNativeUDPIPv4Dial(session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Name: "wireguard"}}), target), nil, target, resolved, nil, false},
		{"socks", session.ContextWithNativeUDPIPv4Dial(session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Name: "socks"}}), target), nil, target, resolved, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeUDPIPv4Eligible(tc.ctx, tc.src, tc.dest, tc.resolved, tc.sockopt); got != tc.want {
				t.Fatalf("eligible=%t, want %t", got, tc.want)
			}
		})
	}
}
