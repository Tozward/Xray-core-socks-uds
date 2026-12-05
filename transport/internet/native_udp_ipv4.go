package internet

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// The freedom-scoped target must still agree after the transport's own address
// processing. In particular an explicit IPv6 source can never use udp4.
func nativeUDPIPv4Eligible(ctx context.Context, src net.Address, dest net.Destination, resolved *net.UDPAddr, sockopt *SocketConfig) bool {
	target, ok := session.NativeUDPIPv4DialFromContext(ctx)
	if !ok || sockopt != nil && sockopt.DialerProxy != "" || dest.Network != net.Network_UDP || target.Network != net.Network_UDP ||
		dest.Address == nil || target.Address == nil || !dest.Address.Family().IsIPv4() || !target.Address.Family().IsIPv4() ||
		dest.Port != target.Port || !dest.Address.IP().Equal(target.Address.IP()) || resolved == nil || resolved.IP.To4() == nil ||
		resolved.IP.IsUnspecified() || !resolved.IP.Equal(target.Address.IP()) || src != nil && !src.Family().IsIPv4() {
		return false
	}
	outbounds := session.OutboundsFromContext(ctx)
	return len(outbounds) == 1 && outbounds[0] != nil && outbounds[0].Name == "freedom"
}
