package freedom

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func sameIPv4UDP(a, b net.Destination) bool {
	return a.Network == net.Network_UDP && b.Network == net.Network_UDP && a.Port == b.Port &&
		a.Address != nil && b.Address != nil && a.Address.Family().IsIPv4() && b.Address.Family().IsIPv4() &&
		!a.Address.IP().IsUnspecified() && a.Address.IP().Equal(b.Address.IP())
}

// Only freedom can turn the inbound provenance into an outbound request. NAT
// guarantees a single original target, but dispatch and redirect can rewrite
// it. A fixed literal IPv4 redirect is safe: both the normal PacketWriter and
// native splice map every packet of this flow to the same address family.
func nativeUDPIPv4DialEligible(ctx context.Context, h *Handler, outbounds []*session.Outbound, destination, override net.Destination) bool {
	original, ok := session.NativeUDPIPv4InboundFromContext(ctx)
	if !ok || h.usesDialerProxy || h.usesUDPFinalMask || len(outbounds) != 1 || outbounds[0] == nil {
		return false
	}
	ob := outbounds[0]
	if !sameIPv4UDP(original, ob.OriginalTarget) || !sameIPv4UDP(original, ob.Target) || destination.Address == nil ||
		destination.Network != net.Network_UDP || !destination.Address.Family().IsIPv4() || destination.Address.IP().IsUnspecified() {
		return false
	}
	if override.Address != nil {
		if !override.Address.Family().IsIPv4() || !destination.Address.IP().Equal(override.Address.IP()) {
			return false
		}
	} else if !destination.Address.IP().Equal(original.Address.IP()) {
		return false
	}
	if override.Port != 0 {
		return destination.Port == override.Port
	}
	return destination.Port == original.Port
}
