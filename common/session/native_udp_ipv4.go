package session

import (
	"context"

	"github.com/xtls/xray-core/common/net"
)

// These two capabilities are deliberately separate. The inbound only vouches
// for its fixed original packet tuple; freedom must independently opt in for a
// specific direct outbound before the system dialer can narrow the socket.
type (
	nativeUDPIPv4InboundKey struct{}
	nativeUDPIPv4DialKey    struct{}
)

func ContextWithNativeUDPIPv4Inbound(ctx context.Context, target net.Destination) context.Context {
	return context.WithValue(ctx, nativeUDPIPv4InboundKey{}, target)
}

func NativeUDPIPv4InboundFromContext(ctx context.Context) (net.Destination, bool) {
	target, ok := ctx.Value(nativeUDPIPv4InboundKey{}).(net.Destination)
	return target, ok
}

func ContextWithNativeUDPIPv4Dial(ctx context.Context, target net.Destination) context.Context {
	return context.WithValue(ctx, nativeUDPIPv4DialKey{}, target)
}

func NativeUDPIPv4DialFromContext(ctx context.Context) (net.Destination, bool) {
	target, ok := ctx.Value(nativeUDPIPv4DialKey{}).(net.Destination)
	return target, ok
}
