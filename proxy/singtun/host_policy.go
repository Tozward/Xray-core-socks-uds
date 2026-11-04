package singtun

import "context"

// HostPolicy contains host-level admission constraints. Its zero value preserves
// the ordinary native TUN behavior. DNS remains routable before family rejection,
// matching hosts that capture IPv6 DNS while disabling IPv6 data connections.
type HostPolicy struct{ IPv4Only bool }

type hostPolicyKey struct{}

func ContextWithHostPolicy(ctx context.Context, policy HostPolicy) context.Context {
	return context.WithValue(ctx, hostPolicyKey{}, policy)
}
