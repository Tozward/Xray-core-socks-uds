package buf

import "context"

type rawSocketOwnershipKey struct{}

// ContextWithRawSocketOwnership marks a protocol path whose reader and writer
// both relinquish the original TCP socket after their raw handoffs complete.
func ContextWithRawSocketOwnership(ctx context.Context) context.Context {
	return context.WithValue(ctx, rawSocketOwnershipKey{}, true)
}

// RawSocketOwnership reports the protocol owner's explicit transfer consent.
func RawSocketOwnership(ctx context.Context) bool {
	return ctx.Value(rawSocketOwnershipKey{}) == true
}
