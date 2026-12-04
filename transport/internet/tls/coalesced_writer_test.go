package tls

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestCoalescedTLSWriterInterfaces(t *testing.T) {
	var _ buf.CoalescedStreamWriter = (*Conn)(nil)
	var _ buf.CoalescedStreamWriter = (*UConn)(nil)
}
