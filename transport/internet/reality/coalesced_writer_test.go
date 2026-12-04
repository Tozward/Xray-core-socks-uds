package reality

import (
	"github.com/xtls/xray-core/common/buf"
	"testing"
)

func TestCoalescedRealityWriterInterfaces(t *testing.T) {
	var _ buf.CoalescedStreamWriter = (*Conn)(nil)
	var _ buf.CoalescedStreamWriter = (*UConn)(nil)
}
