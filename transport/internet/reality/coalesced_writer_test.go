package reality

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestCoalescedRealityWriterInterfaces(t *testing.T) {
	var _ buf.CoalescedStreamWriter = (*Conn)(nil)
	var _ buf.CoalescedStreamWriter = (*UConn)(nil)
}
