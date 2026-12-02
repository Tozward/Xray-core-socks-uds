package proxy

import (
	"encoding/binary"

	"github.com/xtls/xray-core/common/buf"
)

// visionUplinkRecords follows inner TLS record boundaries across buffered
// native TUN reads. It never retains payload bytes or waits for another read.
type visionUplinkRecords struct {
	header    [5]byte
	headerLen int
	remaining int
	enabled   bool
}

func (r *visionUplinkRecords) endsApplicationRecord(mb buf.MultiBuffer) bool {
	for _, b := range mb {
		if b == nil {
			continue
		}
		p := b.Bytes()
		for len(p) > 0 {
			if r.remaining > 0 {
				n := min(r.remaining, len(p))
				r.remaining -= n
				p = p[n:]
				continue
			}
			n := copy(r.header[r.headerLen:], p)
			r.headerLen += n
			p = p[n:]
			if r.headerLen != len(r.header) {
				continue
			}
			r.headerLen = 0
			r.remaining = int(binary.BigEndian.Uint16(r.header[3:]))
			// Allow handshake, change_cipher_spec, alert and application data.
			// The upper bound also accommodates pre-TLS 1.3 handshake records.
			if r.header[0] < 0x14 || r.header[0] > 0x17 || r.header[1] != 3 ||
				r.header[2] < 1 || r.header[2] > 3 || r.remaining == 0 || r.remaining > (1<<14)+2048 {
				r.enabled = false
				return false
			}
		}
	}
	return r.remaining == 0 && r.headerLen == 0 && r.header[0] == 0x17 && r.header[2] == 3
}
