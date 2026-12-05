package quic

import (
	"testing"

	"github.com/xtls/xray-core/common"
)

func TestSniffQUICFastRejectPreservesErrorAndAllocations(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want error
	}{
		{"empty", nil, common.ErrNoClue},
		{"short-header", []byte{0x40}, errNotQUICInitial},
		{"no-fixed-bit", []byte{0x80, 0, 0, 0, 1}, errNotQUICInitial},
		{"short-version", []byte{0xc0, 0, 0}, errNotQUIC},
		{"unknown-version", []byte{0xc0, 0, 0, 0, 0}, errNotQUIC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SniffQUIC(tc.data); err != tc.want {
				t.Fatalf("error = %v; want %v", err, tc.want)
			}
			if n := testing.AllocsPerRun(1000, func() {
				_, _ = SniffQUIC(tc.data)
			}); n != 0 {
				t.Fatalf("fast reject allocated %g objects", n)
			}
		})
	}
}
