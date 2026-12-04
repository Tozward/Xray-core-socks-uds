//go:build with_sing_tun

package singtun

import "testing"

func TestReadBatchForBytes(t *testing.T) {
	for _, tc := range []struct {
		n    int64
		want int
	}{
		{0, 2},
		{(64 << 10) - 1, 2},
		{64 << 10, 4},
		{(512 << 10) - 1, 4},
		{512 << 10, 8},
		{1 << 62, 8},
	} {
		if got := readBatchForBytes(tc.n); got != tc.want {
			t.Errorf("readBatchForBytes(%d) = %d; want %d", tc.n, got, tc.want)
		}
	}
}
