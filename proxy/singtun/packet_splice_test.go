//go:build with_sing_tun

package singtun

import (
	"errors"
	"reflect"
	"testing"
)

func TestSetPacketSocketBuffer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		succeed int
		want    []int
	}{
		{"first", 8 << 20, []int{8 << 20}},
		{"four", 4 << 20, []int{8 << 20, 4 << 20}},
		{"two", 2 << 20, []int{8 << 20, 4 << 20, 2 << 20}},
		{"all fail", 0, []int{8 << 20, 4 << 20, 2 << 20, 1 << 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts []int
			setPacketSocketBuffer(func(size int) error {
				attempts = append(attempts, size)
				if size == tc.succeed {
					return nil
				}
				return errors.New("buffer rejected")
			})
			if !reflect.DeepEqual(attempts, tc.want) {
				t.Fatalf("attempts = %v, want %v", attempts, tc.want)
			}
		})
	}
}
