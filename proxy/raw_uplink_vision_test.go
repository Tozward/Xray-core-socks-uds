package proxy

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestVisionUplinkRecordsSplitHeaderAndPayload(t *testing.T) {
	tracker := visionUplinkRecords{enabled: true}
	for i, step := range []struct {
		parts    [][]byte
		boundary bool
	}{
		{parts: [][]byte{{0x16, 0x03}, {0x01, 0x00, 0x02, 0x11}, {0x22}}},
		{parts: [][]byte{nil, {0x17}, nil, {0x03, 0x03, 0x00}, nil}},
		// The bytes resembling a header are inside the previous record.
		{parts: [][]byte{{0x06, 0x17, 0x03, 0x03, 0x00, 0x01}}},
		{parts: [][]byte{{0x11}}, boundary: true},
		// A complete record followed by part of the next header is not a
		// safe batch boundary for command 2.
		{parts: [][]byte{{0x17, 0x03, 0x03, 0x00, 0x01, 0x11, 0x17, 0x03}}},
		{parts: [][]byte{{0x03, 0x00, 0x01, 0x12}}, boundary: true},
		{parts: [][]byte{{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}}},
	} {
		mb := make(buf.MultiBuffer, len(step.parts))
		for j, part := range step.parts {
			if part != nil {
				mb[j] = buf.FromBytes(part)
			}
		}
		got := tracker.endsApplicationRecord(mb)
		buf.ReleaseMulti(mb)
		if got != step.boundary || !tracker.enabled {
			t.Fatalf("step %d: application boundary=%v, enabled=%v, want %v and true", i, got, tracker.enabled, step.boundary)
		}
	}
}

func TestVisionUplinkRecordsDisableOnUnknownFraming(t *testing.T) {
	tracker := visionUplinkRecords{enabled: true}
	mb := buf.MultiBuffer{buf.FromBytes([]byte("GET /"))}
	defer buf.ReleaseMulti(mb)
	if tracker.endsApplicationRecord(mb) || tracker.enabled {
		t.Fatal("tracker treated an unknown framing as a TLS record")
	}
}
