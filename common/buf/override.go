package buf

import (
	"github.com/xtls/xray-core/common/net"
)

func (r *EndpointOverrideReader) PacketSpliceSource() RawPacketSource {
	reader, ok := r.Reader.(RawPacketReader)
	if !ok {
		return RawPacketSource{}
	}
	// The native splicer takes the resolved target for the same original tuple.
	// Give any sniffed packets to the ordinary endpoint-override writer path.
	source := reader.PacketSpliceSource()
	source.Rewritten = true
	if drain := source.DrainCached; drain != nil {
		source.DrainCached = func(writer Writer) error {
			return drain(&EndpointOverrideWriter{Writer: writer, Dest: r.OriginalDest, OriginalDest: r.Dest})
		}
	}
	return source
}

type EndpointOverrideReader struct {
	Reader
	Dest         net.Address
	OriginalDest net.Address
}

func (r *EndpointOverrideReader) ReadMultiBuffer() (MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if err == nil {
		for _, b := range mb {
			if b.UDP != nil && b.UDP.Address == r.OriginalDest {
				b.UDP.Address = r.Dest
			}
		}
	}
	return mb, err
}

type EndpointOverrideWriter struct {
	Writer
	Dest         net.Address
	OriginalDest net.Address
}

func (w *EndpointOverrideWriter) PacketSpliceSink() RawPacketSink {
	writer, ok := w.Writer.(RawPacketWriter)
	if !ok {
		return RawPacketSink{}
	}
	return writer.PacketSpliceSink()
}

func (w *EndpointOverrideWriter) WriteMultiBuffer(mb MultiBuffer) error {
	for _, b := range mb {
		if b.UDP != nil && b.UDP.Address == w.Dest {
			b.UDP.Address = w.OriginalDest
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}
