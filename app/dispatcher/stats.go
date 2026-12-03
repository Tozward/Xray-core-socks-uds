package dispatcher

import (
	"context"
	"net"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/features/stats"
)

type SizeStatWriter struct {
	Counter stats.Counter
	Writer  buf.Writer
}

func (w *SizeStatWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.Counter.Add(int64(mb.Len()))
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *SizeStatWriter) StreamSpliceSink() buf.RawStreamSink {
	writer, ok := w.Writer.(buf.RawStreamWriter)
	if !ok {
		return buf.RawStreamSink{}
	}
	sink := writer.StreamSpliceSink()
	sink.Count = buf.AddStreamCounter(sink.Count, w.Counter)
	return sink
}

func (w *SizeStatWriter) PacketSpliceSink() buf.RawPacketSink {
	writer, ok := w.Writer.(buf.RawPacketWriter)
	if !ok {
		return buf.RawPacketSink{}
	}
	sink := writer.PacketSpliceSink()
	if sink.Splicer != nil {
		count := sink.Count
		sink.Count = func(n int64) {
			w.Counter.Add(n)
			if count != nil {
				count(n)
			}
		}
	}
	return sink
}

func (w *SizeStatWriter) ReadFromRaw(ctx context.Context, source net.Conn, progress func(int64)) (int64, bool, error) {
	reader, ok := w.Writer.(buf.RawReaderFrom)
	if !ok {
		return 0, false, nil
	}
	return reader.ReadFromRaw(ctx, source, func(n int64) {
		w.Counter.Add(n)
		if progress != nil {
			progress(n)
		}
	})
}

func (w *SizeStatWriter) Close() error {
	return common.Close(w.Writer)
}

func (w *SizeStatWriter) Interrupt() {
	common.Interrupt(w.Writer)
}
