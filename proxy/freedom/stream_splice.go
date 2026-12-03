package freedom

import (
	"context"
	"net"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func spliceStream(ctx context.Context, inbound *session.Inbound, link *transport.Link, conn stat.Connection, timer *signal.ActivityTimer) (bool, error) {
	socket, socketOK := stat.TryUnwrapStatsConn(conn).(*net.TCPConn)
	splicer, spliceOK := inbound.Conn.(buf.RawStreamSplicer)
	reader, readOK := link.Reader.(buf.RawStreamReader)
	writer, writeOK := link.Writer.(buf.RawStreamWriter)
	if !socketOK || !spliceOK || !readOK || !writeOK {
		return false, nil
	}
	// DispatchLink has completed sniffing before invoking freedom. Use the
	// actual link wrappers to check quiescence and preserve their counters.
	source, sink := reader.StreamSpliceSource(), writer.StreamSpliceSink()
	if source.Splicer != splicer || sink.Splicer != splicer {
		return false, nil
	}
	var readCounter, writeCounter stats.Counter
	if counted, ok := conn.(*stat.CounterConnection); ok {
		readCounter, writeCounter = counted.ReadCounter, counted.WriteCounter
	}
	downlink := packetSpliceProgress(timer, sink.Count, readCounter)
	options := buf.RawStreamOptions{
		Socket: socket,
		Uplink: packetSpliceProgress(timer, source.Count, writeCounter),
		Downlink: func(n int64) {
			downlink(n)
			if inbound.Timer != nil {
				inbound.Timer.Update()
			}
		},
	}
	if source.DrainCached != nil {
		options.DrainCached = func() error { return source.DrainCached(buf.NewWriter(conn)) }
	}
	return splicer.SpliceStream(ctx, options)
}
