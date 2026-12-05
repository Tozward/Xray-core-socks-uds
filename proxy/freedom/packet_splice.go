package freedom

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func (h *Handler) canSplicePackets(defaultRule *FinalRule, outboundCount int) bool {
	if !useSplice.Load() || outboundCount != 1 || h.usesDialerProxy || h.config.Noises != nil ||
		h.config.ProxyProtocol != 0 || defaultRule != nil {
		return false
	}
	for _, rule := range h.finalRules {
		if rule.action == RuleAction_Block {
			return false
		}
	}
	return true
}

func (h *Handler) splicePackets(ctx context.Context, link *transport.Link, conn stat.Connection, override, destination net.Destination, gateway net.Address, timer *signal.ActivityTimer, timeout time.Duration) (bool, bool, error) {
	reader, readOK := link.Reader.(buf.RawPacketReader)
	writer, writeOK := link.Writer.(buf.RawPacketWriter)
	if !readOK || !writeOK || ctx.Err() != nil {
		return false, false, nil
	}
	source := reader.PacketSpliceSource()
	sink := writer.PacketSpliceSink()
	if source.Splicer == nil || source.Splicer != sink.Splicer {
		return false, false, nil
	}

	socket := conn
	var readCounter, writeCounter stats.Counter
	if counted, ok := conn.(*stat.CounterConnection); ok {
		socket = counted.Connection
		readCounter, writeCounter = counted.ReadCounter, counted.WriteCounter
	}
	wrapper, ok := socket.(*net.PacketConnWrapper)
	if !ok {
		return false, false, nil
	}
	udp, ok := wrapper.PacketConn.(*net.UDPConn)
	if !ok {
		return false, false, nil
	}
	target, ok := wrapper.Dest.(*net.UDPAddr)
	if !ok || !target.AddrPort().IsValid() || target.Zone != "" {
		return false, false, nil
	}
	async := false
	if splicer, ok := source.Splicer.(interface{ PacketSpliceAsync() bool }); ok {
		async = splicer.PacketSpliceAsync()
	}
	progressTimer := timer
	if async {
		progressTimer = nil
	}
	options := buf.RawPacketOptions{
		Socket: udp, Destination: target.AddrPort(),
		Redirect: override.Address != nil || override.Port != 0, Rewritten: source.Rewritten,
		Timeout:  timeout,
		Uplink:   packetSpliceProgress(progressTimer, source.Count, writeCounter),
		Downlink: packetSpliceProgress(progressTimer, sink.Count, readCounter),
	}
	if source.DrainCached != nil {
		options.DrainCached = func() error {
			return source.DrainCached(NewPacketWriter(conn, h, nil, override, destination, gateway))
		}
	}
	handled, err := source.Splicer.SplicePackets(ctx, options)
	return handled, handled && async && err == nil, err
}

func packetSpliceProgress(timer *signal.ActivityTimer, count func(int64), outbound stats.Counter) func(int64) {
	return func(n int64) {
		if count != nil {
			count(n)
		}
		if outbound != nil {
			outbound.Add(n)
		}
		if timer != nil {
			timer.Update()
		}
	}
}
