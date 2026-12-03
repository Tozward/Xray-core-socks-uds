//go:build with_sing_tun && (linux || darwin)

package singtun

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/session"
	statsfeature "github.com/xtls/xray-core/features/stats"
)

func TestDirectStreamFullSplice(t *testing.T) {
	for _, sniffMode := range []string{"off", "http", "tls"} {
		t.Run(sniffMode, func(t *testing.T) {
			for _, ending := range []string{"half_close", "reset", "cancel"} {
				t.Run(ending, func(t *testing.T) { testDirectStreamFullSplice(t, sniffMode, ending) })
			}
		})
	}
}

func testDirectStreamFullSplice(t *testing.T, sniffMode, ending string) {
	t.Helper()
	var prefix []byte
	switch sniffMode {
	case "http":
		prefix = []byte("GET /probe HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
	case "tls":
		prefix = directStreamClientHello(t)
	}
	instance, handler := memoryCore(t, memoryCoreConfig(nil), session.SniffingRequest{
		Enabled: len(prefix) != 0, RouteOnly: true, OverrideDestinationForProtocol: []string{"http", "tls"},
	})
	client := memoryPeer(t, handler)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(8 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	raw, err := client.DialTCP(ctx, netip.MustParseAddr("10.10.14.1"), netip.AddrPortFrom(
		netip.MustParseAddr("192.0.2.10"), uint16(listener.Addr().(*net.TCPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := raw.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if len(prefix) > 0 {
		if n, err := raw.Write(prefix); err != nil || n != len(prefix) {
			t.Fatalf("sniff prefix write: %d/%d, %v", n, len(prefix), err)
		}
	}
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if len(prefix) > 0 {
		readDirectStreamBytes(t, peer, prefix)
	}
	waitDirectStreamHandoff(t, true)

	up := bytes.Repeat([]byte("native direct uplink\n"), 12<<10)
	down := bytes.Repeat([]byte("native direct downlink\n"), 12<<10)
	writes := make(chan error, 2)
	go func() { _, err := raw.Write(up); writes <- err }()
	go func() { _, err := peer.Write(down); writes <- err }()
	upResult := make(chan error, 1)
	go func() {
		got := make([]byte, len(up))
		_, err := io.ReadFull(peer, got)
		if err == nil && !bytes.Equal(got, up) {
			err = errors.New("uplink payload changed")
		}
		upResult <- err
	}()
	readDirectStreamBytes(t, raw, down)
	if err := <-upResult; err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-writes; err != nil {
			t.Fatal(err)
		}
	}
	upBytes, downBytes := int64(len(prefix)+len(up)), int64(len(down))

	switch ending {
	case "half_close":
		if err := raw.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		assertDirectStreamEOF(t, peer)
		tail := []byte("reply after client CloseWrite")
		if _, err := peer.Write(tail); err != nil {
			t.Fatal(err)
		}
		if err := peer.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		readDirectStreamBytes(t, raw, tail)
		assertDirectStreamEOF(t, raw)
		downBytes += int64(len(tail))
	case "reset":
		if err := peer.SetLinger(0); err != nil {
			t.Fatal(err)
		}
		if err := peer.Close(); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if n, err := raw.Read(b[:]); n != 0 || !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("peer reset was not propagated: read %d, %v", n, err)
		}
	case "cancel":
		handler.run.cancel()
		assertDirectStreamClosed(t, peer)
	}
	waitDirectStreamHandoff(t, false)
	manager := instance.GetFeature(statsfeature.ManagerType()).(statsfeature.Manager)
	for _, origin := range []string{"inbound>>>" + integrationTag, "outbound>>>default"} {
		for direction, want := range map[string]int64{"uplink": upBytes, "downlink": downBytes} {
			counter := manager.GetCounter(origin + ">>>traffic>>>" + direction)
			if counter == nil || counter.Value() != want {
				t.Fatalf("%s %s counter %v, want %d bytes", origin, direction, counter, want)
			}
		}
	}
}

func directStreamClientHello(t *testing.T) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = tls.Client(client, &tls.Config{ServerName: "example.invalid", MinVersion: tls.VersionTLS13}).Handshake()
	}()
	if err := server.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var header [5]byte
	if _, err := io.ReadFull(server, header[:]); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 5+int(binary.BigEndian.Uint16(header[3:])))
	copy(payload, header[:])
	if _, err := io.ReadFull(server, payload[5:]); err != nil {
		t.Fatal(err)
	}
	server.Close()
	<-done
	return payload
}

func readDirectStreamBytes(t *testing.T, conn io.Reader, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if n, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("stream payload: read %d of %d, %v", n, len(want), err)
	}
}

func assertDirectStreamEOF(t *testing.T, conn net.Conn) {
	t.Helper()
	var b [1]byte
	if n, err := conn.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatalf("expected half-close EOF: read %d, %v", n, err)
	}
}

func assertDirectStreamClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	var b [1]byte
	var timeout net.Error
	n, err := conn.Read(b[:])
	if n != 0 || err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatalf("expected immediate peer close: read %d, %v", n, err)
	}
}

func waitDirectStreamHandoff(t *testing.T, want bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	stacks := make([]byte, 1<<20)
	for {
		n := runtime.Stack(stacks, true)
		if strings.Contains(string(stacks[:n]), "(*tcpConn).SpliceStream(") == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the Direct stream's native ownership was not %s", map[bool]string{true: "acquired", false: "released"}[want])
		}
		time.Sleep(time.Millisecond)
	}
}
