//go:build with_sing_tun

package singtun

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	transporttls "github.com/xtls/xray-core/transport/internet/tls"
)

// Plaintext application traffic never completes the inner TLS direct-copy
// handshake; it exercises the buffered Vision bridge over verified outer TLS.
func TestVisionPlainOverMemoryTunBidirectional(t *testing.T) {
	testVisionPlainOverMemoryTunBidirectional(t, true)
}

// This deliberately exercises the pre-existing shared TrafficState race and
// is opt-in, not evidence that the production race has been fixed.
func TestVisionPlainUnwarmedRaceRepro(t *testing.T) {
	if os.Getenv("XRAY_TEST_VISION_UNWARMED_RACE") != "1" {
		t.Skip("set XRAY_TEST_VISION_UNWARMED_RACE=1 to reproduce the known race")
	}
	testVisionPlainOverMemoryTunBidirectional(t, false)
}

func testVisionPlainOverMemoryTunBidirectional(t *testing.T, warmup bool) {
	for _, fingerprint := range []string{"unsafe", "chrome"} {
		t.Run(fingerprint, func(t *testing.T) {
			fixture := visionCoreConfig(t)
			msg, err := fixture.Config.Outbound[0].SenderSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			sender := msg.(*proxyman.SenderConfig)
			msg, err = sender.StreamSettings.SecuritySettings[0].GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			security := msg.(*transporttls.Config)
			security.Fingerprint = fingerprint
			sender.StreamSettings.SecuritySettings[0] = serial.ToTypedMessage(security)
			fixture.Config.Outbound[0].SenderSettings = serial.ToTypedMessage(sender)
			fixture.Target = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.90"), uint16(echoTCP(t)))
			instance, handler := memoryCore(t, fixture.Config, session.SniffingRequest{})
			client := memoryPeer(t, handler)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			raw, err := client.DialTCP(ctx, netip.MustParseAddr("10.10.14.1"), fixture.Target)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
			warmupBytes := 0
			if warmup {
				probe := []byte("plain-vision-sequential-probe")
				for i := 0; i < 8; i++ {
					if n, e := raw.Write(probe); e != nil || n != len(probe) {
						t.Fatalf("warmup %d write: %d %v", i, n, e)
					}
					echo := make([]byte, len(probe))
					if _, err = io.ReadFull(raw, echo); err != nil || !bytes.Equal(echo, probe) {
						t.Fatalf("warmup %d echo: %v", i, err)
					}
					warmupBytes += len(probe)
				}
			}
			payload := bytes.Repeat([]byte("plain-vision-payload-"), 32768)
			done := make(chan error, 1)
			go func() { _, e := io.Copy(raw, bytes.NewReader(payload)); done <- e }()
			actual := make([]byte, len(payload))
			if _, err = io.ReadFull(raw, actual); err != nil {
				t.Fatalf("receive: %v", err)
			}
			if err = <-done; err != nil {
				t.Fatalf("send: %v", err)
			}
			if !bytes.Equal(actual, payload) {
				t.Fatal("plaintext echo differs")
			}
			if err = raw.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if n, e := raw.Read(make([]byte, 1)); n != 0 || e != io.EOF {
				t.Fatalf("half close: %d %v", n, e)
			}
			total := int64(len(payload) + warmupBytes)
			assertCounter(t, instance, "inbound>>>"+integrationTag+">>>traffic>>>uplink", total)
			assertCounter(t, instance, "inbound>>>"+integrationTag+">>>traffic>>>downlink", total)
			assertCounter(t, instance, "outbound>>>"+visionOutboundTag+">>>traffic>>>uplink", total)
			assertCounter(t, instance, "outbound>>>"+visionOutboundTag+">>>traffic>>>downlink", total)
		})
	}
}
