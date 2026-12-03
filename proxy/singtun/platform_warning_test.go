//go:build with_sing_tun

package singtun

import (
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/session"
)

type nativeWarningCapture struct {
	mu       sync.Mutex
	warnings []string
}

func (c *nativeWarningCapture) Handle(message log.Message) {
	if general, ok := message.(*log.GeneralMessage); ok && general.Severity == log.Severity_Warning {
		c.mu.Lock()
		c.warnings = append(c.warnings, general.String())
		c.mu.Unlock()
	}
}

func TestNativeTunStartupWarnings(t *testing.T) {
	_, handler := memoryCore(t, memoryCoreConfig(nil), session.SniffingRequest{})
	handler.config.TcpLocalJumbo = true
	capture := new(nativeWarningCapture)
	log.RegisterHandler(capture)
	t.Cleanup(func() { log.RegisterHandler(log.NewLogger(log.CreateStdoutLogWriter())) })
	// Start the actual adapter with an unsupported MemoryTun, independently
	// of the host's installed VPN or native TUN interface.
	memoryPeer(t, handler)
	options := handler.options()
	options.GSO, options.MultiQueue = true, true
	for _, platform := range []string{"darwin", "windows", "android", "linux"} {
		warnUnsupportedTunOptions(options, platform)
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	var jumbo, gso, queues int
	for _, warning := range capture.warnings {
		switch {
		case strings.Contains(warning, "tcpLocalJumbo disabled:"):
			t.Logf("%s/%s startup: %s", runtime.GOOS, runtime.GOARCH, warning)
			jumbo++
		case strings.Contains(warning, "gso ignored"):
			gso++
		case strings.Contains(warning, "multiQueue ignored"):
			queues++
		}
	}
	if jumbo != 1 || gso != 2 || queues != 2 {
		t.Fatalf("unexpected startup warnings: %v", capture.warnings)
	}
}
