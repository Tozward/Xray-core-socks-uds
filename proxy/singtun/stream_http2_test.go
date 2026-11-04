//go:build with_sing_tun

package singtun

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

const streamEvents = 32

type http2StreamFixture struct {
	address     string
	tls         *tls.Config
	cancelled   chan struct{}
	paused      chan struct{}
	resume      chan struct{}
	connections atomic.Int32
}

func newHTTP2StreamFixture(t *testing.T) *http2StreamFixture {
	t.Helper()
	ca, _, _, cert, key := visionCertificates(t)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &http2StreamFixture{cancelled: make(chan struct{}), paused: make(chan struct{}), resume: make(chan struct{})}
	server := httptest.NewUnstartedServer(http.HandlerFunc(fixture.serve))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			fixture.connections.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("cannot load stream fixture CA")
	}
	fixture.address = server.Listener.Addr().String()
	fixture.tls = &tls.Config{RootCAs: roots, ServerName: visionInnerName, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}
	return fixture
}

func streamEvent(index int) string {
	return fmt.Sprintf("id: %d\ndata: %x\n\n", index, sha256.Sum256([]byte("native-sse-event-"+strconv.Itoa(index))))
}

func (f *http2StreamFixture) serve(w http.ResponseWriter, request *http.Request) {
	if request.ProtoMajor != 2 {
		http.Error(w, "HTTP/2 required", http.StatusHTTPVersionNotSupported)
		return
	}
	if request.URL.Path == "/echo" {
		_, _ = io.Copy(w, io.LimitReader(request.Body, 16<<10))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Trailer", "X-Stream-SHA256")
	flush := w.(http.Flusher)
	if request.URL.Path == "/cancel" {
		_, _ = io.WriteString(w, streamEvent(0))
		flush.Flush()
		<-request.Context().Done()
		close(f.cancelled)
		return
	}
	hash := sha256.New()
	for index := range streamEvents {
		if index == 8 {
			close(f.paused)
			select {
			case <-f.resume:
			case <-request.Context().Done():
				return
			}
		}
		frame := streamEvent(index)
		if _, err := io.WriteString(w, frame); err != nil {
			return
		}
		_, _ = io.WriteString(hash, frame)
		flush.Flush()
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-timer.C:
		case <-request.Context().Done():
			timer.Stop()
			return
		}
	}
	w.Header().Set("X-Stream-SHA256", fmt.Sprintf("%x", hash.Sum(nil)))
}

func exerciseHTTP2Stream(t *testing.T, fixture *http2StreamFixture, raw net.Conn) {
	t.Helper()
	quiet := 500 * time.Millisecond
	if value := os.Getenv("XRAY_HTTP2_SSE_QUIET_MS"); value != "" {
		milliseconds, err := strconv.Atoi(value)
		if err != nil || milliseconds < 100 || milliseconds > 60000 {
			t.Fatal("XRAY_HTTP2_SSE_QUIET_MS must be between 100 and 60000")
		}
		quiet = time.Duration(milliseconds) * time.Millisecond
	}
	timeout := quiet + 15*time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = raw.SetDeadline(time.Now().Add(timeout))
	secure := tls.Client(raw, fixture.tls.Clone())
	defer secure.Close()
	if err := secure.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	state := secure.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h2" || len(state.VerifiedChains) == 0 {
		t.Fatal("stream fixture did not negotiate verified TLS1.3 and h2")
	}
	transport := new(http2.Transport)
	client, err := transport.NewClientConn(secure)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	request := func(ctx context.Context, target string, body io.Reader) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+visionInnerName+target, body)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || response.ProtoMajor != 2 {
			response.Body.Close()
			t.Fatalf("stream fixture response: status=%d protocol=%s", response.StatusCode, response.Proto)
		}
		return response
	}
	echo := func() {
		t.Helper()
		payload := bytes.Repeat([]byte("verified-h2-warmup"), 512)
		response := request(ctx, "/echo", bytes.NewReader(payload))
		actual, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || !bytes.Equal(actual, payload) {
			t.Fatalf("HTTP/2 echo integrity: bytes=%d error=%v", len(actual), err)
		}
	}
	echo()
	cancelCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	cancelled := request(cancelCtx, "/cancel", nil)
	defer cancelled.Body.Close()
	if err := readStreamEvent(bufio.NewReader(cancelled.Body), 0); err != nil {
		t.Fatal(err)
	}
	response := request(ctx, "/keep", nil)
	defer response.Body.Close()
	reader := bufio.NewReader(response.Body)
	hash := sha256.New()
	for index := range streamEvents {
		if index == 1 {
			cancelStream()
			cancelled.Body.Close()
			select {
			case <-fixture.cancelled:
			case <-ctx.Done():
				t.Fatal("cancelled HTTP/2 stream did not reach its own handler")
			}
		}
		if index == 8 {
			select {
			case <-fixture.paused:
			case <-ctx.Done():
				t.Fatal("SSE stream did not reach its quiet checkpoint")
			}
			select {
			case <-time.After(quiet):
				close(fixture.resume)
			case <-ctx.Done():
				t.Fatal("SSE stream expired during the short quiet period")
			}
		}
		if err := readStreamEvent(reader, index); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(hash, streamEvent(index))
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("SSE stream did not finish exactly after its final event: %v", err)
	}
	if got, want := response.Trailer.Get("X-Stream-SHA256"), fmt.Sprintf("%x", hash.Sum(nil)); got != want {
		t.Fatalf("SSE response digest: got=%s want=%s", got, want)
	}
	echo() // The same HTTP/2 connection remains usable after stream cancellation.
	if got := fixture.connections.Load(); got != 1 {
		t.Fatalf("HTTP/2 scenario used %d TCP connections, expected one", got)
	}
	t.Logf("verified TLS1.3/h2; %d ordered SSE events; sha256=%x; one stream cancelled; quiet=%s resumed; one TCP connection", streamEvents, hash.Sum(nil), quiet)
}

func readStreamEvent(reader *bufio.Reader, index int) error {
	var frame strings.Builder
	for range 3 {
		line, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("SSE event %d: %w", index, err)
		}
		frame.WriteString(line)
	}
	if frame.String() != streamEvent(index) {
		return fmt.Errorf("SSE event %d was truncated, reordered or changed", index)
	}
	return nil
}

// This ordinary loopback control checks the fixture independently of any TUN.
func TestHTTP2SSEFixture(t *testing.T) {
	fixture := newHTTP2StreamFixture(t)
	conn, err := net.DialTimeout("tcp4", fixture.address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exerciseHTTP2Stream(t, fixture, conn)
}
