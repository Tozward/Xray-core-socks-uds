package buf

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"
)

type countedValue struct{ n atomic.Int64 }

func (c *countedValue) Value() int64      { return c.n.Load() }
func (c *countedValue) Set(n int64) int64 { return c.n.Swap(n) }
func (c *countedValue) Add(n int64) int64 { return c.n.Add(n) - n }

type countingConn struct {
	bytes.Buffer
	calls []int
	fail  bool
}

func (c *countingConn) Read(p []byte) (int, error) { return c.Buffer.Read(p) }
func (c *countingConn) Write(p []byte) (int, error) {
	c.calls = append(c.calls, len(p))
	if c.fail {
		n, _ := c.Buffer.Write(p[:5])
		return n, io.ErrClosedPipe
	}
	return c.Buffer.Write(p)
}
func (c *countingConn) Close() error                     { return nil }
func (c *countingConn) LocalAddr() net.Addr              { return nil }
func (c *countingConn) RemoteAddr() net.Addr             { return nil }
func (c *countingConn) SetDeadline(time.Time) error      { return nil }
func (c *countingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *countingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *countingConn) WriteMultiBuffer(mb MultiBuffer) error {
	return WriteMultiBufferCoalesced(c, mb)
}
func (c *countingConn) CoalescedStreamWriter() {}
func chunks(count, length int) MultiBuffer {
	var m MultiBuffer
	for i := 0; i < count; i++ {
		b := New()
		_, _ = b.Write(bytes.Repeat([]byte{byte(i)}, length))
		m = append(m, b)
	}
	return m
}

func TestCoalescedWriterBatchesAndCounters(t *testing.T) {
	c := new(countingConn)
	counter := new(countedValue)
	w := NewWriter(&stat.CounterConnection{Connection: c, WriteCounter: counter})
	mb := chunks(4, Size)
	if err := w.WriteMultiBuffer(mb); err != nil {
		t.Fatal(err)
	}
	if len(c.calls) != 1 || c.calls[0] != 4*Size || counter.Value() != 4*Size {
		t.Fatalf("calls %v counter %d", c.calls, counter.Value())
	}
	for _, b := range mb {
		if b != nil {
			t.Fatal("buffer ownership not released")
		}
	}
}

func TestCoalescedWriterPartialFailure(t *testing.T) {
	c := &countingConn{fail: true}
	counter := new(countedValue)
	mb := chunks(4, Size)
	err := NewWriter(&stat.CounterConnection{Connection: c, WriteCounter: counter}).WriteMultiBuffer(mb)
	if !errors.Is(err, io.ErrClosedPipe) || counter.Value() != 5 {
		t.Fatalf("error %v counter %d", err, counter.Value())
	}
	for _, b := range mb {
		if b != nil {
			t.Fatal("buffer ownership not released on error")
		}
	}
}

func TestCoalescedWriterChunksAndEmpty(t *testing.T) {
	c := new(countingConn)
	mb := chunks(9, Size)
	mb = append(mb, New())
	if err := WriteMultiBufferCoalesced(c, mb); err != nil {
		t.Fatal(err)
	}
	if len(c.calls) != 2 || c.calls[0] != 64*1024 || c.calls[1] != Size {
		t.Fatal(c.calls)
	}
}

func TestCoalescedWriterSingleBufferDirect(t *testing.T) {
	b := New()
	_, _ = b.WriteString("hello")
	ptr := &b.Bytes()[0]
	w := &pointerWriter{ptr: ptr}
	if err := WriteMultiBufferCoalesced(w, MultiBuffer{New(), b}); err != nil {
		t.Fatal(err)
	}
	if !w.same {
		t.Fatal("single buffer was copied")
	}
}

type pointerWriter struct {
	ptr  *byte
	same bool
}

func (w *pointerWriter) Write(p []byte) (int, error) {
	w.same = len(p) > 0 && &p[0] == w.ptr
	return len(p), nil
}

func TestStatTCPDispatchUnchanged(t *testing.T) {
	w := NewWriter(&stat.CounterConnection{Connection: &net.TCPConn{}})
	if _, ok := w.(*BufferToBytesWriter); !ok {
		t.Fatalf("unexpected writer %T", w)
	}
}
