package buf

import (
	"bytes"
	"errors"
	"runtime"
	"runtime/pprof"
	"testing"
	"time"
)

type timerTestReader struct {
	ready <-chan struct{}
}

func (r timerTestReader) ReadMultiBuffer() (MultiBuffer, error) {
	<-r.ready
	b := New()
	_, _ = b.Write([]byte("ok"))
	return MultiBuffer{b}, nil
}

func TestTimeoutWrapperFastReadLeavesNoSleepGoroutine(t *testing.T) {
	ready := make(chan struct{})
	close(ready)
	for range 100 {
		r := &TimeoutWrapperReader{Reader: timerTestReader{ready: ready}}
		mb, err := r.ReadMultiBufferTimeout(2 * time.Second)
		if err != nil || len(mb) != 1 || string(mb[0].Bytes()) != "ok" {
			t.Fatalf("fast read: %v", err)
		}
		ReleaseMulti(mb)
	}
	runtime.Gosched()
	var out bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&out, 1); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), []byte("TimeoutWrapperReader).ReadMultiBufferTimeout.func2")) {
		t.Fatal("obsolete timeout sleep goroutine still exists")
	}
}

func TestTimeoutWrapperReturnsPendingReadAfterTimeout(t *testing.T) {
	ready := make(chan struct{})
	r := &TimeoutWrapperReader{Reader: timerTestReader{ready: ready}}
	mb, err := r.ReadMultiBufferTimeout(10 * time.Millisecond)
	if !errors.Is(err, ErrReadTimeout) || len(mb) != 0 {
		t.Fatalf("first read = %v, %v; want timeout", mb, err)
	}
	close(ready)
	mb, err = r.ReadMultiBufferTimeout(time.Second)
	if err != nil || len(mb) != 1 || string(mb[0].Bytes()) != "ok" {
		t.Fatalf("pending read = %v, %v", mb, err)
	}
	ReleaseMulti(mb)
}
