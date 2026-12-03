package buf

import (
	"context"
	"errors"
	"testing"
	"time"
)

type delayedStreamReader struct{ release <-chan struct{} }

func (r *delayedStreamReader) ReadMultiBuffer() (MultiBuffer, error) {
	<-r.release
	block := New()
	_, _ = block.WriteString("prefix")
	return MultiBuffer{block}, nil
}

func (r *delayedStreamReader) StreamSpliceSource() RawStreamSource {
	return RawStreamSource{Splicer: r}
}

func (*delayedStreamReader) SpliceStream(context.Context, RawStreamOptions) (bool, error) {
	return false, nil
}

func TestStreamSpliceSourceDeclinesPendingSniffRead(t *testing.T) {
	release := make(chan struct{})
	source := &delayedStreamReader{release: release}
	reader := &TimeoutWrapperReader{Reader: source}
	_, err := reader.ReadMultiBufferTimeout(time.Millisecond)
	close(release)
	if !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("read did not time out: %v", err)
	}
	<-reader.done
	if reader.StreamSpliceSource().Splicer != nil {
		t.Fatal("completed but unconsumed sniff read allowed a handoff")
	}
	prefix, err := reader.ReadMultiBuffer()
	defer ReleaseMulti(prefix)
	if err != nil || len(prefix) != 1 || string(prefix[0].Bytes()) != "prefix" {
		t.Fatalf("fallback did not recover pending prefix: %v", err)
	}
	if reader.StreamSpliceSource().Splicer != source {
		t.Fatal("drained read did not restore ownership eligibility")
	}
}
