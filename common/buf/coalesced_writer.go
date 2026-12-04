package buf

import (
	"io"
	"sync"
)

const coalescedChunkSize = 64 * 1024

var coalescedChunkPool = sync.Pool{New: func() any {
	return new([coalescedChunkSize]byte)
}}

// CoalescedStreamWriter marks a stream whose Write method can accept merged
// plaintext buffers. It lets NewWriter preserve statistics through wrapping.
type CoalescedStreamWriter interface {
	Writer
	CoalescedStreamWriter()
}

type coalescedCounterWriter struct{ writer io.Writer }

func (w *coalescedCounterWriter) WriteMultiBuffer(mb MultiBuffer) error {
	return WriteMultiBufferCoalesced(w.writer, mb)
}

// WriteMultiBufferCoalesced owns mb, writing a sole nonempty buffer directly
// and otherwise combining data in pooled chunks no larger than 64 KiB.
func WriteMultiBufferCoalesced(w io.Writer, mb MultiBuffer) error {
	defer ReleaseMulti(mb)
	var single *Buffer
	multiple := false
	for _, b := range mb {
		if b.IsEmpty() {
			continue
		}
		if single != nil {
			multiple = true
			break
		}
		single = b
	}
	if single == nil {
		return nil
	}
	if !multiple {
		return WriteAllBytes(w, single.Bytes(), nil)
	}
	chunk := coalescedChunkPool.Get().(*[coalescedChunkSize]byte)
	defer coalescedChunkPool.Put(chunk)
	used := 0
	for _, b := range mb {
		if b.IsEmpty() {
			continue
		}
		p := b.Bytes()
		for len(p) != 0 {
			n := copy(chunk[used:], p)
			used += n
			p = p[n:]
			if used == len(chunk) {
				if err := WriteAllBytes(w, chunk[:used], nil); err != nil {
					return err
				}
				used = 0
			}
		}
	}
	if used != 0 {
		return WriteAllBytes(w, chunk[:used], nil)
	}
	return nil
}
