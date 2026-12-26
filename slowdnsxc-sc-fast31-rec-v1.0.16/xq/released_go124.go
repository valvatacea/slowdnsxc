//go:build go1.24

package xq

import (
	"unsafe"
	"weak"
)

type releasedBuffer struct {
	ptr weak.Pointer[byte]
	cap int
}

func rememberReleased(r *releasedBuffer, b []byte) {
	if cap(b) == 0 {
		return
	}
	b = b[:cap(b)]
	r.ptr = weak.Make(&b[0])
	r.cap = cap(b)
}

func (r *releasedBuffer) take(minCap int) []byte {
	if r.cap < minCap {
		return nil
	}
	p := r.ptr.Value()
	if p == nil {
		r.cap = 0
		return nil
	}
	capVal := r.cap
	r.cap = 0
	return unsafe.Slice(p, capVal)
}
