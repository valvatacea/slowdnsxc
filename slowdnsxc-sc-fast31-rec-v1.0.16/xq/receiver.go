package xq

import (
	"encoding/binary"
	"sort"
)

const maxSackRanges = 4

// Receiver performs ordered delivery, out-of-order buffering, and SACK generation.
type Receiver struct {
	nextSeq uint32
	inOrder byteQueue
	ooo     map[uint32][]byte
}

func newReceiver() *Receiver {
	return &Receiver{
		ooo: make(map[uint32][]byte),
	}
}

func (r *Receiver) OnChunk(seq uint32, data []byte) {
	if len(data) == 0 {
		return
	}
	if seq == r.nextSeq {
		r.inOrder.write(data)
		r.nextSeq += uint32(len(data))
		r.drain()
		return
	}
	if seqDiff(seq, r.nextSeq) > 0 {
		if _, exists := r.ooo[seq]; !exists {
			cp := make([]byte, len(data))
			copy(cp, data)
			r.ooo[seq] = cp
		}
	}
}

func (r *Receiver) drain() {
	for {
		chunk, ok := r.ooo[r.nextSeq]
		if !ok {
			return
		}
		delete(r.ooo, r.nextSeq)
		r.inOrder.write(chunk)
		r.nextSeq += uint32(len(chunk))
	}
}

func (r *Receiver) Read(p []byte) int {
	n := r.inOrder.read(p)
	r.drain()
	return n
}

func (r *Receiver) Buffered() int { return r.inOrder.Buffered() }
func (r *Receiver) HasGap() bool  { return len(r.ooo) > 0 }
func (r *Receiver) Ack() uint16   { return uint16(r.nextSeq) }

// AppendSack encodes up to maxSackRanges contiguous out-of-order byte ranges
// as [count(1B)] followed by [startOffset(uint16 BE), length(uint16 BE)] pairs
// relative to r.nextSeq.
func (r *Receiver) AppendSack(dst []byte) []byte {
	if len(r.ooo) == 0 {
		return dst
	}
	seqs := make([]uint32, 0, len(r.ooo))
	for seq := range r.ooo {
		if seqDiff(seq, r.nextSeq) > 0 {
			seqs = append(seqs, seq)
		}
	}
	if len(seqs) == 0 {
		return dst
	}
	sort.Slice(seqs, func(i, j int) bool { return seqDiff(seqs[i], seqs[j]) < 0 })

	type span struct{ start, end uint32 }
	var spans []span
	for _, s := range seqs {
		e := s + uint32(len(r.ooo[s]))
		if len(spans) > 0 && seqDiff(s, spans[len(spans)-1].end) <= 0 {
			if seqDiff(e, spans[len(spans)-1].end) > 0 {
				spans[len(spans)-1].end = e
			}
			continue
		}
		spans = append(spans, span{start: s, end: e})
		if len(spans) >= maxSackRanges {
			break
		}
	}

	var count byte
	startIdx := len(dst)
	dst = append(dst, 0)
	for _, sp := range spans {
		off := seqDiff(sp.start, r.nextSeq)
		ln := sp.end - sp.start
		if off <= 0 || off > 0xffff || ln == 0 || ln > 0xffff {
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint16(b[0:2], uint16(off))
		binary.BigEndian.PutUint16(b[2:4], uint16(ln))
		dst = append(dst, b[:]...)
		count++
	}
	if count == 0 {
		return dst[:startIdx]
	}
	dst[startIdx] = count
	return dst
}

func seqDiff(a, b uint32) int32 {
	return int32(a - b)
}
