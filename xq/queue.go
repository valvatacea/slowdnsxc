package xq

type byteQueue struct {
	buf      []byte
	head     int
	len      int
	released releasedBuffer
}

func (q *byteQueue) grow(need int) {
	newCap := len(q.buf) * 2
	if newCap < q.len+need {
		newCap = q.len + need
	}
	if newCap < 256 {
		newCap = 256
	}
	next := q.released.take(newCap)
	if cap(next) < newCap {
		next = make([]byte, newCap)
	} else {
		next = next[:newCap]
	}
	if q.len > 0 {
		copy(next, q.buf[q.head:q.head+q.len])
	}
	q.buf = next
	q.head = 0
}

func (q *byteQueue) write(p []byte) int {
	if len(p) == 0 {
		return 0
	}
	if q.head+q.len+len(p) > len(q.buf) {
		q.grow(len(p))
	}
	copy(q.buf[q.head+q.len:], p)
	q.len += len(p)
	return len(p)
}

func (q *byteQueue) read(p []byte) int {
	if q.len == 0 || len(p) == 0 {
		return 0
	}
	n := copy(p, q.buf[q.head:q.head+q.len])
	q.head += n
	q.len -= n
	if q.len == 0 {
		rememberReleased(&q.released, q.buf)
		q.buf = nil
		q.head = 0
	}
	return n
}

func (q *byteQueue) Buffered() int { return q.len }
