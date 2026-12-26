package xq

import (
	"encoding/binary"
	"time"
)

type inflightChunk struct {
	seq     uint32
	data    []byte
	sentAt  time.Time
	missing bool
	resent  int
}

// Sender manages outbound queueing, cumulative+selective ACK tracking,
// RFC 6298 SRTT/RTTVAR/RTO estimation, RACK-style loss marking, and tail probes.
type Sender struct {
	cfg      Config
	nextSeq  uint32
	una      uint32
	pending  byteQueue
	inflight []inflightChunk
	hasRTT   bool
	srtt     time.Duration
	rttvar   time.Duration
	resent   int
}

func newSender(cfg Config) *Sender {
	return &Sender{
		cfg:  cfg,
		srtt: 200 * time.Millisecond,
	}
}

func (s *Sender) Write(p []byte) int  { return s.pending.write(p) }
func (s *Sender) Pending() int        { return s.pending.Buffered() }
func (s *Sender) Inflight() int       { return len(s.inflight) }
func (s *Sender) Idle() bool          { return s.pending.Buffered() == 0 && len(s.inflight) == 0 }
func (s *Sender) Resent() int         { return s.resent }
func (s *Sender) SRTT() time.Duration { return s.srtt }

func (s *Sender) sample(rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	if !s.hasRTT {
		s.srtt = rtt
		s.rttvar = rtt / 2
		s.hasRTT = true
		return
	}
	diff := s.srtt - rtt
	if diff < 0 {
		diff = -diff
	}
	s.rttvar = (3*s.rttvar + diff) / 4
	s.srtt = (7*s.srtt + rtt) / 8
}

func (s *Sender) rto() time.Duration {
	r := s.srtt + 4*s.rttvar
	if !s.hasRTT {
		r = s.srtt * 2
	}
	if r < 100*time.Millisecond {
		r = 100 * time.Millisecond
	}
	if r > 5*time.Second {
		r = 5 * time.Second
	}
	return r
}

func (s *Sender) deliver(ackSeq uint32, now time.Time) {
	kept := s.inflight[:0]
	for _, ch := range s.inflight {
		if seqDiff(ch.seq+uint32(len(ch.data)), ackSeq) <= 0 {
			if ch.resent == 0 && !now.IsZero() && now.After(ch.sentAt) {
				s.sample(now.Sub(ch.sentAt))
			}
			continue
		}
		kept = append(kept, ch)
	}
	s.inflight = kept
	if seqDiff(ackSeq, s.una) > 0 {
		s.una = ackSeq
	}
}

func (s *Sender) markMissing(highestSacked time.Time) {
	rackWait := s.srtt / 4
	if rackWait < 10*time.Millisecond {
		rackWait = 10 * time.Millisecond
	}
	for i := range s.inflight {
		ch := &s.inflight[i]
		if !ch.missing && highestSacked.Sub(ch.sentAt) >= rackWait {
			ch.missing = true
		}
	}
}

func (s *Sender) OnAck(ack uint16, sack []byte, now time.Time) {
	delta := int16(ack - uint16(s.una))
	if delta > 0 {
		s.deliver(s.una+uint32(delta), now)
	}
	if len(sack) < 1 {
		return
	}
	count := int(sack[0])
	off := 1
	var highestSent time.Time
	for i := 0; i < count && off+4 <= len(sack); i++ {
		rel := uint32(binary.BigEndian.Uint16(sack[off : off+2]))
		ln := uint32(binary.BigEndian.Uint16(sack[off+2 : off+4]))
		off += 4
		spStart := s.una + rel
		spEnd := spStart + ln
		kept := s.inflight[:0]
		for _, ch := range s.inflight {
			chEnd := ch.seq + uint32(len(ch.data))
			if seqDiff(ch.seq, spStart) >= 0 && seqDiff(chEnd, spEnd) <= 0 {
				if ch.resent == 0 && !now.IsZero() && now.After(ch.sentAt) {
					s.sample(now.Sub(ch.sentAt))
				}
				if ch.sentAt.After(highestSent) {
					highestSent = ch.sentAt
				}
				continue
			}
			kept = append(kept, ch)
		}
		s.inflight = kept
	}
	if !highestSent.IsZero() {
		s.markMissing(highestSent)
	}
}

func (s *Sender) tailProbe(now time.Time) (inflightChunk, bool) {
	if len(s.inflight) == 0 {
		return inflightChunk{}, false
	}
	ch := &s.inflight[len(s.inflight)-1]
	if now.Sub(ch.sentAt) < s.rto() {
		return inflightChunk{}, false
	}
	ch.sentAt = now
	ch.resent++
	s.resent++
	return *ch, true
}

func (s *Sender) nextWithLimit(maxLen int, now time.Time) (uint32, []byte, bool) {
	if maxLen <= 0 {
		return 0, nil, false
	}
	rto := s.rto()
	for i := range s.inflight {
		ch := &s.inflight[i]
		if len(ch.data) <= maxLen && (ch.missing || now.Sub(ch.sentAt) >= rto) {
			ch.missing = false
			ch.sentAt = now
			ch.resent++
			s.resent++
			return ch.seq, ch.data, true
		}
	}
	if s.pending.Buffered() > 0 && len(s.inflight) < s.cfg.Window {
		take := maxLen
		if take > s.pending.Buffered() {
			take = s.pending.Buffered()
		}
		buf := make([]byte, take)
		n := s.pending.read(buf)
		seq := s.nextSeq
		s.nextSeq += uint32(n)
		s.inflight = append(s.inflight, inflightChunk{
			seq:    seq,
			data:   buf[:n],
			sentAt: now,
		})
		return seq, buf[:n], true
	}
	if ch, ok := s.tailProbe(now); ok && len(ch.data) <= maxLen {
		return ch.seq, ch.data, true
	}
	return 0, nil, false
}
