package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
	"www.bamsoftware.com/git/dnstt.git/xq"
)

const (
	scXqMaxSessions    = 1024
	scXqDLFlagAck      = 0x00
	scXqDLFlagData     = 0x01
	scXqDLFlagSack     = 0x02
	scXqDLFlagReject   = 0x04
	scXqDLFlagMore     = 0x08
	scXqDefaultWindow  = 512
	scXqMinUplinkOOO   = 2048
	scXqDefaultParkMs  = 100
	scXqDefaultRTO     = 200 * time.Millisecond
	scXqMinRTO         = 100 * time.Millisecond
	scXqMaxRTO         = 1200 * time.Millisecond
	scXqMaxBackoffRTO  = 4800 * time.Millisecond
	scXqMaxResent      = 10
	scXqRackReorder    = 25 * time.Millisecond
	scXqTLPMinWait     = 120 * time.Millisecond
	scXqMaxDLChunkData = 170 // 5B header + 170B payload = 175B wire (pcap-verified 0x09 frames)
	scXqMinDLChunkData = 16
	scXqMaxSackBytes   = 255
)

type scXqConfig struct {
	enabled bool
	debug   bool
	window  int
	parkMs  int
	parkMax int
	stallS  int
	dataAck bool
	moreMin int
	dlMask  string // "raw" (default, sc-fast31 wire format), "seed", "echo", "off"
}

var (
	scXqCfg      scXqConfig
	scXqMu       sync.Mutex
	scXqEP       *xq.Endpoint
	scXqSessions = make(map[turbotunnel.ClientID]*scXqSession)
	scXqPrivKey  []byte
	scXqUpstream string
	scXqNextConv uint32
	scXqSeedSeq  uint32
)

func scXqEnvInt(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return n
}

func scXqEnvBool(name string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "on", "yes", "true":
		return true
	case "0", "off", "no", "false":
		return false
	default:
		return def
	}
}

// Mesin XQ (sc-fast31, SLOWDNS_XQ, bawaan auto/nyala).
//
// Menangani query berlabel "0" untuk 1FTunnel baru sementara klien lama,
// HTTP Custom, dan dnstt standar tetap lewat KCP/TurboTunnel.

// scXqEnvMode mengikuti aturan setup-autoscript-compat.sh:
// "" | "auto" | "1" | "on" | "true" | "yes" => aktif;
// "0" | "off" | "no" | "false" => nonaktif.
func scXqEnvMode(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "", "auto", "1", "on", "yes", "true":
		return true
	case "0", "off", "no", "false":
		return false
	default:
		return true
	}
}

func scXqEnvDLMask(name string) string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "seed":
		return "seed"
	case "echo", "same":
		return "echo"
	case "off", "none", "0", "plain":
		return "off"
	default:
		return "raw"
	}
}

// scXqStart loads SLOWDNS_XQ and SC_XQ_* settings at startup and stores
// server credentials for spawning Noise/smux sessions on XQ label-0 clients.
func scXqStart(privkey []byte, upstream string) {
	scXqCfg = scXqConfig{
		enabled: scXqEnvMode("SLOWDNS_XQ"),
		debug:   scXqEnvBool("SC_XQ_DEBUG", false),
		window:  scXqEnvInt("SC_XQ_WINDOW", scXqDefaultWindow),
		parkMs:  scXqEnvInt("SC_XQ_PARK_MS", scXqDefaultParkMs),
		parkMax: scXqEnvInt("SC_XQ_PARK_MAX", 8),
		stallS:  scXqEnvInt("SC_XQ_STALL_S", 30),
		dataAck: scXqEnvBool("SC_XQ_DATA_ACK", true),
		moreMin: scXqEnvInt("SC_XQ_MORE_MIN", 1),
		dlMask:  scXqEnvDLMask("SC_XQ_DL_MASK"),
	}
	scXqMu.Lock()
	scXqPrivKey = append([]byte(nil), privkey...)
	scXqUpstream = upstream
	if scXqCfg.enabled {
		scXqEP = scXqNewEndpoint()
		scXqSessions = make(map[turbotunnel.ClientID]*scXqSession)
	}
	scXqMu.Unlock()
	if !scXqCfg.enabled {
		return
	}
	log.Printf("XQ (label 0): jendela %d chunk, parkir %v maks %d, stall %ds, dl-mode=%s",
		scXqCfg.window, time.Duration(scXqCfg.parkMs)*time.Millisecond, scXqCfg.parkMax, scXqCfg.stallS, scXqCfg.dlMask)
}

func scXqNewEndpoint() *xq.Endpoint {
	win := scXqCfg.window
	if win <= 0 {
		win = scXqDefaultWindow
	}
	return xq.NewEndpoint(xq.Config{Window: win})
}

// scXqIsLabel0Query mengecek apakah query tunnel memakai label "0" tepat
// sebelum domain tunnel (mendukung domain utama maupun alias via scTrimTunnelDomain).
func scXqIsLabel0Query(query *dns.Message, domain dns.Name) bool {
	if query == nil || len(query.Question) != 1 {
		return false
	}
	prefix, ok := scTrimTunnelDomain(query.Question[0].Name, domain)
	if !ok {
		return false
	}
	_, ok = xq.StripLabel(prefix)
	return ok
}

// scXqDecodeUplinkRaw strips the 8-byte ClientID and 1-byte SplitMix64 seed,
// unmasks the remaining bytes in a copy, and returns both the raw unmasked
// slice (needed for dynamic 0x12/0x13 SACK bitmaps) and the parsed XQ packet.
func scXqDecodeUplinkRaw(payload []byte) (turbotunnel.ClientID, byte, []byte, xq.Packet, bool) {
	var cid turbotunnel.ClientID
	if len(payload) < len(cid)+1+xq.HeaderLen(0) {
		return cid, 0, nil, xq.Packet{}, false
	}
	copy(cid[:], payload[:len(cid)])
	seed := payload[len(cid)]
	unmasked := make([]byte, len(payload)-len(cid)-1)
	copy(unmasked, payload[len(cid)+1:])
	xq.Unmask(seed, unmasked)
	pkt, ok := xq.Parse(unmasked)
	if !ok {
		return cid, seed, unmasked, xq.Packet{}, false
	}
	return cid, seed, unmasked, pkt, true
}

// scXqDecodeUplink strips the 8-byte ClientID and 1-byte SplitMix64 seed,
// unmasks the remaining bytes in a copy, and parses the XQ packet header.
func scXqDecodeUplink(payload []byte) (turbotunnel.ClientID, byte, xq.Packet, bool) {
	cid, seed, _, pkt, ok := scXqDecodeUplinkRaw(payload)
	return cid, seed, pkt, ok
}

// scXqExtractSackBitmap parses the pcap-verified 1FTunnel uplink SACK header:
// [flags] [ext:2B BE] [base:2B BE] [bmLen:1B] [sackBase:2B BE] [bitmap:bmLen B].
func scXqExtractSackBitmap(raw []byte) (uint16, []byte, bool) {
	if len(raw) < 8 {
		return 0, nil, false
	}
	flags := raw[0]
	if flags != 0x12 && flags != 0x13 {
		return 0, nil, false
	}
	bmLen := int(raw[5])
	if bmLen <= 0 || 8+bmLen > len(raw) {
		return 0, nil, false
	}
	sackBase := uint16(raw[6])<<8 | uint16(raw[7])
	return sackBase, raw[8 : 8+bmLen], true
}

type scXqDLChunk struct {
	idx    uint16
	data   []byte
	sentAt time.Time
	resent int
}

// scXqSession bridges one ClientID's XQ endpoint to a Noise/smux stream loop.
type scXqSession struct {
	cid             turbotunnel.ClientID
	conv            uint32
	ep              *xq.Endpoint
	mu              sync.Mutex
	route           int
	routeSet        bool
	rxBuf           bytes.Buffer
	rxCond          *sync.Cond
	rxDeadline      time.Time
	txDeadline      time.Time
	lastSeen        time.Time
	nextChunkIdx    uint16
	hasChunkIdx     bool
	seenChunks      map[uint16][]byte
	dlNextIdx       uint16
	dlQueue         []scXqDLChunk
	dlInflight      []scXqDLChunk
	srtt            time.Duration
	rttvar          time.Duration
	rto             time.Duration
	maxAckedIdx     uint16
	hasAckedIdx     bool
	hasClientAck    bool
	lastAckedSentAt time.Time
	txReady         chan struct{}
	parked          atomic.Int32
	closedCh        chan struct{}
	closeOnce       sync.Once
	closed          bool
}

func newScXqSession(cid turbotunnel.ClientID, now time.Time) *scXqSession {
	s := &scXqSession{
		cid:        cid,
		conv:       atomic.AddUint32(&scXqNextConv, 1),
		ep:         scXqNewEndpoint(),
		route:      scRouteSSH,
		lastSeen:   now,
		seenChunks: make(map[uint16][]byte),
		rto:        scXqDefaultRTO,
		txReady:    make(chan struct{}),
		closedCh:   make(chan struct{}),
	}
	s.rxCond = sync.NewCond(&s.mu)
	return s
}

func (s *scXqSession) setRouteOnce(route int) {
	s.mu.Lock()
	if !s.routeSet {
		s.route = route
		s.routeSet = true
	}
	s.mu.Unlock()
}

func (s *scXqSession) getRoute() int {
	s.mu.Lock()
	r := s.route
	s.mu.Unlock()
	return r
}

func (s *scXqSession) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.rxBuf.Len() == 0 {
		if s.closed {
			return 0, io.EOF
		}
		if !s.rxDeadline.IsZero() {
			wait := time.Until(s.rxDeadline)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.AfterFunc(wait, func() {
				s.mu.Lock()
				s.rxCond.Broadcast()
				s.mu.Unlock()
			})
			s.rxCond.Wait()
			timer.Stop()
			continue
		}
		s.rxCond.Wait()
	}
	return s.rxBuf.Read(p)
}

func (s *scXqSession) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	mode := scXqCfg.dlMask
	if mode == "" || mode == "raw" {
		// Preserve per-Write chunk boundaries (e.g. Noise 2B length header in chunk 0,
		// body in chunk 1), splitting only oversized writes for the 170B pcap limit.
		for rem := p; len(rem) > 0; {
			take := len(rem)
			if take > scXqMaxDLChunkData {
				take = scXqMaxDLChunkData
			}
			cp := make([]byte, take)
			copy(cp, rem[:take])
			s.dlQueue = append(s.dlQueue, scXqDLChunk{
				idx:  s.dlNextIdx,
				data: cp,
			})
			s.dlNextIdx++
			rem = rem[take:]
		}
	} else {
		s.ep.Sender.Write(p)
	}
	s.signalTXLocked()
	s.mu.Unlock()
	return len(p), nil
}

func (s *scXqSession) signalTXLocked() {
	if s.txReady != nil {
		close(s.txReady)
	}
	s.txReady = make(chan struct{})
}

func (s *scXqSession) hasDLReadyLocked() bool {
	mode := scXqCfg.dlMask
	if mode == "" || mode == "raw" {
		return len(s.dlQueue) > 0
	}
	return s.ep.Sender.Pending() > 0 || s.ep.Sender.Inflight() > 0
}

func (s *scXqSession) hasDLReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasDLReadyLocked()
}

func (s *scXqSession) hasOutOfOrder() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seenChunks) > 0
}

func (s *scXqSession) waitForTX(timeout time.Duration) bool {
	s.mu.Lock()
	if s.hasDLReadyLocked() {
		s.mu.Unlock()
		return true
	}
	if s.closed || timeout <= 0 {
		s.mu.Unlock()
		return false
	}
	ready := s.txReady
	closedCh := s.closedCh
	s.mu.Unlock()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ready:
		return true
	case <-closedCh:
		return false
	case <-timer.C:
		return false
	}
}

func (s *scXqSession) signalClosed() {
	s.closeOnce.Do(func() {
		if s.closedCh != nil {
			close(s.closedCh)
		}
	})
}

func (s *scXqSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.rxCond.Broadcast()
	s.mu.Unlock()
	s.signalClosed()

	scXqMu.Lock()
	if cur, ok := scXqSessions[s.cid]; ok && cur == s {
		delete(scXqSessions, s.cid)
	}
	scXqMu.Unlock()
	return nil
}

func (s *scXqSession) LocalAddr() net.Addr  { return turbotunnel.DummyAddr{} }
func (s *scXqSession) RemoteAddr() net.Addr { return s.cid }

func (s *scXqSession) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.rxDeadline = t
	s.txDeadline = t
	s.rxCond.Broadcast()
	s.mu.Unlock()
	return nil
}

func (s *scXqSession) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.rxDeadline = t
	s.rxCond.Broadcast()
	s.mu.Unlock()
	return nil
}

func (s *scXqSession) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.txDeadline = t
	s.mu.Unlock()
	return nil
}

func (s *scXqSession) updateRTTLocked(ch scXqDLChunk, now time.Time) {
	if ch.sentAt.IsZero() {
		return
	}
	// Karn's algorithm: only sample RTT and advance RACK reference from non-retransmitted chunks.
	if ch.resent > 0 {
		return
	}
	if !s.hasAckedIdx || int16(ch.idx-s.maxAckedIdx) > 0 {
		s.maxAckedIdx = ch.idx
		s.hasAckedIdx = true
	}
	if ch.sentAt.After(s.lastAckedSentAt) {
		s.lastAckedSentAt = ch.sentAt
	}
	sample := now.Sub(ch.sentAt)
	if sample <= 0 {
		return
	}
	if s.srtt == 0 {
		s.srtt = sample
		s.rttvar = sample / 2
	} else {
		diff := s.srtt - sample
		if diff < 0 {
			diff = -diff
		}
		s.rttvar = (3*s.rttvar + diff) / 4
		s.srtt = (7*s.srtt + sample) / 8
	}
	rto := s.srtt + 4*s.rttvar
	if rto < scXqMinRTO {
		rto = scXqMinRTO
	} else if rto > scXqMaxRTO {
		rto = scXqMaxRTO
	}
	s.rto = rto
}

func (s *scXqSession) ackDLChunksLocked(ack uint16, now time.Time) {
	if ack != 0 {
		s.hasClientAck = true
	}
	if len(s.dlInflight) == 0 || (!s.hasClientAck && ack == 0) {
		return
	}
	kept := s.dlInflight[:0]
	for _, ch := range s.dlInflight {
		if int16(ack-ch.idx) > 0 {
			s.updateRTTLocked(ch, now)
			continue
		}
		kept = append(kept, ch)
	}
	s.dlInflight = kept
}

func (s *scXqSession) sackDLChunksLocked(sackBase uint16, bitmap []byte, now time.Time) {
	if len(s.dlInflight) == 0 || len(bitmap) == 0 {
		return
	}
	maxBits := len(bitmap) * 8
	kept := s.dlInflight[:0]
	for _, ch := range s.dlInflight {
		off := int(int16(ch.idx - sackBase))
		if off >= 0 && off < maxBits && bitmap[off/8]&(1<<uint(off%8)) != 0 {
			s.updateRTTLocked(ch, now)
			continue
		}
		kept = append(kept, ch)
	}
	s.dlInflight = kept
}

// buildSackBitmapLocked encodes out-of-order uplink chunks in seenChunks as a
// compact LSB-first bitmap starting at sackBase = ack + 1 (verified from pcap
// frames 0x02 and 0x03).
func (s *scXqSession) buildSackBitmapLocked(ack uint16, maxBmBytes int) (uint16, []byte) {
	if len(s.seenChunks) == 0 || maxBmBytes <= 0 {
		return 0, nil
	}
	sackBase := ack + 1
	maxBits := maxBmBytes * 8
	var bm [scXqMaxSackBytes]byte
	if maxBmBytes > len(bm) {
		maxBmBytes = len(bm)
		maxBits = maxBmBytes * 8
	}
	highestByte := -1
	for idx := range s.seenChunks {
		off := int(int16(idx - sackBase))
		if off < 0 || off >= maxBits {
			continue
		}
		b := off / 8
		bm[b] |= 1 << uint(off%8)
		if b > highestByte {
			highestByte = b
		}
	}
	if highestByte < 0 {
		return 0, nil
	}
	out := make([]byte, highestByte+1)
	copy(out, bm[:highestByte+1])
	return sackBase, out
}

func scXqBackoff(base time.Duration, resent int) time.Duration {
	if resent <= 0 {
		return base
	}
	shift := resent
	if shift > 4 {
		shift = 4
	}
	d := base << uint(shift)
	if d > scXqMaxBackoffRTO {
		return scXqMaxBackoffRTO
	}
	return d
}

func (s *scXqSession) pickRetransmitLocked(now time.Time) (int, bool) {
	if len(s.dlInflight) == 0 {
		return -1, false
	}
	rto := s.rto
	if rto <= 0 {
		rto = scXqDefaultRTO
	}
	rackWin := scXqRackReorder
	if s.srtt > 0 && s.srtt/4 > rackWin {
		rackWin = s.srtt / 4
	}
	if s.rttvar > rackWin {
		rackWin = s.rttvar
	}
	// Pass 1: RACK — retransmit chunks sent before lastAckedSentAt - rackWin
	// whose index is strictly older than maxAckedIdx.
	if s.hasAckedIdx && !s.lastAckedSentAt.IsZero() {
		for i := range s.dlInflight {
			ch := &s.dlInflight[i]
			if ch.sentAt.IsZero() || ch.resent >= scXqMaxResent {
				continue
			}
			wait := scXqBackoff(rackWin, ch.resent)
			if int16(s.maxAckedIdx-ch.idx) > 0 &&
				s.lastAckedSentAt.Sub(ch.sentAt) >= wait &&
				now.Sub(ch.sentAt) >= wait {
				return i, true
			}
		}
	}
	// Pass 2: RTO fallback with exponential backoff.
	for i := range s.dlInflight {
		ch := &s.dlInflight[i]
		if ch.sentAt.IsZero() || ch.resent >= scXqMaxResent {
			continue
		}
		if now.Sub(ch.sentAt) >= scXqBackoff(rto, ch.resent) {
			return i, true
		}
	}
	// Pass 3: TLP when no new data is queued.
	if len(s.dlQueue) == 0 {
		tlpWait := scXqTLPMinWait
		if s.srtt > 0 && 2*s.srtt > tlpWait {
			tlpWait = 2 * s.srtt
		}
		oldestIdx := -1
		var oldestTime time.Time
		for i := range s.dlInflight {
			ch := &s.dlInflight[i]
			if ch.sentAt.IsZero() || ch.resent >= scXqMaxResent {
				continue
			}
			if oldestIdx < 0 || ch.sentAt.Before(oldestTime) {
				oldestIdx = i
				oldestTime = ch.sentAt
			}
		}
		if oldestIdx >= 0 && now.Sub(oldestTime) >= scXqBackoff(tlpWait, s.dlInflight[oldestIdx].resent) {
			return oldestIdx, true
		}
	}
	return -1, false
}

// ingestUplink feeds decoded XQ uplink bytes into the ordered stream buffer.
// Standard FlagData packets go through xq.Endpoint.HandlePacket; 1FTunnel 0x11
// frames carry a 16-bit chunk index in Ack and cumulative downlink ACK in Base;
// 0x12/0x13 frames carry dynamic-length downlink SACK bitmaps.
func (s *scXqSession) ingestUplink(pkt xq.Packet, now time.Time) int {
	return s.ingestUplinkRaw(nil, pkt, now)
}

func (s *scXqSession) ingestUplinkRaw(raw []byte, pkt xq.Packet, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0
	}
	s.lastSeen = now
	if pkt.Flags&xq.FlagReset != 0 {
		s.closed = true
		s.rxCond.Broadcast()
		s.signalClosed()
		return 0
	}
	s.ackDLChunksLocked(pkt.Base, now)
	if len(raw) > 0 && (raw[0] == 0x12 || raw[0] == 0x13) {
		sackBase, bm, ok := scXqExtractSackBitmap(raw)
		if !ok {
			return 0
		}
		s.sackDLChunksLocked(sackBase, bm, now)
		if raw[0] == 0x13 {
			trailOff := 8 + len(bm)
			if trailOff+2 < len(raw) {
				idx := uint16(raw[trailOff])<<8 | uint16(raw[trailOff+1])
				written := s.ingestUplinkChunkLocked(idx, raw[trailOff+2:])
				if written > 0 {
					s.rxCond.Broadcast()
				}
				return written
			}
		}
		return 0
	}
	written := 0
	if pkt.Flags&xq.FlagData != 0 {
		s.ep.HandlePacket(pkt, now)
		buf := make([]byte, s.ep.Receiver.Buffered())
		if len(buf) > 0 {
			n := s.ep.Receiver.Read(buf)
			if n > 0 {
				s.rxBuf.Write(buf[:n])
				written += n
			}
		}
	} else if len(pkt.Data) > 0 {
		// 1FTunnel uplink (flags=0x11) carries chunk index in the 2B Ack slot.
		written = s.ingestUplinkChunkLocked(pkt.Ack, pkt.Data)
	} else if pkt.Flags&xq.FlagAck != 0 {
		s.ep.Sender.OnAck(pkt.Ack, nil, now)
	}
	if written > 0 {
		s.rxCond.Broadcast()
	}
	return written
}

func (s *scXqSession) ingestUplinkChunkLocked(idx uint16, data []byte) int {
	if len(data) == 0 {
		return 0
	}
	written := 0
	if !s.hasChunkIdx {
		s.hasChunkIdx = true
		s.nextChunkIdx = 0
	}
	if int16(idx-s.nextChunkIdx) == 0 {
		s.rxBuf.Write(data)
		written += len(data)
		s.nextChunkIdx++
		for {
			next, ok := s.seenChunks[s.nextChunkIdx]
			if !ok {
				break
			}
			delete(s.seenChunks, s.nextChunkIdx)
			s.rxBuf.Write(next)
			written += len(next)
			s.nextChunkIdx++
		}
	} else if int16(idx-s.nextChunkIdx) > 0 {
		win := scXqCfg.window
		if win <= 0 {
			win = scXqDefaultWindow
		}
		oooCap := win
		if oooCap < scXqMinUplinkOOO {
			oooCap = scXqMinUplinkOOO
		}
		if _, exists := s.seenChunks[idx]; !exists && len(s.seenChunks) < oooCap {
			cp := make([]byte, len(data))
			copy(cp, data)
			s.seenChunks[idx] = cp
		}
	}
	return written
}

// buildDownlink serializes the next XQ response frame according to SC_XQ_DL_MASK.
func (s *scXqSession) buildDownlink(base uint16, maxWire int, now time.Time) (byte, []byte, bool) {
	seed, wire, _, _, _, ok := s.buildDownlinkDetail(base, 0, maxWire, now)
	return seed, wire, ok
}

func encodeRawDownlinkFrame(ack uint16, hasSack bool, sackBase uint16, sackBM []byte, hasData bool, chIdx uint16, data []byte, more bool) []byte {
	flags := byte(scXqDLFlagAck)
	size := 3
	if hasSack && len(sackBM) > 0 {
		flags |= scXqDLFlagSack
		size += 3 + len(sackBM)
	}
	if hasData {
		flags |= scXqDLFlagData
		if more {
			flags |= scXqDLFlagMore
		}
		size += 2 + len(data)
	}
	wire := make([]byte, size)
	wire[0] = flags
	wire[1] = byte(ack >> 8)
	wire[2] = byte(ack)
	off := 3
	if flags&scXqDLFlagSack != 0 {
		wire[off] = byte(len(sackBM))
		wire[off+1] = byte(sackBase >> 8)
		wire[off+2] = byte(sackBase)
		copy(wire[off+3:], sackBM)
		off += 3 + len(sackBM)
	}
	if flags&scXqDLFlagData != 0 {
		wire[off] = byte(chIdx >> 8)
		wire[off+1] = byte(chIdx)
		copy(wire[off+2:], data)
	}
	return wire
}

func (s *scXqSession) buildRawDownlinkLocked(maxWire int, now time.Time) ([]byte, int, int, bool) {
	if s.closed || maxWire < 3 {
		return nil, 0, 0, false
	}
	ack := s.nextChunkIdx
	if !s.hasChunkIdx {
		ack = s.ep.Receiver.Ack()
	}
	win := scXqCfg.window
	if win <= 0 {
		win = scXqDefaultWindow
	}
	maxSack := maxWire - 6
	if maxSack > scXqMaxSackBytes {
		maxSack = scXqMaxSackBytes
	}
	sackBase, sackBM := s.buildSackBitmapLocked(ack, maxSack)
	hasSack := len(sackBM) > 0
	availNoSack := maxWire - 5
	availWithSack := availNoSack
	if hasSack {
		availWithSack = maxWire - (5 + 3 + len(sackBM))
	}

	// 1. Prioritize RACK / RTO / TLP retransmissions.
	if ri, ok := s.pickRetransmitLocked(now); ok {
		ch := &s.dlInflight[ri]
		if hasSack && len(ch.data) <= availWithSack {
			ch.sentAt = now
			ch.resent++
			more := len(s.dlQueue) > 0
			return encodeRawDownlinkFrame(ack, true, sackBase, sackBM, true, ch.idx, ch.data, more),
				len(s.dlQueue), len(s.dlInflight), true
		}
		if len(ch.data) <= availNoSack {
			ch.sentAt = now
			ch.resent++
			more := len(s.dlQueue) > 0
			return encodeRawDownlinkFrame(ack, false, 0, nil, true, ch.idx, ch.data, more),
				len(s.dlQueue), len(s.dlInflight), true
		}
	}

	// 2. Send new data from dlQueue with dynamic splitting for small MTU/EDNS=0 answers.
	if len(s.dlQueue) > 0 && len(s.dlInflight) < win {
		ch := s.dlQueue[0]
		useSack := hasSack && len(ch.data) <= availWithSack
		avail := availNoSack
		if useSack {
			avail = availWithSack
		}
		if avail > scXqMaxDLChunkData {
			avail = scXqMaxDLChunkData
		}
		if avail > 0 && (len(ch.data) <= avail || avail >= scXqMinDLChunkData) {
			if len(ch.data) > avail {
				head := make([]byte, avail)
				copy(head, ch.data[:avail])
				tail := scXqDLChunk{
					idx:  ch.idx + 1,
					data: append([]byte(nil), ch.data[avail:]...),
				}
				ch.data = head
				s.dlQueue[0] = tail
				for i := 1; i < len(s.dlQueue); i++ {
					s.dlQueue[i].idx++
				}
				s.dlNextIdx++
			} else {
				s.dlQueue = s.dlQueue[1:]
			}
			ch.sentAt = now
			s.dlInflight = append(s.dlInflight, ch)
			more := len(s.dlQueue) > 0
			return encodeRawDownlinkFrame(ack, useSack, sackBase, sackBM, true, ch.idx, ch.data, more),
				len(s.dlQueue), len(s.dlInflight), true
		}
	}

	// 3. Emit bare SACK (0x02) immediately when OOO chunks exist, else bare ACK (0x00).
	if hasSack {
		return encodeRawDownlinkFrame(ack, true, sackBase, sackBM, false, 0, nil, false),
			len(s.dlQueue), len(s.dlInflight), true
	}
	return encodeRawDownlinkFrame(ack, false, 0, nil, false, 0, nil, false),
		len(s.dlQueue), len(s.dlInflight), true
}

func (s *scXqSession) buildDownlinkDetail(base uint16, inSeed byte, maxWire int, now time.Time) (byte, []byte, []byte, int, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mode := scXqCfg.dlMask
	if mode == "" {
		mode = "raw"
	}
	if mode == "raw" {
		wire, pending, inflight, ok := s.buildRawDownlinkLocked(maxWire, now)
		if !ok {
			return 0, nil, nil, pending, inflight, false
		}
		previewLen := len(wire)
		if previewLen > 16 {
			previewLen = 16
		}
		preview := make([]byte, previewLen)
		copy(preview, wire[:previewLen])
		return 0, wire, preview, pending, inflight, true
	}

	seedBytes := 0
	if mode == "seed" {
		seedBytes = 1
	}
	if s.closed || maxWire < seedBytes+xq.HeaderLen(xq.FlagAck) {
		return 0, nil, nil, 0, 0, false
	}
	maxInner := maxWire - seedBytes
	raw, ok := s.ep.Build(nil, base, maxInner, true, now)
	if !ok {
		return 0, nil, nil, s.ep.Sender.Pending(), s.ep.Sender.Inflight(), false
	}
	if s.hasChunkIdx && len(raw) > 0 && raw[0]&xq.FlagAck != 0 {
		ackOff := xq.HeaderLen(raw[0]) - 2
		if ackOff >= 0 && ackOff+2 <= len(raw) {
			raw[ackOff] = byte(s.nextChunkIdx >> 8)
			raw[ackOff+1] = byte(s.nextChunkIdx)
		}
	}
	pending := s.ep.Sender.Pending()
	inflight := s.ep.Sender.Inflight()
	if pending > 0 {
		xq.SetMore(raw, true)
	}
	previewLen := len(raw)
	if previewLen > 16 {
		previewLen = 16
	}
	preview := make([]byte, previewLen)
	copy(preview, raw[:previewLen])

	switch mode {
	case "off":
		return 0, raw, preview, pending, inflight, true
	case "echo":
		xq.Mask(inSeed, raw)
		return inSeed, raw, preview, pending, inflight, true
	default:
		seed := byte(atomic.AddUint32(&scXqSeedSeq, 1))
		xq.Mask(seed, raw)
		wire := make([]byte, 1+len(raw))
		wire[0] = seed
		copy(wire[1:], raw)
		return seed, wire, preview, pending, inflight, true
	}
}

func scXqSendWire(dnsConn net.PacketConn, addr net.Addr, resp *dns.Message, wire []byte, dupKey uint64) {
	if dnsConn == nil || resp == nil || len(resp.Question) != 1 {
		scDupForget(dupKey)
		return
	}
	answers, err := dns.TunnelAnswers(resp.Question[0], responseTTL, wire)
	if err != nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: encode answer qtype=%d len=%dB: %v", resp.Question[0].Type, len(wire), err)
		}
		scDupForget(dupKey)
		return
	}
	resp.Answer = answers
	buf, err := scResponseWireFormat(resp)
	if err != nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: WireFormat: %v", err)
		}
		scDupForget(dupKey)
		return
	}
	if len(buf) > maxUDPPayload {
		buf = buf[:maxUDPPayload]
		buf[2] |= 0x02 // TC = 1
	}
	scDupAnswered(dupKey, buf)
	if _, err := dnsConn.WriteTo(buf, addr); err != nil && scXqCfg.debug {
		log.Printf("XQ debug: WriteTo: %v", err)
	}
}

func scXqSweepStaleLocked(now time.Time) {
	if scXqCfg.stallS <= 0 {
		return
	}
	maxIdle := time.Duration(scXqCfg.stallS) * time.Second
	for cid, s := range scXqSessions {
		s.mu.Lock()
		idle := now.Sub(s.lastSeen)
		closed := s.closed
		if closed || idle > maxIdle {
			s.closed = true
			s.rxCond.Broadcast()
			s.signalClosed()
			delete(scXqSessions, cid)
		}
		s.mu.Unlock()
	}
}

func scXqGetOrCreateSession(cid turbotunnel.ClientID, now time.Time) (*scXqSession, bool) {
	scXqMu.Lock()
	defer scXqMu.Unlock()
	if s, ok := scXqSessions[cid]; ok {
		if scXqCfg.stallS > 0 {
			s.mu.Lock()
			stalled := now.Sub(s.lastSeen) > time.Duration(scXqCfg.stallS)*time.Second
			if stalled {
				s.closed = true
				s.rxCond.Broadcast()
				s.signalClosed()
			}
			s.mu.Unlock()
			if stalled {
				delete(scXqSessions, cid)
			} else {
				return s, false
			}
		} else {
			return s, false
		}
	}
	if len(scXqSessions) >= scXqMaxSessions {
		scXqSweepStaleLocked(now)
	}
	if len(scXqSessions) >= scXqMaxSessions {
		return nil, false
	}
	s := newScXqSession(cid, now)
	scXqSessions[cid] = s
	return s, true
}

func scXqDispatchStream(s *scXqSession, stream *smux.Stream, upstream, clientID string) error {
	if s.getRoute() == scRouteXray {
		return scHandleXrayStream(stream, s.conv, clientID)
	}
	return scHandleSSHStream(stream, upstream, s.conv, clientID)
}

func scXqServeSession(s *scXqSession, privkey []byte, upstream string) {
	defer s.Close()
	if len(privkey) == 0 {
		return
	}
	handshakeDeadline := time.Now().Add(scHandshakeTimeout)
	_ = s.SetReadDeadline(handshakeDeadline)
	rw, err := noise.NewServer(s, privkey)
	if err != nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: session %x noise handshake: %v", s.cid[:4], scHandshakeError(err, handshakeDeadline))
		}
		return
	}
	_ = s.SetReadDeadline(time.Time{})

	smuxConfig := smux.DefaultConfig()
	smuxConfig.Version = 2
	smuxConfig.KeepAliveTimeout = idleTimeout
	smuxConfig.MaxStreamBuffer = 1 * 1024 * 1024
	sess, err := smux.Server(rw, smuxConfig)
	if err != nil {
		log.Printf("XQ session %08x opening smux server: %v", s.conv, err)
		return
	}
	defer sess.Close()

	clientID := fmt.Sprintf("%x", s.cid[:])
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				continue
			}
			return
		}
		log.Printf("XQ begin stream %08x:%d", s.conv, stream.ID())
		go func() {
			defer func() {
				log.Printf("XQ end stream %08x:%d", s.conv, stream.ID())
				stream.Close()
			}()
			if err := scXqDispatchStream(s, stream, upstream, clientID); err != nil {
				log.Printf("XQ stream %08x:%d dispatch: %v", s.conv, stream.ID(), err)
			}
		}()
	}
}

// scXqHandleQuery intercepts label-"0" XQ queries in recvLoop, unmasks and
// delivers uplink data to the per-ClientID session, and responds directly with
// an XQ downlink packet (unmasked sc-fast31 wire format by default).
func scXqHandleQuery(dnsConn net.PacketConn, addr net.Addr, query, resp *dns.Message, domain dns.Name, payload []byte, size int, dupKey uint64) bool {
	if !scXqCfg.enabled || !scXqIsLabel0Query(query, domain) {
		scDupForget(dupKey)
		return false
	}
	if resp == nil || len(resp.Question) != 1 || resp.Rcode() != dns.RcodeNoError {
		scDupForget(dupKey)
		return false
	}
	now := time.Now()
	cid, seed, raw, pkt, ok := scXqDecodeUplinkRaw(payload)
	if !ok {
		if scXqCfg.debug {
			log.Printf("XQ debug: query=%s payload=%dB gagal decode/parse", query.Question[0].Name, len(payload))
		}
		if len(payload) == 0 {
			scDupForget(dupKey)
			return false
		}
		if scXqCfg.dlMask == "" || scXqCfg.dlMask == "raw" {
			scXqSendWire(dnsConn, addr, resp, []byte{scXqDLFlagReject, 0x00, 0x00}, dupKey)
			return true
		}
		scDupForget(dupKey)
		return false
	}
	route := scQueryRoute(query, domain)
	if route == scRouteRefused {
		scXqSendWire(dnsConn, addr, resp, []byte{scXqDLFlagReject, 0x00, 0x00}, dupKey)
		return true
	}
	sess, created := scXqGetOrCreateSession(cid, now)
	if sess == nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: cid=%x sesi penuh (%d)", cid[:4], scXqMaxSessions)
		}
		scXqSendWire(dnsConn, addr, resp, []byte{scXqDLFlagReject, 0x00, 0x00}, dupKey)
		return true
	}
	sess.setRouteOnce(route)
	if created {
		if scXqCfg.debug {
			log.Printf("XQ debug: begin session %08x cid=%x route=%d", sess.conv, cid[:4], route)
		}
		go scXqServeSession(sess, scXqPrivKey, scXqUpstream)
	}
	if pkt.Flags&xq.FlagReset != 0 {
		_ = sess.Close()
		if scXqCfg.debug {
			log.Printf("XQ debug: cid=%x reset", cid[:4])
		}
		scXqSendWire(dnsConn, addr, resp, []byte{scXqDLFlagReject, 0x00, 0x00}, dupKey)
		return true
	}
	rxBytes := sess.ingestUplinkRaw(raw, pkt, now)

	nameLen := 1
	for _, label := range resp.Question[0].Name {
		nameLen += len(label) + 1
	}
	maxWire := dns.TunnelCapacity(resp.Question[0].Type, size, nameLen)
	if maxWire < 5 {
		maxWire = 5
	}

	respond := func(inRaw []byte, waited bool) {
		outSeed, wire, outPrev, pending, inflight, hasResp := sess.buildDownlinkDetail(pkt.Base, seed, maxWire, time.Now())
		if scXqCfg.debug {
			inPrev := inRaw
			if pkt.Flags&xq.FlagData == 0 && len(inPrev) > 16 {
				inPrev = inPrev[:16]
			}
			log.Printf("XQ debug: cid=%x in(seed=0x%02x flags=0x%02x ext=%d base=%d seq=%d ack=%d data=%dB rx=%dB hex=%x) waited=%v out(ok=%v seed=0x%02x len=%dB max=%dB pend=%d infl=%d hex=%x)",
				cid[:4], seed, pkt.Flags, pkt.Ext, pkt.Base, pkt.Seq, pkt.Ack, len(pkt.Data), rxBytes, inPrev, waited, hasResp, outSeed, len(wire), maxWire, pending, inflight, outPrev)
		}
		if hasResp {
			scXqSendWire(dnsConn, addr, resp, wire, dupKey)
		} else {
			scDupForget(dupKey)
		}
	}

	// Async parking so recvLoop never blocks under bursty traffic (e.g. SVCB QPS spikes).
	// Respects SC_XQ_PARK_MAX concurrent parked polls per session; replies immediately when full or 0.
	shouldPark := (rxBytes > 0 || pkt.Flags == xq.FlagExt) && !sess.hasDLReady() && !sess.hasOutOfOrder()
	if shouldPark && scXqCfg.parkMax > 0 && sess.parked.Add(1) <= int32(scXqCfg.parkMax) {
		waitDur := time.Duration(scXqCfg.parkMs) * time.Millisecond
		if waitDur <= 0 {
			waitDur = scXqDefaultParkMs * time.Millisecond
		}
		rawCopy := raw
		if scXqCfg.debug {
			rawCopy = append([]byte(nil), raw...)
		}
		go func() {
			defer sess.parked.Add(-1)
			waited := sess.waitForTX(waitDur)
			respond(rawCopy, waited)
		}()
		return true
	}
	if shouldPark && scXqCfg.parkMax > 0 {
		sess.parked.Add(-1)
	}
	respond(raw, false)
	return true
}

// scXqObserveQuery kept for unit tests and compatibility; returns false when
// invoked without a response socket.
func scXqObserveQuery(query *dns.Message, domain dns.Name, payload []byte) bool {
	if !scXqCfg.enabled || !scXqIsLabel0Query(query, domain) {
		return false
	}
	_, _, pkt, ok := scXqDecodeUplink(payload)
	if !ok {
		return false
	}
	scXqMu.Lock()
	if scXqEP != nil {
		scXqEP.HandlePacket(pkt, time.Now())
	}
	scXqMu.Unlock()
	return false
}
