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
	scXqDLFlagReject   = 0x04
	scXqDefaultParkMs  = 100
	scXqDefaultRTO            = 200 * time.Millisecond
	scXqFastRetransmitCooldown = 60 * time.Millisecond
	scXqMaxInitialExt          = 16
	scXqMaxDLChunkData         = 160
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
		window:  scXqEnvInt("SC_XQ_WINDOW", 64),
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
	log.Printf("XQ (label 0): jendela %d chunk, parkir %v maks %d, dl-mode=%s",
		scXqCfg.window, time.Duration(scXqCfg.parkMs)*time.Millisecond, scXqCfg.parkMax, scXqCfg.dlMask)
}

func scXqNewEndpoint() *xq.Endpoint {
	return xq.NewEndpoint(xq.Config{Window: scXqCfg.window})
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
// unmasks the remaining bytes in a copy, and returns both raw unmasked bytes and
// the parsed XQ header.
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
		return cid, seed, nil, xq.Packet{}, false
	}
	return cid, seed, unmasked, pkt, true
}

func scXqDecodeUplink(payload []byte) (turbotunnel.ClientID, byte, xq.Packet, bool) {
	cid, seed, _, pkt, ok := scXqDecodeUplinkRaw(payload)
	return cid, seed, pkt, ok
}

type scXqDLChunk struct {
	idx    uint16
	data   []byte
	sentAt time.Time
	resent int
}

// scXqSession bridges one ClientID's XQ endpoint to a Noise/smux stream loop.
type scXqSession struct {
	cid          turbotunnel.ClientID
	conv         uint32
	route        int
	routeSet     bool
	ep           *xq.Endpoint
	mu           sync.Mutex
	rxBuf        bytes.Buffer
	rxCond       *sync.Cond
	rxDeadline   time.Time
	txDeadline   time.Time
	lastSeen     time.Time
	nextChunkIdx uint16
	hasChunkIdx  bool
	seenChunks   map[uint16][]byte
	dlNextIdx    uint16
	dlQueue      []scXqDLChunk
	dlInflight   []scXqDLChunk
	sackMaxIdx   uint16
	hasSackMax   bool
	parked       atomic.Int32
	txReady      chan struct{}
	closed       bool
}

func newScXqSession(cid turbotunnel.ClientID, now time.Time) *scXqSession {
	s := &scXqSession{
		cid:        cid,
		conv:       atomic.AddUint32(&scXqNextConv, 1),
		ep:         scXqNewEndpoint(),
		lastSeen:   now,
		seenChunks: make(map[uint16][]byte),
		txReady:    make(chan struct{}, 1),
	}
	s.rxCond = sync.NewCond(&s.mu)
	return s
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
	// Preserve per-Write chunk boundaries (e.g. Noise 2B length header in chunk 0,
	// 48B body in chunk 1). Chunk indices are assigned on send in buildRawDownlinkLocked
	// so oversized chunks can be split dynamically to fit small EDNS=0/MTU answers.
	mode := scXqCfg.dlMask
	if mode == "" || mode == "raw" {
		cp := make([]byte, len(p))
		copy(cp, p)
		s.dlQueue = append(s.dlQueue, scXqDLChunk{data: cp})
	} else {
		s.ep.Sender.Write(p)
	}
	s.mu.Unlock()
	select {
	case s.txReady <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (s *scXqSession) hasDLReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	mode := scXqCfg.dlMask
	if mode == "" || mode == "raw" {
		return len(s.dlQueue) > 0
	}
	return s.ep.Sender.Pending() > 0 || s.ep.Sender.Inflight() > 0
}

func (s *scXqSession) waitForTX(timeout time.Duration) bool {
	if s.hasDLReady() {
		return true
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed || timeout <= 0 {
		return false
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.txReady:
		return true
	case <-timer.C:
		return false
	}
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

func (s *scXqSession) ackDLChunksLocked(ack uint16) {
	if len(s.dlInflight) == 0 || ack == 0 {
		return
	}
	kept := s.dlInflight[:0]
	for _, ch := range s.dlInflight {
		if int16(ack-ch.idx) > 0 {
			continue
		}
		kept = append(kept, ch)
	}
	s.dlInflight = kept
	if len(s.dlInflight) == 0 || (s.hasSackMax && int16(ack-s.sackMaxIdx) > 0) {
		s.hasSackMax = false
	}
}

func (s *scXqSession) sackDLChunksLocked(base uint16, bitmap []byte) {
	if len(s.dlInflight) == 0 || len(bitmap) == 0 {
		return
	}
	kept := s.dlInflight[:0]
	for _, ch := range s.dlInflight {
		diff := int16(ch.idx - base)
		if diff > 0 {
			bitIdx := int(diff) - 1
			byteIdx := bitIdx / 8
			if byteIdx < len(bitmap) && (bitmap[byteIdx]&(1<<uint(bitIdx%8))) != 0 {
				if !s.hasSackMax || int16(ch.idx-s.sackMaxIdx) > 0 {
					s.sackMaxIdx = ch.idx
					s.hasSackMax = true
				}
				continue
			}
		}
		kept = append(kept, ch)
	}
	s.dlInflight = kept
}

func scXqExtractSackBitmap(raw []byte) (base uint16, bitmap []byte, ok bool) {
	if len(raw) < 8 || (raw[0] != 0x12 && raw[0] != 0x13) || raw[5] != 0x08 {
		return 0, nil, false
	}
	base = uint16(raw[3])<<8 | uint16(raw[4])
	bmLen := int(uint16(raw[6])<<8 | uint16(raw[7]))
	if bmLen <= 0 || len(raw) < 8+bmLen {
		return 0, nil, false
	}
	return base, raw[8 : 8+bmLen], true
}

// ingestUplink feeds decoded XQ uplink bytes into the ordered stream buffer.
// Standard FlagData packets go through xq.Endpoint.HandlePacket; 1FTunnel 0x11
// frames (FlagExt|FlagAck without FlagData) carry a 16-bit chunk index in Ack
// and cumulative downlink ACK in Base.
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
		return 0
	}
	s.ackDLChunksLocked(pkt.Base)
	if base, bm, ok := scXqExtractSackBitmap(raw); ok {
		s.sackDLChunksLocked(base, bm)
		return 0
	}
	written := 0
	if pkt.Flags == 0x12 || pkt.Flags == 0x13 {
		// Never feed 1FTunnel SACK probe frames into ep.Receiver.
		return 0
	} else if pkt.Flags&xq.FlagData != 0 {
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
		idx := pkt.Ack
		if !s.hasChunkIdx {
			s.hasChunkIdx = true
			s.nextChunkIdx = 0
		}
		if int16(idx-s.nextChunkIdx) == 0 {
			s.rxBuf.Write(pkt.Data)
			written += len(pkt.Data)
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
			if _, exists := s.seenChunks[idx]; !exists && len(s.seenChunks) < scXqCfg.window {
				cp := make([]byte, len(pkt.Data))
				copy(cp, pkt.Data)
				s.seenChunks[idx] = cp
			}
		}
	} else if pkt.Flags&xq.FlagAck != 0 {
		s.ep.Sender.OnAck(pkt.Ack, nil, now)
	}
	if written > 0 {
		s.rxCond.Broadcast()
	}
	return written
}

// buildDownlink serializes the next XQ response frame according to SC_XQ_DL_MASK.
func (s *scXqSession) buildDownlink(base uint16, maxWire int, now time.Time) (byte, []byte, bool) {
	seed, wire, _, _, _, ok := s.buildDownlinkDetail(base, 0, maxWire, now)
	return seed, wire, ok
}

func (s *scXqSession) buildRawDownlinkLocked(maxWire int, now time.Time) ([]byte, int, int, bool) {
	if s.closed || maxWire < 3 {
		return nil, 0, 0, false
	}
	if scXqCfg.stallS > 0 && len(s.dlInflight) > 0 {
		oldest := s.dlInflight[0]
		if oldest.resent > 0 && now.Sub(oldest.sentAt) >= time.Duration(scXqCfg.stallS)*time.Second {
			s.closed = true
			s.rxCond.Broadcast()
			if scXqCfg.debug {
				log.Printf("XQ debug: session %x macet (%ds), sesi ditutup", s.cid[:4], scXqCfg.stallS)
			}
			return []byte{scXqDLFlagReject, 0x00, 0x00}, 0, len(s.dlInflight), true
		}
	}
	ack := s.nextChunkIdx
	if !s.hasChunkIdx {
		ack = s.ep.Receiver.Ack()
	}
	avail := maxWire - 5
	win := scXqCfg.window
	if win <= 0 {
		win = 64
	}
	if avail > 0 {
		for i := range s.dlInflight {
			ch := &s.dlInflight[i]
			age := now.Sub(ch.sentAt)
			fastRT := s.hasSackMax && int16(s.sackMaxIdx-ch.idx) > 0 && age >= scXqFastRetransmitCooldown
			if len(ch.data) <= avail && (age >= scXqDefaultRTO || fastRT) {
				ch.sentAt = now
				ch.resent++
				wire := make([]byte, 5+len(ch.data))
				wire[0] = scXqDLFlagData
				wire[1] = byte(ack >> 8)
				wire[2] = byte(ack)
				wire[3] = byte(ch.idx >> 8)
				wire[4] = byte(ch.idx)
				copy(wire[5:], ch.data)
				return wire, len(s.dlQueue), len(s.dlInflight), true
			}
		}
	}
	if avail > 0 && len(s.dlQueue) > 0 && len(s.dlInflight) < win {
		limit := avail
		if limit > scXqMaxDLChunkData {
			limit = scXqMaxDLChunkData
		}
		front := s.dlQueue[0].data
		var chunkData []byte
		if len(front) <= limit {
			chunkData = front
			s.dlQueue = s.dlQueue[1:]
		} else {
			chunkData = make([]byte, limit)
			copy(chunkData, front[:limit])
			s.dlQueue[0].data = front[limit:]
		}
		ch := scXqDLChunk{
			idx:    s.dlNextIdx,
			data:   chunkData,
			sentAt: now,
		}
		s.dlNextIdx++
		s.dlInflight = append(s.dlInflight, ch)
		wire := make([]byte, 5+len(ch.data))
		wire[0] = scXqDLFlagData
		wire[1] = byte(ack >> 8)
		wire[2] = byte(ack)
		wire[3] = byte(ch.idx >> 8)
		wire[4] = byte(ch.idx)
		copy(wire[5:], ch.data)
		return wire, len(s.dlQueue), len(s.dlInflight), true
	}
	wire := []byte{scXqDLFlagAck, byte(ack >> 8), byte(ack)}
	return wire, len(s.dlQueue), len(s.dlInflight), true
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

func scXqSendWire(dnsConn net.PacketConn, addr net.Addr, resp *dns.Message, wire []byte) {
	if dnsConn == nil || resp == nil || len(resp.Question) != 1 {
		return
	}
	answers, err := dns.TunnelAnswers(resp.Question[0], responseTTL, wire)
	if err != nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: encode answer qtype=%d len=%dB: %v", resp.Question[0].Type, len(wire), err)
		}
		return
	}
	resp.Answer = answers
	buf, err := scResponseWireFormat(resp)
	if err != nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: WireFormat: %v", err)
		}
		return
	}
	if len(buf) > maxUDPPayload {
		buf = buf[:maxUDPPayload]
		buf[2] |= 0x02 // TC = 1
	}
	if _, err := dnsConn.WriteTo(buf, addr); err != nil && scXqCfg.debug {
		log.Printf("XQ debug: WriteTo: %v", err)
	}
}

func scXqIsValidNewSessionPacket(pkt xq.Packet) bool {
	if pkt.Flags != xq.FlagExt && pkt.Flags != (xq.FlagExt|xq.FlagAck) {
		return false
	}
	return pkt.Ext <= scXqMaxInitialExt
}

func scXqGetOrCreateSession(cid turbotunnel.ClientID, now time.Time) (*scXqSession, bool) {
	scXqMu.Lock()
	defer scXqMu.Unlock()
	if s, ok := scXqSessions[cid]; ok {
		return s, false
	}
	if len(scXqSessions) >= scXqMaxSessions {
		return nil, false
	}
	s := newScXqSession(cid, now)
	scXqSessions[cid] = s
	return s, true
}

func scXqGetOrCreateSessionForPacket(cid turbotunnel.ClientID, pkt xq.Packet, now time.Time) (*scXqSession, bool, bool) {
	scXqMu.Lock()
	defer scXqMu.Unlock()
	if s, ok := scXqSessions[cid]; ok {
		return s, false, false
	}
	if !scXqIsValidNewSessionPacket(pkt) {
		return nil, false, true
	}
	if len(scXqSessions) >= scXqMaxSessions {
		return nil, false, false
	}
	s := newScXqSession(cid, now)
	scXqSessions[cid] = s
	return s, true, false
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
	route := s.route
	s.mu.Unlock()
	return route
}

func scXqDispatchStream(s *scXqSession, stream *smux.Stream, upstream, clientID string) error {
	if s.getRoute() == scRouteXray {
		if scRouteXrayOff.Load() {
			return errSCRouteDisabled
		}
		return scHandleXrayStream(stream, s.conv, clientID)
	}
	if scRouteSSHOff.Load() {
		return errSCRouteDisabled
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
				log.Printf("XQ stream %08x:%d handleStream: %v", s.conv, stream.ID(), err)
			}
		}()
	}
}

// scXqHandleQuery intercepts label-"0" XQ queries in recvLoop, unmasks and
// delivers uplink data to the per-ClientID session, and responds directly with
// an XQ downlink packet (unmasked sc-fast31 wire format by default).
func scXqHandleQuery(dnsConn net.PacketConn, addr net.Addr, query, resp *dns.Message, domain dns.Name, payload []byte, size int) bool {
	if !scXqCfg.enabled || !scXqIsLabel0Query(query, domain) {
		return false
	}
	if resp == nil || len(resp.Question) != 1 || resp.Rcode() != dns.RcodeNoError {
		return false
	}
	route := scQueryRoute(query, domain)
	if route == scRouteRefused {
		if scXqCfg.dlMask == "" || scXqCfg.dlMask == "raw" {
			scXqSendWire(dnsConn, addr, resp, []byte{scXqDLFlagReject, 0x00, 0x00})
		}
		return true
	}
	now := time.Now()
	cid, seed, rawUnmasked, pkt, ok := scXqDecodeUplinkRaw(payload)
	if !ok {
		if scXqCfg.debug {
			log.Printf("XQ debug: query=%s payload=%dB gagal decode/parse", query.Question[0].Name, len(payload))
		}
		if len(payload) == 0 {
			return false
		}
		if scXqCfg.dlMask == "" || scXqCfg.dlMask == "raw" {
			scXqSendWire(dnsConn, addr, resp, []byte{scXqDLFlagReject, 0x00, 0x00})
			return true
		}
		return false
	}
	sess, created, rejected := scXqGetOrCreateSessionForPacket(cid, pkt, now)
	if rejected {
		if scXqCfg.debug {
			log.Printf("XQ debug: cid=%x probe awal ditolak (flags=0x%02x ext=%d)", cid[:4], pkt.Flags, pkt.Ext)
		}
		if scXqCfg.dlMask == "" || scXqCfg.dlMask == "raw" {
			scXqSendWire(dnsConn, addr, resp, []byte{scXqDLFlagReject, 0x00, 0x00})
		}
		return true
	}
	if sess == nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: cid=%x sesi penuh (%d)", cid[:4], scXqMaxSessions)
		}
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
		return true
	}
	rxBytes := sess.ingestUplinkRaw(rawUnmasked, pkt, now)

	nameLen := 1
	for _, label := range resp.Question[0].Name {
		nameLen += len(label) + 1
	}
	maxWire := dns.TunnelCapacity(resp.Question[0].Type, size, nameLen)
	if maxWire < 5 {
		maxWire = 5
	}

	respond := func(waited bool) {
		outSeed, wire, outPrev, pending, inflight, hasResp := sess.buildDownlinkDetail(pkt.Base, seed, maxWire, time.Now())
		if scXqCfg.debug {
			var inPrev []byte
			if len(payload) > len(cid)+1 {
				inPrev = make([]byte, len(payload)-len(cid)-1)
				copy(inPrev, payload[len(cid)+1:])
				xq.Unmask(seed, inPrev)
				if pkt.Flags&xq.FlagData == 0 && len(inPrev) > 16 {
					inPrev = inPrev[:16]
				}
			}
			log.Printf("XQ debug: cid=%x in(seed=0x%02x flags=0x%02x ext=%d base=%d seq=%d ack=%d data=%dB rx=%dB hex=%x) waited=%v out(ok=%v seed=0x%02x len=%dB max=%dB pend=%d infl=%d hex=%x)",
				cid[:4], seed, pkt.Flags, pkt.Ext, pkt.Base, pkt.Seq, pkt.Ack, len(pkt.Data), rxBytes, inPrev, waited, hasResp, outSeed, len(wire), maxWire, pending, inflight, outPrev)
		}
		if !hasResp {
			return
		}
		scXqSendWire(dnsConn, addr, resp, wire)
	}

	if (rxBytes > 0 || pkt.Flags == xq.FlagExt) && !sess.hasDLReady() {
		parkMax := int32(scXqCfg.parkMax)
		if parkMax <= 0 {
			parkMax = 8
		}
		if sess.parked.Add(1) <= parkMax {
			waitDur := time.Duration(scXqCfg.parkMs) * time.Millisecond
			if waitDur <= 0 {
				waitDur = scXqDefaultParkMs * time.Millisecond
			}
			go func() {
				defer sess.parked.Add(-1)
				waited := sess.waitForTX(waitDur)
				respond(waited)
			}()
			return true
		}
		sess.parked.Add(-1)
	}
	respond(false)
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
