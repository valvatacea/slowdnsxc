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

const scXqMaxSessions = 1024

type scXqConfig struct {
	enabled bool
	debug   bool
	window  int
	parkMs  int
	parkMax int
	stallS  int
	dataAck bool
	moreMin int
	dlMask  string // "seed" (default), "echo", "off"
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
	case "off", "none", "0", "plain":
		return "off"
	case "echo", "same":
		return "echo"
	default:
		return "seed"
	}
}

// scXqStart loads SLOWDNS_XQ and SC_XQ_* settings at startup and stores
// server credentials for spawning Noise/smux sessions on XQ label-0 clients.
func scXqStart(privkey []byte, upstream string) {
	scXqCfg = scXqConfig{
		enabled: scXqEnvMode("SLOWDNS_XQ"),
		debug:   scXqEnvBool("SC_XQ_DEBUG", false),
		window:  scXqEnvInt("SC_XQ_WINDOW", 64),
		parkMs:  scXqEnvInt("SC_XQ_PARK_MS", 0),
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
	log.Printf("XQ (label 0): jendela %d chunk, parkir %v maks %d, dl-mask=%s",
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

// scXqDecodeUplink strips the 8-byte ClientID and 1-byte SplitMix64 seed,
// unmasks the remaining bytes in a copy, and parses the XQ packet header.
func scXqDecodeUplink(payload []byte) (turbotunnel.ClientID, byte, xq.Packet, bool) {
	var cid turbotunnel.ClientID
	if len(payload) < len(cid)+1+xq.HeaderLen(0) {
		return cid, 0, xq.Packet{}, false
	}
	copy(cid[:], payload[:len(cid)])
	seed := payload[len(cid)]
	unmasked := make([]byte, len(payload)-len(cid)-1)
	copy(unmasked, payload[len(cid)+1:])
	xq.Unmask(seed, unmasked)
	pkt, ok := xq.Parse(unmasked)
	if !ok {
		return cid, seed, xq.Packet{}, false
	}
	return cid, seed, pkt, true
}

// scXqSession bridges one ClientID's XQ endpoint to a Noise/smux stream loop.
type scXqSession struct {
	cid          turbotunnel.ClientID
	conv         uint32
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
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	n := s.ep.Sender.Write(p)
	s.mu.Unlock()
	if n > 0 {
		select {
		case s.txReady <- struct{}{}:
		default:
		}
	}
	return n, nil
}

func (s *scXqSession) waitForTX(timeout time.Duration) bool {
	s.mu.Lock()
	has := s.ep.Sender.Pending() > 0 || s.ep.Sender.Inflight() > 0
	closed := s.closed
	s.mu.Unlock()
	if has {
		return true
	}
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

// ingestUplink feeds decoded XQ uplink bytes into the ordered stream buffer.
// Standard FlagData packets go through xq.Endpoint.HandlePacket; 1FTunnel 0x11
// frames (FlagExt|FlagAck without FlagData) carry a 16-bit chunk index in Ack.
func (s *scXqSession) ingestUplink(pkt xq.Packet, now time.Time) int {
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

// buildDownlink serializes the next XQ response frame and masks it according to SC_XQ_DL_MASK.
func (s *scXqSession) buildDownlink(base uint16, maxWire int, now time.Time) (byte, []byte, bool) {
	seed, wire, _, _, _, ok := s.buildDownlinkDetail(base, 0, maxWire, now)
	return seed, wire, ok
}

func (s *scXqSession) buildDownlinkDetail(base uint16, inSeed byte, maxWire int, now time.Time) (byte, []byte, []byte, int, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mode := scXqCfg.dlMask
	if mode == "" {
		mode = "seed"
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
			if err := handleStream(stream, upstream, s.conv, clientID); err != nil {
				log.Printf("XQ stream %08x:%d handleStream: %v", s.conv, stream.ID(), err)
			}
		}()
	}
}

// scXqHandleQuery intercepts label-"0" XQ queries in recvLoop, unmasks and
// delivers uplink data to the per-ClientID session, and responds directly with
// a masked XQ downlink packet.
func scXqHandleQuery(dnsConn net.PacketConn, addr net.Addr, query, resp *dns.Message, domain dns.Name, payload []byte, size int) bool {
	if !scXqCfg.enabled || !scXqIsLabel0Query(query, domain) {
		return false
	}
	if resp == nil || len(resp.Question) != 1 || resp.Rcode() != dns.RcodeNoError {
		return false
	}
	now := time.Now()
	cid, seed, pkt, ok := scXqDecodeUplink(payload)
	if !ok {
		if scXqCfg.debug {
			log.Printf("XQ debug: query=%s payload=%dB gagal decode/parse", query.Question[0].Name, len(payload))
		}
		return false
	}
	sess, created := scXqGetOrCreateSession(cid, now)
	if sess == nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: cid=%x sesi penuh (%d)", cid[:4], scXqMaxSessions)
		}
		return true
	}
	if created {
		if scXqCfg.debug {
			log.Printf("XQ debug: begin session %08x cid=%x", sess.conv, cid[:4])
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
	rxBytes := sess.ingestUplink(pkt, now)

	waited := false
	if rxBytes > 0 {
		waitDur := 30 * time.Millisecond
		if scXqCfg.parkMs > 0 {
			waitDur = time.Duration(scXqCfg.parkMs) * time.Millisecond
		}
		waited = sess.waitForTX(waitDur)
	}

	nameLen := 1
	for _, label := range resp.Question[0].Name {
		nameLen += len(label) + 1
	}
	maxWire := dns.TunnelCapacity(resp.Question[0].Type, size, nameLen)
	if maxWire < 1+xq.HeaderLen(xq.FlagAck) {
		maxWire = 1 + xq.HeaderLen(xq.FlagAck)
	}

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
		log.Printf("XQ debug: cid=%x in(seed=0x%02x flags=0x%02x ext=%d base=%d seq=%d ack=%d data=%dB rx=%dB hex=%x) waited=%v out(ok=%v seed=0x%02x len=%dB max=%dB pend=%dB infl=%d hex=%x)",
			cid[:4], seed, pkt.Flags, pkt.Ext, pkt.Base, pkt.Seq, pkt.Ack, len(pkt.Data), rxBytes, inPrev, waited, hasResp, outSeed, len(wire), maxWire, pending, inflight, outPrev)
	}
	if !hasResp || dnsConn == nil {
		return true
	}
	answers, err := dns.TunnelAnswers(resp.Question[0], responseTTL, wire)
	if err != nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: encode answer qtype=%d len=%dB: %v", resp.Question[0].Type, len(wire), err)
		}
		return true
	}
	resp.Answer = answers
	buf, err := scResponseWireFormat(resp)
	if err != nil {
		if scXqCfg.debug {
			log.Printf("XQ debug: WireFormat: %v", err)
		}
		return true
	}
	if len(buf) > maxUDPPayload {
		buf = buf[:maxUDPPayload]
		buf[2] |= 0x02 // TC = 1
	}
	if _, err := dnsConn.WriteTo(buf, addr); err != nil && scXqCfg.debug {
		log.Printf("XQ debug: WriteTo: %v", err)
	}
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
