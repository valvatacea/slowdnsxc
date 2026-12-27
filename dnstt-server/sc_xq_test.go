package main

import (
	"bytes"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
	"www.bamsoftware.com/git/dnstt.git/xq"
)

func TestSCXqEnvMode(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{"", true},
		{"auto", true},
		{"AUTO", true},
		{"1", true},
		{"on", true},
		{"true", true},
		{"yes", true},
		{"0", false},
		{"off", false},
		{"OFF", false},
		{"no", false},
		{"false", false},
	}
	for _, tc := range cases {
		t.Setenv("SLOWDNS_XQ", tc.val)
		if got := scXqEnvMode("SLOWDNS_XQ"); got != tc.want {
			t.Fatalf("SLOWDNS_XQ=%q: got %v, want %v", tc.val, got, tc.want)
		}
	}
}

func TestSCXqIsLabel0Query(t *testing.T) {
	domain, _ := dns.ParseName("ns.example.com")
	q0, _ := dns.ParseName("abc.0.ns.example.com")
	qLeg, _ := dns.ParseName("abc.ns.example.com")
	qOther, _ := dns.ParseName("abc.0.other.net")

	msg0 := &dns.Message{Question: []dns.Question{{Name: q0}}}
	if !scXqIsLabel0Query(msg0, domain) {
		t.Fatalf("expected label 0 query to match")
	}
	msgLeg := &dns.Message{Question: []dns.Question{{Name: qLeg}}}
	if scXqIsLabel0Query(msgLeg, domain) {
		t.Fatalf("legacy query should not match label 0")
	}
	msgOther := &dns.Message{Question: []dns.Question{{Name: qOther}}}
	if scXqIsLabel0Query(msgOther, domain) {
		t.Fatalf("unrelated domain should not match label 0")
	}
}

func TestSCXqDecodeUplinkAndIngest(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, dlMask: "raw"}

	var wantCID turbotunnel.ClientID
	copy(wantCID[:], []byte{0xe6, 0x4a, 0x16, 0x46, 0x6e, 0x82, 0x37, 0x29})

	makeWire := func(seed byte, inner []byte) []byte {
		masked := make([]byte, len(inner))
		copy(masked, inner)
		xq.Mask(seed, masked)
		out := make([]byte, 0, len(wantCID)+1+len(masked))
		out = append(out, wantCID[:]...)
		out = append(out, seed)
		out = append(out, masked...)
		return out
	}

	// Simulate 1FTunnel 0x11 frames: chunk 0 = 2B length, chunk 1 = body.
	q2 := makeWire(0x68, []byte{0x11, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04})
	q3 := makeWire(0x69, []byte{0x11, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef})

	cid2, seed2, pkt2, ok := scXqDecodeUplink(q2)
	if !ok || cid2 != wantCID || seed2 != 0x68 || pkt2.Flags != 0x11 || pkt2.Ext != 2 || pkt2.Ack != 0 {
		t.Fatalf("unexpected q2 decode: ok=%v cid=%x seed=0x%02x pkt=%+v", ok, cid2, seed2, pkt2)
	}
	cid3, seed3, pkt3, ok := scXqDecodeUplink(q3)
	if !ok || cid3 != wantCID || seed3 != 0x69 || pkt3.Flags != 0x11 || pkt3.Ext != 3 || pkt3.Ack != 1 {
		t.Fatalf("unexpected q3 decode: ok=%v cid=%x seed=0x%02x pkt=%+v", ok, cid3, seed3, pkt3)
	}

	now := time.Now()
	sess := newScXqSession(wantCID, now)
	defer sess.Close()

	// Deliver out of order (chunk 1 before chunk 0) to verify reassembly.
	if n := sess.ingestUplink(pkt3, now); n != 0 {
		t.Fatalf("expected chunk 1 buffered, got %d delivered", n)
	}
	if n := sess.ingestUplink(pkt2, now); n != 6 {
		t.Fatalf("expected 6 bytes delivered after chunk 0, got %d", n)
	}
	got := make([]byte, 6)
	_ = sess.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := sess.Read(got); err != nil || n != 6 {
		t.Fatalf("sess.Read: n=%d err=%v", n, err)
	}
	want := []byte{0x00, 0x04, 0xde, 0xad, 0xbe, 0xef}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
}

func TestSCXqRawDownlinkFormat(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xb0
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	// Empty ACK after receiving uplink chunk 0 -> 00 00 01.
	sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 2, Base: 0, Ack: 0, Data: []byte{0x00, 0x30}}, now)
	_, wire, _, pend, infl, ok := sess.buildDownlinkDetail(0, 0x6d, 128, now)
	if !ok || pend != 0 || infl != 0 || !bytes.Equal(wire, []byte{0x00, 0x00, 0x01}) {
		t.Fatalf("unexpected empty ack: ok=%v pend=%d infl=%d wire=%x", ok, pend, infl, wire)
	}

	// Receive uplink chunk 1, then write 2B length + 4B body separately.
	sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 3, Base: 0, Ack: 1, Data: []byte{1, 2, 3, 4}}, now)
	_, _ = sess.Write([]byte{0x00, 0x04})
	_, _ = sess.Write([]byte{0xca, 0xfe, 0xba, 0xbe})

	// Chunk 0: 01 00 02 00 00 00 04 (matches sc-fast31 12:15:39.915186).
	_, wire0, _, pend0, infl0, ok := sess.buildDownlinkDetail(0, 0x6e, 128, now)
	want0 := []byte{0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04}
	if !ok || pend0 != 1 || infl0 != 1 || !bytes.Equal(wire0, want0) {
		t.Fatalf("chunk0 mismatch: ok=%v pend=%d infl=%d got=%x want=%x", ok, pend0, infl0, wire0, want0)
	}

	// Chunk 1: 01 00 02 00 01 ca fe ba be (matches sc-fast31 12:15:40.133100).
	_, wire1, _, pend1, infl1, ok := sess.buildDownlinkDetail(0, 0x6e, 128, now)
	want1 := []byte{0x01, 0x00, 0x02, 0x00, 0x01, 0xca, 0xfe, 0xba, 0xbe}
	if !ok || pend1 != 0 || infl1 != 2 || !bytes.Equal(wire1, want1) {
		t.Fatalf("chunk1 mismatch: ok=%v pend=%d infl=%d got=%x want=%x", ok, pend1, infl1, wire1, want1)
	}

	// Before RTO, next poll sends bare ACK 00 00 02.
	_, wire2, _, _, infl2, ok := sess.buildDownlinkDetail(0, 0x6e, 128, now.Add(50*time.Millisecond))
	if !ok || infl2 != 2 || !bytes.Equal(wire2, []byte{0x00, 0x00, 0x02}) {
		t.Fatalf("poll ack mismatch: ok=%v infl=%d got=%x", ok, infl2, wire2)
	}

	// Cumulative ACK via Base=2 clears both inflight chunks.
	sess.ingestUplink(xq.Packet{Flags: 0x10, Ext: 4, Base: 2}, now.Add(100*time.Millisecond))
	_, _, _, _, infl3, ok := sess.buildDownlinkDetail(2, 0x6e, 128, now.Add(500*time.Millisecond))
	if !ok || infl3 != 0 {
		t.Fatalf("expected 0 inflight after Base=2 ACK, got %d", infl3)
	}
}

func TestSCXqDownlinkRoundTripLegacyModes(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()

	var cid turbotunnel.ClientID
	cid[0] = 0x77
	now := time.Now()

	for _, mode := range []string{"seed", "echo", "off"} {
		scXqCfg = scXqConfig{enabled: true, window: 64, dlMask: mode}
		sess := newScXqSession(cid, now)
		sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 2, Base: 0, Ack: 0, Data: []byte{0x00, 0x02}}, now)
		sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 3, Base: 0, Ack: 1, Data: []byte{0xaa, 0xbb}}, now)
		_, _ = sess.Write([]byte("ok"))

		seed, wire, prev, pending, _, ok := sess.buildDownlinkDetail(5, 0x33, 128, now)
		_ = sess.Close()
		if !ok || pending != 0 {
			t.Fatalf("mode=%s: ok=%v pending=%d", mode, ok, pending)
		}
		if prev[0]&xq.FlagMore != 0 {
			t.Fatalf("mode=%s: FlagMore must be clear when pending=0, got flags=0x%02x", mode, prev[0])
		}
		var inner []byte
		switch mode {
		case "off":
			inner = append([]byte(nil), wire...)
		case "echo":
			if seed != 0x33 {
				t.Fatalf("mode=echo: expected seed 0x33, got 0x%02x", seed)
			}
			inner = append([]byte(nil), wire...)
			xq.Unmask(seed, inner)
		case "seed":
			if wire[0] != seed {
				t.Fatalf("mode=seed: wire[0]=0x%02x != seed=0x%02x", wire[0], seed)
			}
			inner = append([]byte(nil), wire[1:]...)
			xq.Unmask(seed, inner)
		}
		pkt, ok := xq.Parse(inner)
		if !ok || pkt.Base != 5 || pkt.Ack != 2 || !bytes.Equal(pkt.Data, []byte("ok")) {
			t.Fatalf("mode=%s: parse mismatch ok=%v pkt=%+v", mode, ok, pkt)
		}
	}
}

func TestSCXqObserveQueryPassThrough(t *testing.T) {
	oldCfg := scXqCfg
	oldEP := scXqEP
	defer func() {
		scXqCfg = oldCfg
		scXqEP = oldEP
	}()

	scXqCfg = scXqConfig{enabled: true, window: 64}
	scXqEP = scXqNewEndpoint()

	domain, _ := dns.ParseName("ns.example.com")
	q0, _ := dns.ParseName("abc.0.ns.example.com")
	msg0 := &dns.Message{Question: []dns.Question{{Name: q0}}}

	frame := xq.ResetPacket(nil, 42)
	if handled := scXqObserveQuery(msg0, domain, frame); handled {
		t.Fatalf("observe-only hook must not swallow traffic yet")
	}
}

func TestSCXqWaitDownlinkReady(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0x55
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	msg2 := []byte{0x00, 0x05, 1, 2, 3, 4, 5}
	go func() {
		time.Sleep(5 * time.Millisecond)
		_, _ = sess.Write(msg2)
	}()

	if got := sess.waitForTX(100 * time.Millisecond); !got {
		t.Fatalf("expected waitForTX to wake up when msg2 is written")
	}
	_, wire, _, _, _, ok := sess.buildDownlinkDetail(0, 0x42, 128, time.Now())
	want := append([]byte{0x01, 0x00, 0x00, 0x00, 0x00}, msg2...)
	if !ok || !bytes.Equal(wire, want) {
		t.Fatalf("unexpected raw downlink after wake-up: ok=%v got=%x want=%x", ok, wire, want)
	}
}

func TestSCXqRouteAndAliasSelection(t *testing.T) {
	oldCfg := scXqCfg
	oldXray := scXrayDomain
	oldAliases := scAliases
	oldSSHOff := scRouteSSHOff.Load()
	oldXrayOff := scRouteXrayOff.Load()
	defer func() {
		scXqCfg = oldCfg
		scXrayDomain = oldXray
		scAliases = oldAliases
		scRouteSSHOff.Store(oldSSHOff)
		scRouteXrayOff.Store(oldXrayOff)
	}()

	scXqCfg = scXqConfig{enabled: true, window: 64, dlMask: "raw"}
	sshDomain, _ := dns.ParseName("ns.example.com")
	xrayDomain, _ := dns.ParseName("nx.example.com")
	sshAlias, _ := dns.ParseName("ns2.alt.example.net")
	xrayAlias, _ := dns.ParseName("nx2.alt.example.net")

	scXrayDomain = xrayDomain
	scAliases = []scAliasEntry{
		{domain: sshAlias, isXray: false},
		{domain: xrayAlias, isXray: true},
	}
	scRouteSSHOff.Store(false)
	scRouteXrayOff.Store(false)

	cases := []struct {
		qname string
		want  int
	}{
		{"abc.0.ns.example.com", scRouteSSH},
		{"abc.0.ns2.alt.example.net", scRouteSSH},
		{"abc.0.nx.example.com", scRouteXray},
		{"abc.0.nx2.alt.example.net", scRouteXray},
	}
	for _, tc := range cases {
		qn, _ := dns.ParseName(tc.qname)
		msg := &dns.Message{Question: []dns.Question{{Name: qn}}}
		if !scXqIsLabel0Query(msg, sshDomain) {
			t.Fatalf("expected %s to match label 0 query", tc.qname)
		}
		if got := scQueryRoute(msg, sshDomain); got != tc.want {
			t.Fatalf("scQueryRoute(%s): got %d, want %d", tc.qname, got, tc.want)
		}
	}

	// Verify first-match-wins route pinning on scXqSession.
	var cid turbotunnel.ClientID
	cid[0] = 0x99
	sess := newScXqSession(cid, time.Now())
	defer sess.Close()
	sess.setRouteOnce(scRouteXray)
	sess.setRouteOnce(scRouteSSH)
	if got := sess.getRoute(); got != scRouteXray {
		t.Fatalf("expected pinned route %d, got %d", scRouteXray, got)
	}

	// Verify ROUTE_XRAY=0 refuses Xray XQ query.
	scRouteXrayOff.Store(true)
	qn, _ := dns.ParseName("abc.0.nx2.alt.example.net")
	msg := &dns.Message{Question: []dns.Question{{Name: qn}}}
	if got := scQueryRoute(msg, sshDomain); got != scRouteRefused {
		t.Fatalf("expected scRouteRefused when ROUTE_XRAY=0, got %d", got)
	}
}

func TestSCXqRawDownlinkDynamicSplit(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0x31
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	// Write a 200B payload, then drain through small maxWire=105B (avail=100B).
	payload := make([]byte, 200)
	for i := range payload {
		payload[i] = byte(i)
	}
	_, _ = sess.Write(payload)

	var reassembled []byte
	for idx := uint16(0); idx < 2; idx++ {
		_, wire, _, _, _, ok := sess.buildDownlinkDetail(0, 0, 105, now)
		if !ok || len(wire) != 105 || wire[0] != scXqDLFlagData {
			t.Fatalf("chunk %d: unexpected wire ok=%v len=%d flags=0x%02x", idx, ok, len(wire), wire[0])
		}
		gotIdx := uint16(wire[3])<<8 | uint16(wire[4])
		if gotIdx != idx {
			t.Fatalf("chunk %d: got idx=%d, want %d", idx, gotIdx, idx)
		}
		reassembled = append(reassembled, wire[5:]...)
	}
	if !bytes.Equal(reassembled, payload) {
		t.Fatalf("reassembled payload mismatch: got %dB want %dB", len(reassembled), len(payload))
	}
}

func TestSCXqRawNoSenderLeakAndStallReset(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, stallS: 5, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0x88
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	_, _ = sess.Write([]byte("abcdef"))
	if got := sess.ep.Sender.Pending(); got != 0 {
		t.Fatalf("raw mode must not buffer into ep.Sender, got %d", got)
	}

	// Send chunk 0, trigger one retransmit past RTO, then verify stall reset after stallS.
	_, wire0, _, _, infl0, ok := sess.buildDownlinkDetail(0, 0, 128, now)
	if !ok || infl0 != 1 || wire0[0] != scXqDLFlagData {
		t.Fatalf("unexpected initial send: ok=%v infl=%d wire=%x", ok, infl0, wire0)
	}
	_, wire1, _, _, _, ok := sess.buildDownlinkDetail(0, 0, 128, now.Add(scXqDefaultRTO+time.Millisecond))
	if !ok || wire1[0] != scXqDLFlagData {
		t.Fatalf("expected retransmit after RTO, got ok=%v wire=%x", ok, wire1)
	}
	_, wire2, _, _, _, ok := sess.buildDownlinkDetail(0, 0, 128, now.Add(scXqDefaultRTO+6*time.Second))
	if !ok || !bytes.Equal(wire2, []byte{scXqDLFlagReject, 0x00, 0x00}) {
		t.Fatalf("expected stall reset 040000, got ok=%v wire=%x", ok, wire2)
	}
	if !sess.closed {
		t.Fatalf("expected session closed after stall reset")
	}
}

func TestSCXqSackBitmapAndRetransmitPriority(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, stallS: 30, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0x85
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	// Seed 12 chunks (0..11) and mark 0..6 ACKed by Base=7, leaving 7..11 inflight.
	for i := 0; i < 12; i++ {
		_, _ = sess.Write([]byte{byte(i)})
		_, _, _, _, _, ok := sess.buildDownlinkDetail(0, 0, 128, now)
		if !ok {
			t.Fatalf("failed sending chunk %d", i)
		}
	}
	// Also enqueue one new chunk (idx 12) to verify retransmit wins over new data.
	_, _ = sess.Write([]byte{0xee})

	// Feed real 0x12 SACK bitmap from 18:58:35: base=7, tag=0x08, len=8, bitmap=55f1603ea80fa009.
	// Byte 0 is 0x55 (0b01010101): relative to base=7 -> 8,10,12,14 SACKed; 7,9,11 still inflight.
	raw := []byte{
		0x12, 0x00, 0x65, 0x00, 0x07, 0x08, 0x00, 0x08,
		0x55, 0xf1, 0x60, 0x3e, 0xa8, 0x0f, 0xa0, 0x09,
	}
	pkt, ok := xq.Parse(raw)
	if !ok {
		t.Fatalf("xq.Parse failed on SACK frame")
	}
	if n := sess.ingestUplinkRaw(raw, pkt, now); n != 0 {
		t.Fatalf("SACK frame must not deliver uplink bytes, got %d", n)
	}
	if sess.ep.Receiver.Buffered() != 0 || sess.ep.Receiver.HasGap() {
		t.Fatalf("SACK frame must not pollute ep.Receiver")
	}
	// Inflight should only contain 7, 9, 11 (8 and 10 removed by bitmap 0x55).
	sess.mu.Lock()
	var idxs []uint16
	for _, ch := range sess.dlInflight {
		idxs = append(idxs, ch.idx)
	}
	sess.mu.Unlock()
	wantIdxs := []uint16{7, 9, 11}
	if len(idxs) != len(wantIdxs) || idxs[0] != 7 || idxs[1] != 9 || idxs[2] != 11 {
		t.Fatalf("unexpected inflight after SACK: got %v, want %v", idxs, wantIdxs)
	}

	// Past RTO, buildDownlinkDetail must retransmit chunk 7 BEFORE sending queued chunk 12 (0xee).
	_, wire, _, pend, _, ok := sess.buildDownlinkDetail(7, 0, 128, now.Add(scXqDefaultRTO+time.Millisecond))
	if !ok || wire[0] != scXqDLFlagData || pend != 1 {
		t.Fatalf("expected retransmit with pending=1, got ok=%v flags=0x%02x pend=%d", ok, wire[0], pend)
	}
	gotIdx := uint16(wire[3])<<8 | uint16(wire[4])
	if gotIdx != 7 {
		t.Fatalf("expected retransmit of chunk 7 first, got chunk %d", gotIdx)
	}
}

func TestSCXqRejectInvalidInitialProbe(t *testing.T) {
	oldSessions := scXqSessions
	defer func() { scXqSessions = oldSessions }()
	scXqSessions = make(map[turbotunnel.ClientID]*scXqSession)

	now := time.Now()
	var badCID turbotunnel.ClientID
	badCID[0] = 0xba

	// Unknown CID with high ext, SACK frame, or reset must be rejected without allocating.
	badPkts := []xq.Packet{
		{Flags: xq.FlagExt, Ext: scXqMaxInitialExt + 1},
		{Flags: xq.FlagExt | xq.FlagAck, Ext: 99},
		{Flags: 0x12, Ext: 1},
		{Flags: 0x13, Ext: 1},
		{Flags: xq.FlagReset, Ext: 1},
	}
	for i, pkt := range badPkts {
		sess, created, rejected := scXqGetOrCreateSessionForPacket(badCID, pkt, now)
		if sess != nil || created || !rejected {
			t.Fatalf("case %d (flags=0x%02x ext=%d): expected rejected=true, got sess=%v created=%v rejected=%v",
				i, pkt.Flags, pkt.Ext, sess != nil, created, rejected)
		}
	}
	if len(scXqSessions) != 0 {
		t.Fatalf("expected 0 sessions allocated for invalid probes, got %d", len(scXqSessions))
	}

	// Valid initial packet (0x10 or 0x11 with ext <= 16) allocates a session.
	var goodCID turbotunnel.ClientID
	goodCID[0] = 0xaa
	sess, created, rejected := scXqGetOrCreateSessionForPacket(goodCID, xq.Packet{Flags: xq.FlagExt, Ext: 2}, now)
	if sess == nil || !created || rejected {
		t.Fatalf("expected valid initial probe to create session, got sess=%v created=%v rejected=%v",
			sess != nil, created, rejected)
	}
	// Existing session continues accepting high ext and SACK frames.
	sess2, created2, rejected2 := scXqGetOrCreateSessionForPacket(goodCID, xq.Packet{Flags: 0x12, Ext: 300}, now)
	if sess2 != sess || created2 || rejected2 {
		t.Fatalf("expected existing session lookup to succeed for SACK frame")
	}
}

func TestSCXqSackFastRetransmit(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, stallS: 30, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0x91
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	// Send chunks 0..10 and queue chunk 11.
	for i := 0; i < 11; i++ {
		_, _ = sess.Write([]byte{byte(i)})
		if _, _, _, _, _, ok := sess.buildDownlinkDetail(0, 0, 128, now); !ok {
			t.Fatalf("failed sending chunk %d", i)
		}
	}
	_, _ = sess.Write([]byte{0xee})

	// SACK(base=7, bitmap=0x05) -> chunks 8 and 10 SACKed, chunk 7 and 9 remain inflight.
	raw := []byte{0x12, 0x00, 0x20, 0x00, 0x07, 0x01, 0x00, 0x08, 0x05}
	pkt, ok := xq.Parse(raw)
	if !ok {
		t.Fatalf("xq.Parse failed on SACK frame")
	}
	sess.ingestUplinkRaw(raw, pkt, now)

	// Before fast-retransmit cooldown (30ms < 60ms), chunk 7 must NOT be retransmitted yet.
	_, wireEarly, _, _, _, ok := sess.buildDownlinkDetail(7, 0, 128, now.Add(30*time.Millisecond))
	if !ok || wireEarly[0] != scXqDLFlagData {
		t.Fatalf("expected normal new-chunk send before cooldown, got ok=%v wire=%x", ok, wireEarly)
	}
	if idx := uint16(wireEarly[3])<<8 | uint16(wireEarly[4]); idx != 11 {
		t.Fatalf("before cooldown expected queued chunk 11, got chunk %d", idx)
	}

	// Past fast-retransmit cooldown (65ms >= 60ms, < 200ms RTO), chunk 7 MUST fast-retransmit.
	_, wireFast, _, _, _, ok := sess.buildDownlinkDetail(7, 0, 128, now.Add(65*time.Millisecond))
	if !ok || wireFast[0] != scXqDLFlagData {
		t.Fatalf("expected fast retransmit at 65ms, got ok=%v wire=%x", ok, wireFast)
	}
	if idx := uint16(wireFast[3])<<8 | uint16(wireFast[4]); idx != 7 {
		t.Fatalf("expected fast retransmit of chunk 7, got chunk %d", idx)
	}

	// Next eligible missing chunk below sackMaxIdx=10 is chunk 9 (sentAt=now, age 70ms >= 60ms).
	_, wireFast9, _, _, _, ok := sess.buildDownlinkDetail(7, 0, 128, now.Add(70*time.Millisecond))
	if !ok || wireFast9[0] != scXqDLFlagData {
		t.Fatalf("expected fast retransmit of chunk 9 at 70ms, got ok=%v wire=%x", ok, wireFast9)
	}
	if idx := uint16(wireFast9[3])<<8 | uint16(wireFast9[4]); idx != 9 {
		t.Fatalf("expected fast retransmit of chunk 9, got chunk %d", idx)
	}

	// Now both chunk 7 and chunk 9 are in cooldown, so 75ms must return bare ACK.
	_, wireCooldown, _, _, _, ok := sess.buildDownlinkDetail(7, 0, 128, now.Add(75*time.Millisecond))
	if !ok || wireCooldown[0] != scXqDLFlagAck {
		t.Fatalf("expected bare ACK during retransmit cooldown, got ok=%v wire=%x", ok, wireCooldown)
	}
}

func TestSCXqSackVariableBitmapLengths(t *testing.T) {
	// bmLen=1 from 19:54:24 (cid=cd6d238c): flags=0x12 ext=0x0120 base=0x0031 bmLen=1 sackBase=0x0032 bm=0x03.
	raw1 := []byte{0x12, 0x01, 0x20, 0x00, 0x31, 0x01, 0x00, 0x32, 0x03}
	sb1, bm1, ok := scXqExtractSackBitmap(raw1)
	if !ok || sb1 != 0x0032 || !bytes.Equal(bm1, []byte{0x03}) {
		t.Fatalf("bmLen=1 mismatch: ok=%v sackBase=0x%04x bm=%x", ok, sb1, bm1)
	}

	// bmLen=2 from 20:06:56 (cid=9abf9fa6): flags=0x12 ext=0x02c4 base=0x00a5 bmLen=2 sackBase=0x00a6 bm=0xef06.
	raw2 := []byte{0x12, 0x02, 0xc4, 0x00, 0xa5, 0x02, 0x00, 0xa6, 0xef, 0x06}
	sb2, bm2, ok := scXqExtractSackBitmap(raw2)
	if !ok || sb2 != 0x00a6 || !bytes.Equal(bm2, []byte{0xef, 0x06}) {
		t.Fatalf("bmLen=2 mismatch: ok=%v sackBase=0x%04x bm=%x", ok, sb2, bm2)
	}

	// Verify 0xef06 clears 166..169, 171..173, 175, 176 while keeping 165, 170 (0xaa), 174 (0xae).
	var cid turbotunnel.ClientID
	cid[0] = 0x9a
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()
	sess.mu.Lock()
	for idx := uint16(165); idx <= 176; idx++ {
		sess.dlInflight = append(sess.dlInflight, scXqDLChunk{idx: idx, data: []byte{byte(idx)}, sentAt: now})
	}
	sess.sackDLChunksLocked(sb2, bm2)
	var left []uint16
	for _, ch := range sess.dlInflight {
		left = append(left, ch.idx)
	}
	sess.mu.Unlock()
	wantLeft := []uint16{165, 170, 174}
	if len(left) != len(wantLeft) || left[0] != 165 || left[1] != 170 || left[2] != 174 {
		t.Fatalf("unexpected remaining inflight after bm=0xef06: got %v, want %v", left, wantLeft)
	}
}
