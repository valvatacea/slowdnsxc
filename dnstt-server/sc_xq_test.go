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

	// Chunk 0 with pending=1 sets FlagMore (0x08 -> 0x09), pcap-verified.
	_, wire0, _, pend0, infl0, ok := sess.buildDownlinkDetail(0, 0x6e, 128, now)
	want0 := []byte{0x09, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04}
	if !ok || pend0 != 1 || infl0 != 1 || !bytes.Equal(wire0, want0) {
		t.Fatalf("chunk0 mismatch: ok=%v pend=%d infl=%d got=%x want=%x", ok, pend0, infl0, wire0, want0)
	}

	// Chunk 1 with pending=0 clears FlagMore (0x01).
	_, wire1, _, pend1, infl1, ok := sess.buildDownlinkDetail(0, 0x6e, 128, now)
	want1 := []byte{0x01, 0x00, 0x02, 0x00, 0x01, 0xca, 0xfe, 0xba, 0xbe}
	if !ok || pend1 != 0 || infl1 != 2 || !bytes.Equal(wire1, want1) {
		t.Fatalf("chunk1 mismatch: ok=%v pend=%d infl=%d got=%x want=%x", ok, pend1, infl1, wire1, want1)
	}

	// Before TLP/RTO, next poll sends bare ACK 00 00 02.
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

func TestSCXqDownlinkSackFormat(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xc1
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	// Receive chunk 0 in-order (nextChunkIdx=1), then OOO chunks 2 and 3.
	sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 1, Ack: 0, Data: []byte{0x01}}, now)
	sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 2, Ack: 2, Data: []byte{0x02}}, now)
	sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 3, Ack: 3, Data: []byte{0x03}}, now)

	if !sess.hasOutOfOrder() {
		t.Fatalf("expected hasOutOfOrder() == true")
	}

	// Bare SACK 0x02: ack=0x0001, bmLen=1, sackBase=0x0002, bm=0x03 (bits 0 and 1 -> idx 2 and 3).
	_, wireSack, _, _, _, ok := sess.buildDownlinkDetail(0, 0, 128, now)
	wantSack := []byte{0x02, 0x00, 0x01, 0x01, 0x00, 0x02, 0x03}
	if !ok || !bytes.Equal(wireSack, wantSack) {
		t.Fatalf("bare SACK mismatch: ok=%v got=%x want=%x", ok, wireSack, wantSack)
	}

	// Piggybacked DATA+SACK 0x03 when downlink data is queued.
	_, _ = sess.Write([]byte{0xaa, 0xbb})
	_, wireDataSack, _, _, _, ok := sess.buildDownlinkDetail(0, 0, 128, now)
	wantDataSack := []byte{0x03, 0x00, 0x01, 0x01, 0x00, 0x02, 0x03, 0x00, 0x00, 0xaa, 0xbb}
	if !ok || !bytes.Equal(wireDataSack, wantDataSack) {
		t.Fatalf("DATA+SACK mismatch: ok=%v got=%x want=%x", ok, wireDataSack, wantDataSack)
	}

	// When more=true, piggybacked DATA+SACK sets FlagMore (0x0b), matching orig pcap.
	wireDataMore := encodeRawDownlinkFrame(1, true, 2, []byte{0x03}, true, 0, []byte{0xaa, 0xbb}, true)
	wantDataMore := []byte{0x0b, 0x00, 0x01, 0x01, 0x00, 0x02, 0x03, 0x00, 0x00, 0xaa, 0xbb}
	if !bytes.Equal(wireDataMore, wantDataMore) {
		t.Fatalf("DATA+SACK+more must set FlagMore (0x0b): got=%x want=%x", wireDataMore, wantDataMore)
	}
}

func TestSCXqSackVariableBitmapLengths(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	cases := []struct {
		name     string
		raw      []byte
		wantBase uint16
		wantBM   []byte
	}{
		{
			name:     "bmLen=1",
			raw:      []byte{0x12, 0x00, 0x10, 0x00, 0x05, 0x01, 0x00, 0x06, 0x05},
			wantBase: 6,
			wantBM:   []byte{0x05},
		},
		{
			name:     "bmLen=2",
			raw:      []byte{0x12, 0x00, 0x11, 0xef, 0x06, 0x02, 0xef, 0x07, 0x01, 0x80},
			wantBase: 0xef07,
			wantBM:   []byte{0x01, 0x80},
		},
		{
			name:     "bmLen=8",
			raw:      []byte{0x12, 0x00, 0x12, 0x00, 0x10, 0x08, 0x00, 0x11, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
			wantBase: 0x0011,
			wantBM:   []byte{0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		},
	}

	for _, tc := range cases {
		base, bm, ok := scXqExtractSackBitmap(tc.raw)
		if !ok || base != tc.wantBase || !bytes.Equal(bm, tc.wantBM) {
			t.Fatalf("%s: got ok=%v base=0x%x bm=%x, want base=0x%x bm=%x",
				tc.name, ok, base, bm, tc.wantBase, tc.wantBM)
		}
	}

	// Verify SACK clears only selectively-acked inflight chunks and never feeds rxBuf.
	var cid turbotunnel.ClientID
	cid[0] = 0xd4
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()
	_, _ = sess.Write([]byte("0"))
	_, _ = sess.Write([]byte("1"))
	_, _ = sess.Write([]byte("2"))
	sess.buildDownlinkDetail(0, 0, 128, now)
	sess.buildDownlinkDetail(0, 0, 128, now.Add(5*time.Millisecond))
	sess.buildDownlinkDetail(0, 0, 128, now.Add(10*time.Millisecond))

	// bmLen=1, sackBase=1, bitmap=0x02 (bit 1 -> chunk idx 2 ACKed; idx 0 & 1 remain).
	rawSack := []byte{0x12, 0x00, 0x05, 0x00, 0x00, 0x01, 0x00, 0x01, 0x02}
	n := sess.ingestUplinkRaw(rawSack, xq.Packet{Flags: 0x12, Ext: 5, Base: 0}, now.Add(20*time.Millisecond))
	if n != 0 {
		t.Fatalf("SACK frame must not deliver bytes to rxBuf, got %d", n)
	}
	sess.mu.Lock()
	gotInfl := len(sess.dlInflight)
	sess.mu.Unlock()
	if gotInfl != 2 {
		t.Fatalf("expected 2 inflight chunks after selective SACK of idx 2, got %d", gotInfl)
	}
}

func TestSCXqDynamicSplitSmallMaxWire(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xe1
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	payload := bytes.Repeat([]byte{0x42}, 80)
	_, _ = sess.Write(payload)

	// maxWire=35 -> header 5B + max 30B data per chunk.
	_, wire0, _, pend0, infl0, ok := sess.buildDownlinkDetail(0, 0, 35, now)
	if !ok || wire0[0] != 0x09 || len(wire0) != 35 || pend0 != 1 || infl0 != 1 {
		t.Fatalf("split0 mismatch: ok=%v flags=0x%02x len=%d pend=%d infl=%d", ok, wire0[0], len(wire0), pend0, infl0)
	}
	_, wire1, _, pend1, infl1, ok := sess.buildDownlinkDetail(0, 0, 35, now)
	if !ok || wire1[0] != 0x09 || len(wire1) != 35 || pend1 != 1 || infl1 != 2 {
		t.Fatalf("split1 mismatch: ok=%v flags=0x%02x len=%d pend=%d infl=%d", ok, wire1[0], len(wire1), pend1, infl1)
	}
	_, wire2, _, pend2, infl2, ok := sess.buildDownlinkDetail(0, 0, 35, now)
	if !ok || wire2[0] != 0x01 || len(wire2) != 25 || pend2 != 0 || infl2 != 3 {
		t.Fatalf("split2 mismatch: ok=%v flags=0x%02x len=%d pend=%d infl=%d", ok, wire2[0], len(wire2), pend2, infl2)
	}
}

func TestSCXqRackRetransmit(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xf2
	t0 := time.Now()
	sess := newScXqSession(cid, t0)
	defer sess.Close()

	_, _ = sess.Write([]byte("A"))
	_, _ = sess.Write([]byte("B"))

	sess.buildDownlinkDetail(0, 0, 128, t0)
	sess.buildDownlinkDetail(0, 0, 128, t0.Add(35*time.Millisecond))

	// SACK chunk 1 at t0+65ms (30ms sample); chunk 0 sent 35ms earlier triggers RACK.
	rawSack := []byte{0x12, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01}
	sess.ingestUplinkRaw(rawSack, xq.Packet{Flags: 0x12, Ext: 1, Base: 0}, t0.Add(65*time.Millisecond))

	_, wire, _, _, infl, ok := sess.buildDownlinkDetail(0, 0, 128, t0.Add(70*time.Millisecond))
	want := []byte{0x01, 0x00, 0x00, 0x00, 0x00, 'A'}
	if !ok || infl != 1 || !bytes.Equal(wire, want) {
		t.Fatalf("expected RACK retransmit of chunk 0: ok=%v infl=%d got=%x want=%x", ok, infl, wire, want)
	}
}

func TestSCXqRoutePinning(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xa9
	sess := newScXqSession(cid, time.Now())
	defer sess.Close()

	sess.setRouteOnce(scRouteXray)
	sess.setRouteOnce(scRouteSSH)
	if got := sess.getRoute(); got != scRouteXray {
		t.Fatalf("expected pinned route scRouteXray (%d), got %d", scRouteXray, got)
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

func TestSCXqWaitForTXWakesOnClose(t *testing.T) {
	sess := newScXqSession(turbotunnel.ClientID{1, 2, 3, 4, 5, 6, 7, 8}, time.Now())
	done := make(chan bool, 1)
	start := time.Now()
	go func() {
		done <- sess.waitForTX(2 * time.Second)
	}()
	time.Sleep(10 * time.Millisecond)
	_ = sess.Close()
	select {
	case got := <-done:
		if got {
			t.Fatalf("waitForTX must return false when closed")
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("waitForTX took too long after Close: %v", elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("waitForTX did not wake up after Close")
	}
}

func TestSCXqMalformedSackDoesNotCorruptStream(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xd1
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	// Truncated/invalid 0x12 SACK frame with bmLen exceeding slice length.
	badRaw := []byte{0x12, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x01, 0xff}
	n := sess.ingestUplinkRaw(badRaw, xq.Packet{Flags: 0x12, Data: []byte{0xde, 0xad}}, now)
	if n != 0 {
		t.Fatalf("expected 0 bytes ingested for malformed 0x12 SACK, got %d", n)
	}
	if sess.ep.Receiver.Buffered() != 0 || sess.rxBuf.Len() != 0 {
		t.Fatalf("malformed 0x12 SACK corrupted receive buffer")
	}
}

func TestSCXqRetransmitBackoffAndCap(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xd2
	t0 := time.Now()
	sess := newScXqSession(cid, t0)
	defer sess.Close()

	sess.mu.Lock()
	sess.rto = 200 * time.Millisecond
	sess.dlInflight = []scXqDLChunk{{idx: 1, data: []byte{0xaa}, sentAt: t0, resent: 2}}
	if _, ok := sess.pickRetransmitLocked(t0.Add(300 * time.Millisecond)); ok {
		sess.mu.Unlock()
		t.Fatalf("expected backoff wait to suppress retransmit at 300ms for resent=2")
	}
	if _, ok := sess.pickRetransmitLocked(t0.Add(850 * time.Millisecond)); !ok {
		sess.mu.Unlock()
		t.Fatalf("expected retransmit after 800ms backoff for resent=2")
	}
	sess.dlInflight[0].resent = scXqMaxResent
	if _, ok := sess.pickRetransmitLocked(t0.Add(10 * time.Second)); ok {
		sess.mu.Unlock()
		t.Fatalf("expected chunk at scXqMaxResent to be skipped")
	}
	sess.mu.Unlock()
}

func TestSCXqWaitForTXBroadcast(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xd3
	sess := newScXqSession(cid, time.Now())
	defer sess.Close()

	done := make(chan bool, 3)
	for i := 0; i < 3; i++ {
		go func() {
			done <- sess.waitForTX(500 * time.Millisecond)
		}()
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := sess.Write([]byte{0x01, 0x02}); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	for i := 0; i < 3; i++ {
		if !<-done {
			t.Fatalf("waiter %d timed out instead of waking on broadcast", i)
		}
	}
}

func TestSCXqNoSackForcedSplit(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xe1
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	// Create out-of-order uplink chunk so hasSack=true (4B SACK header+bm).
	sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 1, Ack: 0, Data: []byte{0x01}}, now)
	sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 2, Ack: 2, Data: []byte{0x02}}, now)

	chunk := bytes.Repeat([]byte{0x5a}, 50)
	_, _ = sess.Write(chunk)

	// maxWire=56 => availNoSack=51 (fits full 50B), availWithSack=47 (would force split).
	_, wire, _, pending, _, ok := sess.buildDownlinkDetail(0, 0, 56, now)
	if !ok {
		t.Fatalf("expected downlink frame")
	}
	if wire[0]&scXqDLFlagSack != 0 {
		t.Fatalf("expected SACK omitted to avoid splitting chunk, got flags=0x%02x", wire[0])
	}
	if pending != 0 || len(wire)-5 != len(chunk) {
		t.Fatalf("expected full 50B chunk intact with 0 pending, got data=%d pending=%d", len(wire)-5, pending)
	}
}

func TestSCXqRackAdaptiveAndKarn(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xe2
	t0 := time.Now()
	sess := newScXqSession(cid, t0)
	defer sess.Close()

	sess.mu.Lock()
	// Karn: retransmitted chunk must not advance RACK reference timestamp/index.
	sess.updateRTTLocked(scXqDLChunk{idx: 5, sentAt: t0.Add(100 * time.Millisecond), resent: 1}, t0.Add(200*time.Millisecond))
	if sess.hasAckedIdx || !sess.lastAckedSentAt.IsZero() {
		sess.mu.Unlock()
		t.Fatalf("expected retransmitted chunk to be ignored by RACK reference")
	}
	// Adaptive rackWin uses rttvar when larger than srtt/4 and scXqRackReorder.
	sess.hasAckedIdx = true
	sess.maxAckedIdx = 10
	sess.lastAckedSentAt = t0.Add(190 * time.Millisecond)
	sess.srtt = 200 * time.Millisecond
	sess.rttvar = 180 * time.Millisecond
	sess.rto = 900 * time.Millisecond
	sess.dlInflight = []scXqDLChunk{{idx: 9, data: []byte{0xaa}, sentAt: t0, resent: 0}}
	if _, ok := sess.pickRetransmitLocked(t0.Add(150 * time.Millisecond)); ok {
		sess.mu.Unlock()
		t.Fatalf("expected rttvar=180ms to suppress premature RACK at 150ms")
	}
	if _, ok := sess.pickRetransmitLocked(t0.Add(340 * time.Millisecond)); !ok {
		sess.mu.Unlock()
		t.Fatalf("expected RACK after passing rttvar=180ms window")
	}
	sess.mu.Unlock()
}

func TestSCXqAckWrapAroundZero(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xe3
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	sess.mu.Lock()
	sess.dlInflight = []scXqDLChunk{{idx: 65535, data: []byte{0x01}, sentAt: now}}
	sess.ackDLChunksLocked(0, now.Add(50*time.Millisecond))
	if len(sess.dlInflight) != 1 {
		sess.mu.Unlock()
		t.Fatalf("expected initial ack=0 before any client ACK to be ignored")
	}
	sess.ackDLChunksLocked(65535, now.Add(60*time.Millisecond))
	sess.ackDLChunksLocked(0, now.Add(70*time.Millisecond))
	if len(sess.dlInflight) != 0 {
		sess.mu.Unlock()
		t.Fatalf("expected wrapped ack=0 to ACK chunk 65535 after prior ACK, got %d inflight", len(sess.dlInflight))
	}
	sess.mu.Unlock()
}

func TestSCXqUplink0x13SackWithData(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xf1
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	// Seed inflight downlink chunk 10 so SACK bitmap clears it.
	sess.mu.Lock()
	sess.dlInflight = []scXqDLChunk{{idx: 10, data: []byte{0xaa}, sentAt: now}}
	sess.mu.Unlock()

	// 0x13 frame: ext=1, base=9, bmLen=1, sackBase=10, bm=0x01 (ACKs chunk 10),
	// followed by uplink chunk idx=0 with payload "HI".
	raw := []byte{0x13, 0x00, 0x01, 0x00, 0x09, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x00, 'H', 'I'}
	n := sess.ingestUplinkRaw(raw, xq.Packet{Flags: 0x13, Ext: 1, Base: 9}, now.Add(50*time.Millisecond))
	if n != 2 {
		t.Fatalf("expected 2 bytes ingested from 0x13 packet, got %d", n)
	}
	sess.mu.Lock()
	infl := len(sess.dlInflight)
	got := sess.rxBuf.String()
	sess.mu.Unlock()
	if infl != 0 {
		t.Fatalf("expected downlink chunk 10 SACKed, got %d inflight", infl)
	}
	if got != "HI" {
		t.Fatalf("expected rxBuf=%q, got %q", "HI", got)
	}

	// Out-of-order 0x11 chunk 1 after 0x13 chunk 0 must drain cleanly.
	n2 := sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 2, Base: 9, Ack: 1, Data: []byte{'!'}}, now.Add(60*time.Millisecond))
	if n2 != 1 {
		t.Fatalf("expected 1 byte drained for chunk 1 after 0x13 chunk 0, got %d", n2)
	}
}

func TestSCXqUplinkOOOBurstAbove512(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xf2
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()
	const total = 800
	// Deliver chunks 1..total out of order while chunk 0 is delayed.
	for i := 1; i <= total; i++ {
		n := sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: uint16(i), Base: 0, Ack: uint16(i), Data: []byte{'x'}}, now.Add(time.Duration(i)*time.Microsecond))
		if n != 0 {
			t.Fatalf("expected 0 drained before chunk 0 arrives (idx=%d), got %d", i, n)
		}
	}
	sess.mu.Lock()
	seenLen := len(sess.seenChunks)
	sess.mu.Unlock()
	if seenLen != total {
		t.Fatalf("expected all %d OOO chunks buffered without silent drop, got %d", total, seenLen)
	}
	// Now deliver chunk 0 and ensure the entire burst drains contiguously.
	n := sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: total + 1, Base: 0, Ack: 0, Data: []byte{'x'}}, now.Add(time.Millisecond))
	if n != total+1 {
		t.Fatalf("expected %d bytes drained once chunk 0 arrives, got %d", total+1, n)
	}
	sess.mu.Lock()
	rem := len(sess.seenChunks)
	nxt := sess.nextChunkIdx
	sess.mu.Unlock()
	if rem != 0 {
		t.Fatalf("expected 0 OOO chunks remaining, got %d", rem)
	}
	if nxt != total+1 {
		t.Fatalf("expected nextChunkIdx=%d, got %d", total+1, nxt)
	}
}

func TestSCXqWideSackBitmap(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 512, dlMask: "raw"}

	var cid turbotunnel.ClientID
	cid[0] = 0xf3
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	// Deliver chunk 1000 while chunk 0 is missing so offset exceeds 256 bits.
	n := sess.ingestUplink(xq.Packet{Flags: 0x11, Ext: 1, Base: 0, Ack: 1000, Data: []byte{'z'}}, now)
	if n != 0 {
		t.Fatalf("expected 0 drained before chunk 0, got %d", n)
	}

	sess.mu.Lock()
	wire, _, _, ok := sess.buildRawDownlinkLocked(178, now)
	sess.mu.Unlock()
	if !ok {
		t.Fatalf("expected SACK frame to be built")
	}
	if len(wire) > 178 {
		t.Fatalf("expected wire len <= 178, got %d", len(wire))
	}
	// ack=0, sackBase=1, off=999 -> byte 124 bit 7 (0x80), bmLen=125.
	if wire[0] != scXqDLFlagSack {
		t.Fatalf("expected flag 0x%02x, got 0x%02x", scXqDLFlagSack, wire[0])
	}
	if wire[3] != 125 {
		t.Fatalf("expected bmLen=125, got %d", wire[3])
	}
	if wire[4] != 0x00 || wire[5] != 0x01 {
		t.Fatalf("expected sackBase=1, got %d", uint16(wire[4])<<8|uint16(wire[5]))
	}
	if wire[6+124] != 0x80 {
		t.Fatalf("expected bitmap byte 124 == 0x80, got 0x%02x", wire[6+124])
	}
}
