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
	scXqCfg = scXqConfig{enabled: true, window: 64}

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

func TestSCXqDownlinkRoundTrip(t *testing.T) {
	oldCfg := scXqCfg
	defer func() { scXqCfg = oldCfg }()
	scXqCfg = scXqConfig{enabled: true, window: 64}

	var cid turbotunnel.ClientID
	cid[0] = 0x42
	now := time.Now()
	sess := newScXqSession(cid, now)
	defer sess.Close()

	payload := []byte("hello-xq-downlink")
	if _, err := sess.Write(payload); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	seed, wire, ok := sess.buildDownlink(7, 128, now)
	if !ok || len(wire) < 2 || wire[0] != seed {
		t.Fatalf("buildDownlink failed: ok=%v len=%d seed=0x%02x", ok, len(wire), seed)
	}
	unmasked := make([]byte, len(wire)-1)
	copy(unmasked, wire[1:])
	xq.Unmask(seed, unmasked)
	pkt, ok := xq.Parse(unmasked)
	if !ok || pkt.Base != 7 || !bytes.Equal(pkt.Data, payload) {
		t.Fatalf("roundtrip mismatch: ok=%v pkt=%+v", ok, pkt)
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
	scXqCfg = scXqConfig{enabled: true, window: 64}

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
	seed, wire, _, _, _, ok := sess.buildDownlinkDetail(0, 0x42, 128, time.Now())
	if !ok || len(wire) < 2 {
		t.Fatalf("expected non-empty downlink after wake-up, ok=%v len=%d", ok, len(wire))
	}
	unmasked := make([]byte, len(wire)-1)
	copy(unmasked, wire[1:])
	xq.Unmask(seed, unmasked)
	pkt, ok := xq.Parse(unmasked)
	if !ok || !bytes.Equal(pkt.Data, msg2) {
		t.Fatalf("unexpected downlink payload: ok=%v got=%x want=%x", ok, pkt.Data, msg2)
	}
}

func TestSCXqDLMaskModesAndAck(t *testing.T) {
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
