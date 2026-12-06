package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

type scDupTestConn struct {
	net.PacketConn
	mu   sync.Mutex
	sent [][]byte
}

func (c *scDupTestConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.sent = append(c.sent, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}

func scDupTestQuery(t *testing.T, id uint16, name string, opt bool) ([]byte, dns.Message) {
	t.Helper()
	n, err := dns.ParseName(name)
	if err != nil {
		t.Fatal(err)
	}
	q := dns.Message{ID: id, Flags: 0x0100, Question: []dns.Question{{Name: n, Type: 28, Class: 1}}}
	if opt {
		q.Additional = []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, TTL: 0, Data: []byte{}}}
	}
	wire, err := q.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := dns.MessageFromWireFormat(wire)
	if err != nil {
		t.Fatal(err)
	}
	return wire, parsed
}

func TestSCDupReplaysIdenticalAnswer(t *testing.T) {
	scDup = newSCDupTable(64)
	defer func() { scDup = nil }()
	conn := &scDupTestConn{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}

	first, fq := scDupTestQuery(t, 1, "abcdefgh.t.example.com", true)
	key, handled := scDupCheck(first, &fq, conn, addr, 1232)
	if handled || key == 0 {
		t.Fatalf("first query: key=%d handled=%v", key, handled)
	}
	// Copy arrives while the first is still being answered: it waits.
	waitCopy, wq := scDupTestQuery(t, 2, "ABCDEFGH.t.example.com", true)
	if k, h := scDupCheck(waitCopy, &wq, conn, addr, 1232); !h || k != 0 {
		t.Fatalf("waiting copy: key=%d handled=%v", k, h)
	}
	answer := append([]byte(nil), first...)
	answer[2] |= 0x80
	answer = append(answer, 0xde, 0xad, 0xbe, 0xef)
	scDupAnswered(key, answer)
	if len(conn.sent) != 1 {
		t.Fatalf("waiter answers = %d", len(conn.sent))
	}
	got := conn.sent[0]
	nameLen := len(waitCopy) - 12 - 4 - 11 // header, qtype+qclass, OPT
	if binary.BigEndian.Uint16(got) != 2 || len(got) != len(answer) {
		t.Fatalf("waiter answer id/len: %x", got)
	}
	if !bytes.Equal(got[12:12+nameLen], waitCopy[12:12+nameLen]) {
		t.Fatalf("waiter answer does not carry the copy's qname case")
	}
	if !bytes.Equal(got[2:12], answer[2:12]) || !bytes.Equal(got[12+nameLen:], answer[12+nameLen:]) {
		t.Fatalf("waiter answer body differs")
	}
	// A later retry is answered at once with the same bytes.
	retry, rq := scDupTestQuery(t, 3, "abcdefgh.t.example.com", true)
	if k, h := scDupCheck(retry, &rq, conn, addr, 1232); !h || k != 0 || len(conn.sent) != 2 {
		t.Fatalf("retry: key=%d handled=%v sent=%d", k, h, len(conn.sent))
	}
	if binary.BigEndian.Uint16(conn.sent[1]) != 3 || !bytes.Equal(conn.sent[1][2:], answer[2:]) {
		t.Fatalf("retry answer differs")
	}
	// The answer was stored once; the original answer bytes are not modified.
	if binary.BigEndian.Uint16(answer) != 1 {
		t.Fatalf("original answer modified")
	}
}

func TestSCDupDistinguishesQueries(t *testing.T) {
	scDup = newSCDupTable(64)
	defer func() { scDup = nil }()
	conn := &scDupTestConn{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	a, aq := scDupTestQuery(t, 1, "aaaaaaaa.t.example.com", true)
	b, bq := scDupTestQuery(t, 2, "aaaaaaab.t.example.com", true)
	noOpt, nq := scDupTestQuery(t, 3, "aaaaaaaa.t.example.com", false)
	ka, ha := scDupCheck(a, &aq, conn, addr, 1232)
	kb, hb := scDupCheck(b, &bq, conn, addr, 1232)
	kn, hn := scDupCheck(noOpt, &nq, conn, addr, 512)
	if ha || hb || hn || ka == 0 || kb == 0 || kn == 0 || ka == kb || ka == kn {
		t.Fatalf("distinct queries treated as copies: %d %d %d", ka, kb, kn)
	}
}

func TestSCDupSmallerBufferIsFresh(t *testing.T) {
	scDup = newSCDupTable(64)
	defer func() { scDup = nil }()
	conn := &scDupTestConn{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	q, qq := scDupTestQuery(t, 1, "cccccccc.t.example.com", true)
	key, _ := scDupCheck(q, &qq, conn, addr, 1232)
	scDupAnswered(key, make([]byte, 900))
	if k, h := scDupCheck(q, &qq, conn, addr, 512); h || k != 0 {
		t.Fatalf("copy with small buffer: key=%d handled=%v", k, h)
	}
	if len(conn.sent) != 0 {
		t.Fatalf("oversized replay sent")
	}
}

func TestSCDupForgetAndEviction(t *testing.T) {
	scDup = newSCDupTable(2)
	defer func() { scDup = nil }()
	conn := &scDupTestConn{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	q, qq := scDupTestQuery(t, 1, "dddddddd.t.example.com", true)
	key, _ := scDupCheck(q, &qq, conn, addr, 1232)
	scDupForget(key)
	if k, h := scDupCheck(q, &qq, conn, addr, 1232); h || k == 0 {
		t.Fatalf("forgotten query not fresh: key=%d handled=%v", k, h)
	}
	for _, name := range []string{"eeeeeeee.t.example.com", "ffffffff.t.example.com", "gggggggg.t.example.com"} {
		w, wq := scDupTestQuery(t, 9, name, true)
		scDupCheck(w, &wq, conn, addr, 1232)
	}
	if len(scDup.m) > 2 || scDup.count > 2 {
		t.Fatalf("table exceeds bound: map=%d ring=%d", len(scDup.m), scDup.count)
	}
}

func TestSCParseDupq(t *testing.T) {
	for raw, want := range map[string]bool{"": true, "1": true, "on": true, "0": false, "off": false} {
		if got, ok := scParseDupq(raw); !ok || got != want {
			t.Fatalf("%q -> %v %v", raw, got, ok)
		}
	}
	if got, ok := scParseDupq("maybe"); ok || !got {
		t.Fatalf("invalid value should default on and report invalid")
	}
}
