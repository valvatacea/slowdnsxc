package main

import (
	"net"
	"sync"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

type scParkTestConn struct {
	mu  sync.Mutex
	out chan scParkTestReply
}

type scParkTestReply struct {
	id   uint16
	data int
	at   time.Time
}

func (c *scParkTestConn) ReadFrom([]byte) (int, net.Addr, error) { select {} }
func (c *scParkTestConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	msg, err := dns.MessageFromWireFormat(b)
	if err != nil {
		panic(err)
	}
	n := 0
	for _, a := range msg.Answer {
		if p, err := dns.DecodeRDataTXT(a.Data); err == nil {
			n += len(p)
		}
	}
	c.out <- scParkTestReply{msg.ID, n, time.Now()}
	return len(b), nil
}
func (c *scParkTestConn) Close() error                     { return nil }
func (c *scParkTestConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *scParkTestConn) SetDeadline(time.Time) error      { return nil }
func (c *scParkTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scParkTestConn) SetWriteDeadline(time.Time) error { return nil }

func scParkTestRecord(t *testing.T, id uint16, cid turbotunnel.ClientID) *record {
	name, err := dns.ParseName("aaaa.t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	resp := &dns.Message{
		ID:         id,
		Flags:      0x8400,
		Question:   []dns.Question{{Name: name, Type: dns.RRTypeTXT, Class: dns.ClassIN}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}},
	}
	return &record{Resp: resp, Addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(id)}, ClientID: cid, Size: 1232}
}

func scParkRun(t *testing.T, parkMs string) (*turbotunnel.QueuePacketConn, chan *record, *scParkTestConn) {
	t.Setenv("SLOWDNS_PARK_MS", parkMs)
	tt := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, time.Minute)
	ch := make(chan *record, 64)
	conn := &scParkTestConn{out: make(chan scParkTestReply, 64)}
	go sendLoop(conn, tt, ch, 1000)
	t.Cleanup(func() { close(ch); tt.Close() })
	return tt, ch, conn
}

func scParkExpect(t *testing.T, conn *scParkTestConn, within time.Duration) scParkTestReply {
	t.Helper()
	select {
	case r := <-conn.out:
		return r
	case <-time.After(within):
		t.Fatalf("no reply within %v", within)
	}
	return scParkTestReply{}
}

func scParkExpectNone(t *testing.T, conn *scParkTestConn, during time.Duration) {
	t.Helper()
	select {
	case r := <-conn.out:
		t.Fatalf("unexpected reply %+v", r)
	case <-time.After(during):
	}
}

func TestSCParkAnswersWithDataInsteadOfEmpty(t *testing.T) {
	tt, ch, conn := scParkRun(t, "400")
	x := turbotunnel.ClientID{1}
	y := turbotunnel.ClientID{2}
	start := time.Now()
	ch <- scParkTestRecord(t, 1, x)
	// Another client's query must not end the wait of client x's query (it did upstream).
	ch <- scParkTestRecord(t, 2, y)
	scParkExpectNone(t, conn, 60*time.Millisecond)
	if _, err := tt.WriteTo([]byte("hello-x"), x); err != nil {
		t.Fatal(err)
	}
	r := scParkExpect(t, conn, time.Second)
	if r.id != 1 || r.data == 0 {
		t.Fatalf("parked query of x answered %+v, want id 1 with data", r)
	}
	// y never gets data: answered empty once its park time is over.
	r = scParkExpect(t, conn, time.Second)
	if r.id != 2 || r.data != 0 {
		t.Fatalf("y answered %+v, want empty id 2", r)
	}
	if waited := r.at.Sub(start); waited < 350*time.Millisecond || waited > 900*time.Millisecond {
		t.Fatalf("empty answer after %v, want about 400 ms", waited)
	}
}

func TestSCParkServesOldestFirstAndDataAtOnce(t *testing.T) {
	tt, ch, conn := scParkRun(t, "500")
	x := turbotunnel.ClientID{3}
	ch <- scParkTestRecord(t, 10, x)
	ch <- scParkTestRecord(t, 11, x)
	scParkExpectNone(t, conn, 40*time.Millisecond)
	tt.WriteTo([]byte("one"), x)
	if r := scParkExpect(t, conn, time.Second); r.id != 10 || r.data == 0 {
		t.Fatalf("got %+v, want oldest (10) with data", r)
	}
	tt.WriteTo([]byte("two"), x)
	if r := scParkExpect(t, conn, time.Second); r.id != 11 || r.data == 0 {
		t.Fatalf("got %+v, want 11 with data", r)
	}
	// Data already queued: a new query is answered at once, not parked.
	tt.WriteTo([]byte("three"), x)
	time.Sleep(20 * time.Millisecond)
	ch <- scParkTestRecord(t, 12, x)
	if r := scParkExpect(t, conn, 100*time.Millisecond); r.id != 12 || r.data == 0 {
		t.Fatalf("got %+v, want 12 with data at once", r)
	}
}

func TestSCParkOffKeepsUpstreamBehaviour(t *testing.T) {
	_, ch, conn := scParkRun(t, "0")
	x := turbotunnel.ClientID{4}
	y := turbotunnel.ClientID{5}
	ch <- scParkTestRecord(t, 20, x)
	ch <- scParkTestRecord(t, 21, y)
	// Upstream: the second query ends the wait of the first (empty), then waits itself.
	if r := scParkExpect(t, conn, 200*time.Millisecond); r.id != 20 || r.data != 0 {
		t.Fatalf("got %+v, want empty 20 at once", r)
	}
}

func TestSCParkDurationEnv(t *testing.T) {
	for _, c := range []struct {
		v    string
		want time.Duration
	}{{"", 0}, {"0", 0}, {"150", 150 * time.Millisecond}, {"80ms", 80 * time.Millisecond},
		{"5000", time.Second}, {"x", 0}, {"-1", 0}} {
		t.Setenv("SLOWDNS_PARK_MS", c.v)
		if got := scParkDurationFromEnv(); got != c.want {
			t.Fatalf("%q: got %v want %v", c.v, got, c.want)
		}
	}
}
