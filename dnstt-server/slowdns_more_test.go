package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

type scMoreReply struct {
	id      uint16
	packets [][]byte
	at      time.Time
}

type scMoreTestConn struct {
	out chan scMoreReply
	raw chan []byte
}

func (c *scMoreTestConn) ReadFrom([]byte) (int, net.Addr, error) { select {} }
func (c *scMoreTestConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if m, err := dns.MessageFromWireFormat(b); err == nil && len(m.Question) == 1 && m.Question[0].Type != dns.RRTypeTXT {
		c.raw <- append([]byte(nil), b...)
		return len(b), nil
	}
	msg, err := dns.MessageFromWireFormat(b)
	if err != nil {
		panic(err)
	}
	var payload []byte
	for _, a := range msg.Answer {
		if p, err := dns.DecodeRDataTXT(a.Data); err == nil {
			payload = append(payload, p...)
		}
	}
	var packets [][]byte
	for len(payload) >= 2 {
		n := int(binary.BigEndian.Uint16(payload))
		if 2+n > len(payload) {
			panic("paket terpotong")
		}
		packets = append(packets, payload[2:2+n])
		payload = payload[2+n:]
	}
	c.out <- scMoreReply{msg.ID, packets, time.Now()}
	return len(b), nil
}
func (c *scMoreTestConn) Close() error                     { return nil }
func (c *scMoreTestConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *scMoreTestConn) SetDeadline(time.Time) error      { return nil }
func (c *scMoreTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scMoreTestConn) SetWriteDeadline(time.Time) error { return nil }

func scMoreRun(t *testing.T, parkMs, moreMs string) (*turbotunnel.QueuePacketConn, chan *record, *scMoreTestConn) {
	if _, set := os.LookupEnv("SLOWDNS_MORE_AGE_MS"); !set {
		t.Setenv("SLOWDNS_MORE_AGE_MS", "0")
	}
	t.Setenv("SLOWDNS_PARK_MS", parkMs)
	t.Setenv("SLOWDNS_MORE_PARK_MS", moreMs)
	tt := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, time.Minute)
	ch := make(chan *record, 64)
	conn := &scMoreTestConn{out: make(chan scMoreReply, 64), raw: make(chan []byte, 64)}
	go sendLoop(conn, tt, ch, 1000)
	t.Cleanup(func() { close(ch); tt.Close() })
	return tt, ch, conn
}

func scMoreExpect(t *testing.T, conn *scMoreTestConn, within time.Duration) scMoreReply {
	t.Helper()
	select {
	case r := <-conn.out:
		return r
	case <-time.After(within):
		t.Fatalf("tidak ada jawaban dalam %v", within)
	}
	return scMoreReply{}
}

// marker: -1 = tidak ada penanda, 0/1 = nilai more.
func scMoreMarkerOf(t *testing.T, r scMoreReply) (data int, marker int) {
	t.Helper()
	marker = -1
	for i, p := range r.packets {
		if len(p) == 2 && p[0] == scMoreMarker {
			if marker != -1 || i != len(r.packets)-1 {
				t.Fatalf("penanda ganda/bukan paket terakhir: %q", r.packets)
			}
			marker = int(p[1])
			continue
		}
		data++
	}
	return
}

func scMoreCapableID(t *testing.T, b byte) turbotunnel.ClientID {
	cid := turbotunnel.ClientID{0x5c, b}
	scMoreNote(cid, []byte{scMorePollPadding, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	t.Cleanup(func() { scMoreForget(cid) })
	return cid
}

func TestSCMoreNoteOnlyPadding9(t *testing.T) {
	old := turbotunnel.ClientID{0x5c, 0x01}
	scMoreNote(old, []byte{224 + 8, 0, 0, 0, 0, 0, 0, 0, 0})
	scMoreNote(old, []byte{224 + 3, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'})
	scMoreNote(old, nil)
	if scMoreCapable(old) {
		t.Fatal("klien padding 8/3 tidak boleh dianggap penanda")
	}
	cid := scMoreCapableID(t, 0x02)
	if !scMoreCapable(cid) {
		t.Fatal("padding 9 harus menandai klien")
	}
	scMoreForget(cid)
	if scMoreCapable(cid) {
		t.Fatal("forget tidak membuang klien")
	}
}

func TestSCMoreMarkerReportsBacklog(t *testing.T) {
	tt, ch, conn := scMoreRun(t, "0", "0")
	cid := scMoreCapableID(t, 0x03)
	big := make([]byte, 300)
	for i := 0; i < 3; i++ {
		tt.WriteTo(big, cid)
	}
	ch <- scParkTestRecord(t, 1, cid)
	r := scMoreExpect(t, conn, time.Second)
	data, marker := scMoreMarkerOf(t, r)
	if data != 1 || marker != 1 {
		t.Fatalf("jawaban 1: %d paket data, penanda %d; mau 1 paket + more=1", data, marker)
	}
	ch <- scParkTestRecord(t, 2, cid)
	if data, marker = scMoreMarkerOf(t, scMoreExpect(t, conn, time.Second)); data != 1 || marker != 1 {
		t.Fatalf("jawaban 2: %d paket, penanda %d; mau 1 + more=1", data, marker)
	}
	ch <- scParkTestRecord(t, 3, cid)
	if data, marker = scMoreMarkerOf(t, scMoreExpect(t, conn, time.Second)); data != 1 || marker != 0 {
		t.Fatalf("jawaban 3: %d paket, penanda %d; mau 1 + more=0", data, marker)
	}
	// Paket kecil yang muat bersama: satu jawaban, antrean habis.
	tt.WriteTo([]byte("a"), cid)
	tt.WriteTo([]byte("b"), cid)
	time.Sleep(10 * time.Millisecond)
	ch <- scParkTestRecord(t, 4, cid)
	if data, marker = scMoreMarkerOf(t, scMoreExpect(t, conn, time.Second)); data != 2 || marker != 0 {
		t.Fatalf("jawaban 4: %d paket, penanda %d; mau 2 + more=0", data, marker)
	}
}

func TestSCMoreNoMarkerForOtherClients(t *testing.T) {
	tt, ch, conn := scMoreRun(t, "0", "60")
	cid := turbotunnel.ClientID{0x5c, 0x04}
	big := make([]byte, 300)
	for i := 0; i < 2; i++ {
		tt.WriteTo(big, cid)
	}
	ch <- scParkTestRecord(t, 1, cid)
	if data, marker := scMoreMarkerOf(t, scMoreExpect(t, conn, time.Second)); data != 1 || marker != -1 {
		t.Fatalf("klien lama: %d paket, penanda %d; mau 1 paket tanpa penanda", data, marker)
	}
	// Tanpa data: klien lama dijawab kosong seperti upstream (tidak diparkir).
	ch <- scParkTestRecord(t, 2, cid)
	ch <- scParkTestRecord(t, 3, turbotunnel.ClientID{0x5c, 0x05})
	r := scMoreExpect(t, conn, time.Second)
	if r.id != 2 {
		t.Fatalf("jawaban %d, mau 2", r.id)
	}
	if data, _ := scMoreMarkerOf(t, r); data != 1 {
		// paket kedua yang masih antre
		t.Fatalf("jawaban 2 berisi %d paket, mau 1", data)
	}
}

func TestSCMoreParksCapableClientOnly(t *testing.T) {
	tt, ch, conn := scMoreRun(t, "0", "300")
	cid := scMoreCapableID(t, 0x06)
	other := turbotunnel.ClientID{0x5c, 0x07}
	start := time.Now()
	ch <- scParkTestRecord(t, 1, cid)
	ch <- scParkTestRecord(t, 2, other)
	// Query klien penanda tidak dijawab kosong saat query lain masuk.
	select {
	case r := <-conn.out:
		t.Fatalf("jawaban terlalu cepat: %+v", r)
	case <-time.After(60 * time.Millisecond):
	}
	tt.WriteTo([]byte("hello"), cid)
	// Data klien penanda mengakhiri tunggu query klien lain (kosong), lalu
	// query parkir dijawab dengan data, jauh sebelum maxResponseDelay 1 detik.
	got := map[uint16]int{}
	for i := 0; i < 2; i++ {
		r := scMoreExpect(t, conn, 500*time.Millisecond)
		got[r.id], _ = scMoreMarkerOf(t, r)
	}
	if got[1] != 1 || got[2] != 0 {
		t.Fatalf("jawaban %v, mau id1 berisi data dan id2 kosong", got)
	}
	if waited := time.Since(start); waited > 400*time.Millisecond {
		t.Fatalf("selesai setelah %v", waited)
	}
	// Tanpa data: query parkir kedaluwarsa setelah batasnya.
	t0 := time.Now()
	ch <- scParkTestRecord(t, 3, cid)
	r := scMoreExpect(t, conn, 2*time.Second)
	if d, _ := scMoreMarkerOf(t, r); r.id != 3 || d != 0 {
		t.Fatalf("jawaban %+v, mau id3 kosong", r)
	}
	if w := time.Since(t0); w < 250*time.Millisecond || w > 900*time.Millisecond {
		t.Fatalf("kedaluwarsa setelah %v, mau ±300 ms", w)
	}
}

func TestSCMoreParkEnv(t *testing.T) {
	for _, c := range []struct {
		v    string
		want time.Duration
	}{{"", 0}, {"0", 0}, {"80", 80 * time.Millisecond}, {"40ms", 40 * time.Millisecond}, {"x", 0}, {"-1", 0}, {"5000", time.Second}} {
		t.Setenv("SLOWDNS_MORE_PARK_MS", c.v)
		if got := scMoreParkFromEnv(); got != c.want {
			t.Fatalf("%q -> %v, mau %v", c.v, got, c.want)
		}
	}
	// Parkir global (SLOWDNS_PARK_MS) mematikan durasi khusus supaya urutan FIFO tetap.
	t.Setenv("SLOWDNS_MORE_PARK_MS", "60")
	if p := scNewParker(nil, 80*time.Millisecond); p.moreDur != 0 {
		t.Fatalf("moreDur %d saat parkir global aktif", p.moreDur)
	}
}

func TestSCMoreAgeNeedsPersistentBacklog(t *testing.T) {
	t.Setenv("SLOWDNS_MORE_AGE_MS", "40")
	a := scNewMoreAge()
	cid := turbotunnel.ClientID{0x5c, 0x08}
	if a.more(cid, true) {
		t.Fatal("antrean baru berisi: belum more")
	}
	if a.more(cid, true) {
		t.Fatal("antrean berisi <40 ms: belum more")
	}
	time.Sleep(50 * time.Millisecond)
	if !a.more(cid, true) {
		t.Fatal("antrean berisi >40 ms: more")
	}
	if a.more(cid, false) || a.more(cid, true) {
		t.Fatal("antrean sempat kosong: hitung ulang")
	}
	if _, ok := a.since[cid]; !ok {
		t.Fatal("since harus tercatat")
	}
	a.more(cid, false)
	if len(a.since) != 0 {
		t.Fatal("antrean kosong harus membuang catatan")
	}
	t.Setenv("SLOWDNS_MORE_AGE_MS", "0")
	if !scNewMoreAge().more(cid, true) {
		t.Fatal("umur 0: more langsung")
	}
}

// Segmen yang pas mengisi jawaban SVCB untuk nama terpanjang tetap terkirim:
// penanda dilewati kalau tidak ada tempat. Versi uji yang mencadangkan 4 byte di
// depan menyimpan segmen seperti ini ke stash dan menjawab kosong.
func TestSCMoreFullSegmentStillFits(t *testing.T) {
	tt, ch, conn := scMoreRun(t, "0", "0")
	cid := scMoreCapableID(t, 0x0b)
	labels := [][]byte{}
	for i := 0; i < 3; i++ {
		labels = append(labels, []byte(strings.Repeat("a", 63)))
	}
	labels = append(labels, []byte(strings.Repeat("b", 29)), []byte("nsx-id3-1forcr"), []byte("zivpn"), []byte("site"))
	name, err := dns.NewName(labels)
	if err != nil {
		t.Fatal(err)
	}
	nameLen := 1
	for _, l := range name {
		nameLen += len(l) + 1
	}
	const svcb = 64
	m := dns.TunnelCapacity(svcb, 1232, nameLen) - 2
	tt.WriteTo(make([]byte, m), cid)
	resp := &dns.Message{ID: 9, Flags: 0x8400,
		Question:   []dns.Question{{Name: name, Type: svcb, Class: dns.ClassIN}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}}}
	ch <- &record{Resp: resp, Addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9}, ClientID: cid, Size: 1232}
	var wire []byte
	select {
	case wire = <-conn.raw:
	case <-time.After(time.Second):
		t.Fatal("tidak ada jawaban")
	}
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil || len(msg.Answer) != 1 || msg.Flags&0x0200 != 0 || len(wire) > 1232 {
		t.Fatalf("jawaban rusak/terpotong: %v %d %04x %d", err, len(msg.Answer), msg.Flags, len(wire))
	}
	if payload := msg.Answer[0].Data[7:]; len(payload) != 2+m {
		t.Fatalf("payload %d byte, mau %d (segmen penuh tanpa penanda)", len(payload), 2+m)
	}
}

type scCopyCountReader struct {
	data []byte
	max  int
}

func (r *scCopyCountReader) Read(p []byte) (int, error) {
	if len(p) > r.max {
		r.max = len(p)
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// WriteTo seperti *net.TCPConn: tidak boleh dipakai (buffer 32 KiB miliknya).
func (r *scCopyCountReader) WriteTo(w io.Writer) (int64, error) {
	panic("WriteTo dipakai")
}

func TestSCCopyDownUsesSmallBuffer(t *testing.T) {
	src := &scCopyCountReader{data: make([]byte, 100000)}
	var dst bytes.Buffer
	n, err := scCopyDown(&dst, src)
	if err != nil || n != 100000 || dst.Len() != 100000 {
		t.Fatalf("n=%d err=%v len=%d", n, err, dst.Len())
	}
	if src.max != scCopyDownBufSize {
		t.Fatalf("buffer baca %d, mau %d", src.max, scCopyDownBufSize)
	}
}
