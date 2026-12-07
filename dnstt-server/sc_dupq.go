package main

import (
	"bytes"
	"encoding/binary"
	"hash/maphash"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

// Salinan query dari resolver (sc-fast17, SLOWDNS_DUPQ, default nyala).
//
// Resolver operator mengirim query yang sama ke server lebih dari sekali.
// Terukur lewat DNS XL (29-11-2026, AAAA, 20 detik download): 13.516 qname
// unik datang sebagai 24.910 query. Sebagian salinan tiba hampir bersamaan
// (0-20 ms), sisanya retry tiap ±100 ms dengan ID dan port sumber baru selama
// jawaban belum sampai (loss jalur VPS<->resolver ±10%). Server lama
// menganggap tiap salinan poll baru dan mengisinya dengan paket KCP berbeda,
// padahal resolver hanya meneruskan satu jawaban ke klien. Paket di jawaban
// yang dibuang resolver hilang dan dikirim ulang KCP (65% segmen PUSH adalah
// retransmisi, unduhan 0,7 Mbps).
//
// Salinan dikenali dari qname (tanpa beda huruf) + qtype + ada/tidaknya OPT,
// selama scDupTTL. Query tunnel selalu unik (ClientID + padding acak), jadi
// qname sama berarti salinan. Kalau jawaban asli sudah dibuat, salinan
// langsung menerima byte jawaban yang sama, dengan ID dan ejaan huruf qname
// dari salinan itu (0x20). Kalau jawaban asli belum dibuat, salinan
// menunggu dan dikirimi byte yang sama begitu jawaban asli selesai. Payload
// upstream salinan tidak dimasukkan ke KCP lagi. Salinan yang buffer EDNS-nya
// lebih kecil dari jawaban tersimpan diproses seperti query baru.
//
// Memori dibatasi: paling banyak scDupMaxEntries entri (jawaban <= 1232 byte)
// dan scDupMaxWaiters penunggu per entri. Entri tertua dibuang lebih dulu.
const (
	scDupTTL        = int64(2500 * time.Millisecond)
	scDupMaxEntries = 8192
	scDupMaxWaiters = 4
	scDupMaxName    = 255
)

type scDupWaiter struct {
	conn net.PacketConn
	addr net.Addr
	id   uint16
	name []byte // qname wire salinan (ejaan huruf asli)
	size int
}

type scDupEntry struct {
	key     []byte // qname wire huruf kecil + qtype + flag OPT
	at      int64
	wire    []byte // nil = jawaban asli belum dibuat
	waiters []scDupWaiter
}

type scDupRing struct {
	key uint64
	at  int64
}

type scDupTable struct {
	mu       sync.Mutex
	seed     maphash.Seed
	m        map[uint64]*scDupEntry
	ring     []scDupRing
	head     int
	count    int
	replayed atomic.Uint64
	attached atomic.Uint64
	dropped  atomic.Uint64
}

var scDup *scDupTable

// scParseDupq: kosong/1/true/yes/on menyalakan; 0/false/no/off mematikan.
func scParseDupq(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return true, false
}

// scDupLoad dipanggil sekali dari run() sebelum recvLoop/sendLoop mulai.
func scDupLoad() {
	raw := os.Getenv("SLOWDNS_DUPQ")
	on, ok := scParseDupq(raw)
	if !ok {
		log.Printf("SLOWDNS_DUPQ=%q tidak valid (0/1); salinan query tetap dijawab sama", raw)
	}
	log.Printf("salinan query dijawab sama: %t", on)
	if on {
		scDup = newSCDupTable(scDupMaxEntries)
	}
}

func newSCDupTable(max int) *scDupTable {
	return &scDupTable{
		seed: maphash.MakeSeed(),
		m:    make(map[uint64]*scDupEntry),
		ring: make([]scDupRing, max),
	}
}

// scDupReport dipanggil scCPUReportOnce tiap menit.
func scDupReport() {
	t := scDup
	if t == nil {
		return
	}
	r, a, d := t.replayed.Swap(0), t.attached.Swap(0), t.dropped.Swap(0)
	if r+a+d > 0 {
		log.Printf("salinan query 1 menit: %d dijawab ulang, %d menunggu jawaban asli, %d dibuang", r, a, d)
	}
}

// scDupName mengembalikan akhir qname di query mentah (offset sesudah label
// root), atau -1 kalau nama memakai kompresi/tidak utuh.
func scDupName(pkt []byte) int {
	off := 12
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			return off + 1
		}
		if l&0xc0 != 0 || off+1+l > len(pkt) || off+1+l-12 > scDupMaxName {
			return -1
		}
		off += 1 + l
	}
	return -1
}

func scDupHasOPT(query *dns.Message) bool {
	for _, rr := range query.Additional {
		if rr.Type == dns.RRTypeOPT {
			return true
		}
	}
	return false
}

// scDupPatch menyalin ID dan ejaan huruf qname salinan ke jawaban.
func scDupPatch(wire []byte, id uint16, name []byte) []byte {
	out := append([]byte(nil), wire...)
	binary.BigEndian.PutUint16(out, id)
	if 12+len(name) <= len(out) {
		copy(out[12:], name)
	}
	return out
}

// scDupCheck dipanggil recvLoop untuk query tunnel NOERROR dengan ClientID
// utuh. handled=true: query ini salinan dan sudah dijawab/menunggu, lewati.
// key != 0: query pertama; teruskan ke sendLoop di record.Dup.
func scDupCheck(pkt []byte, query *dns.Message, conn net.PacketConn, addr net.Addr, size int) (uint64, bool) {
	t := scDup
	if t == nil || len(pkt) < 12 {
		return 0, false
	}
	end := scDupName(pkt)
	if end < 0 || end+4 > len(pkt) {
		return 0, false
	}
	var buf [scDupMaxName + 4]byte
	n := end - 12
	for i, c := range pkt[12:end] {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	buf[n], buf[n+1] = pkt[end], pkt[end+1]
	buf[n+2] = 0
	if scDupHasOPT(query) {
		buf[n+2] = 1
	}
	k := buf[:n+3]
	key := maphash.Bytes(t.seed, k) | 1
	id := binary.BigEndian.Uint16(pkt)
	now := time.Now().UnixNano()

	t.mu.Lock()
	e := t.m[key]
	if e != nil && now-e.at <= scDupTTL && bytes.Equal(e.key, k) {
		if e.wire != nil {
			if len(e.wire) > size {
				// Buffer salinan lebih kecil: proses sebagai query baru.
				t.mu.Unlock()
				return 0, false
			}
			out := scDupPatch(e.wire, id, pkt[12:end])
			t.mu.Unlock()
			t.replayed.Add(1)
			_ = scWriteOne(conn, out, addr)
			return 0, true
		}
		if len(e.waiters) < scDupMaxWaiters {
			e.waiters = append(e.waiters, scDupWaiter{conn, addr, id, append([]byte(nil), pkt[12:end]...), size})
			t.mu.Unlock()
			t.attached.Add(1)
			return 0, true
		}
		t.mu.Unlock()
		t.dropped.Add(1)
		return 0, true
	}
	t.insertLocked(key, &scDupEntry{key: append([]byte(nil), k...), at: now}, now)
	t.mu.Unlock()
	return key, false
}

// insertLocked (t.mu terkunci) membuang entri kedaluwarsa/tertua lalu
// menyimpan e. Entri lama dengan kunci sama ditimpa.
func (t *scDupTable) insertLocked(key uint64, e *scDupEntry, now int64) {
	for t.count > 0 {
		old := t.ring[t.head]
		if t.count < len(t.ring) && now-old.at <= scDupTTL {
			break
		}
		if cur := t.m[old.key]; cur != nil && cur.at == old.at {
			delete(t.m, old.key)
		}
		t.head = (t.head + 1) % len(t.ring)
		t.count--
	}
	t.m[key] = e
	t.ring[(t.head+t.count)%len(t.ring)] = scDupRing{key, e.at}
	t.count++
}

// scDupForget: record query pertama tidak masuk antrean jawaban (penuh),
// jadi salinannya nanti diproses seperti query baru.
func scDupForget(key uint64) {
	t := scDup
	if t == nil || key == 0 {
		return
	}
	t.mu.Lock()
	if e := t.m[key]; e != nil && e.wire == nil {
		delete(t.m, key)
	}
	t.mu.Unlock()
}

// scDupAnswered dipanggil sendLoop dengan jawaban final query pertama.
func scDupAnswered(key uint64, wire []byte) {
	t := scDup
	if t == nil || key == 0 {
		return
	}
	t.mu.Lock()
	e := t.m[key]
	if e == nil || e.wire != nil {
		t.mu.Unlock()
		return
	}
	e.wire = append([]byte(nil), wire...)
	waiters := e.waiters
	e.waiters = nil
	t.mu.Unlock()
	for _, w := range waiters {
		if len(wire) > w.size {
			continue
		}
		_ = scWriteOne(w.conn, scDupPatch(wire, w.id, w.name), w.addr)
		t.replayed.Add(1)
	}
}
