package main

import (
	"bytes"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Penanda antrean (sc-fast26).
//
// Klien dnstt mengirim poll baru setelah jawaban berisi data. Klien 1FTunnel
// mengirim DUA poll setelah jawaban "penuh" supaya jumlah query yang beredar
// tumbuh. Dengan MTU sesi 929, setiap jawaban berisi satu segmen KCP terlihat
// penuh, jadi tiap paket data memancing dua poll dan separuh query dijawab
// kosong (id3, 06-12-2026: 46% jawaban kosong, 7.000 query/detik dari satu klien
// yang mengunduh 32 Mbps). Setiap query, kosong atau berisi, berbiaya CPU sama.
//
// Klien yang mendukung penanda memberi tahu lewat padding poll 9 byte (klien
// lama 8 byte). Untuk klien itu saja, jawaban yang berisi data membawa paket
// 2 byte {0xfe, more}: more=1 kalau antrean klien di server masih berisi
// setelah jawaban ini. Klien lalu menambah poll hanya saat server memang masih
// punya data. Klien lain (HTTP Custom, dnstt biasa, 1FTunnel lama) tidak pernah
// menerima penanda, jadi jawaban mereka tidak berubah satu byte pun.
//
// more=1 hanya kalau tidak ada query klien itu yang sedang parkir (query parkir
// akan menyerap antrean, bench: ratusan poll parkir kedaluwarsa kosong saat
// syarat ini belum ada) dan antrean klien sudah berisi terus minimal
// SLOWDNS_MORE_AGE_MS (bawaan 30 ms): query yang sedang di jalan akan menguras
// lonjakan singkat sendiri, jadi menambah poll untuk lonjakan seperti itu hanya
// menghasilkan query yang nanti dijawab kosong (bench: 98% jawaban more=1 dan
// jawaban kosong tetap 46% tanpa syarat umur ini).
//
// Penanda hanya ditambahkan kalau masih ada tempat 4 byte di jawaban, supaya
// segmen yang pas-pasan (MTU sesi dihitung untuk nama 255 byte) tetap muat di
// jawaban query bernama panjang. Jawaban berisi data tanpa penanda membuat klien
// memakai aturan "penuh" lama untuk jawaban itu.
//
// Parkir query klien penanda (SLOWDNS_MORE_PARK_MS) bawaannya MATI: diuji di HP
// lewat XL ke id3 (06-12-2026), parkir 60 ms membuat resolver XL mengirim
// salinan query (34% vs 17% tanpa parkir, jeda 20-60 ms) tanpa menurunkan query
// per MB. Kodenya dipertahankan untuk uji resolver lain.
//
// Dicoba juga dan DICABUT: MTU SVCB dari panjang nama poll (±1120 alih-alih 929).
// Segmen sebesar itu hanya muat di jawaban poll, padahal poll baru muncul dari
// jawaban berisi data, jadi unduhan macet (fast.com 17 Kbps). Jangan diulang
// tanpa jalan keluar untuk segmen yang tidak muat di query bernama panjang.
const (
	scMorePollPadding = 224 + 9
	scMoreMarker      = 0xfe
	scMoreReserve     = 4 // panjang 2 byte + isi 2 byte
	scMoreParkDefault = 0
	scMoreAgeDefault  = 30
	scMoreAgeMax      = 8192 // klien dengan antrean berisi yang dilacak
)

var scMoreClients sync.Map // turbotunnel.ClientID -> struct{}

// SLOWDNS_MORE_MARKER=0 mematikan fitur ini (tidak ada klien yang dianggap
// penanda, jawaban semua klien sama dengan sc-fast25).
var scMoreOn = strings.TrimSpace(os.Getenv("SLOWDNS_MORE_MARKER")) != "0"

// scMoreNote dipanggil recvLoop dengan payload query setelah ClientID.
func scMoreNote(cid turbotunnel.ClientID, payload []byte) {
	if scMoreOn && len(payload) > 0 && payload[0] == scMorePollPadding {
		if _, ok := scMoreClients.Load(cid); !ok {
			scMoreClients.Store(cid, struct{}{})
		}
	}
}

func scMoreCapable(cid turbotunnel.ClientID) bool {
	_, ok := scMoreClients.Load(cid)
	return ok
}

func scMoreForget(cid turbotunnel.ClientID) {
	scMoreClients.Delete(cid)
}

// scMoreBacklog: stash atau antrean kirim klien masih berisi paket.
func scMoreBacklog(tt *turbotunnel.QueuePacketConn, cid turbotunnel.ClientID) bool {
	unstash, outgoing, _ := tt.PeekQueues(cid)
	return len(unstash) > 0 || (outgoing != nil && len(outgoing) > 0)
}

func scMoreAppend(payload *bytes.Buffer, more bool) {
	b := byte(0)
	if more {
		b = 1
	}
	payload.Write([]byte{0, 2, scMoreMarker, b})
}

// wakeChan: sinyal data baru selama ada query parkir, nil (tidak pernah siap)
// kalau tidak ada. Dipakai sendLoop saat menunggu paket pertama query lain.
func (p *scParker) wakeChan() <-chan struct{} {
	if p.count > 0 {
		return turbotunnel.DataWake
	}
	return nil
}

// scMoreAge melacak sejak kapan antrean tiap klien penanda berisi. Hanya
// dipakai goroutine sendLoop, jadi tanpa kunci.
type scMoreAge struct {
	since map[turbotunnel.ClientID]int64
	age   int64
}

func scNewMoreAge() *scMoreAge {
	return &scMoreAge{since: make(map[turbotunnel.ClientID]int64), age: int64(scMoreEnvMs("SLOWDNS_MORE_AGE_MS", scMoreAgeDefault))}
}

// more: antrean klien berisi setelah jawaban ini dan sudah berisi terus
// minimal age.
func (a *scMoreAge) more(cid turbotunnel.ClientID, backlog bool) bool {
	if !backlog {
		delete(a.since, cid)
		return false
	}
	now := time.Now().UnixNano()
	s, ok := a.since[cid]
	if !ok {
		if len(a.since) >= scMoreAgeMax {
			a.since = make(map[turbotunnel.ClientID]int64)
		}
		a.since[cid] = now
		return a.age <= 0
	}
	return now-s >= a.age
}

// parkedFor: jumlah query klien ini yang sedang parkir.
func (p *scParker) parkedFor(cid turbotunnel.ClientID) int {
	if c := p.clients[cid]; c != nil {
		return len(c.entries)
	}
	return 0
}

func scMoreEnvMs(key string, def int) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	ms := def
	if v != "" {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.ToLower(v), "ms"))
		if err != nil || n < 0 {
			log.Printf("%s %q tidak valid; pakai %d ms", key, v, def)
		} else {
			ms = n
		}
	}
	if ms > scParkMaxMs {
		ms = scParkMaxMs
	}
	return time.Duration(ms) * time.Millisecond
}

func scMoreParkFromEnv() time.Duration {
	return scMoreEnvMs("SLOWDNS_MORE_PARK_MS", scMoreParkDefault)
}

// scCopyDownBufSize: buffer salinan TCP upstream -> stream smux per stream.
// io.Copy dari *net.TCPConn memakai WriteTo bawaan yang memegang buffer 32 KiB
// selama umur stream, termasuk stream yang diam. Xray SlowDNS membuka satu
// stream per koneksi aplikasi (id3 06-12-2026: ±700 stream = 28 MB dari 51 MB
// heap hidup). 16 KiB tetap jauh di atas yang dibutuhkan stream SlowDNS
// (segmen KCP ±929 byte, puluhan Mbps per klien).
const scCopyDownBufSize = 16 << 10

func scCopyDown(dst io.Writer, src io.Reader) (int64, error) {
	// Pembungkus menyembunyikan WriteTo (TCPConn) dan ReadFrom supaya buffer
	// ini yang dipakai.
	return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, make([]byte, scCopyDownBufSize))
}
