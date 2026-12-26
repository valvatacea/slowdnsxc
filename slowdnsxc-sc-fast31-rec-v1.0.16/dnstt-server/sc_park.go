package main

import (
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Parkir query per klien (sc-fast24).
//
// Upstream menahan query sampai paket pertama untuk kliennya ada (maks 1 detik),
// TAPI berhenti menunggu begitu query lain masuk dari klien mana pun: satu
// sendLoop melayani semua klien, jadi menunggu satu klien menahan semua. Di
// server ramai query datang tiap <1 ms, sehingga query hampir selalu dijawab
// kosong kalau antrean kliennya kebetulan kosong sesaat (id2: 47-49% jawaban
// kosong). Klien 1FTunnel hanya mengirim query baru setelah jawaban berisi data,
// jadi tiap jawaban kosong juga mengecilkan jumlah query yang beredar.
//
// Di sini query yang belum punya data diparkir per klien (tanpa memblok
// sendLoop) sampai paket untuk klien itu ada (sinyal turbotunnel.DataWake dari
// WriteTo, tanpa polling) atau batas waktu parkir lewat (lalu dijawab kosong,
// seperti dulu). Query terlama dilayani lebih dulu. Format DNS tidak berubah.
//
// SLOWDNS_PARK_MS (0 = mati, perilaku sc-fast23; maks 1000 = maxResponseDelay).
// Bawaan MATI: A/B langsung di id2 (01-12-2026, 3x0 vs 3x80 ms, 25 detik per
// putaran) tidak menunjukkan beda jawaban kosong, byte per query, maupun CPU per
// Mbps (klien mengirim poll lebih banyak dari yang bisa diisi data), jadi efek ke
// speed hanya bisa dinilai di HP. Untuk uji pakai 80 ms: resolver XL mengulang
// query yang belum dijawab setelah ~90-110 ms (port dan ID baru, terukur
// 29-11-2026), jadi parkir lebih lama hanya menambah salinan query.
const (
	scParkDefaultMs    = 0
	scParkMaxMs        = 1000
	scParkMaxPerClient = 1024
	scParkMaxClients   = 4096
	scParkMaxTotal     = 16384
)

type scParkEntry struct {
	rec      *record
	deadline int64
	done     bool
}

type scParkClient struct {
	entries  []*scParkEntry
	unstash  <-chan []byte
	outgoing <-chan []byte
	wake     <-chan struct{}
}

type scParker struct {
	dur      int64
	moreDur  int64 // sc-fast26: parkir khusus klien penanda (dur 0)
	tt       *turbotunnel.QueuePacketConn
	clients  map[turbotunnel.ClientID]*scParkClient
	order    []*scParkEntry
	count    int
	rescan   bool
	timer    *time.Timer
	timerSet bool
}

func scParkDurationFromEnv() time.Duration {
	v := strings.TrimSpace(os.Getenv("SLOWDNS_PARK_MS"))
	ms := scParkDefaultMs
	if v != "" {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.ToLower(v), "ms"))
		if err != nil || n < 0 {
			log.Printf("SLOWDNS_PARK_MS %q tidak valid; pakai %d ms", v, scParkDefaultMs)
		} else {
			ms = n
		}
	}
	if ms > scParkMaxMs {
		ms = scParkMaxMs
	}
	return time.Duration(ms) * time.Millisecond
}

func scNewParker(tt *turbotunnel.QueuePacketConn, dur time.Duration) *scParker {
	p := &scParker{dur: int64(dur), tt: tt, clients: make(map[turbotunnel.ClientID]*scParkClient)}
	if dur <= 0 {
		p.moreDur = int64(scMoreParkFromEnv())
	}
	if dur > 0 || p.moreDur > 0 {
		turbotunnel.EnableDataWake()
		p.timer = time.NewTimer(time.Hour)
		p.stopTimer()
	}
	return p
}

func (p *scParker) stopTimer() {
	if !p.timer.Stop() {
		select {
		case <-p.timer.C:
		default:
		}
	}
	p.timerSet = false
}

// hasData: stash atau antrean kirim klien berisi paket. Antrean kirim yang baru
// dibuat (sc-fast9, lazy) diketahui lewat kanal wake lalu dibaca ulang.
func (p *scParker) hasData(cid turbotunnel.ClientID, c *scParkClient) bool {
	if len(c.unstash) > 0 || (c.outgoing != nil && len(c.outgoing) > 0) {
		return true
	}
	if c.outgoing == nil {
		select {
		case <-c.wake:
			c.unstash, c.outgoing, c.wake = p.tt.PeekQueues(cid)
			return len(c.unstash) > 0 || (c.outgoing != nil && len(c.outgoing) > 0)
		default:
		}
	}
	return false
}

// take memarkir rec kalau kliennya belum punya data. false = jawab sekarang.
// rec yang tidak diparkir karena batas penuh tetap ditandai Parked supaya
// sendLoop tidak menunggu untuknya (menunggu memblok semua klien).
func (p *scParker) take(rec *record) bool {
	// Satu durasi berlaku dalam satu waktu (urutan kedaluwarsa tetap FIFO).
	dur := p.dur
	if dur <= 0 && p.moreDur > 0 && scMoreCapable(rec.ClientID) {
		dur = p.moreDur
	}
	if dur <= 0 || rec.Parked || rec.Resp.Rcode() != dns.RcodeNoError || len(rec.Resp.Question) != 1 {
		return false
	}
	rec.Parked = true
	c := p.clients[rec.ClientID]
	if c == nil {
		unstash, outgoing, wake := p.tt.PeekQueues(rec.ClientID)
		c = &scParkClient{unstash: unstash, outgoing: outgoing, wake: wake}
		if p.hasData(rec.ClientID, c) || p.count >= scParkMaxTotal || len(p.clients) >= scParkMaxClients {
			return false
		}
		p.clients[rec.ClientID] = c
	} else if len(c.entries) >= scParkMaxPerClient || p.count >= scParkMaxTotal {
		return false
	}
	e := &scParkEntry{rec: rec, deadline: time.Now().UnixNano() + dur}
	c.entries = append(c.entries, e)
	p.order = append(p.order, e)
	p.count++
	return true
}

func (p *scParker) popClient(cid turbotunnel.ClientID, c *scParkClient) *record {
	return p.removeEntry(cid, c, 0)
}

func (p *scParker) removeEntry(cid turbotunnel.ClientID, c *scParkClient, i int) *record {
	e := c.entries[i]
	copy(c.entries[i:], c.entries[i+1:])
	c.entries[len(c.entries)-1] = nil
	c.entries = c.entries[:len(c.entries)-1]
	if len(c.entries) == 0 {
		delete(p.clients, cid)
	}
	e.done = true
	rec := e.rec
	e.rec = nil
	p.count--
	return rec
}

// ready mengembalikan query parkir yang siap dijawab: kedaluwarsa (jawaban
// kosong) atau kliennya sekarang punya data. nil = tidak ada.
func (p *scParker) ready() *record {
	if p.count == 0 {
		return nil
	}
	now := time.Now().UnixNano()
	for len(p.order) > 0 {
		e := p.order[0]
		if e.done {
			p.order[0] = nil
			p.order = p.order[1:]
			continue
		}
		if e.deadline > now {
			break
		}
		// Entri tertua klien ini biasanya e (FIFO, durasi parkir sama).
		cid := e.rec.ClientID
		if c := p.clients[cid]; c != nil {
			for i, x := range c.entries {
				if x == e {
					return p.removeEntry(cid, c, i)
				}
			}
		}
		e.done = true
	}
	select {
	case <-turbotunnel.DataWake:
		p.rescan = true
	default:
	}
	if !p.rescan {
		return nil
	}
	for cid, c := range p.clients {
		if p.hasData(cid, c) {
			// Klien lain mungkin juga punya data: periksa lagi di putaran berikut.
			return p.popClient(cid, c)
		}
	}
	p.rescan = false
	return nil
}

// touch: sendLoop baru menyimpan paket ke stash klien (respons penuh); query
// parkir klien itu boleh memakainya.
func (p *scParker) touch(cid turbotunnel.ClientID) {
	if p.count > 0 && p.clients[cid] != nil {
		p.rescan = true
	}
}

// wait menunggu query baru, data untuk klien yang parkir, atau batas parkir
// tertua. (nil, true) = periksa ready lagi.
func (p *scParker) wait(ch <-chan *record) (*record, bool) {
	if p.count == 0 {
		r, ok := <-ch
		return r, ok
	}
	var next int64
	for _, e := range p.order {
		if !e.done {
			next = e.deadline
			break
		}
	}
	d := time.Duration(next - time.Now().UnixNano())
	if d < 0 {
		d = 0
	}
	p.timer.Reset(d)
	p.timerSet = true
	select {
	case r, ok := <-ch:
		p.stopTimer()
		return r, ok
	case <-turbotunnel.DataWake:
		p.stopTimer()
		p.rescan = true
		return nil, true
	case <-p.timer.C:
		p.timerSet = false
		return nil, true
	}
}
