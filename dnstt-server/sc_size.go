package main

import (
	"bytes"
	"encoding/binary"
	"log"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Ukuran respons terbukti per klien (sc-fast11).
//
// Lewat resolver publik, buffer EDNS di query adalah milik resolver (>= 1232),
// bukan milik app. App yang mengiklankan buffer lebih kecil menerima TC=1
// tanpa jawaban setiap kali respons lebih besar, jadi sesi macet. Respons
// TXT/NULL dibatasi ke ukuran yang sudah terbukti sampai ke klien (mulai 512,
// MTU KCP awal 215). Ukuran lebih besar dicoba lewat respons probe: respons
// pertama yang membawa segmen PUSH KCP baru (biasanya balasan handshake Noise),
// atau respons yang datanya melebihi batas terbukti, lalu diisi paket padding
// sampai tepat ukuran probe. Paket padding berisi nol: kcp-go klien
// membuangnya (kurang dari 24 byte, atau conv 0 tidak cocok).
//
// Probe dini itu penting untuk RAM: selama MTU masih 215, data unduhan besar
// dipecah menjadi segmen 191 byte yang masing-masing memegang buffer 1500 byte
// kcp-go, sehingga window 2048 segmen penuh (~3 MB per sesi, bukan ~1,7 MB).
// Dengan probe di balasan handshake, MTU sudah naik sebelum unduhan dimulai.
//
// Probe terbukti sampai kalau klien menerima salah satu segmennya: una klien
// melewati sn segmen itu, atau ACK dengan sn+ts transmisi yang sama. kcp-go
// hanya mengirim ACK satuan untuk segmen terakhir/di luar urutan, jadi una
// bukti utama. Karena itu hanya transmisi pertama (sn >= freshSn) yang dicatat
// sebagai bukti, dan catatan batal kalau sn yang sama dikirim ulang di respons
// lain. Selama sesi diuji, setiap respons dicatat supaya freshSn tepat.
//
// Terbukti = batas naik dan MTU KCP sesi dinaikkan (aman: segmen lama yang
// kecil tetap muat). Probe tanpa bukti dalam scSizeTimeout dihitung gagal
// (ukuran awal dicoba scSizeTopTries kali karena paket bisa hilang biasa).
// Ukuran berikutnya dicari secara biner di antara terbukti dan gagal terkecil,
// sampai selisihnya kurang dari scSizeMinStep. Setelah itu sesi tidak diuji
// dan tidak dicatat lagi.
const (
	scSizeFloor    = 512
	scSizeTimeout  = int64(2500 * time.Millisecond)
	scSizeWatchFor = int64(15 * time.Second)
	scSizeTopTries = 2
	scSizeMinStep  = 128
	scSizeRing     = 8
	scSizePerProbe = 4
	scKCPOverhead  = 24
	scKCPCmdPush   = 81
	scKCPCmdAck    = 82
)

type scSizeState struct {
	proven, ceil, top int    // terbukti, ukuran probe berikut, batas awal
	failedAt          int    // ukuran probe gagal terkecil (top+1 = belum ada)
	fails             int    // probe gagal beruntun di ukuran awal
	pendingSize       int    // ukuran probe yang buktinya ditunggu (0 = tidak ada)
	pendingAt         int64  // UnixNano probe dikirim
	watchUntil        int64  // paket klien dibaca sampai saat ini (0 = tidak)
	freshSn           uint32 // segmen PUSH dengan sn >= ini belum pernah dikirim
	sn, ts            [scSizeRing]uint32
	sizes             [scSizeRing]int // 0 = kosong / tidak berlaku lagi
	next              int
	mtu               int
	sess              *kcp.UDPSession
}

// scSizePlan: batas respons biasa, batas probe (0 = tanpa probe), apakah isi
// respons perlu dicatat (scSizeSent), dan sn pertama yang belum pernah dikirim.
type scSizePlan struct {
	base, probe int
	track       bool
	fresh       uint32
}

var (
	// Dijaga clientEdnsMu. Umur entri = umur sesi KCP: dibuat saat sesi
	// diterima, dibuang bersama clientEdns saat sesi berakhir atau disapu.
	clientSize = make(map[turbotunnel.ClientID]*scSizeState)
	// scMTUCeil diisi run() sebelum goroutine mulai.
	scMTUCeil int
	scZeros   [2048]byte
)

// scSizeAttach dipanggil acceptSessions setelah MTU awal sesi dipasang.
func scSizeAttach(conn *kcp.UDPSession, mtu int) {
	cid, ok := conn.RemoteAddr().(turbotunnel.ClientID)
	if !ok {
		return
	}
	st := &scSizeState{proven: scSizeFloor, ceil: maxUDPPayload, top: maxUDPPayload, failedAt: maxUDPPayload + 1, mtu: mtu, sess: conn}
	clientEdnsMu.Lock()
	clientSize[cid] = st
	clientEdnsMu.Unlock()
}

// scSizeWatchLocked (clientEdnsMu terkunci): true selama probe klien ini masih
// bisa dibuktikan, supaya hanya paket klien itu yang dibaca header KCP-nya.
func scSizeWatchLocked(cid turbotunnel.ClientID) bool {
	st := clientSize[cid]
	if st == nil || st.watchUntil == 0 {
		return false
	}
	if time.Now().UnixNano() < st.watchUntil {
		return true
	}
	st.watchUntil = 0
	return false
}

// scSizeCaps menyusun rencana ukuran untuk respons ini. Tipe selain TXT/NULL
// punya MTU sendiri dan tidak diubah.
func scSizeCaps(rec *record) scSizePlan {
	if t := rec.Resp.Question[0].Type; t != dns.RRTypeTXT && t != rrTypeNULL {
		if scGrowKind(t) {
			return scSizeCapsGrow(rec)
		}
		return scSizePlan{base: rec.Size}
	}
	clientEdnsMu.Lock()
	defer clientEdnsMu.Unlock()
	st := clientSize[rec.ClientID]
	if st == nil {
		return scSizePlan{base: scMinInt(rec.Size, scSizeFloor)}
	}
	if st.pendingSize != 0 && time.Now().UnixNano()-st.pendingAt > scSizeTimeout {
		scSizeFailLocked(st)
	}
	plan := scSizePlan{
		base:  scMinInt(rec.Size, st.proven),
		track: st.ceil > st.proven || st.pendingSize != 0 || st.watchUntil != 0,
		fresh: st.freshSn,
	}
	if st.pendingSize == 0 && st.ceil > st.proven {
		if probe := scMinInt(rec.Size, st.ceil); probe > plan.base {
			plan.probe = probe
		}
	}
	return plan
}

// scSizeNextLocked memilih ukuran probe berikut (pencarian biner).
func scSizeNextLocked(st *scSizeState) {
	st.ceil = (st.proven + st.failedAt) / 2
	if st.ceil > st.top {
		st.ceil = st.top
	}
	if st.ceil-st.proven < scSizeMinStep {
		st.ceil = st.proven
	}
}

// scSizeFailLocked: probe tidak terbukti sampai sebelum tenggat.
func scSizeFailLocked(st *scSizeState) {
	failed := st.pendingSize
	st.pendingSize = 0
	st.fails++
	if failed >= st.top && st.fails < scSizeTopTries {
		return
	}
	st.fails = 0
	if failed < st.failedAt {
		st.failedAt = failed
	}
	scSizeNextLocked(st)
	if st.ceil == st.proven && st.sess != nil {
		log.Printf("session %08x respons dibatasi %d byte (respons %d byte tidak sampai ke klien)", st.sess.GetConv(), st.proven, st.failedAt)
	}
}

// scSizeExtend: paket p tidak muat di batas terbukti. Kalau probe diizinkan,
// p membawa data baru (segmen PUSH yang belum pernah dikirim), dan p muat di
// ruang probe, respons ini dijadikan probe dengan menaikkan batasnya sekali.
func scSizeExtend(limit, extra *int, probing *bool, p []byte, fresh uint32) bool {
	if *extra <= 0 || *limit+*extra < 0 || !scKCPHasFreshPush(p, fresh) {
		return false
	}
	*limit += *extra
	*extra = 0
	*probing = true
	return true
}

// scPayloadHasFreshPush: payload respons (paket berawalan panjang 2 byte)
// memuat segmen PUSH transmisi pertama.
func scPayloadHasFreshPush(payload []byte, fresh uint32) bool {
	for len(payload) >= 2 {
		n := int(binary.BigEndian.Uint16(payload))
		payload = payload[2:]
		if n > len(payload) {
			return false
		}
		if scKCPHasFreshPush(payload[:n], fresh) {
			return true
		}
		payload = payload[n:]
	}
	return false
}

// scKCPHasFreshPush memeriksa apakah paket KCP p memuat segmen PUSH dengan
// sn >= fresh (transmisi pertama).
func scKCPHasFreshPush(p []byte, fresh uint32) bool {
	for off := 0; off+scKCPOverhead <= len(p); {
		if p[off+4] == scKCPCmdPush && int32(binary.LittleEndian.Uint32(p[off+12:])-fresh) >= 0 {
			return true
		}
		n := binary.LittleEndian.Uint32(p[off+20:])
		if uint64(n) > uint64(len(p)-off-scKCPOverhead) {
			return false
		}
		off += scKCPOverhead + int(n)
	}
	return false
}

// scSizePad mengisi payload probe dengan satu paket nol sampai limit, supaya
// respons tepat seukuran probe dan buktinya berlaku untuk ukuran itu.
func scSizePad(payload *bytes.Buffer, limit int) {
	n := limit - payload.Len() - 2
	if n < 1 || n > len(scZeros) {
		return
	}
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(n))
	payload.Write(prefix[:])
	payload.Write(scZeros[:n])
}

// scSizeSent dipanggil sebelum respons dikirim, selama sesi diuji atau saat
// respons ini probe (probe = ukuran probe, 0 = bukan probe). payload = paket
// berawalan panjang 2 byte dari sendLoop, size = ukuran wire. Setiap segmen
// PUSH membatalkan catatan probe lama untuk sn yang sama (transmisi ulang).
// Kalau respons ini probe, hanya segmen transmisi pertama yang dicatat: una
// klien yang melewati segmen kiriman ulang tidak membuktikan probe ini sampai.
func scSizeSent(cid turbotunnel.ClientID, payload []byte, size, probe int) {
	if probe > size {
		size = probe
	}
	clientEdnsMu.Lock()
	defer clientEdnsMu.Unlock()
	st := clientSize[cid]
	if st == nil {
		return
	}
	probing := (probe > 0 || (scGrowKind(clientKinds[cid]) && !clientMixed[cid])) && size > st.proven
	added := 0
	for len(payload) >= 2 {
		n := int(binary.BigEndian.Uint16(payload))
		payload = payload[2:]
		if n > len(payload) {
			break
		}
		p := payload[:n]
		payload = payload[n:]
		for off := 0; off+scKCPOverhead <= len(p); {
			l := binary.LittleEndian.Uint32(p[off+20:])
			if p[off+4] == scKCPCmdPush {
				ts := binary.LittleEndian.Uint32(p[off+8:])
				sn := binary.LittleEndian.Uint32(p[off+12:])
				for i := range st.sn {
					if st.sizes[i] != 0 && st.sn[i] == sn {
						st.sizes[i] = 0
					}
				}
				if int32(sn-st.freshSn) >= 0 {
					if probing && added < scSizePerProbe {
						st.sn[st.next], st.ts[st.next], st.sizes[st.next] = sn, ts, size
						st.next = (st.next + 1) % scSizeRing
						added++
					}
					st.freshSn = sn + 1
				}
			}
			if uint64(l) > uint64(len(p)-off-scKCPOverhead) {
				break
			}
			off += scKCPOverhead + int(l)
		}
	}
	if added > 0 {
		now := time.Now().UnixNano()
		st.pendingSize = size
		st.pendingAt = now
		st.watchUntil = now + scSizeWatchFor
	}
}

// scSizeCheckClient membaca header segmen KCP dari klien yang sedang diuji.
// Probe terbukti kalau una klien melewati sn segmennya atau ada ACK dengan
// sn+ts yang sama; batas dan MTU sesi lalu naik.
func scSizeCheckClient(cid turbotunnel.ClientID, p []byte) {
	if len(p) < scKCPOverhead {
		return
	}
	clientEdnsMu.Lock()
	st := clientSize[cid]
	if st == nil {
		clientEdnsMu.Unlock()
		return
	}
	best := 0
	for off := 0; off+scKCPOverhead <= len(p); {
		cmd := p[off+4]
		ts := binary.LittleEndian.Uint32(p[off+8:])
		sn := binary.LittleEndian.Uint32(p[off+12:])
		una := binary.LittleEndian.Uint32(p[off+16:])
		l := binary.LittleEndian.Uint32(p[off+20:])
		for i := range st.sn {
			if st.sizes[i] == 0 {
				continue
			}
			if int32(una-st.sn[i]) > 0 || (cmd == scKCPCmdAck && sn == st.sn[i] && ts == st.ts[i]) {
				if st.sizes[i] > best {
					best = st.sizes[i]
				}
				st.sizes[i] = 0
			}
		}
		if uint64(l) > uint64(len(p)-off-scKCPOverhead) {
			break
		}
		off += scKCPOverhead + int(l)
	}
	if best == 0 {
		clientEdnsMu.Unlock()
		return
	}
	if best >= st.pendingSize {
		st.pendingSize = 0
		st.fails = 0
	}
	if best <= st.proven {
		clientEdnsMu.Unlock()
		return
	}
	st.proven = best
	if st.failedAt <= st.proven {
		st.failedAt = st.top + 1
	}
	scSizeNextLocked(st)
	if st.pendingSize == 0 && st.ceil <= st.proven {
		st.watchUntil = 0
	}
	sess, cur, proven := st.sess, st.mtu, st.proven
	growKind := clientKinds[cid]
	mixed := clientMixed[cid]
	clientEdnsMu.Unlock()
	if sess == nil || mixed {
		return
	}
	m := computeMaxEncodedPayload(proven) - 2
	if scGrowKind(growKind) {
		m = dns.TunnelCapacity(growKind, proven, 255) - 2
	}
	if m > scMTUCeil {
		m = scMTUCeil
	}
	if m <= cur {
		return
	}
	clientEdnsMu.Lock()
	if clientSize[cid] != st || m <= st.mtu {
		clientEdnsMu.Unlock()
		return
	}
	st.mtu = m
	clientEdnsMu.Unlock()
	sess.SetMtu(m)
	scMarkGrown(cid)
	if scGrowKind(growKind) {
		scGrowWindow(sess, growKind, m)
	}
	log.Printf("session %08x mtu %d (respons %d byte terbukti sampai)", sess.GetConv(), m, proven)
}

func scMinInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
