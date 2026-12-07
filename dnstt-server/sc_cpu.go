package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Hemat CPU per query (sc-fast13, V.1FSC.136).
//
// - Log per query dibatasi: tiap format log paling banyak scLogBurst baris per
//   menit, sisanya hanya dihitung lalu diringkas sekali per menit. Banjir
//   query scanner ke UDP 53 dulu menulis satu baris journal per query.
// - Query yang dibuang karena antrean jawaban (record) penuh dihitung dan
//   diringkas tiap menit, sebagai dasar sebelum kapasitasnya diubah.
// - -udp menerima beberapa alamat (pisah koma): bind langsung IP:53 plus port
//   listen cadangan dalam satu proses, jadi sesi dan kunci tetap satu.
// - Batch recvmmsg/sendmmsg (Linux, SLOWDNS_UDP_BATCH=2..64, default mati).
const (
	scLogBurst       = 5
	scUDPBatchMax    = 64
	scUDPReadBufSize = 4096
)

var (
	scLogMu      sync.Mutex
	scLogCounts  = map[string]*scLogCount{}
	scRecordDrop uint64
)

type scLogCount struct {
	minute     int64
	shown      int
	suppressed uint64
}

// scLogf menggantikan log.Printf untuk log yang bisa muncul per query/paket.
func scLogf(format string, args ...interface{}) {
	minute := time.Now().Unix() / 60
	scLogMu.Lock()
	c := scLogCounts[format]
	if c == nil {
		c = &scLogCount{minute: minute}
		scLogCounts[format] = c
	}
	if c.minute != minute {
		c.minute = minute
		c.shown = 0
	}
	show := c.shown < scLogBurst
	if show {
		c.shown++
	} else {
		c.suppressed++
	}
	scLogMu.Unlock()
	if show {
		log.Printf(format, args...)
	}
}

func scRecordDropped() { atomic.AddUint64(&scRecordDrop, 1) }

// scCPUReport menulis ringkasan tiap menit: query yang dibuang karena antrean
// jawaban penuh, dan log per query yang tidak ditampilkan.
func scCPUReport(queueCap int, stop <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		scCPUReportOnce(queueCap)
	}
}

func scCPUReportOnce(queueCap int) {
	scDupReport()
	if n := atomic.SwapUint64(&scRecordDrop, 0); n > 0 {
		log.Printf("antrean jawaban penuh: %d query dibuang dalam 1 menit terakhir (kapasitas %d)", n, queueCap)
	}
	scLogMu.Lock()
	var lines []string
	for format, c := range scLogCounts {
		if c.suppressed > 0 {
			lines = append(lines, fmt.Sprintf("%d x %q", c.suppressed, format))
			c.suppressed = 0
		}
	}
	scLogMu.Unlock()
	if len(lines) > 0 {
		log.Printf("log per query diringkas (1 menit): %s", strings.Join(lines, ", "))
	}
}

// scJoinUpperDecodeBuf menggabung label nama (huruf besar ASCII) dan
// menyiapkan buffer hasil decode base32 dalam satu alokasi. Dulu tiga alokasi
// per query (bytes.Join, bytes.ToUpper, make). Label DNS tunnel ASCII; byte
// non-ASCII tetap gagal decode base32 seperti sebelumnya.
func scJoinUpperDecodeBuf(labels [][]byte) (encoded, payload []byte) {
	n := 0
	for _, l := range labels {
		n += len(l)
	}
	buf := make([]byte, n+base32Encoding.DecodedLen(n))
	encoded = buf[:0:n]
	for _, l := range labels {
		encoded = append(encoded, l...)
	}
	for i, c := range encoded {
		if 'a' <= c && c <= 'z' {
			encoded[i] = c - ('a' - 'A')
		}
	}
	return encoded, buf[n:]
}

// scListenUDP membuka satu soket per alamat di daftar (pisah koma). Dengan
// beberapa alamat, alamat yang gagal (mis. IP:53 sudah dipakai program lain)
// dilewati dan dilog; gagal semua = error. Soket pertama yang berhasil menjadi
// soket utama.
func scListenUDP(list string) (net.PacketConn, []net.PacketConn, error) {
	var addrs []string
	for _, a := range strings.Split(list, ",") {
		if a = strings.TrimSpace(a); a != "" {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return nil, nil, errors.New("alamat -udp kosong")
	}
	var conns []net.PacketConn
	var firstErr error
	for _, a := range addrs {
		c, err := net.ListenPacket("udp", a)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if len(addrs) > 1 {
				log.Printf("UDP listener %s gagal: %v; dilewati", a, err)
			}
			continue
		}
		scSetUDPReadBuffer(c)
		if len(addrs) > 1 {
			log.Printf("UDP listener %s", c.LocalAddr())
		}
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		return nil, nil, firstErr
	}
	return conns[0], conns[1:], nil
}

// ── Batch UDP ─────────────────────────────────────────────────────────────

// scMsg satu paket di batch baca/tulis.
type scMsg struct {
	buf  []byte
	n    int
	addr net.Addr
}

// scBatchIO: implementasi Linux memakai recvmmsg/sendmmsg (x/net). readBatch
// mengisi ms[i].n dan ms[i].addr; writeBatch mengirim ms[i].buf[:ms[i].n] ke
// ms[i].addr dan mengembalikan jumlah yang terkirim.
type scBatchIO interface {
	readBatch(ms []scMsg) (int, error)
	writeBatch(ms []scMsg) (int, error)
}

// scNewBatchIO diganti test; default = implementasi platform (nil di luar Linux).
var scNewBatchIO = scPlatformBatchIO

// scUDPBatchSize: SLOWDNS_UDP_BATCH 2..64 = paket per syscall, selain itu 0
// (mati, satu paket per syscall seperti dnstt resmi).
func scUDPBatchSize() int {
	raw := strings.TrimSpace(os.Getenv("SLOWDNS_UDP_BATCH"))
	if raw == "" || raw == "0" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 2 || n > scUDPBatchMax {
		log.Printf("SLOWDNS_UDP_BATCH=%q tidak valid (0 atau 2..%d); batch mati", raw, scUDPBatchMax)
		return 0
	}
	return n
}

var (
	scBatchOnce sync.Once
	scBatchN    int
)

func scBatchSize() int {
	scBatchOnce.Do(func() {
		scBatchN = scUDPBatchSize()
		if scBatchN > 0 {
			log.Printf("batch UDP %d paket per syscall", scBatchN)
		}
	})
	return scBatchN
}

// scBatchUnsupported: kernel/seccomp menolak recvmmsg/sendmmsg -> kembali ke
// satu paket per syscall (pola yang sama dengan kcp-go).
func scBatchUnsupported(err error) bool {
	var se *os.SyscallError
	return errors.As(err, &se) && (se.Syscall == "recvmmsg" || se.Syscall == "sendmmsg")
}

// scPacketReader membaca query satu per satu dari soket; dengan batch, satu
// recvmmsg mengisi beberapa query sekaligus lalu dikeluarkan berurutan.
// Buffer dipakai ulang: pemanggil wajib selesai memakai paket sebelum read
// berikutnya (parser DNS menyalin label/RDATA, nextPacket menyalin payload).
type scPacketReader struct {
	conn  net.PacketConn
	buf   [scUDPReadBufSize]byte
	batch scBatchIO
	msgs  []scMsg
	n, i  int
}

func scNewPacketReader(conn net.PacketConn) *scPacketReader {
	r := &scPacketReader{conn: conn}
	if size := scBatchSize(); size > 0 {
		if b := scNewBatchIO(conn); b != nil {
			r.batch = b
			r.msgs = make([]scMsg, size)
			for i := range r.msgs {
				r.msgs[i].buf = make([]byte, scUDPReadBufSize)
			}
		}
	}
	return r
}

func (r *scPacketReader) read() ([]byte, net.Addr, error) {
	if r.batch != nil {
		if r.i < r.n {
			m := &r.msgs[r.i]
			r.i++
			return m.buf[:m.n], m.addr, nil
		}
		n, err := r.batch.readBatch(r.msgs)
		if err == nil && n > 0 {
			r.n, r.i = n, 1
			return r.msgs[0].buf[:r.msgs[0].n], r.msgs[0].addr, nil
		}
		if err != nil && !scBatchUnsupported(err) {
			return nil, nil, err
		}
		if err != nil {
			log.Printf("batch UDP baca tidak didukung (%v); kembali ke satu paket per syscall", err)
		}
		r.batch = nil
	}
	n, addr, err := r.conn.ReadFrom(r.buf[:])
	if err != nil {
		return nil, nil, err
	}
	return r.buf[:n], addr, nil
}

// scPacketWriter mengirim jawaban DNS. Tanpa batch: WriteTo langsung (perilaku
// lama). Dengan batch: jawaban ditahan sampai batch penuh atau sampai sendLoop
// akan menunggu (flush), jadi tidak ada jawaban yang tertahan selama sendLoop
// menganggur. Error kirim selain soket tertutup hanya dilog (dibatasi) dan
// paket itu dilewati, sama seperti WriteTo dulu.
type scPacketWriter struct {
	size    int
	conn    net.PacketConn // soket tujuan batch yang tertunda
	pending []scMsg
	batches map[net.PacketConn]scBatchIO
}

func scNewPacketWriter() *scPacketWriter {
	return &scPacketWriter{size: scBatchSize(), batches: map[net.PacketConn]scBatchIO{}}
}

func scWriteOne(conn net.PacketConn, buf []byte, addr net.Addr) error {
	if _, err := conn.WriteTo(buf, addr); err != nil {
		// net.ErrClosed means we'll never be able to send on dnsConn, so
		// terminate the loop. Treat all other errors as temporary.
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		scLogf("WriteTo error: %v", err)
	}
	return nil
}

func (w *scPacketWriter) send(conn net.PacketConn, buf []byte, addr net.Addr) error {
	if w.size == 0 {
		return scWriteOne(conn, buf, addr)
	}
	if len(w.pending) > 0 && w.conn != conn {
		// Satu batch = satu soket.
		if err := w.flush(); err != nil {
			return err
		}
	}
	w.conn = conn
	w.pending = append(w.pending, scMsg{buf: buf, n: len(buf), addr: addr})
	if len(w.pending) >= w.size {
		return w.flush()
	}
	return nil
}

func (w *scPacketWriter) flush() error {
	if len(w.pending) == 0 {
		return nil
	}
	all := w.pending
	w.pending = w.pending[:0]
	conn := w.conn
	// Jawaban yang sudah dikirim tidak ditahan GC lewat backing array.
	defer func() {
		for i := range all {
			all[i] = scMsg{}
		}
	}()
	b, ok := w.batches[conn]
	if !ok {
		b = scNewBatchIO(conn)
		w.batches[conn] = b
	}
	msgs := all
	for len(msgs) > 0 {
		if b == nil {
			if err := scWriteOne(conn, msgs[0].buf[:msgs[0].n], msgs[0].addr); err != nil {
				return err
			}
			msgs = msgs[1:]
			continue
		}
		n, err := b.writeBatch(msgs)
		if n > 0 {
			msgs = msgs[n:]
		}
		if err == nil {
			if n == 0 {
				// Tidak ada kemajuan tanpa error: kirim satu per satu.
				b = nil
			}
			continue
		}
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if scBatchUnsupported(err) {
			log.Printf("batch UDP kirim tidak didukung (%v); kembali ke satu paket per syscall", err)
			w.batches[conn] = nil
			b = nil
			continue
		}
		// sendmmsg gagal di paket pertama sisa batch (paket sebelumnya sudah
		// terkirim): lewati paket itu, sama seperti WriteTo error dulu.
		scLogf("WriteTo error: %v", err)
		if len(msgs) > 0 {
			msgs = msgs[1:]
		}
	}
	return nil
}
