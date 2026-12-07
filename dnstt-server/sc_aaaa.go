package main

import (
	"os"
	"strings"

	"github.com/xtaci/kcp-go/v5"
	"www.bamsoftware.com/git/dnstt.git/dns"
)

// MTU KCP sesi AAAA ikut ukuran respons yang terbukti sampai (sc-fast17,
// SLOWDNS_AAAA_GROW, default nyala).
//
// Sesi AAAA mulai dengan MTU 116 (kapasitas respons 512 byte untuk nama 255
// byte), jadi tiap segmen hanya membawa 92 byte data dan 24 byte header KCP,
// dan klien mengirim satu ACK per segmen. Resolver operator (XL) meneruskan
// respons AAAA sampai 1232 byte, sehingga satu respons berisi empat segmen
// kecil. Respons AAAA sudah memakai ukuran penuh, jadi tidak perlu paket
// padding: segmen PUSH transmisi pertama di respons yang lebih besar dari
// ukuran terbukti dicatat lewat scSizeSent, dan begitu klien membuktikannya
// (una/ACK, scSizeCheckClient) MTU sesi dinaikkan ke kapasitas AAAA ukuran itu
// (maksimal 491 di 1232 byte). Paket ber-MTU besar yang tidak muat di respons
// ber-EDNS kecil ditahan (stash) untuk respons berikutnya. Klien dnstt lama
// tetap kompatibel: kcp-go menerima segmen sebesar apa pun, MTU hanya
// membatasi pengirim.
const (
	scRRTypeAAAA  = 28
	scRRTypeSVCB  = 64
	scRRTypeHTTPS = 65
)

var scAAAAGrow = scParseAAAAGrow(os.Getenv("SLOWDNS_AAAA_GROW"))

func scParseAAAAGrow(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

// scGrowKind: tipe record yang MTU sesinya naik lewat bukti tanpa padding
// (AAAA, dan sejak sc-fast19 SVCB/HTTPS seperti HTTP Custom).
func scGrowKind(t uint16) bool {
	return scAAAAGrow && (t == scRRTypeAAAA || t == scRRTypeSVCB || t == scRRTypeHTTPS)
}

// scSizeCapsGrow: ukuran respons tidak berubah; respons dilacak selama MTU
// sesi masih bisa naik.
func scSizeCapsGrow(rec *record) scSizePlan {
	plan := scSizePlan{base: rec.Size}
	clientEdnsMu.Lock()
	if st := clientSize[rec.ClientID]; st != nil && !clientMixed[rec.ClientID] && rec.Size > st.proven &&
		st.mtu < scMinInt(scMTUCeil, scGrowMaxMTU(rec.Resp.Question[0].Type)) {
		plan.track = true
		plan.fresh = st.freshSn
	}
	clientEdnsMu.Unlock()
	return plan
}

// scGrowWindow: window KCP dihitung dalam segmen. Segmen yang 4x lebih besar
// tanpa window yang diperkecil berarti 4x lebih banyak byte menunggu query di
// antrean keluar (terukur di loopback: retransmisi 16% -> 63%, kecepatan
// turun), karena RTO habis sebelum salinan pertama keluar. Window kirim
// diperkecil supaya byte di perjalanan tetap sama dengan MTU awal; window
// terima tetap.
func scGrowWindow(sess *kcp.UDPSession, kind uint16, mtu int) {
	base := dns.TunnelCapacity(kind, 512, 255) - 2
	win := kcpWindow()
	snd := win * base / mtu
	if snd < 128 {
		snd = 128
	}
	sess.SetWindowSize(snd, win)
}

// scGrowMaxMTU: MTU terbesar = kapasitas respons -mtu untuk nama 255 byte,
// dibatasi batas MTU kcp-go (1500).
func scGrowMaxMTU(kind uint16) int {
	return scMinInt(dns.TunnelCapacity(kind, maxUDPPayload, 255)-2, 1400)
}
