package main

import (
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Klien bertipe record campuran (sc-fast20). MTU KCP dipakai untuk semua
// respons sesi, jadi hanya klien yang memakai satu keluarga tipe yang boleh
// naik MTU-nya. Klien yang mengirim A dan AAAA bergantian pernah mendapat
// segmen 491 byte di respons A (4 byte per record): respons 2,2-2,9 KB,
// dipotong ke batas -mtu dengan TC=1, datanya hilang.
var (
	// Dijaga clientEdnsMu; dibuang bersama clientKinds (sesi berakhir/disapu).
	clientMixed = make(map[turbotunnel.ClientID]bool)
	clientGrown = make(map[turbotunnel.ClientID]bool)
)

// scKindFamily: tipe dengan tata letak respons yang sama satu keluarga.
func scKindFamily(t uint16) uint16 {
	switch t {
	case scRRTypeHTTPS:
		return scRRTypeSVCB
	case rrTypeNULL:
		return dns.RRTypeTXT
	}
	return t
}

// scNoteKindLocked (clientEdnsMu terkunci): query klien yang sudah dikenal
// dengan keluarga tipe lain dari query pertamanya menandai sesi campuran.
func scNoteKindLocked(cid turbotunnel.ClientID, t uint16) {
	if clientMixed[cid] {
		return
	}
	if first, ok := clientKinds[cid]; ok && scKindFamily(first) != scKindFamily(t) {
		clientMixed[cid] = true
	}
}

// scMarkGrown: MTU sesi sudah dinaikkan di atas MTU awal.
func scMarkGrown(cid turbotunnel.ClientID) {
	clientEdnsMu.Lock()
	if _, ok := clientKinds[cid]; ok {
		clientGrown[cid] = true
	}
	clientEdnsMu.Unlock()
}

// scClientGrown: paket sesi ini bisa lebih besar dari kapasitas respons tipe
// lain atau EDNS kecil, jadi paket pertama yang tidak muat ditahan.
func scClientGrown(cid turbotunnel.ClientID) bool {
	clientEdnsMu.Lock()
	grown := clientGrown[cid]
	clientEdnsMu.Unlock()
	return grown
}
