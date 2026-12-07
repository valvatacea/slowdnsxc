package main

import (
	"bytes"
	"encoding/binary"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

// Encoder langsung untuk respons tunnel (sc-fast18 A/AAAA, sc-fast23 semua tipe).
// Respons berisi satu question dan nol sampai 256 answer bernama sama dengan
// question. Encoder upstream memanggil Name.String() per nama untuk kompresi
// (pprof loopback AAAA ±23% CPU dnstt; perf id2 SVCB/HTTPS ±9%). RDATA dnstt
// selalu opaque (tidak pernah dikompresi), jadi hasilnya identik byte demi
// byte dengan WireFormat() untuk tipe apa pun (diuji): question tidak
// terkompresi di offset 12, tiap answer menunjuk ke 0xc00c, OPT memakai nama
// root satu byte. Bentuk lain memakai encoder biasa.
func scMultiWire(resp *dns.Message) ([]byte, bool) {
	if len(resp.Question) != 1 || len(resp.Answer) > 256 ||
		len(resp.Authority) != 0 || len(resp.Additional) > 1 {
		return nil, false
	}
	q := &resp.Question[0]
	if len(q.Name) == 0 {
		return nil, false
	}
	nameLen := 1
	for _, label := range q.Name {
		if len(label) == 0 || len(label) > 63 {
			return nil, false
		}
		nameLen += 1 + len(label)
	}
	if nameLen > 255 {
		return nil, false
	}
	size := 12 + nameLen + 4
	for i := range resp.Answer {
		a := &resp.Answer[i]
		if len(a.Data) > 65535 || len(a.Name) != len(q.Name) {
			return nil, false
		}
		for j, label := range a.Name {
			if !bytes.Equal(label, q.Name[j]) {
				return nil, false
			}
		}
		size += 2 + 10 + len(a.Data)
	}
	if len(resp.Additional) == 1 {
		opt := &resp.Additional[0]
		if opt.Type != dns.RRTypeOPT || len(opt.Name) != 0 || len(opt.Data) > 65535 {
			return nil, false
		}
		size += 11 + len(opt.Data)
	}
	buf := make([]byte, 12, size)
	binary.BigEndian.PutUint16(buf[0:2], resp.ID)
	binary.BigEndian.PutUint16(buf[2:4], resp.Flags)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(resp.Answer)))
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(resp.Additional)))
	for _, label := range q.Name {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	buf = scAppend16(buf, q.Type)
	buf = scAppend16(buf, q.Class)
	for i := range resp.Answer {
		buf = append(buf, 0xc0, 0x0c)
		buf = scAppendRRBody(buf, &resp.Answer[i])
	}
	if len(resp.Additional) == 1 {
		buf = append(buf, 0)
		buf = scAppendRRBody(buf, &resp.Additional[0])
	}
	return buf, true
}
