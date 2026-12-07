package main

import (
	"encoding/binary"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

// Parser query cepat (sc-fast23). Upstream membaca tiap field lewat
// binary.Read (refleksi) dan satu alokasi per label; perf id2 ±6% CPU dnstt.
// Bentuk query tunnel selalu sama: header, satu question tanpa pointer
// kompresi, paling banyak satu RR tambahan bernama root (OPT), tanpa byte
// sisa. Bentuk itu diurai langsung ke satu salinan (label tidak pernah
// menunjuk buffer batch yang dipakai ulang; cap tiap slice dibatasi).
// Hasilnya sama dengan dns.MessageFromWireFormat (diuji reflect.DeepEqual);
// bentuk lain dan semua error memakai parser upstream, jadi pesan error sama.
func scParseQuery(buf []byte) (dns.Message, error) {
	if msg, ok := scFastParseQuery(buf); ok {
		return msg, nil
	}
	return dns.MessageFromWireFormat(buf)
}

func scFastParseQuery(buf []byte) (dns.Message, bool) {
	var msg dns.Message
	if len(buf) < 12 {
		return msg, false
	}
	if binary.BigEndian.Uint16(buf[4:]) != 1 || binary.BigEndian.Uint16(buf[6:]) != 0 ||
		binary.BigEndian.Uint16(buf[8:]) != 0 {
		return msg, false
	}
	arCount := binary.BigEndian.Uint16(buf[10:])
	if arCount > 1 {
		return msg, false
	}
	off := 12
	labels := 0
	for {
		if off >= len(buf) {
			return msg, false
		}
		l := int(buf[off])
		if l == 0 {
			off++
			break
		}
		if l&0xc0 != 0 {
			// Pointer kompresi atau tipe label cadangan: parser upstream.
			return msg, false
		}
		off += 1 + l
		labels++
	}
	nameEnd := off
	if labels == 0 || nameEnd-12 > 255 || off+4 > len(buf) {
		return msg, false
	}
	qType := binary.BigEndian.Uint16(buf[off:])
	qClass := binary.BigEndian.Uint16(buf[off+2:])
	off += 4
	optStart, optLen := 0, 0
	var opt dns.RR
	if arCount == 1 {
		if off+11 > len(buf) || buf[off] != 0 {
			return msg, false
		}
		opt.Type = binary.BigEndian.Uint16(buf[off+1:])
		opt.Class = binary.BigEndian.Uint16(buf[off+3:])
		opt.TTL = binary.BigEndian.Uint32(buf[off+5:])
		optLen = int(binary.BigEndian.Uint16(buf[off+9:]))
		off += 11
		optStart = off
		off += optLen
		if off > len(buf) {
			return msg, false
		}
	}
	if off != len(buf) {
		return msg, false
	}

	// Satu salinan untuk label dan data OPT.
	store := make([]byte, nameEnd-12+optLen)
	copy(store, buf[12:nameEnd])
	copy(store[nameEnd-12:], buf[optStart:optStart+optLen])
	name := make(dns.Name, 0, labels)
	for p := 0; store[p] != 0; {
		l := int(store[p])
		name = append(name, store[p+1:p+1+l:p+1+l])
		p += 1 + l
	}
	msg.ID = binary.BigEndian.Uint16(buf[0:])
	msg.Flags = binary.BigEndian.Uint16(buf[2:])
	msg.Question = []dns.Question{{Name: name, Type: qType, Class: qClass}}
	if arCount == 1 {
		s := nameEnd - 12
		opt.Data = store[s : s+optLen : s+optLen]
		msg.Additional = []dns.RR{opt}
	}
	return msg, true
}
