package main

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func scRandomTunnelName(r *rand.Rand) (dns.Name, error) {
	labels := []string{}
	for n := 1 + r.Intn(4); n > 0; n-- {
		l := 1 + r.Intn(63)
		b := make([]byte, l)
		for i := range b {
			b[i] = "abcdefghijklmnopqrstuvwxyzABC234567"[r.Intn(35)]
		}
		labels = append(labels, string(b))
	}
	labels = append(labels, "t9", "ns-sg4-1forcr", "zivpn", "site")
	return dns.ParseName(strings.Join(labels, "."))
}

func TestSCMultiWireMatchesUpstream(t *testing.T) {
	r := rand.New(rand.NewSource(17))
	kinds := []uint16{1, scRRTypeAAAA, 16, 10, scRRTypeSVCB, scRRTypeHTTPS, 5, 15, 2, 33}
	checked := 0
	for iter := 0; iter < 6000; iter++ {
		name, err := scRandomTunnelName(r)
		if err != nil {
			continue
		}
		kind := kinds[iter%len(kinds)]
		q := dns.Question{Name: name, Type: kind, Class: 1}
		resp := &dns.Message{ID: uint16(r.Intn(65536)), Flags: 0x8400, Question: []dns.Question{q}}
		switch iter % 7 {
		case 0:
			// Tanpa answer (NXDOMAIN / jawaban kosong).
			resp.Flags |= uint16(r.Intn(2)) * 3
		case 1:
			// RDATA mentah sampai 1200 byte.
			data := make([]byte, r.Intn(1201))
			r.Read(data)
			resp.Answer = []dns.RR{{Name: name, Type: kind, Class: 1, TTL: uint32(r.Intn(1 << 20)), Data: data}}
		default:
			payload := make([]byte, r.Intn(1200))
			r.Read(payload)
			answers, err := dns.TunnelAnswers(q, 60, payload)
			if err != nil {
				payload = payload[:r.Intn(len(payload)/4+1)]
				if answers, err = dns.TunnelAnswers(q, 60, payload); err != nil {
					continue
				}
			}
			resp.Answer = answers
		}
		if iter%2 == 0 {
			optData := []byte{}
			if iter%6 == 0 {
				optData = make([]byte, r.Intn(20))
				r.Read(optData)
			}
			resp.Additional = []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, TTL: uint32(r.Intn(3)) << 15, Data: optData}}
		}
		want, err := resp.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		got, ok := scMultiWire(resp)
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("iter %d type %d: fast encoder differs (ok=%v, %d vs %d bytes)", iter, kind, ok, len(got), len(want))
		}
		if cap(got) != len(got) {
			t.Fatalf("iter %d: size estimate %d, wrote %d", iter, cap(got), len(got))
		}
		if via, _ := scResponseWireFormat(resp); !bytes.Equal(via, want) {
			t.Fatalf("iter %d: scResponseWireFormat differs", iter)
		}
		checked++
	}
	if checked < 5000 {
		t.Fatalf("only %d responses checked", checked)
	}
}

func TestSCMultiWireLeavesOtherShapes(t *testing.T) {
	name, _ := dns.ParseName("abc.t9.example.com")
	other, _ := dns.ParseName("abd.t9.example.com")
	shorter, _ := dns.ParseName("t9.example.com")
	opt := dns.RR{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232}
	for _, resp := range []*dns.Message{
		// Nama answer berbeda dari question.
		{Question: []dns.Question{{Name: name, Type: 28, Class: 1}}, Answer: []dns.RR{{Name: other, Type: 28, Class: 1, Data: make([]byte, 16)}}},
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}, Answer: []dns.RR{{Name: shorter, Type: 16, Class: 1, Data: []byte{1, 'x'}}}},
		// Authority, dua question, additional bukan OPT, nama root.
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}, Authority: []dns.RR{{Name: name, Type: 6, Class: 1}}},
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}, {Name: name, Type: 1, Class: 1}}},
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}, Additional: []dns.RR{{Name: name, Type: 16, Class: 1}}},
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}, Additional: []dns.RR{opt, opt}},
		{Question: []dns.Question{{Name: dns.Name{}, Type: 16, Class: 1}}},
	} {
		if _, ok := scMultiWire(resp); ok {
			t.Fatalf("unexpected fast path for %+v", resp)
		}
		if _, err := scResponseWireFormat(resp); err != nil {
			t.Fatalf("fallback encoder failed for %+v: %v", resp, err)
		}
	}
}

func BenchmarkSCResponseSVCB(b *testing.B) {
	name, _ := dns.ParseName("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk.lmnopq.nsx-id2-1forcr.zivpn.site")
	q := dns.Question{Name: name, Type: scRRTypeSVCB, Class: 1}
	answers, _ := dns.TunnelAnswers(q, 60, make([]byte, 900))
	resp := &dns.Message{ID: 7, Flags: 0x8400, Question: []dns.Question{q}, Answer: answers,
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}}}
	b.Run("upstream", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := resp.WireFormat(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("fast", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := scResponseWireFormat(resp); err != nil {
				b.Fatal(err)
			}
		}
	})
}
