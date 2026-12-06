package main

import (
	"math/rand"
	"reflect"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func scRandomQueryWire(r *rand.Rand) []byte {
	name, err := scRandomTunnelName(r)
	if err != nil {
		name, _ = dns.ParseName("a.t9.example.com")
	}
	kinds := []uint16{1, 28, 16, 10, 64, 65, 5, 15, 2, 33, 255}
	q := &dns.Message{ID: uint16(r.Intn(65536)), Flags: uint16(r.Intn(65536)),
		Question: []dns.Question{{Name: name, Type: kinds[r.Intn(len(kinds))], Class: uint16(1 + r.Intn(2))}}}
	switch r.Intn(4) {
	case 0:
	case 1:
		q.Additional = []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: uint16(512 + r.Intn(4000)), TTL: uint32(r.Intn(1 << 16)), Data: []byte{}}}
	case 2:
		data := make([]byte, r.Intn(40))
		r.Read(data)
		q.Additional = []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: data}}
	case 3:
		// Bentuk yang harus lewat parser upstream.
		switch r.Intn(4) {
		case 0:
			q.Additional = []dns.RR{{Name: name, Type: 16, Class: 1, Data: []byte{1, 'x'}}}
		case 1:
			q.Answer = []dns.RR{{Name: name, Type: 16, Class: 1, Data: []byte{1, 'x'}}}
		case 2:
			q.Question = append(q.Question, q.Question[0])
		case 3:
			opt := dns.RR{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}
			q.Additional = []dns.RR{opt, opt}
		}
	}
	wire, err := q.WireFormat()
	if err != nil {
		panic(err)
	}
	return wire
}

func scCheckParse(t *testing.T, iter int, wire []byte) bool {
	t.Helper()
	want, wantErr := dns.MessageFromWireFormat(wire)
	fast, fastOK := scFastParseQuery(wire)
	got, gotErr := scParseQuery(wire)
	if (wantErr == nil) != (gotErr == nil) || (wantErr != nil && wantErr.Error() != gotErr.Error()) {
		t.Fatalf("iter %d: error differs: upstream %v, fast %v", iter, wantErr, gotErr)
	}
	if wantErr != nil {
		if fastOK {
			t.Fatalf("iter %d: fast path accepted a query upstream rejects (%v)", iter, wantErr)
		}
		return false
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("iter %d: message differs\nfast     %#v\nupstream %#v", iter, got, want)
	}
	if fastOK {
		if !reflect.DeepEqual(fast, want) {
			t.Fatalf("iter %d: fast message differs", iter)
		}
		// Hasil tidak boleh menunjuk buffer masukan (buffer batch dipakai ulang).
		saved := append([]byte(nil), wire...)
		for i := range wire {
			wire[i] ^= 0xff
		}
		if !reflect.DeepEqual(fast, want) {
			t.Fatalf("iter %d: fast message aliases the input buffer", iter)
		}
		copy(wire, saved)
		// Append ke label tidak boleh menimpa label berikutnya.
		if len(fast.Question[0].Name) > 1 {
			before := append([]byte(nil), fast.Question[0].Name[1]...)
			_ = append(fast.Question[0].Name[0], 'Z')
			if string(before) != string(fast.Question[0].Name[1]) {
				t.Fatalf("iter %d: label capacity not limited", iter)
			}
		}
	}
	return fastOK
}

func TestSCFastParseMatchesUpstream(t *testing.T) {
	r := rand.New(rand.NewSource(23))
	fast := 0
	for iter := 0; iter < 20000; iter++ {
		wire := scRandomQueryWire(r)
		if iter%3 == 1 {
			// Rusak: potong, tambah byte sisa, atau ubah byte acak.
			switch r.Intn(3) {
			case 0:
				wire = wire[:r.Intn(len(wire))]
			case 1:
				wire = append(wire, byte(r.Intn(256)))
			case 2:
				wire[r.Intn(len(wire))] = byte(r.Intn(256))
			}
		}
		if scCheckParse(t, iter, wire) {
			fast++
		}
	}
	if fast < 8000 {
		t.Fatalf("fast path used for only %d queries", fast)
	}
}

func TestSCFastParseCompressedAndRoot(t *testing.T) {
	// Question dengan pointer kompresi dan question root: parser upstream.
	compressed := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 16, 0, 1}
	scCheckParse(t, 0, compressed)
	root := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 1}
	if scCheckParse(t, 1, root) {
		t.Fatal("root question must use the upstream parser")
	}
	long := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for i := 0; i < 5; i++ {
		long = append(long, 63)
		long = append(long, make([]byte, 63)...)
		for j := len(long) - 63; j < len(long); j++ {
			long[j] = 'a'
		}
	}
	long = append(long, 0, 0, 16, 0, 1)
	scCheckParse(t, 2, long) // nama > 255 byte: error upstream yang sama
}

func BenchmarkSCParseQuery(b *testing.B) {
	r := rand.New(rand.NewSource(5))
	name, _ := dns.ParseName("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk.lmnopqrstu.nsx-id2-1forcr.zivpn.site")
	_ = r
	q := &dns.Message{ID: 9, Flags: 0x0100, Question: []dns.Question{{Name: name, Type: 64, Class: 1}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}}}
	wire, _ := q.WireFormat()
	b.Run("upstream", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := dns.MessageFromWireFormat(wire); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("fast", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := scParseQuery(wire); err != nil {
				b.Fatal(err)
			}
		}
	})
}
