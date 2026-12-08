package dns

import (
	"bytes"
	"testing"
)

// Layout must match HTTP Custom: priority 1, root target, key65280 = payload.
func TestSCSVCBAnswerLayout(t *testing.T) {
	name, _ := ParseName("abcd.t.example.com")
	for _, kind := range []uint16{64, 65} {
		if !TunnelType(kind) {
			t.Fatalf("type %d not accepted", kind)
		}
		answers, err := TunnelAnswers(Question{Name: name, Type: kind, Class: ClassIN}, 60, []byte{1, 2, 3})
		if err != nil || len(answers) != 1 {
			t.Fatal(kind, err)
		}
		if want := []byte{0, 1, 0, 0xff, 0, 0, 3, 1, 2, 3}; !bytes.Equal(answers[0].Data, want) {
			t.Fatalf("type %d rdata %x", kind, answers[0].Data)
		}
		resp := Message{Flags: 0x8400, Question: []Question{{Name: name, Type: kind, Class: ClassIN}}}
		resp.Answer, _ = TunnelAnswers(resp.Question[0], 60, bytes.Repeat([]byte{7}, TunnelCapacity(kind, 1232, 255)))
		resp.Additional = []RR{{Name: Name{}, Type: RRTypeOPT, Class: 4096}}
		wire, err := resp.WireFormat()
		if err != nil || len(wire) > 1232 {
			t.Fatalf("type %d full response %d bytes, %v", kind, len(wire), err)
		}
		domain, _ := ParseName("t.example.com")
		decoded, err := DecodeTunnelResponse(wire, domain, kind)
		if err != nil || len(decoded) != TunnelCapacity(kind, 1232, 255) {
			t.Fatalf("type %d decode %d bytes, %v", kind, len(decoded), err)
		}
	}
}
