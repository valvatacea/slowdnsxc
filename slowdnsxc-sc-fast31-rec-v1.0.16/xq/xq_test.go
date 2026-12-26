package xq

import (
	"bytes"
	"testing"
	"time"
)

func TestMaskRoundTrip(t *testing.T) {
	orig := []byte("hello xq splitmix64 stream masking test!")
	buf := append([]byte(nil), orig...)
	Mask(0x42, buf)
	if bytes.Equal(buf, orig) {
		t.Fatal("Mask did not alter buffer")
	}
	Unmask(0x42, buf)
	if !bytes.Equal(buf, orig) {
		t.Fatalf("Unmask mismatch: got %q want %q", buf, orig)
	}
}

func TestPacketRoundTrip(t *testing.T) {
	p := Packet{
		Flags: FlagAck | FlagData,
		Base:  0x1234,
		Seq:   0x010203,
		Ack:   0x0456,
		Data:  []byte("payload"),
	}
	wire := p.AppendTo(nil)
	got, ok := Parse(wire)
	if !ok {
		t.Fatal("Parse failed")
	}
	if got.Base != p.Base || got.Seq != p.Seq || got.Ack != p.Ack || !bytes.Equal(got.Data, p.Data) {
		t.Fatalf("mismatch: got %+v want %+v", got, p)
	}
}

func TestEndpointTransferAndSACK(t *testing.T) {
	now := time.Now()
	a := NewEndpoint(Config{Window: 8})
	b := NewEndpoint(Config{Window: 8})

	msg := []byte("hello from endpoint A to B")
	a.Sender.Write(msg)

	wire, ok := a.Build(nil, 1, 128, false, now)
	if !ok {
		t.Fatal("Build returned false")
	}
	pkt, ok := Parse(wire)
	if !ok {
		t.Fatal("Parse failed")
	}
	b.HandlePacket(pkt, now)

	out := make([]byte, len(msg))
	n := b.Receiver.Read(out)
	if !bytes.Equal(out[:n], msg) {
		t.Fatalf("got %q want %q", out[:n], msg)
	}

	// Simulate ACK arriving 50ms later to update SRTT.
	a.Sender.OnAck(b.Receiver.Ack(), nil, now.Add(50*time.Millisecond))
	if a.Sender.Inflight() != 0 {
		t.Fatalf("expected 0 inflight after ACK, got %d", a.Sender.Inflight())
	}
	if a.Sender.SRTT() != 50*time.Millisecond {
		t.Fatalf("expected SRTT=50ms, got %v", a.Sender.SRTT())
	}
}

func TestReceiverSackOutOfOrder(t *testing.T) {
	r := newReceiver()
	r.OnChunk(4, []byte("efgh"))
	if !r.HasGap() {
		t.Fatal("expected gap for out-of-order chunk")
	}
	sack := r.AppendSack(nil)
	if len(sack) != 5 || sack[0] != 1 {
		t.Fatalf("unexpected sack encoding: %v", sack)
	}
	r.OnChunk(0, []byte("abcd"))
	if r.HasGap() {
		t.Fatal("expected gap cleared after filling hole")
	}
	out := make([]byte, 8)
	n := r.Read(out)
	if string(out[:n]) != "abcdefgh" {
		t.Fatalf("got %q want %q", out[:n], "abcdefgh")
	}
}
