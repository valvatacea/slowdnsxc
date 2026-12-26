package xq

import (
	"bytes"
	"testing"
)

func TestLabelRoundTrip(t *testing.T) {
	payload := [][]byte{[]byte("abc"), []byte("def")}
	domain := [][]byte{[]byte("ns"), []byte("example"), []byte("com")}

	full := AppendLabel(payload, domain)
	prefix := full[:len(full)-len(domain)]
	got, ok := StripLabel(prefix)
	if !ok {
		t.Fatalf("expected XQ label to match")
	}
	if len(got) != len(payload) {
		t.Fatalf("len=%d, want %d", len(got), len(payload))
	}
	for i := range payload {
		if !bytes.Equal(got[i], payload[i]) {
			t.Fatalf("label[%d]=%q, want %q", i, got[i], payload[i])
		}
	}

	if _, ok := StripLabel(payload); ok {
		t.Fatalf("non-XQ prefix must not match")
	}
}
