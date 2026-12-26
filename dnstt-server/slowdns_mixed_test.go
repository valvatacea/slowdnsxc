package main

import (
	"testing"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

func TestSCMixedKindsStopGrowth(t *testing.T) {
	var a, b, c turbotunnel.ClientID
	a[0], b[0], c[0] = 0xa1, 0xa2, 0xa3
	defer clientEdnsForget(a)
	defer clientEdnsForget(b)
	defer clientEdnsForget(c)
	// AAAA first, then A: mixed.
	clientEdnsRecord(a, 1232, scRRTypeAAAA, 0)
	clientEdnsRecord(a, 1232, scRRTypeAAAA, 0)
	clientEdnsRecord(a, 1232, 1, 0)
	// SVCB and HTTPS share one layout: not mixed. TXT/NULL likewise.
	clientEdnsRecord(b, 1232, scRRTypeSVCB, 0)
	clientEdnsRecord(b, 1232, scRRTypeHTTPS, 0)
	clientEdnsRecord(c, 1232, 16, 0)
	clientEdnsRecord(c, 1232, rrTypeNULL, 0)
	clientEdnsMu.Lock()
	ma, mb, mc := clientMixed[a], clientMixed[b], clientMixed[c]
	clientEdnsMu.Unlock()
	if !ma || mb || mc {
		t.Fatalf("mixed a=%v b=%v c=%v, want true false false", ma, mb, mc)
	}
	if scClientGrown(a) {
		t.Fatalf("not grown yet")
	}
	scMarkGrown(a)
	if !scClientGrown(a) {
		t.Fatalf("grown mark lost")
	}
	clientEdnsForget(a)
	clientEdnsMu.Lock()
	_, leftMixed := clientMixed[a]
	_, leftGrown := clientGrown[a]
	clientEdnsMu.Unlock()
	if leftMixed || leftGrown {
		t.Fatalf("entries kept after the session ended")
	}
}
