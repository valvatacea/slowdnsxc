package main

import (
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func TestSCAAAAGrowParse(t *testing.T) {
	for raw, want := range map[string]bool{"": true, "1": true, "on": true, "0": false, "off": false, " NO ": false} {
		if got := scParseAAAAGrow(raw); got != want {
			t.Fatalf("%q -> %v", raw, got)
		}
	}
}

func TestSCAAAAMTUFromProvenSize(t *testing.T) {
	// The starting MTU (512-byte response, 255-byte name) and the grown MTU at 1232.
	if got := dns.TunnelCapacity(scRRTypeAAAA, 512, 255) - 2; got != 116 {
		t.Fatalf("AAAA MTU at 512 = %d, want 116", got)
	}
	if got := dns.TunnelCapacity(scRRTypeAAAA, 1232, 255) - 2; got != 491 {
		t.Fatalf("AAAA MTU at 1232 = %d, want 491", got)
	}
	// SVCB/HTTPS (sc-fast19): 209 at 512 bytes, 929 at 1232 bytes.
	for _, kind := range []uint16{scRRTypeSVCB, scRRTypeHTTPS} {
		if got := dns.TunnelCapacity(kind, 512, 255) - 2; got != 209 {
			t.Fatalf("type %d MTU at 512 = %d, want 209", kind, got)
		}
		if got := dns.TunnelCapacity(kind, 1232, 255) - 2; got != 929 {
			t.Fatalf("type %d MTU at 1232 = %d, want 929", kind, got)
		}
		if !scGrowKind(kind) {
			t.Fatalf("type %d does not grow", kind)
		}
	}
	if scGrowKind(16) || scGrowKind(10) || scGrowKind(1) {
		t.Fatalf("TXT/NULL/A must keep their own sizing")
	}
	// Any packet of the grown MTU still fits a 1232-byte response for the longest name.
	if dns.TunnelCapacity(scRRTypeAAAA, 1232, 255) < 491+2 {
		t.Fatalf("grown MTU does not fit a 1232-byte response")
	}
}
