package main

import (
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func TestSCAliasMatchLongestSuffix(t *testing.T) {
	oldAliases := scAliases
	oldXray := scXrayDomain
	defer func() {
		scAliases = oldAliases
		scXrayDomain = oldXray
	}()

	sshMain, _ := dns.ParseName("ns.example.com")
	xrayMain, _ := dns.ParseName("x.ns.example.com")
	sshOld, _ := dns.ParseName("old.example.org")
	xrayOld, _ := dns.ParseName("x.old.example.org")

	scXrayDomain = xrayMain
	scAliases = []scAliasEntry{
		{domain: sshOld, isXray: false},
		{domain: xrayOld, isXray: true},
	}

	q1, _ := dns.ParseName("abc.old.example.org")
	if isXray, n := scAliasMatch(q1, sshMain); isXray || n != len(sshOld) {
		t.Fatalf("expected SSH alias match, got isXray=%v len=%d", isXray, n)
	}

	q2, _ := dns.ParseName("abc.x.old.example.org")
	if isXray, n := scAliasMatch(q2, sshMain); !isXray || n != len(xrayOld) {
		t.Fatalf("expected Xray alias match, got isXray=%v len=%d", isXray, n)
	}
}

func TestSCAliasRoutingAndTrim(t *testing.T) {
	oldAliases := scAliases
	oldXray := scXrayDomain
	oldSSHOff := scRouteSSHOff.Load()
	oldXrayOff := scRouteXrayOff.Load()
	defer func() {
		scAliases = oldAliases
		scXrayDomain = oldXray
		scRouteSSHOff.Store(oldSSHOff)
		scRouteXrayOff.Store(oldXrayOff)
	}()

	sshMain, _ := dns.ParseName("ns.example.com")
	xrayMain, _ := dns.ParseName("x.ns.example.com")
	sshOld, _ := dns.ParseName("old.example.org")
	xrayOld, _ := dns.ParseName("x.old.example.org")

	scXrayDomain = xrayMain
	scAliases = []scAliasEntry{
		{domain: sshOld, isXray: false},
		{domain: xrayOld, isXray: true},
	}
	scRouteSSHOff.Store(false)
	scRouteXrayOff.Store(false)

	// SSH alias trims properly and routes to SSH.
	qSSHAlias, _ := dns.ParseName("abc.old.example.org")
	if prefix, ok := scTrimTunnelDomain(qSSHAlias, sshMain); !ok || len(prefix) != 1 {
		t.Fatalf("SSH alias trim failed: ok=%v prefix=%v", ok, prefix)
	}
	if scXrayWins(qSSHAlias, sshMain) {
		t.Fatalf("SSH alias should not route to Xray")
	}
	msgSSH := &dns.Message{Question: []dns.Question{{Name: qSSHAlias}}}
	if got := scQueryRoute(msgSSH, sshMain); got != scRouteSSH {
		t.Fatalf("SSH alias route=%d, want %d", got, scRouteSSH)
	}

	// Xray alias trims properly and routes to Xray.
	qXrayAlias, _ := dns.ParseName("abc.x.old.example.org")
	if prefix, ok := scTrimTunnelDomain(qXrayAlias, sshMain); !ok || len(prefix) != 1 {
		t.Fatalf("Xray alias trim failed: ok=%v prefix=%v", ok, prefix)
	}
	if !scXrayWins(qXrayAlias, sshMain) {
		t.Fatalf("Xray alias should route to Xray")
	}
	msgXray := &dns.Message{Question: []dns.Question{{Name: qXrayAlias}}}
	if got := scQueryRoute(msgXray, sshMain); got != scRouteXray {
		t.Fatalf("Xray alias route=%d, want %d", got, scRouteXray)
	}

	// Route switches apply to aliases too.
	scRouteSSHOff.Store(true)
	if got := scQueryRoute(msgSSH, sshMain); got != scRouteRefused {
		t.Fatalf("SSH alias with ROUTE_SSH=0: got %d, want %d", got, scRouteRefused)
	}
	scRouteXrayOff.Store(true)
	if got := scQueryRoute(msgXray, sshMain); got != scRouteRefused {
		t.Fatalf("Xray alias with ROUTE_XRAY=0: got %d, want %d", got, scRouteRefused)
	}

	// Non-alias domain is rejected.
	qOther, _ := dns.ParseName("abc.other.net")
	if _, ok := scTrimTunnelDomain(qOther, sshMain); ok {
		t.Fatalf("unrelated domain should not match")
	}
}
