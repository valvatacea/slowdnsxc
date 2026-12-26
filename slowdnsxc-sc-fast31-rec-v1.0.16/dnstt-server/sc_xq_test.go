package main

import (
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/xq"
)

func TestSCXqEnvMode(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{"", true},
		{"auto", true},
		{"AUTO", true},
		{"1", true},
		{"on", true},
		{"true", true},
		{"yes", true},
		{"0", false},
		{"off", false},
		{"OFF", false},
		{"no", false},
		{"false", false},
	}
	for _, tc := range cases {
		t.Setenv("SLOWDNS_XQ", tc.val)
		if got := scXqEnvMode("SLOWDNS_XQ"); got != tc.want {
			t.Fatalf("SLOWDNS_XQ=%q: got %v, want %v", tc.val, got, tc.want)
		}
	}
}

func TestSCXqIsLabel0Query(t *testing.T) {
	domain, _ := dns.ParseName("ns.example.com")
	q0, _ := dns.ParseName("abc.0.ns.example.com")
	qLeg, _ := dns.ParseName("abc.ns.example.com")
	qOther, _ := dns.ParseName("abc.0.other.net")

	msg0 := &dns.Message{Question: []dns.Question{{Name: q0}}}
	if !scXqIsLabel0Query(msg0, domain) {
		t.Fatalf("expected label 0 query to match")
	}
	msgLeg := &dns.Message{Question: []dns.Question{{Name: qLeg}}}
	if scXqIsLabel0Query(msgLeg, domain) {
		t.Fatalf("legacy query should not match label 0")
	}
	msgOther := &dns.Message{Question: []dns.Question{{Name: qOther}}}
	if scXqIsLabel0Query(msgOther, domain) {
		t.Fatalf("unrelated domain should not match label 0")
	}
}

func TestSCXqObserveQueryPassThrough(t *testing.T) {
	oldCfg := scXqCfg
	oldEP := scXqEP
	defer func() {
		scXqCfg = oldCfg
		scXqEP = oldEP
	}()

	scXqCfg = scXqConfig{enabled: true, window: 64}
	scXqEP = scXqNewEndpoint()

	domain, _ := dns.ParseName("ns.example.com")
	q0, _ := dns.ParseName("abc.0.ns.example.com")
	msg0 := &dns.Message{Question: []dns.Question{{Name: q0}}}

	frame := xq.ResetPacket(nil, 42)
	if handled := scXqObserveQuery(msg0, domain, frame); handled {
		t.Fatalf("observe-only hook must not swallow traffic yet")
	}
}
