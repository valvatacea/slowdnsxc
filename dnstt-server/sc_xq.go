package main

import (
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/xq"
)

type scXqConfig struct {
	enabled bool
	debug   bool
	window  int
	parkMs  int
	parkMax int
	stallS  int
	dataAck bool
	moreMin int
}

var (
	scXqCfg scXqConfig
	scXqMu  sync.Mutex
	scXqEP  *xq.Endpoint
)

func scXqEnvInt(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return n
}

func scXqEnvBool(name string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "on", "yes", "true":
		return true
	case "0", "off", "no", "false":
		return false
	default:
		return def
	}
}

// Mesin XQ (sc-fast31, SLOWDNS_XQ, bawaan auto/nyala).
//
// Menangani query berlabel "0" untuk 1FTunnel baru sementara klien lama,
// HTTP Custom, dan dnstt standar tetap lewat KCP/TurboTunnel.

// scXqEnvMode mengikuti aturan setup-autoscript-compat.sh:
// "" | "auto" | "1" | "on" | "true" | "yes" => aktif;
// "0" | "off" | "no" | "false" => nonaktif.
func scXqEnvMode(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "", "auto", "1", "on", "yes", "true":
		return true
	case "0", "off", "no", "false":
		return false
	default:
		return true
	}
}

// scXqStart loads SLOWDNS_XQ and SC_XQ_* settings at startup.
func scXqStart() {
	scXqCfg = scXqConfig{
		enabled: scXqEnvMode("SLOWDNS_XQ"),
		debug:   scXqEnvBool("SC_XQ_DEBUG", false),
		window:  scXqEnvInt("SC_XQ_WINDOW", 64),
		parkMs:  scXqEnvInt("SC_XQ_PARK_MS", 0),
		parkMax: scXqEnvInt("SC_XQ_PARK_MAX", 8),
		stallS:  scXqEnvInt("SC_XQ_STALL_S", 30),
		dataAck: scXqEnvBool("SC_XQ_DATA_ACK", true),
		moreMin: scXqEnvInt("SC_XQ_MORE_MIN", 1),
	}
	if !scXqCfg.enabled {
		return
	}
	scXqMu.Lock()
	scXqEP = scXqNewEndpoint()
	scXqMu.Unlock()
	log.Printf("XQ (label 0): jendela %d chunk, parkir %v maks %d",
		scXqCfg.window, time.Duration(scXqCfg.parkMs)*time.Millisecond, scXqCfg.parkMax)
}

func scXqNewEndpoint() *xq.Endpoint {
	return xq.NewEndpoint(xq.Config{Window: scXqCfg.window})
}

// scXqIsLabel0Query mengecek apakah query tunnel memakai label "0" tepat
// sebelum domain tunnel (mendukung domain utama maupun alias via scTrimTunnelDomain).
func scXqIsLabel0Query(query *dns.Message, domain dns.Name) bool {
	if query == nil || len(query.Question) != 1 {
		return false
	}
	prefix, ok := scTrimTunnelDomain(query.Question[0].Name, domain)
	if !ok {
		return false
	}
	_, ok = xq.StripLabel(prefix)
	return ok
}

// scXqObserveQuery adalah hook aman untuk query berlabel "0" di recvLoop.
// Saat wire format klien 1FTunnel belum dipetakan ke stream sesi, fungsi ini
// hanya memvalidasi/mengamati frame XQ tanpa mengintersepsi trafik KCP standar.
func scXqObserveQuery(query *dns.Message, domain dns.Name, payload []byte) bool {
	if !scXqCfg.enabled || !scXqIsLabel0Query(query, domain) {
		return false
	}
	pkt, ok := xq.Parse(payload)
	if !ok {
		return false
	}
	if scXqCfg.debug {
		log.Printf("XQ (label 0) debug: flags=0x%02x base=%d seq=%d ack=%d len=%d",
			pkt.Flags, pkt.Base, pkt.Seq, pkt.Ack, len(pkt.Data))
	}
	scXqMu.Lock()
	if scXqEP != nil {
		scXqEP.HandlePacket(pkt, time.Now())
	}
	scXqMu.Unlock()
	return false
}
