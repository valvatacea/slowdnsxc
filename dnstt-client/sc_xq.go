package main

import (
	"flag"
	"os"
	"strings"
)

// Mesin XQ sisi klien (sc-fast31).
// Menggunakan penanda label "0" yang sama persis dengan dnstt-server melalui
// paket bersama xq (xq.AppendLabel / xq.StripLabel).
// Default nonaktif pada klien agar kompatibel penuh dengan server/jalur KCP
// standar sampai diaktifkan lewat flag -xq atau env SLOWDNS_XQ=1.
var scXqClientFlag bool

func scXqClientFlags() {
	flag.BoolVar(&scXqClientFlag, "xq", false, "enable XQ label 0 query tagging (sc-fast31)")
}

func scXqClientEnabled() bool {
	if scXqClientFlag {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SLOWDNS_XQ"))) {
	case "1", "on", "yes", "true":
		return true
	default:
		return false
	}
}
