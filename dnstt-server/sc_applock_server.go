package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"www.bamsoftware.com/git/dnstt.git/noise"
)

var scAppLockCheckFlag bool

func scAppLockFlags() {
	flag.BoolVar(&scAppLockCheckFlag, "check-app-lock", false, "print SHA-256 hex ID of the baked app public key and exit")
}

func scCheckAppLock() {
	id, ok := noise.AppLockID()
	if !ok {
		fmt.Fprintln(os.Stderr, "no app lock key baked")
		os.Exit(1)
	}
	fmt.Println(id)
}

// SLOWDNS_APP_LOCK=on makes the server accept only the 1FTunnel client (verified by the app static
// key via Noise_KK) and reject the anonymous handshake used by stock dnstt and earlier apps. It
// needs a binary built with the app public key (the AutoSC prebuilt); a source build has none, so
// the lock cannot engage and the server stays open to every client.
func scApplyAppLock() {
	on := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SLOWDNS_APP_LOCK"))) {
	case "1", "on", "true", "yes":
		on = true
	}
	if !on {
		return
	}
	if !noise.AppLockAvailable() {
		log.Printf("SLOWDNS_APP_LOCK on, but this binary has no app key; staying open")
		return
	}
	noise.SetServerAppLockStrict(true)
	log.Printf("app lock on: only the 1FTunnel client is accepted")
}
