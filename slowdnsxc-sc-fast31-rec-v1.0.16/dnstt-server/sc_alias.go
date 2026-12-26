package main

// Domain NS lama yang tetap dilayani (sc-fast29).
//
// Satu proses dan satu kunci melayani NS aktif beserta alias jalur SSH
// (-domain-alias) dan Xray (-xray-domain-alias) dengan sakelar ROUTE_SSH /
// ROUTE_XRAY yang sama.

import (
	"flag"
	"fmt"
	"log"
	"strings"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

const scMaxAliasPerPath = 8

type scAliasEntry struct {
	domain dns.Name
	isXray bool
}

var (
	scAliasSSHFlag  string
	scAliasXrayFlag string
	scAliases       []scAliasEntry
)

func scAliasFlags() {
	flag.StringVar(&scAliasSSHFlag, "domain-alias", "", "old tunnel domains still served like the SSH domain, comma-separated")
	flag.StringVar(&scAliasXrayFlag, "xray-domain-alias", "", "old tunnel domains still served like -xray-domain, comma-separated")
}

func scParseAliasList(raw string, existing []dns.Name) ([]dns.Name, error) {
	var out []dns.Name
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, err := dns.ParseName(part)
		if err != nil {
			return nil, fmt.Errorf("domain alias tidak valid %+q: %v", part, err)
		}
		if len(out) >= scMaxAliasPerPath {
			return nil, fmt.Errorf("domain alias maksimal %d per jalur", scMaxAliasPerPath)
		}
		for _, seen := range existing {
			if scNameEqualFold(name, seen) {
				return nil, fmt.Errorf("domain alias %s sudah dipakai domain lain", name)
			}
		}
		if scHC != nil && scHCOverlaps(name, scHC.domain) {
			return nil, fmt.Errorf("domain alias %s bertumpang tindih dengan domain HC", name)
		}
		out = append(out, name)
		existing = append(existing, name)
	}
	return out, nil
}

func scAliasSetup(sshDomain dns.Name) error {
	if strings.TrimSpace(scAliasXrayFlag) != "" && len(scXrayDomain) == 0 {
		return fmt.Errorf("-xray-domain-alias butuh -xray-domain")
	}
	existing := []dns.Name{sshDomain}
	if len(scXrayDomain) > 0 {
		existing = append(existing, scXrayDomain)
	}

	sshAliases, err := scParseAliasList(scAliasSSHFlag, existing)
	if err != nil {
		return err
	}
	existing = append(existing, sshAliases...)

	xrayAliases, err := scParseAliasList(scAliasXrayFlag, existing)
	if err != nil {
		return err
	}

	entries := make([]scAliasEntry, 0, len(sshAliases)+len(xrayAliases))
	for _, d := range sshAliases {
		entries = append(entries, scAliasEntry{domain: d, isXray: false})
	}
	for _, d := range xrayAliases {
		entries = append(entries, scAliasEntry{domain: d, isXray: true})
	}
	scAliases = entries
	if len(entries) > 0 {
		log.Printf("ns alias: %d SSH, %d Xray", len(sshAliases), len(xrayAliases))
	}
	return nil
}

// scAliasMatch menerapkan longest-suffix-match (case-insensitive) antara
// domain SSH utama, domain Xray utama, dan seluruh alias terdaftar.
func scAliasMatch(name, sshDomain dns.Name) (isXray bool, matchedLen int) {
	if scNameHasSuffix(name, sshDomain) {
		matchedLen = len(sshDomain)
	}
	if len(scXrayDomain) > matchedLen && scNameHasSuffix(name, scXrayDomain) {
		matchedLen = len(scXrayDomain)
		isXray = true
	}
	for _, alias := range scAliases {
		if len(alias.domain) > matchedLen && scNameHasSuffix(name, alias.domain) {
			matchedLen = len(alias.domain)
			isXray = alias.isXray
		}
	}
	return isXray, matchedLen
}
