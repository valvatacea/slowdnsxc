package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Jalur SlowDNS kedua untuk Xray (sc-fast12).
//
// Satu proses dan satu kunci melayani dua domain NS. Query untuk -xray-domain
// menandai ClientID sebagai jalur Xray (tanda pertama yang menang); stream sesi
// itu dibaca baris permintaan HTTP-nya ("GET /vless HTTP/1.1"), lalu
// diteruskan apa adanya ke inbound WebSocket Xray lokal milik path itu
// (-xray-route). Tujuan wajib alamat loopback, jadi salah konfigurasi tidak
// membuka proxy ke luar. Koneksi masuk langsung ke port inbound, sehingga log
// akses Xray mencatat port sumber dnstt dan tracker xray-live bisa memetakan
// stream ke akun; kuota tetap dari statistik per akun Xray.
//
// The route switches are reloaded from -routes-file at most once every 3 seconds.
// Without ROUTE_HC, the HC endpoint follows ROUTE_SSH for older state files.
// The file is read again only when its size or modification time changes.
const (
	scRouteSSH     = 0
	scRouteXray    = 1
	scRouteRefused = -1

	scXrayHeadTimeout  = 20 * time.Second
	scXrayHeadMax      = 2048
	scRoutesCheckEvery = int64(3 * time.Second)
	scRoutesFileMax    = 64 << 10
)

var (
	scXrayDomainFlag string
	scXrayRouteFlag  string
	scRoutesFileFlag string

	scXrayDomain dns.Name
	scXrayRoutes map[string]string

	// Nilai nol = ON: jalur yang belum disetel (mis. test yang memanggil
	// recvLoop langsung) tidak pernah mati diam-diam.
	scRouteSSHOff  atomic.Bool
	scRouteXrayOff atomic.Bool
	scRouteHCOff   atomic.Bool

	// Hanya disentuh goroutine recvLoop (dan scRouteSetup sebelum goroutine mulai).
	scRoutesNextCheck atomic.Int64
	scRoutesReloadMu sync.Mutex
	scRoutesModTime   int64
	scRoutesSize      int64

	// Dijaga clientEdnsMu; hanya jalur Xray yang disimpan (tidak ada = SSH).
	clientRoute = make(map[turbotunnel.ClientID]uint16)

	errSCRouteDisabled = errors.New("jalur SlowDNS ini sedang OFF")

	// Stream jalur Xray untuk monitor sesi (baris "X|"), dijaga scSessionsMu.
	scXSessions = make(map[int]*scSession)
)

func scRouteFlags() {
	flag.StringVar(&scXrayDomainFlag, "xray-domain", "", "second tunnel domain whose sessions are forwarded to Xray")
	flag.StringVar(&scXrayRouteFlag, "xray-route", "", "Xray WebSocket routes PATH=HOST:PORT[,PATH=HOST:PORT...] (loopback only)")
	flag.StringVar(&scRoutesFileFlag, "routes-file", "", "file with ROUTE_SSH/ROUTE_XRAY/ROUTE_HC switches (0/1), re-read when it changes")
	flag.StringVar(&scSealUpstreamFlag, "seal-upstream", "", "AutoSC API HOST:PORT (loopback) for 1FTunnel config seal requests (SSH and Xray domains)")
}

// scParseXrayRoutes: "/vmess=127.0.0.1:10001,/vless=127.0.0.1:10002".
func scParseXrayRoutes(raw string) (map[string]string, error) {
	routes := make(map[string]string)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		eq := strings.IndexByte(item, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("xray-route %q: format PATH=HOST:PORT", item)
		}
		path, addr := item[:eq], item[eq+1:]
		if !strings.HasPrefix(path, "/") || len(path) > 128 || strings.ContainsAny(path, " ?#\t") {
			return nil, fmt.Errorf("xray-route %q: path tidak valid", item)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || port == "" || port == "0" {
			return nil, fmt.Errorf("xray-route %q: alamat tidak valid", item)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("xray-route %q: tujuan wajib alamat loopback", item)
		}
		routes[path] = addr
	}
	if len(routes) == 0 {
		return nil, errors.New("xray-route kosong")
	}
	return routes, nil
}

// scRouteSetup dipanggil sekali setelah flag dibaca, sebelum goroutine mulai.
func scRouteSetup(domain dns.Name) error {
	scRouteSSHOff.Store(false)
	scRouteXrayOff.Store(false)
	scRouteHCOff.Store(false)
	scXrayDomain = nil
	scXrayRoutes = nil
	if scXrayDomainFlag == "" {
		if scXrayRouteFlag != "" {
			return errors.New("-xray-route butuh -xray-domain")
		}
	} else {
		name, err := dns.ParseName(scXrayDomainFlag)
		if err != nil || len(name) == 0 {
			return fmt.Errorf("invalid xray domain %+q: %v", scXrayDomainFlag, err)
		}
		if scNameEqualFold(name, domain) {
			return errors.New("xray-domain tidak boleh sama dengan domain SSH")
		}
		routes, err := scParseXrayRoutes(scXrayRouteFlag)
		if err != nil {
			return err
		}
		scXrayDomain, scXrayRoutes = name, routes
		log.Printf("xray route: %s (%d path)", name, len(routes))
	}
	scRoutesNextCheck.Store(0)
	scRoutesMaybeReload(time.Now().UnixNano())
	return nil
}

// scLabelEqualFold: label sama, huruf ASCII tanpa membedakan besar-kecil.
// Tanpa alokasi (bytes.ToLower membuat salinan per label).
func scLabelEqualFold(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

func scNameEqualFold(a, b dns.Name) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !scLabelEqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

func scNameHasSuffix(name, suffix dns.Name) bool {
	if len(suffix) == 0 || len(name) < len(suffix) {
		return false
	}
	off := len(name) - len(suffix)
	for i := range suffix {
		if !scLabelEqualFold(name[off+i], suffix[i]) {
			return false
		}
	}
	return true
}

// scXrayWins: name milik domain Xray (domain yang lebih spesifik menang kalau
// keduanya cocok, misalnya x.ns.contoh.com di bawah ns.contoh.com).
func scXrayWins(name, domain dns.Name) bool {
	if len(scXrayDomain) == 0 || !scNameHasSuffix(name, scXrayDomain) {
		return false
	}
	return len(scXrayDomain) > len(domain) || !scNameHasSuffix(name, domain)
}

// scTrimTunnelDomain menggantikan name.TrimSuffix(domain) di responseFor.
func scTrimTunnelDomain(name, domain dns.Name) (dns.Name, bool) {
	if scXrayWins(name, domain) {
		return name[:len(name)-len(scXrayDomain)], true
	}
	return name.TrimSuffix(domain)
}

// scQueryRoute: jalur query ini, atau scRouteRefused kalau jalurnya OFF.
// Dipanggil hanya dari recvLoop.
func scQueryRoute(query *dns.Message, domain dns.Name) int {
	scRoutesMaybeReload(0)
	route := scRouteSSH
	if len(query.Question) == 1 && scXrayWins(query.Question[0].Name, domain) {
		route = scRouteXray
	}
	if route == scRouteXray && scRouteXrayOff.Load() || route == scRouteSSH && scRouteSSHOff.Load() {
		return scRouteRefused
	}
	return route
}

// scRoutesMaybeReload membaca ulang -routes-file kalau berubah. now 0 = ambil
// jam sendiri (sekali per query; murah dibanding parsing DNS).
func scRoutesMaybeReload(now int64) {
	if scRoutesFileFlag == "" {
		return
	}
	if now == 0 {
		now = time.Now().UnixNano()
	}
	if now < scRoutesNextCheck.Load() || !scRoutesReloadMu.TryLock() {
		return
	}
	defer scRoutesReloadMu.Unlock()
	if now < scRoutesNextCheck.Load() {
		return
	}
	scRoutesNextCheck.Store(now + scRoutesCheckEvery)
	st, err := os.Stat(scRoutesFileFlag)
	if err != nil || !st.Mode().IsRegular() || st.Size() > scRoutesFileMax {
		return
	}
	if st.ModTime().UnixNano() == scRoutesModTime && st.Size() == scRoutesSize {
		return
	}
	data, err := os.ReadFile(scRoutesFileFlag)
	if err != nil {
		return
	}
	scRoutesModTime, scRoutesSize = st.ModTime().UnixNano(), st.Size()
	sshOn, xrayOn, hcOn := scParseRoutes(data)
	sshChanged := scRouteSSHOff.Swap(!sshOn) != !sshOn
	xrayChanged := scRouteXrayOff.Swap(!xrayOn) != !xrayOn
	hcChanged := scRouteHCOff.Swap(!hcOn) != !hcOn
	if sshChanged || xrayChanged || hcChanged {
		log.Printf("jalur SlowDNS: ssh %s, xray %s, http custom %s", scOnOff(sshOn), scOnOff(xrayOn), scOnOff(hcOn))
	}
}

func scParseRoutes(data []byte) (sshOn, xrayOn, hcOn bool) {
	sshOn, xrayOn = true, true
	var hasHC bool
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		switch {
		case bytes.Equal(line, []byte("ROUTE_SSH=0")):
			sshOn = false
		case bytes.Equal(line, []byte("ROUTE_XRAY=0")):
			xrayOn = false
		case bytes.Equal(line, []byte("ROUTE_HC=1")):
			hcOn, hasHC = true, true
		case bytes.Equal(line, []byte("ROUTE_HC=0")):
			hcOn, hasHC = false, true
		}
	}
	if !hasHC {
		hcOn = sshOn
	}
	return
}

func scOnOff(on bool) string {
	if on {
		return "ON"
	}
	return "OFF"
}

func scSessionRoute(conn *kcp.UDPSession) int {
	cid, ok := conn.RemoteAddr().(turbotunnel.ClientID)
	if !ok {
		return scRouteSSH
	}
	clientEdnsMu.Lock()
	route := clientRoute[cid]
	clientEdnsMu.Unlock()
	if route == scRouteXray {
		return scRouteXray
	}
	return scRouteSSH
}

// scHandleStream menggantikan handleStream di acceptStreams.
func scHandleStream(conn *kcp.UDPSession, stream *smux.Stream, upstream, clientID string) error {
	if scSessionRoute(conn) == scRouteXray {
		if scRouteXrayOff.Load() {
			return errSCRouteDisabled
		}
		return scHandleXrayStream(stream, conn.GetConv(), clientID)
	}
	if scRouteSSHOff.Load() {
		return errSCRouteDisabled
	}
	return scHandleSSHStream(stream, upstream, conn.GetConv(), clientID)
}

// scXrayTarget: tujuan untuk baris permintaan "GET /path?query HTTP/1.1".
func scXrayTarget(line []byte) (string, bool) {
	if !bytes.HasPrefix(line, []byte("GET ")) {
		return "", false
	}
	rest := line[4:]
	sp := bytes.IndexByte(rest, ' ')
	if sp <= 0 || !bytes.HasPrefix(rest[sp+1:], []byte("HTTP/1.")) {
		return "", false
	}
	path := rest[:sp]
	if i := bytes.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	addr, ok := scXrayRoutes[string(path)]
	return addr, ok
}

func scTrackXrayStream(conn *net.TCPConn, clientID string) *scSession {
	if !scMonitorEnabled || len(clientID) != 16 {
		return nil
	}
	addr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil
	}
	s := &scSession{port: addr.Port, clientID: clientID, started: time.Now().UnixNano()}
	scSessionsMu.Lock()
	scXSessions[s.port] = s
	scSessionsMu.Unlock()
	return s
}

func scUntrackXrayStream(s *scSession) {
	if s == nil {
		return
	}
	scSessionsMu.Lock()
	if scXSessions[s.port] == s {
		delete(scXSessions, s.port)
	}
	scSessionsMu.Unlock()
}

// scHandleXrayStream meneruskan stream WebSocket Xray ke inbound lokal milik
// path-nya. Baris pertama dibaca dengan tenggat; byte permintaan diteruskan
// utuh (Xray sendiri yang menjawab upgrade WebSocket).
func scHandleXrayStream(stream *smux.Stream, conv uint32, clientID string) error {
	stream.SetReadDeadline(time.Now().Add(scXrayHeadTimeout))
	br := bufio.NewReaderSize(stream, scXrayHeadMax)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("stream %08x:%d xray request: %v", conv, stream.ID(), err)
	}
	// sc-fast27: permintaan kunci config 1FTunnel Xray yang diamankan server.
	if seal := scSealAddr(); seal != "" && bytes.HasPrefix(line, []byte(scSealPrefix)) {
		head := append([]byte(nil), line...)
		stream.SetReadDeadline(time.Time{})
		return scPipeSeal(stream, seal, conv, head, br)
	}
	target, ok := scXrayTarget(line)
	if !ok {
		return fmt.Errorf("stream %08x:%d xray path tidak dikenal", conv, stream.ID())
	}
	head := append([]byte(nil), line...)
	stream.SetReadDeadline(time.Time{})

	dialer := net.Dialer{Timeout: upstreamDialTimeout}
	upstreamConn, err := dialer.Dial("tcp", target)
	if err != nil {
		return fmt.Errorf("stream %08x:%d connect xray: %v", conv, stream.ID(), err)
	}
	defer upstreamConn.Close()
	upstreamTCPConn := upstreamConn.(*net.TCPConn)
	tracked := scTrackXrayStream(upstreamTCPConn, clientID)
	defer scUntrackXrayStream(tracked)

	up := scSessionWriter(upstreamTCPConn, tracked)
	if _, err := up.Write(head); err != nil {
		return fmt.Errorf("stream %08x:%d write xray: %v", conv, stream.ID(), err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := scCopyDown(scStreamWriter(stream, tracked), upstreamTCPConn)
		if err != nil && err != io.EOF && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d copy stream←xray: %v", conv, stream.ID(), err)
		}
		upstreamTCPConn.CloseRead()
		stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(up, br)
		if err != nil && err != io.EOF && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d copy xray←stream: %v", conv, stream.ID(), err)
		}
		upstreamTCPConn.CloseWrite()
	}()
	wg.Wait()
	return nil
}
