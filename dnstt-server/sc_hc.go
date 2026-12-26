package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

const scHCPendingLimit = 4096

var (
	scHCDomainFlag   string
	scHCUpstreamFlag string
	scHC             *scHCRelay
)

type scHCRequest struct {
	id       uint16
	original uint16
	question dns.Question
	socket   net.PacketConn
	peer     net.Addr
	expires  time.Time
}

type scHCRelay struct {
	domain   dns.Name
	upstream *net.UDPConn
	mu       sync.Mutex
	nextID   uint16
	pending  [scHCPendingLimit]scHCRequest
}

func scHCFlags() {
	flag.StringVar(&scHCDomainFlag, "hc-domain", "", "delegate this DNS suffix to an HTTP Custom SlowDNS server")
	flag.StringVar(&scHCUpstreamFlag, "hc-upstream", "", "HTTP Custom SlowDNS UDP listener (loopback IP and port)")
}

func scHCSetup(primary dns.Name) error {
	if scHCDomainFlag == "" && scHCUpstreamFlag == "" {
		return nil
	}
	domain, err := dns.ParseName(scHCDomainFlag)
	if err != nil || len(domain) == 0 || scHCOverlaps(domain, primary) || scHCOverlaps(domain, scXrayDomain) {
		return errors.New("HC domain must be valid and separate from the SSH and Xray domains")
	}
	endpoint, err := netip.ParseAddrPort(scHCUpstreamFlag)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() < 1024 {
		return errors.New("HC upstream must be an unprivileged UDP port on a loopback IP")
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		return fmt.Errorf("open HC relay: %w", err)
	}
	scHC = &scHCRelay{domain: domain, upstream: conn}
	go scHC.readReplies()
	return nil
}

func scHCOverlaps(a, b dns.Name) bool {
	if len(b) == 0 {
		return false
	}
	_, below := a.TrimSuffix(b)
	_, above := b.TrimSuffix(a)
	return below || above
}

func (r *scHCRelay) forward(query *dns.Message, wire []byte, socket net.PacketConn, peer net.Addr) bool {
	if len(query.Question) != 1 {
		return false
	}
	question := query.Question[0]
	if _, match := question.Name.TrimSuffix(r.domain); !match {
		return false
	}
	// The manager combines the HC and global SSH settings in ROUTE_HC.
	scRoutesMaybeReload(0)
	if scRouteHCOff.Load() || query.Flags&0x8000 != 0 || query.Opcode() != 0 || question.Class != 1 {
		return true
	}

	request := scHCRequest{
		original: binary.BigEndian.Uint16(wire),
		question: question,
		socket: socket,
		peer: peer,
		expires: time.Now().Add(4 * time.Second),
	}
	r.mu.Lock()
	request.id = r.nextID
	r.nextID++
	// Overwrite the oldest slot under load. Outstanding queries use bounded memory.
	r.pending[request.id%scHCPendingLimit] = request
	r.mu.Unlock()
	binary.BigEndian.PutUint16(wire, request.id)
	_, _ = r.upstream.Write(wire)
	return true
}

func (r *scHCRelay) readReplies() {
	defer r.upstream.Close()
	var wire [65535]byte
	for {
		n, err := r.upstream.Read(wire[:])
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil || n < 12 {
			continue
		}
		reply, err := dns.MessageFromWireFormat(wire[:n])
		if err != nil || reply.Flags&0x8000 == 0 || len(reply.Question) != 1 {
			continue
		}
		id := binary.BigEndian.Uint16(wire[:n])
		question := reply.Question[0]
		r.mu.Lock()
		slot := &r.pending[id%scHCPendingLimit]
		request := *slot
		valid := request.peer != nil && request.id == id &&
			time.Now().Before(request.expires) && question.Type == request.question.Type &&
			question.Class == request.question.Class && scNameEqualFold(question.Name, request.question.Name)
		if valid {
			*slot = scHCRequest{}
		}
		r.mu.Unlock()
		if valid && !scRouteHCOff.Load() {
			binary.BigEndian.PutUint16(wire[:n], request.original)
			_, _ = request.socket.WriteTo(wire[:n], request.peer)
		}
	}
}
