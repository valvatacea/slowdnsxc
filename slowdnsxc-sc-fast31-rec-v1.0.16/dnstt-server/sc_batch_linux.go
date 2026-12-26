//go:build linux

package main

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Batch recvmmsg/sendmmsg lewat x/net (sudah dipakai kcp-go untuk hal yang
// sama, jadi tanpa dependensi baru). Soket IPv4 memakai ipv4.PacketConn,
// soket dual-stack/IPv6 memakai ipv6.PacketConn, seperti kcp-go.
type scXConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

type scLinuxBatch struct {
	x  scXConn
	rd []ipv4.Message
	wr []ipv4.Message
}

func scPlatformBatchIO(c net.PacketConn) scBatchIO {
	uc, ok := c.(*net.UDPConn)
	if !ok {
		return nil
	}
	addr, ok := uc.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	var x scXConn
	if addr.IP.To4() != nil {
		x = ipv4.NewPacketConn(uc)
	} else {
		x = ipv6.NewPacketConn(uc)
	}
	return &scLinuxBatch{x: x}
}

func (b *scLinuxBatch) readBatch(ms []scMsg) (int, error) {
	if len(b.rd) != len(ms) {
		b.rd = make([]ipv4.Message, len(ms))
		for i := range b.rd {
			b.rd[i].Buffers = make([][]byte, 1)
		}
	}
	for i := range ms {
		b.rd[i].Buffers[0] = ms[i].buf
		b.rd[i].Addr = nil
		b.rd[i].N = 0
	}
	n, err := b.x.ReadBatch(b.rd, 0)
	for i := 0; i < n; i++ {
		ms[i].n = b.rd[i].N
		ms[i].addr = b.rd[i].Addr
	}
	return n, err
}

func (b *scLinuxBatch) writeBatch(ms []scMsg) (int, error) {
	if cap(b.wr) < len(ms) {
		b.wr = make([]ipv4.Message, len(ms))
	}
	wr := b.wr[:len(ms)]
	for i := range ms {
		if len(wr[i].Buffers) != 1 {
			wr[i].Buffers = make([][]byte, 1)
		}
		wr[i].Buffers[0] = ms[i].buf[:ms[i].n]
		wr[i].Addr = ms[i].addr
	}
	n, err := b.x.WriteBatch(wr, 0)
	for i := range wr {
		wr[i].Buffers[0] = nil
		wr[i].Addr = nil
	}
	return n, err
}
