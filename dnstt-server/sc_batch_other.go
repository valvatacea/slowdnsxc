//go:build !linux

package main

import "net"

// Di luar Linux tidak ada recvmmsg/sendmmsg: selalu satu paket per syscall.
func scPlatformBatchIO(net.PacketConn) scBatchIO { return nil }
