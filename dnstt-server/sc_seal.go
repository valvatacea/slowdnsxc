package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/xtaci/smux"
)

// Jalur seal (sc-fast25). Config 1FTunnel yang diamankan server meminta kunci
// akunnya ke API AutoSC (/vps/seal/*) sebelum login SSH. Lewat SlowDNS tidak ada
// jalur lain ke VPS (pengguna tanpa kuota), jadi stream di domain SSH yang dibuka
// dengan "POST /vps/seal/" diteruskan ke API (-seal-upstream, loopback saja),
// bukan ke Dropbear. 1FTunnel (JSch) selalu mengirim versi SSH lebih dulu, jadi
// stream SSH biasa langsung dikenali dari byte pertamanya ('S' != 'P'); klien
// yang menunggu banner server lebih dulu menunggu paling lama scSealPeekTimeout.

const (
	scSealPrefix      = "POST /vps/seal/"
	scSealPeekTimeout = 1500 * time.Millisecond
)

var (
	scSealUpstreamFlag string
	scSealOnce         sync.Once
	scSealUpstream     string
)

func scSealAddr() string {
	scSealOnce.Do(func() {
		raw := scSealUpstreamFlag
		if raw == "" {
			return
		}
		host, port, err := net.SplitHostPort(raw)
		ip := net.ParseIP(host)
		if err != nil || port == "" || port == "0" || ip == nil || !ip.IsLoopback() {
			log.Printf("seal-upstream %q: wajib HOST:PORT loopback; jalur seal mati", raw)
			return
		}
		scSealUpstream = raw
	})
	return scSealUpstream
}

// scSealPeek membaca awal stream sampai cukup untuk memutuskan. match = stream
// seal; head = byte yang sudah terbaca (diteruskan ke tujuan mana pun).
func scSealPeek(stream io.Reader, setDeadline func(time.Time) error) (head []byte, match bool) {
	buf := make([]byte, len(scSealPrefix))
	n := 0
	_ = setDeadline(time.Now().Add(scSealPeekTimeout))
	defer setDeadline(time.Time{})
	for n < len(buf) {
		m, err := stream.Read(buf[n:])
		n += m
		if !bytes.HasPrefix([]byte(scSealPrefix), buf[:n]) {
			return buf[:n], false
		}
		if err != nil {
			return buf[:n], false
		}
	}
	return buf[:n], true
}

func scHandleSSHStream(stream *smux.Stream, upstream string, conv uint32, clientID string) error {
	seal := scSealAddr()
	if seal == "" {
		return handleStream(stream, upstream, conv, clientID)
	}
	head, match := scSealPeek(stream, stream.SetReadDeadline)
	if !match {
		return handleStream(stream, upstream, conv, clientID, head)
	}
	return scPipeSeal(stream, seal, conv, head)
}

// scPipeSeal meneruskan satu permintaan seal ke API lalu jawabannya kembali.
func scPipeSeal(stream *smux.Stream, seal string, conv uint32, head []byte, src ...io.Reader) error {
	// sc-fast27: jalur Xray membaca stream lewat bufio; sisa buffernya ikut.
	var in io.Reader = stream
	if len(src) > 0 && src[0] != nil {
		in = src[0]
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	up, err := dialer.Dial("tcp", seal)
	if err != nil {
		return fmt.Errorf("stream %08x:%d connect seal: %v", conv, stream.ID(), err)
	}
	defer up.Close()
	if _, err := up.Write(head); err != nil {
		return fmt.Errorf("stream %08x:%d write seal: %v", conv, stream.ID(), err)
	}
	// Satu permintaan kecil; batasi waktu supaya stream tidak menggantung.
	_ = up.SetDeadline(time.Now().Add(60 * time.Second))
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, io.LimitReader(in, 1<<20))
		if tcp, ok := up.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		close(done)
	}()
	_, err = io.Copy(stream, io.LimitReader(up, 1<<20))
	stream.Close()
	<-done
	if err != nil && !errors.Is(err, io.ErrClosedPipe) && err != io.EOF {
		return fmt.Errorf("stream %08x:%d copy seal: %v", conv, stream.ID(), err)
	}
	return nil
}
