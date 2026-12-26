package main

import (
	"bufio"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

// scSealTestListener answers every connection with reply after reading what the
// peer sent first (up to the first newline), and reports that first line.
func scSealTestListener(t *testing.T, reply string) (string, chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				line, _ := bufio.NewReader(c).ReadString('\n')
				got <- line
				_, _ = io.WriteString(c, reply)
			}(c)
		}
	}()
	return ln.Addr().String(), got
}

func scSealTestPair(t *testing.T) (*smux.Session, *smux.Session) {
	t.Helper()
	a, b := net.Pipe()
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	server, err := smux.Server(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, err := smux.Client(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return server, client
}

func scSealTestRun(t *testing.T, sealAddr, sshAddr string, send string) string {
	t.Helper()
	server, client := scSealTestPair(t)
	scSealUpstreamFlag = sealAddr
	scSealOnce = sync.Once{}
	scSealUpstream = ""
	go func() {
		st, err := server.AcceptStream()
		if err != nil {
			return
		}
		_ = scHandleSSHStream(st, sshAddr, 1, "")
		st.Close()
	}()
	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if send != "" {
		if _, err := io.WriteString(st, send); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply, _ := io.ReadAll(io.LimitReader(st, 4096))
	return string(reply)
}

func TestSCSealRoutesSealRequestsToTheAPI(t *testing.T) {
	sealAddr, sealGot := scSealTestListener(t, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	sshAddr, sshGot := scSealTestListener(t, "SSH-2.0-dropbear\r\n")
	reply := scSealTestRun(t, sealAddr, sshAddr, "POST /vps/seal/unlock HTTP/1.1\r\nHost: seal\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(reply, "HTTP/1.1 200 OK") {
		t.Fatalf("reply %q", reply)
	}
	if line := <-sealGot; line != "POST /vps/seal/unlock HTTP/1.1\r\n" {
		t.Fatalf("API saw %q", line)
	}
	select {
	case line := <-sshGot:
		t.Fatalf("dropbear must not see a seal request, got %q", line)
	default:
	}
}

func TestSCSealLeavesSSHStreamsAlone(t *testing.T) {
	sealAddr, sealGot := scSealTestListener(t, "HTTP/1.1 500 X\r\n\r\n")
	sshAddr, sshGot := scSealTestListener(t, "SSH-2.0-dropbear\r\n")
	reply := scSealTestRun(t, sealAddr, sshAddr, "SSH-2.0-JSCH_0.2\r\n")
	if !strings.HasPrefix(reply, "SSH-2.0-dropbear") {
		t.Fatalf("reply %q", reply)
	}
	if line := <-sshGot; line != "SSH-2.0-JSCH_0.2\r\n" {
		t.Fatalf("dropbear saw %q (peeked bytes must reach it unchanged)", line)
	}
	select {
	case line := <-sealGot:
		t.Fatalf("API must not see SSH, got %q", line)
	default:
	}
}

func TestSCSealPrefixLookalikeGoesToSSH(t *testing.T) {
	sealAddr, _ := scSealTestListener(t, "HTTP/1.1 500 X\r\n\r\n")
	sshAddr, sshGot := scSealTestListener(t, "SSH-2.0-dropbear\r\n")
	_ = scSealTestRun(t, sealAddr, sshAddr, "POST /vps/other HTTP/1.1\r\n")
	if line := <-sshGot; line != "POST /vps/other HTTP/1.1\r\n" {
		t.Fatalf("dropbear saw %q", line)
	}
}

func TestSCSealServerFirstClientStillConnects(t *testing.T) {
	sealAddr, _ := scSealTestListener(t, "HTTP/1.1 500 X\r\n\r\n")
	// A client that waits for the server banner sends nothing: after the peek
	// timeout the stream goes to SSH as before.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "SSH-2.0-dropbear\r\n")
		time.Sleep(200 * time.Millisecond)
	}()
	start := time.Now()
	reply := scSealTestRun(t, sealAddr, ln.Addr().String(), "")
	if !strings.HasPrefix(reply, "SSH-2.0-dropbear") {
		t.Fatalf("reply %q", reply)
	}
	if waited := time.Since(start); waited < scSealPeekTimeout || waited > scSealPeekTimeout+3*time.Second {
		t.Fatalf("banner after %v", waited)
	}
}

func TestSCSealUpstreamMustBeLoopback(t *testing.T) {
	for _, c := range []struct{ raw, want string }{
		{"127.0.0.1:8088", "127.0.0.1:8088"}, {"[::1]:8088", "[::1]:8088"},
		{"10.0.0.1:8088", ""}, {"127.0.0.1", ""}, {"", ""},
	} {
		scSealUpstreamFlag = c.raw
		scSealOnce = sync.Once{}
		scSealUpstream = ""
		if got := scSealAddr(); got != c.want {
			t.Fatalf("%q -> %q, want %q", c.raw, got, c.want)
		}
	}
	scSealUpstreamFlag = ""
	scSealOnce = sync.Once{}
	scSealUpstream = ""
}
