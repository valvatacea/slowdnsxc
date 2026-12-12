package main

import (
	"bufio"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Request line, headers, and body of a seal request on the Xray domain all reach
// the API, including bytes bufio had already read past the first line.
func TestSCSealXrayStreamGoesToTheAPI(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		var all strings.Builder
		for {
			line, err := br.ReadString('\n')
			all.WriteString(line)
			if err != nil || line == "\r\n" {
				break
			}
		}
		body := make([]byte, 7)
		_, _ = io.ReadFull(br, body)
		all.Write(body)
		got <- all.String()
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	server, client := scSealTestPair(t)
	scSealUpstreamFlag = ln.Addr().String()
	scSealOnce = sync.Once{}
	scSealUpstream = ""
	go func() {
		st, err := server.AcceptStream()
		if err != nil {
			return
		}
		_ = scHandleXrayStream(st, 1, "")
		st.Close()
	}()
	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	req := "POST /vps/seal/unlock HTTP/1.1\r\nHost: x\r\nContent-Length: 7\r\n\r\n{\"a\":1}"
	if _, err := io.WriteString(st, req); err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply, _ := io.ReadAll(io.LimitReader(st, 4096))
	if !strings.HasPrefix(string(reply), "HTTP/1.1 200 OK") {
		t.Fatalf("reply %q", reply)
	}
	if seen := <-got; seen != req {
		t.Fatalf("api saw %q", seen)
	}
}
