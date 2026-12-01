package lookup

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeWHOISServer accepts one connection on the loopback interface, records the query line and replies with reply. Nothing leaves the machine.
func fakeWHOISServer(t *testing.T, reply string) (addr string, gotQuery chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	gotQuery = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		gotQuery <- line
		conn.Write([]byte(reply))
	}()
	return ln.Addr().String(), gotQuery
}

func TestQueryWHOIS(t *testing.T) {
	addr, gotQuery := fakeWHOISServer(t, "inetnum: 192.0.2.0 - 192.0.2.255\nnetname: EXAMPLE-NET\n")
	reply, err := queryWHOIS(context.Background(), addr, "-r 192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if q := <-gotQuery; q != "-r 192.0.2.10\r\n" {
		t.Errorf("server got %q, want the query ending in CRLF", q)
	}
	if !strings.Contains(reply, "netname: EXAMPLE-NET") {
		t.Errorf("reply = %q", reply)
	}
}

func TestQueryWHOISTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			time.Sleep(time.Second) // never replies in time
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := queryWHOIS(ctx, ln.Addr().String(), "192.0.2.10"); err == nil {
		t.Error("expected a timeout error")
	}
}
