package tls

import (
	"crypto/tls"
	"fmt"
	"net"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func dialTestServer(t *testing.T, port int) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // self-signed test cert
		ServerName:         "localhost",
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return conn
}

func waitClosed(t *testing.T, results <-chan *ClientConnection) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		for range results {
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("results channel did not close after stop")
	}
}

func TestServerModeFingerprintsAndShutsDown(t *testing.T) {
	port := freePort(t)
	results, stopCh, err := ServerMode(ServerOptions{Host: "127.0.0.1", Port: port})
	if err != nil {
		t.Fatal(err)
	}

	conn := dialTestServer(t, port)
	defer conn.Close()

	select {
	case res, ok := <-results:
		if !ok {
			t.Fatal("results closed early")
		}
		if res.JA3 == nil || len(res.JA3.Hash) != 32 {
			t.Fatalf("expected JA3 hash, got %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for result")
	}

	close(stopCh)
	waitClosed(t, results)
}

func TestServerModeShutdownWithFullBuffer(t *testing.T) {
	port := freePort(t)
	results, stopCh, err := ServerMode(ServerOptions{Host: "127.0.0.1", Port: port})
	if err != nil {
		t.Fatal(err)
	}

	// More connections than the results buffer (64), with nobody reading results.
	var conns []*tls.Conn
	for i := 0; i < 70; i++ {
		conns = append(conns, dialTestServer(t, port))
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()

	close(stopCh)
	waitClosed(t, results)
}
