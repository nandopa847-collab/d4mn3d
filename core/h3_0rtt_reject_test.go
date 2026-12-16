package core

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/quic-go-utls"
	"github.com/bogdanfinn/quic-go-utls/http3"
	tls "github.com/bogdanfinn/utls"
)

func serveH3(t *testing.T, allow0RTT, closeFirst bool) (int, *http3.Server) {
	t.Helper()
	cert := newH3TestCert(t)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	var requests int
	srv := &http3.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h3"},
			MinVersion:   tls.VersionTLS13,
		},
		QUICConfig: &quic.Config{EnableDatagrams: true, Allow0RTT: allow0RTT},
		Handler: fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
			_, _ = w.Write([]byte("ok"))
			requests++
			if closeFirst && requests == 1 {
				if conn, ok := r.Context().Value(h3ConnKey{}).(*quic.Conn); ok {
					go func() {
						time.Sleep(100 * time.Millisecond)
						_ = conn.CloseWithError(0, "rotate")
					}()
				}
			}
		}),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, h3ConnKey{}, c)
		},
	}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})
	return pc.LocalAddr().(*net.UDPAddr).Port, srv
}

func TestHTTP3ZeroRTTRejectedFallsBack(t *testing.T) {
	// The first server allows 0-RTT and closes the connection after the
	// response, so the client caches a ticket and has to redial.
	firstPort, first := serveH3(t, true, true)

	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          "chrome_155",
		Verify:           &verify,
		HTTPVersion:      "3only",
		TimeoutMS:        5000,
		ConnectTimeoutMS: 3000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	get := func(port int) {
		t.Helper()
		resp, err := s.Do(Request{Method: "GET", URL: "https://127.0.0.1:" + strconv.Itoa(port) + "/"})
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Status != 200 || string(body) != "ok" {
			t.Fatalf("status=%d body=%q", resp.Status, body)
		}
	}
	get(firstPort)
	time.Sleep(250 * time.Millisecond)
	_ = first.Close()

	// A different server on another port rejects early data while accepting
	// the handshake: the request must fall back to 1-RTT.
	secondPort, _ := serveH3(t, false, false)
	get(secondPort)
	if !s.h3Dialer.zeroRTTDisabled("127.0.0.1") {
		t.Fatal("the host was not marked as 0-RTT rejected")
	}
}
