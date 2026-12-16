package core

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/quic-go-utls"
	"github.com/bogdanfinn/quic-go-utls/http3"
	tls "github.com/bogdanfinn/utls"
)

type h3ConnKey struct{}

// startH3ZeroRTTTestServer runs an HTTP/3 server that allows 0-RTT and closes
// the first connection after its first response so the client has to redial.
func startH3ZeroRTTTestServer(t *testing.T) (int, *atomic.Bool) {
	t.Helper()
	cert := newH3TestCert(t)
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
		MinVersion:   tls.VersionTLS13,
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	var used0RTT atomic.Bool
	var requests atomic.Int32
	srv := &http3.Server{
		TLSConfig:  tlsConf,
		QUICConfig: &quic.Config{EnableDatagrams: true, Allow0RTT: true},
		Handler: fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
			_, _ = w.Write([]byte("ok"))
			if requests.Add(1) == 1 {
				if conn, ok := r.Context().Value(h3ConnKey{}).(*quic.Conn); ok {
					go func() {
						time.Sleep(100 * time.Millisecond)
						_ = conn.CloseWithError(0, "rotate")
					}()
				}
			}
		}),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			go func() {
				select {
				case <-c.HandshakeComplete():
					if c.ConnectionState().Used0RTT {
						used0RTT.Store(true)
					}
				case <-c.Context().Done():
				}
			}()
			return context.WithValue(ctx, h3ConnKey{}, c)
		},
	}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})
	return pc.LocalAddr().(*net.UDPAddr).Port, &used0RTT
}

func TestHTTP3ZeroRTTResume(t *testing.T) {
	port, used0RTT := startH3ZeroRTTTestServer(t)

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

	get := func() {
		t.Helper()
		resp, err := s.Do(Request{Method: "GET", URL: "https://127.0.0.1:" + strconv.Itoa(port) + "/"})
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Status != 200 || string(b) != "ok" {
			t.Fatalf("status=%d body=%q", resp.Status, b)
		}
	}

	get()
	// Give the server time to deliver the session ticket and close the connection.
	time.Sleep(250 * time.Millisecond)
	get()

	deadline := time.Now().Add(2 * time.Second)
	for !used0RTT.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !used0RTT.Load() {
		t.Fatal("second connection did not use 0-RTT")
	}
}
