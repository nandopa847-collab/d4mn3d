package core

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/bogdanfinn/quic-go-utls"
	tls "github.com/bogdanfinn/utls"
)

func TestParseAltSvcItem(t *testing.T) {
	cases := []struct {
		item       string
		wantOK     bool
		wantAuth   string
		wantMaxTTL time.Duration
		wantMinTTL time.Duration
	}{
		{item: `h3=":443"`, wantOK: true, wantAuth: ":443", wantMaxTTL: altSvcMaxTTL, wantMinTTL: altSvcMaxTTL - time.Second},
		{item: `h3="example.com:8443"; ma=60`, wantOK: true, wantAuth: "example.com:8443", wantMaxTTL: time.Minute, wantMinTTL: 50 * time.Second},
		{item: `h3=":443"; ma=999999`, wantOK: true, wantAuth: ":443", wantMaxTTL: altSvcMaxTTL, wantMinTTL: altSvcMaxTTL - time.Second},
		{item: `h3=":443"; ma=0`, wantOK: false},
		{item: `h3-29=":443"`, wantOK: false},
		{item: `h3="not-a-port:abc"`, wantOK: false},
		{item: `h3=":443"; persist=1`, wantOK: true, wantAuth: ":443", wantMaxTTL: altSvcMaxTTL, wantMinTTL: altSvcMaxTTL - time.Second},
	}
	for _, tc := range cases {
		got, ok := parseAltSvcItem(tc.item)
		if ok != tc.wantOK {
			t.Errorf("parseAltSvcItem(%q) ok = %v, want %v", tc.item, ok, tc.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if got.authority != tc.wantAuth {
			t.Errorf("parseAltSvcItem(%q) authority = %q, want %q", tc.item, got.authority, tc.wantAuth)
		}
		ttl := time.Until(got.expires)
		if ttl > tc.wantMaxTTL+time.Second || ttl < tc.wantMinTTL {
			t.Errorf("parseAltSvcItem(%q) ttl = %v, want [%v, %v]", tc.item, ttl, tc.wantMinTTL, tc.wantMaxTTL)
		}
	}
}

func TestAltSvcRecordClearAndReject(t *testing.T) {
	s := &Session{altSvc: newAltSvcCache()}
	u, _ := url.Parse("https://example.com/path")
	origin := originOf(u)

	// Cross-host and cross-port entries are ignored.
	s.recordAltSvc(u, map[string][]string{"Alt-Svc": {`h3="other.example.com:443"`}})
	if _, ok := s.altSvc.get(origin); ok {
		t.Fatal("cross-host Alt-Svc was stored")
	}
	s.recordAltSvc(u, map[string][]string{"Alt-Svc": {`h3=":8443"`}})
	if _, ok := s.altSvc.get(origin); ok {
		t.Fatal("cross-port Alt-Svc was stored")
	}

	// Valid entry with a short lifetime.
	s.recordAltSvc(u, map[string][]string{"alt-svc": {`h3=":443"; ma=1`}})
	e, ok := s.altSvc.get(origin)
	if !ok || e.authority != "example.com:443" {
		t.Fatalf("entry = %+v, ok = %v", e, ok)
	}

	// Expired entries are dropped on lookup.
	s.altSvc.set(origin, altSvcEntry{authority: "example.com:443", expires: time.Now().Add(-time.Second)})
	if _, ok := s.altSvc.get(origin); ok {
		t.Fatal("expired Alt-Svc entry was returned")
	}

	// clear removes everything for the origin.
	s.recordAltSvc(u, map[string][]string{"Alt-Svc": {`h3=":443"; ma=60`}})
	s.recordAltSvc(u, map[string][]string{"Alt-Svc": {"clear"}})
	if _, ok := s.altSvc.get(origin); ok {
		t.Fatal("Alt-Svc: clear did not remove the entry")
	}
}

// listenH3OnFreePort starts a QUIC/HTTP/3 test server on a port whose UDP socket
// is free, alongside a TCP listener bound to the same port for the H2 origin.
func listenH3OnSamePort(t *testing.T) (*h3TestServer, net.Listener, int) {
	t.Helper()
	cert := newH3TestCert(t)
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
		MinVersion:   tls.VersionTLS13,
	}
	for attempt := 0; attempt < 10; attempt++ {
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("tcp listen: %v", err)
		}
		port := tcpLn.Addr().(*net.TCPAddr).Port
		ln, qerr := quic.ListenAddr(fmt.Sprintf("127.0.0.1:%d", port), tlsConf, &quic.Config{EnableDatagrams: true})
		if qerr != nil {
			tcpLn.Close()
			continue
		}
		// quic.ListenAddr sets up IPv4+IPv6 sockets; wait briefly for UDP to bind.
		s := &h3TestServer{t: t, ln: ln, port: port}
		t.Cleanup(func() { _ = ln.Close() })
		go s.acceptLoop()
		return s, tcpLn, port
	}
	t.Fatal("could not find a port free on both TCP and UDP")
	return nil, nil, 0
}

func TestAltSvcUpgradesAutoToHTTP3(t *testing.T) {
	h3srv, tcpLn, port := listenH3OnSamePort(t)

	mux := http.NewServeMux()
	mux.HandleFunc("/alt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=60`, port))
		_, _ = w.Write([]byte("tcp ok"))
	})
	srv := httptest.NewUnstartedServer(mux)
	_ = srv.Listener.Close()
	srv.Listener = tcpLn
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          "chrome_155",
		Verify:           &verify,
		TimeoutMS:        5000,
		ConnectTimeoutMS: 2000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	target := fmt.Sprintf("https://127.0.0.1:%d/alt", port)

	// First request travels over TCP and learns the alternative.
	req1, err := s.Do(Request{Method: "GET", URL: target})
	if err != nil {
		t.Fatalf("first Do: %v", err)
	}
	b1, _ := io.ReadAll(req1.Body)
	req1.Body.Close()
	if req1.Proto != "HTTP/2.0" || string(b1) != "tcp ok" {
		t.Fatalf("first response proto=%q body=%q", req1.Proto, b1)
	}

	// Second request is upgraded to HTTP/3.
	req2, err := s.Do(Request{Method: "GET", URL: target})
	if err != nil {
		t.Fatalf("second Do: %v", err)
	}
	b2, _ := io.ReadAll(req2.Body)
	req2.Body.Close()
	if req2.Proto != "HTTP/3.0" || string(b2) != "ok" {
		t.Fatalf("second response proto=%q body=%q, want HTTP/3.0/ok", req2.Proto, b2)
	}

	// The H3 request carries Alt-Used with the origin authority.
	_, _, requests := h3srv.snapshot()
	if len(requests) == 0 {
		t.Fatal("H3 server saw no requests")
	}
	altUsed := headerValues(requests[0], "alt-used")
	if len(altUsed) == 0 || altUsed[0] != fmt.Sprintf("127.0.0.1:%d", port) {
		t.Fatalf("alt-used = %v, want [127.0.0.1:%d]", altUsed, port)
	}

	// An explicit HTTP/2 request must never be upgraded.
	req3, err := s.Do(Request{Method: "GET", URL: target, HTTPVersion: "2"})
	if err != nil {
		t.Fatalf("third Do: %v", err)
	}
	b3, _ := io.ReadAll(req3.Body)
	req3.Body.Close()
	if req3.Proto != "HTTP/2.0" || string(b3) != "tcp ok" {
		t.Fatalf("explicit h2 response proto=%q body=%q", req3.Proto, b3)
	}
}
