package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bogdanfinn/quic-go-utls/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// masqueTestRequest is one CONNECT-UDP request the test proxy saw.
type masqueTestRequest struct {
	fields [][2]string
	path   string
}

func (r masqueTestRequest) header(name string) string {
	for _, kv := range r.fields {
		if kv[0] == name {
			return kv[1]
		}
	}
	return ""
}

// masqueTestProxy is a minimal RFC 9298 proxy: HTTP/2 (h2c or TLS) + extended
// CONNECT + capsule protocol, forwarding datagrams to the target address in
// the request path.  A non-zero status makes it refuse the tunnel.
type masqueTestProxy struct {
	t       *testing.T
	ln      net.Listener
	status  int
	tlsConf *stdtls.Config

	mu       sync.Mutex
	requests []masqueTestRequest
}

func newMasqueTestProxy(t *testing.T, status int) *masqueTestProxy {
	return newMasqueTestProxyTLS(t, status, nil)
}

func newMasqueTestProxyTLS(t *testing.T, status int, tlsConf *stdtls.Config) *masqueTestProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("masque proxy listen: %v", err)
	}
	p := &masqueTestProxy{t: t, ln: ln, status: status, tlsConf: tlsConf}
	t.Cleanup(func() { _ = ln.Close() })
	go p.acceptLoop()
	return p
}

func (p *masqueTestProxy) url() string {
	scheme := "http"
	if p.tlsConf != nil {
		scheme = "https"
	}
	return scheme + "://" + p.ln.Addr().String()
}

func (p *masqueTestProxy) port() int {
	return p.ln.Addr().(*net.TCPAddr).Port
}

func (p *masqueTestProxy) snapshot() []masqueTestRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]masqueTestRequest(nil), p.requests...)
}

func (p *masqueTestProxy) handleConnect(conn net.Conn, br *bufio.Reader) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	req, err := stdhttp.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != "CONNECT" {
		_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
		return
	}
	target, err := net.Dial("tcp", req.Host)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer target.Close()
	_ = conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	go func() {
		_, _ = io.Copy(target, br)
		_ = target.Close()
	}()
	_, _ = io.Copy(conn, target)
}

func (p *masqueTestProxy) acceptLoop() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(conn)
	}
}

func (p *masqueTestProxy) handle(conn net.Conn) {
	defer conn.Close()

	if p.tlsConf != nil {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		tlsConn := stdtls.Server(conn, p.tlsConf)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		conn = tlsConn
	}

	br := bufio.NewReader(conn)
	peek, err := br.Peek(len(http2.ClientPreface))
	if err != nil {
		return
	}
	if string(peek) != http2.ClientPreface {
		// The HTTP/2/1.1 fallback reaches the same listener with a plain
		// HTTP/1.1 CONNECT tunnel.
		p.handleConnect(conn, br)
		return
	}
	if _, err := io.ReadFull(br, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(conn, br)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)

	var wmu sync.Mutex
	write := func(f func() error) error {
		wmu.Lock()
		defer wmu.Unlock()
		return f()
	}

	// RFC 9220: a client may only use extended CONNECT once the server
	// advertises the setting.
	if err := write(func() error {
		return fr.WriteSettings(http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1})
	}); err != nil {
		return
	}

	var (
		dgram   *net.UDPConn
		stream  uint32
		pending []byte
	)
	defer func() {
		if dgram != nil {
			_ = dgram.Close()
		}
	}()

	replyStatus := func(streamID uint32, status int) {
		var hbuf bytes.Buffer
		enc := hpack.NewEncoder(&hbuf)
		_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
		_ = write(func() error {
			return fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      streamID,
				BlockFragment: hbuf.Bytes(),
				EndStream:     true,
				EndHeaders:    true,
			})
		})
	}

	writeData := func(payload []byte) {
		for len(payload) > 0 {
			n := len(payload)
			if n > 16000 {
				n = 16000
			}
			chunk := payload[:n]
			_ = write(func() error { return fr.WriteData(stream, false, chunk) })
			payload = payload[n:]
		}
	}

	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = write(fr.WriteSettingsAck)
			}

		case *http2.MetaHeadersFrame:
			req := masqueTestRequest{path: f.PseudoValue("path")}
			for _, hf := range f.Fields {
				req.fields = append(req.fields, [2]string{hf.Name, hf.Value})
			}
			p.mu.Lock()
			p.requests = append(p.requests, req)
			p.mu.Unlock()

			if f.PseudoValue("method") != "CONNECT" || f.PseudoValue("protocol") != "connect-udp" {
				replyStatus(f.StreamID, 405)
				return
			}
			target, terr := parseMasqueTarget(req.path)
			if terr != nil {
				replyStatus(f.StreamID, 400)
				return
			}
			if p.status != 0 {
				replyStatus(f.StreamID, p.status)
				return
			}
			dgram, err = net.DialUDP("udp", nil, target)
			if err != nil {
				replyStatus(f.StreamID, 502)
				return
			}
			stream = f.StreamID

			var hbuf bytes.Buffer
			enc := hpack.NewEncoder(&hbuf)
			_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			_ = enc.WriteField(hpack.HeaderField{Name: "capsule-protocol", Value: "?1"})
			if err := write(func() error {
				return fr.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      stream,
					BlockFragment: hbuf.Bytes(),
					EndHeaders:    true,
				})
			}); err != nil {
				return
			}
			// Keep both windows open: the client's QUIC handshake easily
			// exceeds the 64 KiB default.
			_ = write(func() error { return fr.WriteWindowUpdate(0, 1<<20) })
			_ = write(func() error { return fr.WriteWindowUpdate(stream, 1<<20) })

			go func(d *net.UDPConn) {
				buf := make([]byte, 65535)
				for {
					n, rerr := d.Read(buf)
					if rerr != nil {
						return
					}
					payload := quicvarint.Append(nil, capsuleDatagram)
					payload = quicvarint.Append(payload, uint64(n))
					payload = append(payload, buf[:n]...)
					writeData(payload)
				}
			}(dgram)

		case *http2.DataFrame:
			if dgram == nil {
				continue
			}
			pending = append(pending, f.Data()...)
			for {
				typ, n1, perr := quicvarint.Parse(pending)
				if perr != nil {
					break
				}
				size, n2, serr := quicvarint.Parse(pending[n1:])
				if serr != nil {
					break
				}
				total := n1 + n2 + int(size)
				if len(pending) < total {
					break
				}
				if typ == capsuleDatagram {
					_, _ = dgram.Write(pending[n1+n2 : total])
				}
				pending = pending[total:]
			}
			_ = write(func() error { return fr.WriteWindowUpdate(stream, uint32(len(f.Data()))) })

		case *http2.PingFrame:
			if !f.Flags.Has(http2.FlagPingAck) {
				_ = write(func() error { return fr.WritePing(true, f.Data) })
			}
		}
	}
}

// parseMasqueTarget parses /.well-known/masque/udp/{host}/{port}/.
func parseMasqueTarget(path string) (*net.UDPAddr, error) {
	const prefix = "/.well-known/masque/udp/"
	if !strings.HasPrefix(path, prefix) {
		return nil, fmt.Errorf("path %q is not a MASQUE UDP template", path)
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/")
	i := strings.LastIndex(rest, "/")
	if i <= 0 {
		return nil, fmt.Errorf("path %q has no port", path)
	}
	ip := net.ParseIP(strings.Trim(rest[:i], "[]"))
	if ip == nil {
		return nil, fmt.Errorf("path %q has an invalid host", path)
	}
	port, err := strconv.Atoi(rest[i+1:])
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("path %q has an invalid port", path)
	}
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

func newUDPEchoServer(t *testing.T) *net.UDPConn {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, rerr := pc.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			reply := append([]byte("echo:"), buf[:n]...)
			_, _ = pc.WriteToUDP(reply, addr)
		}
	}()
	return pc
}

func newStdTestCert(t *testing.T) stdtls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "damned masque test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := stdtls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return cert
}

func masqueSessionForTest(t *testing.T, proxy string) *Session {
	t.Helper()
	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          "chrome_155",
		Proxy:            proxy,
		Verify:           &verify,
		HTTPVersion:      "3only",
		ConnectTimeoutMS: 5000,
		TimeoutMS:        15000,
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestMasqueConnectUDPRoundTrip(t *testing.T) {
	echo := newUDPEchoServer(t)
	proxy := newMasqueTestProxy(t, 0)
	s := masqueSessionForTest(t, proxy.url())

	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: echo.LocalAddr().(*net.UDPAddr).Port}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, err := newH3Dialer(s).dialMasqueUDP(ctx, s.proxyURL, target)
	if err != nil {
		t.Fatalf("dialMasqueUDP: %v", err)
	}
	defer pc.Close()

	if _, err := pc.WriteTo([]byte("ping"), target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "echo:ping" {
		t.Fatalf("datagram = %q, want echo:ping", buf[:n])
	}
	if addr.String() != target.String() {
		t.Fatalf("addr = %v, want %v", addr, target)
	}

	reqs := proxy.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("proxy saw %d requests, want 1", len(reqs))
	}
	wantPath := "/.well-known/masque/udp/127.0.0.1/" + strconv.Itoa(target.Port) + "/"
	if reqs[0].path != wantPath {
		t.Fatalf("path = %q, want %q", reqs[0].path, wantPath)
	}
	if got := reqs[0].header(":protocol"); got != "connect-udp" {
		t.Fatalf(":protocol = %q, want connect-udp", got)
	}
	if got := reqs[0].header("capsule-protocol"); got != "?1" {
		t.Fatalf("capsule-protocol = %q, want ?1", got)
	}
}

func TestMasqueHTTPSProxyRoundTrip(t *testing.T) {
	echo := newUDPEchoServer(t)
	proxy := newMasqueTestProxyTLS(t, 0, &stdtls.Config{
		Certificates: []stdtls.Certificate{newStdTestCert(t)},
		NextProtos:   []string{"h2"},
	})
	s := masqueSessionForTest(t, proxy.url())

	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: echo.LocalAddr().(*net.UDPAddr).Port}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, err := newH3Dialer(s).dialMasqueUDP(ctx, s.proxyURL, target)
	if err != nil {
		t.Fatalf("dialMasqueUDP over https proxy: %v", err)
	}
	defer pc.Close()

	if _, err := pc.WriteTo([]byte("tls"), target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "echo:tls" {
		t.Fatalf("datagram = %q, want echo:tls", buf[:n])
	}
}

func TestMasqueHTTP3RoundTrip(t *testing.T) {
	h3srv := newH3TestServer(t)
	proxy := newMasqueTestProxy(t, 0)
	s := masqueSessionForTest(t, proxy.url())

	resp, err := s.Do(Request{Method: "GET", URL: h3srv.url("/masque")})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
	if resp.Status != 200 || resp.Proto != "HTTP/3.0" {
		t.Fatalf("status=%d proto=%q", resp.Status, resp.Proto)
	}

	reqs := proxy.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("proxy saw %d tunnels, want 1", len(reqs))
	}
	wantPath := "/.well-known/masque/udp/127.0.0.1/" + strconv.Itoa(h3srv.port) + "/"
	if reqs[0].path != wantPath {
		t.Fatalf("path = %q, want %q", reqs[0].path, wantPath)
	}
}

func TestMasqueRefusedTunnelIsProxyError(t *testing.T) {
	h3srv := newH3TestServer(t)
	proxy := newMasqueTestProxy(t, 403)
	s := masqueSessionForTest(t, proxy.url())

	_, err := s.Do(Request{Method: "GET", URL: h3srv.url("/refused")})
	if err == nil {
		t.Fatal("Do: want a proxy error, got nil")
	}
	var ce *Error
	if !errors.As(err, &ce) {
		t.Fatalf("error %v is not a *core.Error", err)
	}
	if ce.Kind != "proxy" {
		t.Fatalf("error kind = %q, want proxy (%v)", ce.Kind, err)
	}
	if !strings.Contains(ce.Msg, "403") {
		t.Fatalf("error message %q does not mention 403", ce.Msg)
	}
	// The tunnel was refused, so no H3 request may have reached the server.
	if _, _, reqs := h3srv.snapshot(); len(reqs) != 0 {
		t.Fatalf("H3 server saw %d requests through a refused tunnel", len(reqs))
	}
}

func TestMasqueDialRejectsNonProxyScheme(t *testing.T) {
	s := masqueSessionForTest(t, newMasqueTestProxy(t, 0).url())
	u := &url.URL{Scheme: "socks4", Host: "127.0.0.1:1080"}
	_, err := newH3Dialer(s).dialMasqueUDP(context.Background(), u, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
	if err == nil {
		t.Fatal("want an error for a non-HTTP proxy scheme")
	}
	var ce *Error
	if !errors.As(err, &ce) || ce.Kind != "proxy" {
		t.Fatalf("error = %v, want kind proxy", err)
	}
}

func TestProxySupportsUDP(t *testing.T) {
	cases := map[string]bool{
		"socks5": true, "socks5h": true, "http": true, "https": true,
		"HTTP": true, "socks4": false, "socks4a": false, "ftp": false, "": false,
	}
	for scheme, want := range cases {
		if got := proxySupportsUDP(scheme); got != want {
			t.Fatalf("proxySupportsUDP(%q) = %v, want %v", scheme, got, want)
		}
	}
}

func TestMasquePath(t *testing.T) {
	got := masquePath(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 6), Port: 443})
	if want := "/.well-known/masque/udp/192.0.2.6/443/"; got != want {
		t.Fatalf("masquePath = %q, want %q", got, want)
	}
}

func TestMasquePacketConnSkipsForeignCapsules(t *testing.T) {
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}
	respR, respW := io.Pipe()
	reqR, reqW := io.Pipe()
	defer reqR.Close()

	pc := newMasquePacketConn(respR, reqW, target)
	defer pc.Close()
	go pc.readLoop()
	go pc.writeLoop()

	capsule := func(typ uint64, payload []byte) []byte {
		out := quicvarint.Append(nil, typ)
		out = quicvarint.Append(out, uint64(len(payload)))
		return append(out, payload...)
	}
	withContext := func(ctxID uint64, payload []byte) []byte {
		p := quicvarint.Append(nil, ctxID)
		return append(p, payload...)
	}

	frames := append(capsule(0x99, []byte("ignore me")), capsule(capsuleDatagramWithContext, withContext(7, []byte("other context")))...)
	frames = append(frames, capsule(capsuleDatagramWithContext, withContext(0, []byte("ctx0")))...)
	frames = append(frames, capsule(capsuleDatagram, []byte("plain"))...)
	if _, err := respW.Write(frames); err != nil {
		t.Fatalf("write capsules: %v", err)
	}

	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	for _, want := range []string{"ctx0", "plain"} {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if string(buf[:n]) != want {
			t.Fatalf("datagram = %q, want %q", buf[:n], want)
		}
	}

	// The write side frames each datagram as a DATAGRAM capsule.
	if _, err := pc.WriteTo([]byte("out"), target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	br := bufio.NewReader(reqR)
	typ, err := quicvarint.Read(br)
	if err != nil || typ != capsuleDatagram {
		t.Fatalf("capsule type = %d (err %v), want %d", typ, err, capsuleDatagram)
	}
	size, err := quicvarint.Read(br)
	if err != nil || size != 3 {
		t.Fatalf("capsule size = %d (err %v), want 3", size, err)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if string(payload) != "out" {
		t.Fatalf("payload = %q, want out", payload)
	}
}

func TestMasquePacketConnWriteAfterClose(t *testing.T) {
	reqR, reqW := io.Pipe()
	defer reqR.Close()
	pc := newMasquePacketConn(io.NopCloser(bytes.NewReader(nil)), reqW, &net.UDPAddr{})
	_ = pc.Close()
	if _, err := pc.WriteTo([]byte("x"), nil); err == nil {
		t.Fatal("WriteTo after Close: want an error")
	}
	if _, _, err := pc.ReadFrom(make([]byte, 8)); err == nil {
		t.Fatal("ReadFrom after Close: want an error")
	}
}

func TestMasqueRefusedTunnelFallsBackToH2OverSameProxy(t *testing.T) {
	mux := stdhttp.NewServeMux()
	mux.HandleFunc("/proxy-fallback", func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("fallback proto = %s, want HTTP/2", r.Proto)
		}
		_, _ = w.Write([]byte("tcp ok"))
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	proxy := newMasqueTestProxy(t, 501)
	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          "chrome_155",
		Proxy:            proxy.url(),
		Verify:           &verify,
		HTTPVersion:      "3",
		ConnectTimeoutMS: 2000,
		TimeoutMS:        8000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	resp, err := s.Do(Request{Method: "GET", URL: srv.URL + "/proxy-fallback"})
	if err != nil {
		t.Fatalf("fallback over proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Status != 200 || string(body) != "tcp ok" {
		t.Fatalf("status=%d body=%q", resp.Status, body)
	}
	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("proto = %q, want HTTP/2.0", resp.Proto)
	}
	if reqs := proxy.snapshot(); len(reqs) == 0 {
		t.Fatal("proxy saw no CONNECT-UDP request; MASQUE was not attempted")
	}
}

func TestMasqueRefusedTunnelStrictFailsWithoutDirectUDP(t *testing.T) {
	var hits atomic.Int64
	mux := stdhttp.NewServeMux()
	mux.HandleFunc("/strict", func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("should not happen"))
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	proxy := newMasqueTestProxy(t, 501)
	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          "chrome_155",
		Proxy:            proxy.url(),
		Verify:           &verify,
		HTTPVersion:      "3only",
		ConnectTimeoutMS: 2000,
		TimeoutMS:        4000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	_, err = s.Do(Request{Method: "GET", URL: srv.URL + "/strict"})
	if err == nil {
		t.Fatal("strict HTTP/3 with a refusing proxy must fail")
	}
	var ce *Error
	if !errors.As(err, &ce) || ce.Kind != "proxy" {
		t.Fatalf("error = %v, want kind proxy", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("origin saw %d requests; the tunnel refused but traffic went direct", hits.Load())
	}
}
