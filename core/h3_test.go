package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	quic "github.com/bogdanfinn/quic-go-utls"
	"github.com/bogdanfinn/quic-go-utls/quicvarint"
	tls "github.com/bogdanfinn/utls"
	"github.com/quic-go/qpack"
)

type h3TestSetting struct {
	ID    uint64
	Value uint64
}

type h3TestControlFrame struct {
	Type    uint64
	Payload []byte
}

type h3TestRequest struct {
	Fields []qpack.HeaderField
	Body   string
}

type h3TestServer struct {
	t    *testing.T
	ln   *quic.Listener
	port int

	mu            sync.Mutex
	controlFrames []h3TestControlFrame
	settings      []h3TestSetting
	requests      []h3TestRequest
	handshakeErr  error
}

func newH3TestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tlsforge h3 test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := []byte("-----BEGIN CERTIFICATE-----\n")
	certPEM = append(certPEM, pemEncode(der)...)
	certPEM = append(certPEM, []byte("-----END CERTIFICATE-----\n")...)
	keyPEM := []byte("-----BEGIN EC PRIVATE KEY-----\n")
	keyPEM = append(keyPEM, pemEncode(keyDER)...)
	keyPEM = append(keyPEM, []byte("-----END EC PRIVATE KEY-----\n")...)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// pemEncode base64-encodes DER with 64-column lines.
func pemEncode(der []byte) []byte {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out []byte
	for i := 0; i < len(der); i += 3 {
		var b [3]byte
		n := copy(b[:], der[i:])
		v := uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		for j := 0; j < 4; j++ {
			if n == 1 && j >= 2 || n == 2 && j >= 3 {
				out = append(out, '=')
			} else {
				out = append(out, alphabet[(v>>(18-6*j))&0x3f])
			}
		}
		if (i/3+1)%16 == 0 {
			out = append(out, '\n')
		}
	}
	if len(out) == 0 || out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return out
}

func newH3TestServer(t *testing.T) *h3TestServer {
	t.Helper()
	cert := newH3TestCert(t)
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsConf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("quic.ListenAddr: %v", err)
	}
	s := &h3TestServer{t: t, ln: ln, port: ln.Addr().(*net.UDPAddr).Port}
	t.Cleanup(func() { _ = ln.Close() })
	go s.acceptLoop()
	return s
}

func (s *h3TestServer) url(path string) string {
	return fmt.Sprintf("https://127.0.0.1:%d%s", s.port, path)
}

func (s *h3TestServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *h3TestServer) handleConn(conn *quic.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() {
		for {
			str, err := conn.AcceptUniStream(ctx)
			if err != nil {
				return
			}
			go s.handleUni(str)
		}
	}()
	for {
		str, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.handleBidi(str)
	}
}

func (s *h3TestServer) handleUni(str *quic.ReceiveStream) {
	br := bufio.NewReader(str)
	typ, err := quicvarint.Read(br)
	if err != nil || typ != 0 {
		return
	}
	for {
		ft, err := quicvarint.Read(br)
		if err != nil {
			return
		}
		fl, err := quicvarint.Read(br)
		if err != nil {
			return
		}
		payload := make([]byte, fl)
		if _, err := io.ReadFull(br, payload); err != nil {
			return
		}
		s.mu.Lock()
		s.controlFrames = append(s.controlFrames, h3TestControlFrame{Type: ft, Payload: payload})
		if ft == 0x4 {
			r := bytes.NewReader(payload)
			for r.Len() > 0 {
				id, ierr := quicvarint.Read(r)
				if ierr != nil {
					break
				}
				v, verr := quicvarint.Read(r)
				if verr != nil {
					break
				}
				s.settings = append(s.settings, h3TestSetting{ID: id, Value: v})
			}
		}
		s.mu.Unlock()
	}
}

func (s *h3TestServer) handleBidi(str *quic.Stream) {
	br := bufio.NewReader(str)
	var req h3TestRequest
	for {
		ft, err := quicvarint.Read(br)
		if err != nil {
			break
		}
		fl, err := quicvarint.Read(br)
		if err != nil {
			break
		}
		payload := make([]byte, fl)
		if _, err := io.ReadFull(br, payload); err != nil {
			break
		}
		if ft == 0x1 {
			dec := qpack.NewDecoder()
			df := dec.Decode(payload)
			for {
				hf, herr := df()
				if herr == io.EOF {
					break
				}
				if herr != nil {
					break
				}
				req.Fields = append(req.Fields, hf)
			}
		} else if ft == 0x0 {
			req.Body += string(payload)
		}
	}
	s.mu.Lock()
	s.requests = append(s.requests, req)
	s.mu.Unlock()

	var hbuf bytes.Buffer
	enc := qpack.NewEncoder(&hbuf)
	_ = enc.WriteField(qpack.HeaderField{Name: ":status", Value: "200"})
	_ = enc.WriteField(qpack.HeaderField{Name: "content-type", Value: "text/plain"})
	_ = enc.WriteField(qpack.HeaderField{Name: "content-length", Value: "2"})
	_ = enc.Close()
	out := quicvarint.Append(nil, 0x1)
	out = quicvarint.Append(out, uint64(hbuf.Len()))
	out = append(out, hbuf.Bytes()...)
	out = quicvarint.Append(out, 0x0)
	out = quicvarint.Append(out, 2)
	out = append(out, 'o', 'k')
	_, _ = str.Write(out)
	_ = str.Close()
}

func (s *h3TestServer) snapshot() ([]h3TestControlFrame, []h3TestSetting, []h3TestRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	frames := append([]h3TestControlFrame(nil), s.controlFrames...)
	settings := append([]h3TestSetting(nil), s.settings...)
	reqs := append([]h3TestRequest(nil), s.requests...)
	return frames, settings, reqs
}

func h3SessionForTest(t *testing.T, profile, version string) *Session {
	t.Helper()
	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          profile,
		Verify:           &verify,
		HTTPVersion:      version,
		ConnectTimeoutMS: 1000,
		TimeoutMS:        5000,
	})
	if err != nil {
		t.Fatalf("NewSession(%q, %q): %v", profile, version, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func headerValues(req h3TestRequest, name string) []string {
	var out []string
	for _, f := range req.Fields {
		if f.Name == name {
			out = append(out, f.Value)
		}
	}
	return out
}

func requestFieldNames(req h3TestRequest) []string {
	out := make([]string, 0, len(req.Fields))
	for _, f := range req.Fields {
		out = append(out, f.Name)
	}
	return out
}

func TestHTTP3ChromeRoundTrip(t *testing.T) {
	srv := newH3TestServer(t)
	s := h3SessionForTest(t, "chrome_155", "3only")

	resp, err := s.Do(Request{Method: "GET", URL: srv.url("/hello")})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
	if resp.Status != 200 || resp.Proto != "HTTP/3.0" {
		t.Fatalf("status=%d proto=%q", resp.Status, resp.Proto)
	}
	if resp.ConnInfo.ALPN != "h3" || resp.ConnInfo.TLSVersion != "TLS 1.3" {
		t.Fatalf("conn info = %+v", resp.ConnInfo)
	}

	frames, settings, reqs := srv.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("server got %d requests", len(reqs))
	}
	names := requestFieldNames(reqs[0])
	wantPseudo := []string{":method", ":authority", ":scheme", ":path"}
	for i, want := range wantPseudo {
		if i >= len(names) || names[i] != want {
			t.Fatalf("pseudo order = %v, want prefix %v", names[:min(len(names), 4)], wantPseudo)
		}
	}
	if vals := headerValues(reqs[0], "priority"); len(vals) != 1 || vals[0] != "u=0, i" {
		t.Fatalf("priority header = %v", vals)
	}
	if vals := headerValues(reqs[0], "user-agent"); len(vals) != 1 || vals[0] == "" || vals[0] == "quic-go HTTP/3" {
		t.Fatalf("user-agent = %v", vals)
	}

	if len(settings) != 5 {
		t.Fatalf("settings = %+v, want 5 entries (incl. GREASE)", settings)
	}
	wantFixed := []h3TestSetting{
		{ID: 1, Value: 65536},
		{ID: 6, Value: 262144},
		{ID: 7, Value: 100},
		{ID: 0x33, Value: 1},
	}
	for i, want := range wantFixed {
		if settings[i] != want {
			t.Fatalf("settings[%d] = %+v, want %+v (all %+v)", i, settings[i], want, settings)
		}
	}
	grease := settings[4]
	if grease.ID <= 0x21 || (grease.ID-0x21)%0x1f != 0 {
		t.Fatalf("grease setting id = 0x%x is not 0x1f*N+0x21", grease.ID)
	}

	if len(frames) < 3 || frames[0].Type != 0x4 {
		t.Fatalf("control frames = %+v", frames)
	}
	if frames[1].Type == 0x4 || frames[1].Type == 0xf0800 {
		t.Fatalf("frame[1] should be GREASE control frame, got type 0x%x", frames[1].Type)
	}
	if len(frames[1].Payload) < 1 || len(frames[1].Payload) > 3 {
		t.Fatalf("grease frame payload len = %d", len(frames[1].Payload))
	}
	if frames[2].Type != 984832 {
		t.Fatalf("frame[2] type = 0x%x, want 984832", frames[2].Type)
	}
	if got := string(frames[2].Payload); got != "\x00u=0, i" {
		t.Fatalf("priority update payload = %s", hex.EncodeToString(frames[2].Payload))
	}
}

func TestHTTP3FirefoxRoundTrip(t *testing.T) {
	srv := newH3TestServer(t)
	s := h3SessionForTest(t, "firefox_155", "3only")

	resp, err := s.Do(Request{Method: "GET", URL: srv.url("/ff")})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" || resp.Proto != "HTTP/3.0" {
		t.Fatalf("body=%q proto=%q", body, resp.Proto)
	}
	frames, settings, reqs := srv.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d", len(reqs))
	}
	names := requestFieldNames(reqs[0])
	wantPseudo := []string{":method", ":path", ":authority", ":scheme"}
	for i, want := range wantPseudo {
		if i >= len(names) || names[i] != want {
			t.Fatalf("pseudo order = %v, want %v", names, wantPseudo)
		}
	}
	// Default Firefox navigation headers include the RFC 9218 priority
	// header; what must differ from Chrome is the missing PRIORITY_UPDATE
	// control frame (checked below).
	if vals := headerValues(reqs[0], "priority"); len(vals) != 1 || vals[0] != "u=0, i" {
		t.Fatalf("Firefox priority header = %v, want [u=0, i]", vals)
	}
	wantSettings := []h3TestSetting{
		{ID: 1, Value: 65536},
		{ID: 7, Value: 20},
		{ID: 727725890, Value: 0},
		{ID: 16765559, Value: 1},
		{ID: 0x33, Value: 1},
		{ID: 8, Value: 1},
	}
	if len(settings) != len(wantSettings) {
		t.Fatalf("settings = %+v, want %+v", settings, wantSettings)
	}
	for i, want := range wantSettings {
		if settings[i] != want {
			t.Fatalf("settings[%d] = %+v, want %+v", i, settings[i], want)
		}
	}
	if len(frames) < 2 || frames[0].Type != 0x4 || frames[1].Type == 0x4 {
		t.Fatalf("control frames = %+v", frames)
	}
	for _, f := range frames[1:] {
		if f.Type == 984832 {
			t.Fatalf("Firefox should not send PRIORITY_UPDATE: %+v", frames)
		}
	}
}

func TestHTTP3DisabledDefaultHeadersDoesNotLeakQuicGoUA(t *testing.T) {
	srv := newH3TestServer(t)
	verify := false
	s, err := NewSession(SessionConfig{
		Profile:               "chrome_155",
		Verify:                &verify,
		HTTPVersion:           "3only",
		DisableDefaultHeaders: true,
		ConnectTimeoutMS:      1000,
		TimeoutMS:             5000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	resp, err := s.Do(Request{Method: "GET", URL: srv.url("/nohdr")})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	_, _, reqs := srv.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d", len(reqs))
	}
	if vals := headerValues(reqs[0], "user-agent"); len(vals) != 0 {
		t.Fatalf("disable_default_headers leaked user-agent %v", vals)
	}
}

func TestHTTP3ModeFallbackToH2OverTCP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/fallback", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tcp ok"))
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          "chrome_155",
		Verify:           &verify,
		HTTPVersion:      "3",
		ConnectTimeoutMS: 500,
		TimeoutMS:        4000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	resp, err := s.Do(Request{Method: "GET", URL: srv.URL + "/fallback"})
	if err != nil {
		t.Fatalf("fallback Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Status != 200 || string(body) != "tcp ok" {
		t.Fatalf("status=%d body=%q", resp.Status, body)
	}
	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("proto = %q, want HTTP/2.0", resp.Proto)
	}
}

func TestHTTP3StrictFailsOverTCPOnly(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/strict", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("should not happen"))
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          "chrome_155",
		Verify:           &verify,
		HTTPVersion:      "3only",
		ConnectTimeoutMS: 500,
		TimeoutMS:        2000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.Do(Request{Method: "GET", URL: srv.URL + "/strict"})
	if err == nil {
		t.Fatal("3only request unexpectedly succeeded over TCP-only server")
	}
}
