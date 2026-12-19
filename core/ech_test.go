package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/bogdanfinn/utls"
)

func makeECHConfig(t *testing.T, publicName string) (config, list, privateKey []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()

	var contents []byte
	contents = append(contents, 0x42)                          // config_id
	contents = binary.BigEndian.AppendUint16(contents, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(pub)))
	contents = append(contents, pub...)
	contents = binary.BigEndian.AppendUint16(contents, 4)      // cipher_suites length
	contents = binary.BigEndian.AppendUint16(contents, 0x0001) // HKDF-SHA256
	contents = binary.BigEndian.AppendUint16(contents, 0x0001) // AES-128-GCM
	contents = append(contents, 64)                            // maximum_name_length
	contents = append(contents, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = binary.BigEndian.AppendUint16(contents, 0) // extensions length

	config = binary.BigEndian.AppendUint16(nil, echListVersion)
	config = binary.BigEndian.AppendUint16(config, uint16(len(contents)))
	config = append(config, contents...)

	list = binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	list = append(list, config...)
	return config, list, key.Bytes()
}

func dnsHTTPSResponse(query []byte, echValues [][]byte, ttl uint32) ([]byte, error) {
	qend, err := skipDNSName(query, 12)
	if err != nil {
		return nil, err
	}
	qend += 4
	if qend > len(query) {
		return nil, errBadDNS
	}
	resp := make([]byte, 12)
	copy(resp[0:2], query[0:2])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR, RD, RA
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(echValues)))
	resp = append(resp, query[12:qend]...)
	for _, val := range echValues {
		answer := []byte{0xc0, 0x0c} // pointer to the question name
		answer = binary.BigEndian.AppendUint16(answer, dnsTypeHTTPS)
		answer = binary.BigEndian.AppendUint16(answer, 1)
		answer = binary.BigEndian.AppendUint32(answer, ttl)

		var rdata []byte
		rdata = binary.BigEndian.AppendUint16(rdata, 1) // priority
		rdata = append(rdata, 0)                        // target "."
		rdata = binary.BigEndian.AppendUint16(rdata, svcParamECH)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(val)))
		rdata = append(rdata, val...)

		answer = binary.BigEndian.AppendUint16(answer, uint16(len(rdata)))
		answer = append(answer, rdata...)
		resp = append(resp, answer...)
	}
	return resp, nil
}

func TestECHConfigListValidation(t *testing.T) {
	_, listA, _ := makeECHConfig(t, "public.example")
	_, listB, _ := makeECHConfig(t, "public.example")
	if !validECHConfigList(listA) {
		t.Fatal("generated config list rejected")
	}

	merged, err := mergeECHConfigLists([][]byte{listA, listB})
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if got := int(binary.BigEndian.Uint16(merged[:2])); got != len(merged)-2 {
		t.Fatalf("merged length prefix = %d, want %d", got, len(merged)-2)
	}
	if want := len(listA) + len(listB) - 2; len(merged) != want {
		t.Fatalf("merged size = %d, want %d", len(merged), want)
	}

	bad := append([]byte(nil), listA...)
	bad[1] ^= 0xff
	if validECHConfigList(bad) {
		t.Fatal("accepted list with wrong length")
	}
	empty := []byte{0, 0}
	if validECHConfigList(empty) {
		t.Fatal("accepted empty list")
	}
	unknown := make([]byte, 0, len(listA))
	unknown = append(unknown, listA[:2]...)
	unknown = append(unknown, 0x12, 0x34, 0, 2, 0, 0)
	if validECHConfigList(unknown) {
		t.Fatal("accepted list without an ECH config")
	}
}

func TestParseDoHResponseECH(t *testing.T) {
	_, list, _ := makeECHConfig(t, "public.example")
	query, err := buildDoHQuery("example.com")
	if err != nil {
		t.Fatal(err)
	}
	value := base64.StdEncoding.EncodeToString(list)
	response, err := dnsHTTPSResponse(query, [][]byte{list}, 300)
	if err != nil {
		t.Fatal(err)
	}
	lists, ttl, err := parseDoHResponse(response)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if ttl != 300 {
		t.Fatalf("ttl = %d, want 300", ttl)
	}
	merged, err := mergeECHConfigLists(lists)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if !bytes.Equal(merged, list) {
		t.Fatal("parsed ECHConfigList differs from source")
	}

	// Base64 presentation form is also accepted.
	b64Response, err := dnsHTTPSResponse(query, [][]byte{[]byte(value)}, 120)
	if err != nil {
		t.Fatal(err)
	}
	b64Lists, _, err := parseDoHResponse(b64Response)
	if err != nil {
		t.Fatalf("parse base64: %v", err)
	}
	if !bytes.Equal(b64Lists[0], list) {
		t.Fatal("base64 ECHConfigList differs from source")
	}

	// No ech parameter.
	noECH, err := dnsHTTPSResponse(query, nil, 300)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseDoHResponse(noECH); err == nil {
		t.Fatal("accepted HTTPS response without ech")
	}
	// NXDOMAIN.
	rcode, err := dnsHTTPSResponse(query, [][]byte{list}, 300)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint16(rcode[2:4], 0x8183)
	if _, _, err := parseDoHResponse(rcode); err == nil {
		t.Fatal("accepted NXDOMAIN response")
	}
	// Malformed ech parameter.
	badValue, err := dnsHTTPSResponse(query, [][]byte{[]byte("not-base64!")}, 300)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseDoHResponse(badValue); err == nil {
		t.Fatal("accepted invalid ech parameter")
	}
}

func makeTestCert(t *testing.T) (certPEM, keyPEM []byte, caPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ech test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "public.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	caPath = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM, caPath
}

type echTestServer struct {
	ln     net.Listener
	mu     sync.Mutex
	names  []string
	closed chan struct{}
}

func startECHTestServer(t *testing.T, certPEM, keyPEM []byte, keys []utls.EncryptedClientHelloKey) *echTestServer {
	t.Helper()
	cert, err := utls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &utls.Config{
		Certificates:             []utls.Certificate{cert},
		NextProtos:               []string{"http/1.1"},
		MinVersion:               utls.VersionTLS13,
		EncryptedClientHelloKeys: keys,
	}
	s := &echTestServer{ln: ln, closed: make(chan struct{})}
	go func() {
		defer close(s.closed)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := utls.Server(c, cfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				state := tc.ConnectionState()
				s.mu.Lock()
				s.names = append(s.names, state.ServerName)
				s.mu.Unlock()
				br := bufio.NewReader(tc)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
				body := "ok"
				_, _ = fmt.Fprintf(tc, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
	})
	return s
}

func (s *echTestServer) port() string {
	_, port, err := net.SplitHostPort(s.ln.Addr().String())
	if err != nil {
		panic(err)
	}
	return port
}

func (s *echTestServer) serverNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.names...)
}

func startDoHServer(t *testing.T, certPEM, keyPEM []byte, echValue []byte, hits *int32) *httptest.Server {
	t.Helper()
	cert, err := stdtls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			atomic.AddInt32(hits, 1)
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		resp, err := dnsHTTPSResponse(body, [][]byte{echValue}, 300)
		if err != nil {
			http.Error(w, "bad dns query", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	srv.TLS = &stdtls.Config{Certificates: []stdtls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func newECHTestSession(t *testing.T, profile, dohURL, caPath, echConfigB64 string) *Session {
	t.Helper()
	s, err := NewSession(SessionConfig{
		Profile:      profile,
		HTTPVersion:  "1.1",
		ECH:          true,
		DOH:          dohURL,
		ECHConfigB64: echConfigB64,
		CACertFile:   caPath,
	})
	if err != nil {
		t.Fatalf("NewSession(%q): %v", profile, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func doGET(t *testing.T, s *Session, url string) *Response {
	t.Helper()
	resp, err := s.Do(Request{Method: "GET", URL: url})
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	resp.Body.Close()
	if resp.Status != 200 || string(body) != "ok" {
		t.Fatalf("GET %s -> %d %q", url, resp.Status, body)
	}
	return resp
}

func TestECHHandshakeLocal(t *testing.T) {
	for _, profile := range []string{"chrome_155", "firefox_155"} {
		t.Run(profile, func(t *testing.T) {
			certPEM, keyPEM, caPath := makeTestCert(t)
			cfg, list, priv := makeECHConfig(t, "public.example")

			var hits int32
			doh := startDoHServer(t, certPEM, keyPEM, list, &hits)
			srv := startECHTestServer(t, certPEM, keyPEM, []utls.EncryptedClientHelloKey{
				{Config: cfg, PrivateKey: priv},
			})
			s := newECHTestSession(t, profile, doh.URL+"/dns-query", caPath, "")

			resp := doGET(t, s, "https://localhost:"+srv.port()+"/")
			if !resp.ConnInfo.ECH {
				t.Fatal("connection did not report ECH")
			}
			if resp.ConnInfo.Resumed {
				t.Fatal("ECH connection unexpectedly resumed")
			}
			if names := srv.serverNames(); len(names) != 1 || names[0] != "localhost" {
				t.Fatalf("server names = %q, want [localhost]", names)
			}

			// A second connection reuses the cached ECHConfigList.
			resp = doGET(t, s, "https://localhost:"+srv.port()+"/")
			if !resp.ConnInfo.ECH {
				t.Fatal("second connection did not report ECH")
			}
			if got := atomic.LoadInt32(&hits); got != 1 {
				t.Fatalf("DoH requests = %d, want 1", got)
			}
			if names := srv.serverNames(); len(names) != 2 || names[1] != "localhost" {
				t.Fatalf("server names = %q, want two inner handshakes", names)
			}
		})
	}
}

func TestECHResumption(t *testing.T) {
	for _, profile := range []string{"chrome_155", "firefox_155"} {
		t.Run(profile, func(t *testing.T) {
			certPEM, keyPEM, caPath := makeTestCert(t)
			cfg, list, priv := makeECHConfig(t, "public.example")
			srv := startECHTestServer(t, certPEM, keyPEM, []utls.EncryptedClientHelloKey{
				{Config: cfg, PrivateKey: priv},
			})
			s := newECHTestSession(t, profile, "https://127.0.0.1:1/unused", caPath, base64.StdEncoding.EncodeToString(list))

			first := doGET(t, s, "https://localhost:"+srv.port()+"/")
			if !first.ConnInfo.ECH {
				t.Fatal("first connection did not report ECH")
			}
			if first.ConnInfo.Resumed {
				t.Fatal("first ECH connection unexpectedly resumed")
			}

			second := doGET(t, s, "https://localhost:"+srv.port()+"/")
			if !second.ConnInfo.ECH {
				t.Fatal("second connection did not report ECH")
			}
			if !second.ConnInfo.Resumed {
				t.Fatal("second ECH connection did not resume")
			}
			if names := srv.serverNames(); len(names) != 2 || names[0] != "localhost" || names[1] != "localhost" {
				t.Fatalf("server names = %q, want two inner handshakes", names)
			}
		})
	}
}

func TestECHExplicitConfigSkipsDoH(t *testing.T) {
	certPEM, keyPEM, caPath := makeTestCert(t)
	cfg, list, priv := makeECHConfig(t, "public.example")
	srv := startECHTestServer(t, certPEM, keyPEM, []utls.EncryptedClientHelloKey{
		{Config: cfg, PrivateKey: priv},
	})
	s := newECHTestSession(t, "chrome_155", "https://127.0.0.1:1/unused", caPath, base64.StdEncoding.EncodeToString(list))
	resp := doGET(t, s, "https://localhost:"+srv.port()+"/")
	if !resp.ConnInfo.ECH {
		t.Fatal("explicit ECHConfigList was not used")
	}
}

func TestECHRetryAndFallback(t *testing.T) {
	t.Run("retry", func(t *testing.T) {
		certPEM, keyPEM, caPath := makeTestCert(t)
		_, staleList, _ := makeECHConfig(t, "public.example")
		newCfg, _, newPriv := makeECHConfig(t, "public.example")

		var hits int32
		doh := startDoHServer(t, certPEM, keyPEM, staleList, &hits)
		srv := startECHTestServer(t, certPEM, keyPEM, []utls.EncryptedClientHelloKey{
			{Config: newCfg, PrivateKey: newPriv, SendAsRetry: true},
		})
		s := newECHTestSession(t, "chrome_155", doh.URL+"/dns-query", caPath, "")

		resp := doGET(t, s, "https://localhost:"+srv.port()+"/")
		if !resp.ConnInfo.ECH {
			t.Fatal("retry connection did not report ECH")
		}
		names := srv.serverNames()
		if len(names) < 2 {
			t.Fatalf("handshakes = %q, want a rejected attempt and a retry", names)
		}
		if names[0] != "public.example" || names[len(names)-1] != "localhost" {
			t.Fatalf("server names = %q, want outer then inner", names)
		}
		if got := atomic.LoadInt32(&hits); got != 1 {
			t.Fatalf("DoH requests = %d, want 1", got)
		}
	})

	t.Run("fallback", func(t *testing.T) {
		certPEM, keyPEM, caPath := makeTestCert(t)
		_, list, _ := makeECHConfig(t, "public.example")

		var hits int32
		doh := startDoHServer(t, certPEM, keyPEM, list, &hits)
		srv := startECHTestServer(t, certPEM, keyPEM, nil)
		s := newECHTestSession(t, "chrome_155", doh.URL+"/dns-query", caPath, "")

		resp := doGET(t, s, "https://localhost:"+srv.port()+"/")
		if resp.ConnInfo.ECH {
			t.Fatal("fallback connection reported ECH")
		}
		names := srv.serverNames()
		if len(names) < 2 || names[0] != "public.example" || names[len(names)-1] != "localhost" {
			t.Fatalf("server names = %q, want rejected ECH then plain", names)
		}
	})

	t.Run("dns failure falls back to plain", func(t *testing.T) {
		certPEM, keyPEM, _ := makeTestCert(t)
		_, list, _ := makeECHConfig(t, "public.example")
		// The DoH server returns a valid config for a different name only when
		// queried; here we point DoH at a closed listener to force a lookup error.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadURL := "https://" + ln.Addr().String() + "/dns-query"
		_ = ln.Close()
		_ = list

		var caPath string
		{
			dir := t.TempDir()
			caPEM := certPEM
			caPath = filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		srv := startECHTestServer(t, certPEM, keyPEM, nil)
		s := newECHTestSession(t, "chrome_155", deadURL, caPath, "")
		resp := doGET(t, s, "https://localhost:"+srv.port()+"/")
		if resp.ConnInfo.ECH {
			t.Fatal("plain connection reported ECH")
		}
	})
}

func TestECHSafariNotOffered(t *testing.T) {
	verify := false
	s, err := NewSession(SessionConfig{Profile: "safari_26_0", Verify: &verify, ECH: true})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer s.Close()
	if s.ech || s.echEnabled() {
		t.Fatal("Safari profile should not enable ECH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if cfg := s.echConfigFor(ctx, "example.com"); cfg != nil {
		t.Fatal("Safari profile returned an ECHConfigList")
	}
}

func TestECHDoHRequiresHTTPS(t *testing.T) {
	if err := checkDoHURL("http://127.0.0.1/dns-query"); err == nil {
		t.Fatal("accepted plain http DoH URL")
	}
	if err := checkDoHURL("https://cloudflare-dns.com/dns-query"); err != nil {
		t.Fatalf("rejected https DoH URL: %v", err)
	}
	if _, err := buildDoHQuery("bad..host"); err == nil {
		t.Fatal("accepted invalid DNS name")
	}
	if strings.Contains(string(mustQuery(t, "example.com")), "\x00") == false {
		t.Fatal("DNS query is missing the trailing root label")
	}
}

func mustQuery(t *testing.T, host string) []byte {
	t.Helper()
	q, err := buildDoHQuery(host)
	if err != nil {
		t.Fatal(err)
	}
	return q
}
