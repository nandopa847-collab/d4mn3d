package core

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/bogdanfinn/quic-go-utls"
	utls "github.com/bogdanfinn/utls"
)

type h3ECHTestServer struct {
	srv *h3TestServer
	ln  *quic.Listener

	mu    sync.Mutex
	names []string
}

func newH3ECHTestServer(t *testing.T, certPEM, keyPEM []byte, keys []utls.EncryptedClientHelloKey) *h3ECHTestServer {
	t.Helper()
	cert, err := utls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	tlsConf := &utls.Config{
		Certificates:             []utls.Certificate{cert},
		NextProtos:               []string{"h3"},
		MinVersion:               utls.VersionTLS13,
		EncryptedClientHelloKeys: keys,
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsConf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("quic.ListenAddr: %v", err)
	}
	s := &h3ECHTestServer{
		srv: &h3TestServer{t: t, ln: ln, port: ln.Addr().(*net.UDPAddr).Port},
		ln:  ln,
	}
	t.Cleanup(func() { _ = ln.Close() })
	go s.acceptLoop()
	return s
}

func (s *h3ECHTestServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		cs := conn.ConnectionState()
		s.mu.Lock()
		s.names = append(s.names, cs.TLS.ServerName)
		s.mu.Unlock()
		go s.srv.handleConn(conn)
	}
}

func (s *h3ECHTestServer) url(path string) string {
	return fmt.Sprintf("https://localhost:%d%s", s.srv.port, path)
}

func (s *h3ECHTestServer) serverNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.names...)
}

func newECHH3Session(t *testing.T, profile, echConfigB64, caPath string) *Session {
	t.Helper()
	s, err := NewSession(SessionConfig{
		Profile:          profile,
		HTTPVersion:      "3",
		ECH:              true,
		ECHConfigB64:     echConfigB64,
		CACertFile:       caPath,
		TimeoutMS:        5000,
		ConnectTimeoutMS: 3000,
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestECHHTTP3Handshake(t *testing.T) {
	for _, profile := range []string{"chrome_155", "firefox_155"} {
		t.Run(profile, func(t *testing.T) {
			certPEM, keyPEM, caPath := makeTestCert(t)
			cfg, list, priv := makeECHConfig(t, "public.example")
			srv := newH3ECHTestServer(t, certPEM, keyPEM, []utls.EncryptedClientHelloKey{
				{Config: cfg, PrivateKey: priv},
			})
			s := newECHH3Session(t, profile, base64.StdEncoding.EncodeToString(list), caPath)

			resp, err := s.Do(Request{Method: "GET", URL: srv.url("/")})
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			defer resp.Body.Close()
			if resp.Status != 200 || resp.Proto != "HTTP/3.0" {
				t.Fatalf("status=%d proto=%q", resp.Status, resp.Proto)
			}
			if !resp.ConnInfo.ECH {
				t.Fatal("HTTP/3 connection did not report ECH")
			}
			if names := srv.serverNames(); len(names) != 1 || names[0] != "localhost" {
				t.Fatalf("server names = %q, want [localhost]", names)
			}
		})
	}
}

func TestECHHTTP3Resumption(t *testing.T) {
	for _, profile := range []string{"chrome_155", "firefox_155"} {
		t.Run(profile, func(t *testing.T) {
			certPEM, keyPEM, caPath := makeTestCert(t)
			cfg, list, priv := makeECHConfig(t, "public.example")
			srv := newH3ECHTestServer(t, certPEM, keyPEM, []utls.EncryptedClientHelloKey{
				{Config: cfg, PrivateKey: priv},
			})
			s := newECHH3Session(t, profile, base64.StdEncoding.EncodeToString(list), caPath)

			get := func() *Response {
				t.Helper()
				resp, err := s.Do(Request{Method: "GET", URL: srv.url("/resume")})
				if err != nil {
					t.Fatalf("Do: %v", err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.Status != 200 || string(body) != "ok" {
					t.Fatalf("GET -> %d %q", resp.Status, body)
				}
				if !resp.ConnInfo.ECH {
					t.Fatal("HTTP/3 connection did not report ECH")
				}
				if resp.ConnInfo.ALPN != "h3" || resp.ConnInfo.TLSVersion != "TLS 1.3" {
					t.Fatalf("conn info = %+v", resp.ConnInfo)
				}
				return resp
			}

			if get().ConnInfo.Resumed {
				t.Fatal("first ECH HTTP/3 connection unexpectedly resumed")
			}
			_ = s.h3.Close()
			s.h3Dialer.closeAll()
			if err := s.buildH3Transport(); err != nil {
				t.Fatalf("rebuild h3 transport: %v", err)
			}
			if !get().ConnInfo.Resumed {
				t.Fatal("second ECH HTTP/3 connection did not resume")
			}
		})
	}
}

func TestECHHTTP3Retry(t *testing.T) {
	certPEM, keyPEM, caPath := makeTestCert(t)
	_, staleList, _ := makeECHConfig(t, "public.example")
	newCfg, _, newPriv := makeECHConfig(t, "public.example")

	srv := newH3ECHTestServer(t, certPEM, keyPEM, []utls.EncryptedClientHelloKey{
		{Config: newCfg, PrivateKey: newPriv, SendAsRetry: true},
	})
	s := newECHH3Session(t, "chrome_155", base64.StdEncoding.EncodeToString(staleList), caPath)

	resp, err := s.Do(Request{Method: "GET", URL: srv.url("/")})
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if !resp.ConnInfo.ECH {
		t.Fatal("retry connection did not report ECH")
	}
	// In QUIC the server only accepts a connection once the client confirms the
	// handshake: a rejected ECH attempt is aborted by the client, so the
	// accepted connection adopted the retry config and completes the inner SNI.
	names := srv.serverNames()
	if len(names) == 0 || names[len(names)-1] != "localhost" {
		t.Fatalf("server names = %q, want inner localhost", names)
	}
}

func TestECHHTTP3Fallback(t *testing.T) {
	certPEM, keyPEM, caPath := makeTestCert(t)
	_, list, _ := makeECHConfig(t, "public.example")

	srv := newH3ECHTestServer(t, certPEM, keyPEM, nil)
	s := newECHH3Session(t, "chrome_155", base64.StdEncoding.EncodeToString(list), caPath)

	resp, err := s.Do(Request{Method: "GET", URL: srv.url("/")})
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.ConnInfo.ECH {
		t.Fatal("fallback connection reported ECH")
	}
	if resp.Proto != "HTTP/3.0" {
		t.Fatalf("proto = %q, want HTTP/3.0", resp.Proto)
	}
	names := srv.serverNames()
	if len(names) == 0 || names[len(names)-1] != "localhost" {
		t.Fatalf("server names = %q, want the plain inner handshake", names)
	}
}
