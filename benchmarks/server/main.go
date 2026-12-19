// Command benchserver is the benchmark origin server.
// It prints the listen addresses as JSON on stdout.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/quic-go-utls"
	"github.com/bogdanfinn/quic-go-utls/http3"
	utls "github.com/bogdanfinn/utls"
	"golang.org/x/net/http2"
)

const smallBody = "hello benchmark"

type server struct {
	bytes   map[int][]byte
	bytesMu sync.Mutex
	conns   atomic.Int64
	reqs    atomic.Int64
}

// counted tracks requests for /stats.
func (s *server) counted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.reqs.Add(1)
		next.ServeHTTP(w, r)
	})
}

// countedH3 tracks requests served over HTTP/3 for /stats.
func (s *server) countedH3(next fhttp.Handler) fhttp.Handler {
	return fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
		s.reqs.Add(1)
		next.ServeHTTP(w, r)
	})
}

func (s *server) statsBody(reset bool) []byte {
	if reset {
		s.conns.Store(0)
		s.reqs.Store(0)
	}
	body, _ := json.Marshal(map[string]int64{
		"connections": s.conns.Load(),
		"requests":    s.reqs.Load(),
	})
	return body
}

func (s *server) bytesBody(raw string) ([]byte, bool) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 8<<20 {
		return nil, false
	}
	s.bytesMu.Lock()
	defer s.bytesMu.Unlock()
	buf, ok := s.bytes[n]
	if !ok {
		buf = make([]byte, n)
		s.bytes[n] = buf
	}
	return buf, true
}

func (s *server) connState(_ net.Conn, state http.ConnState) {
	if state == http.StateNew {
		s.conns.Add(1)
	}
}

// handler serves the TCP origin (HTTP/1.1 and h2).
func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.statsBody(r.URL.Query().Get("reset") != ""))
	})
	mux.HandleFunc("/small", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(smallBody))
	})
	mux.HandleFunc("/bytes/", func(w http.ResponseWriter, r *http.Request) {
		buf, ok := s.bytesBody(strings.TrimPrefix(r.URL.Path, "/bytes/"))
		if !ok {
			http.Error(w, "bad size", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(buf)
	})
	return mux
}

// h3Handler serves the same routes over HTTP/3 (fhttp types).
func (s *server) h3Handler() fhttp.Handler {
	mux := fhttp.NewServeMux()
	mux.HandleFunc("/stats", func(w fhttp.ResponseWriter, r *fhttp.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.statsBody(r.URL.Query().Get("reset") != ""))
	})
	mux.HandleFunc("/small", func(w fhttp.ResponseWriter, r *fhttp.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(smallBody))
	})
	mux.HandleFunc("/bytes/", func(w fhttp.ResponseWriter, r *fhttp.Request) {
		buf, ok := s.bytesBody(strings.TrimPrefix(r.URL.Path, "/bytes/"))
		if !ok {
			w.WriteHeader(fhttp.StatusBadRequest)
			_, _ = w.Write([]byte("bad size\n"))
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(buf)
	})
	return mux
}

// selfSigned returns the DER certificate and key shared by TCP and QUIC.
func selfSigned() ([]byte, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "damned benchmark"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	return der, key, nil
}

func main() {
	httpAddr := flag.String("http", "127.0.0.1:0", "HTTP/1.1 listen address")
	tlsAddr := flag.String("tls", "127.0.0.1:0", "TLS listen address (h2 + http/1.1)")
	h3Addr := flag.String("h3", "127.0.0.1:0", "HTTP/3 listen address (QUIC/UDP)")
	flag.Parse()

	s := &server{bytes: map[int][]byte{}}

	plain, err := net.Listen("tcp", *httpAddr)
	if err != nil {
		log.Fatalf("listen http: %v", err)
	}
	secure, err := net.Listen("tcp", *tlsAddr)
	if err != nil {
		log.Fatalf("listen tls: %v", err)
	}
	udp, err := net.ListenPacket("udp", *h3Addr)
	if err != nil {
		log.Fatalf("listen h3: %v", err)
	}

	out := map[string]string{
		"http":  "http://" + plain.Addr().String(),
		"https": "https://" + secure.Addr().String(),
		"h3":    "https://" + udp.LocalAddr().String(),
	}
	body, _ := json.Marshal(out)
	fmt.Println(string(body))
	_ = os.Stdout.Sync()

	h := s.counted(s.handler())
	plainSrv := &http.Server{
		Handler:           h,
		ConnState:         s.connState,
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(ioDiscard{}, "", 0),
	}
	der, key, err := selfSigned()
	if err != nil {
		log.Fatalf("certificate: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	tlsSrv := &http.Server{
		Handler:           h,
		ConnState:         s.connState,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         tlsCfg,
		ErrorLog:          log.New(ioDiscard{}, "", 0),
	}
	if err := http2.ConfigureServer(tlsSrv, &http2.Server{}); err != nil {
		log.Fatalf("http2: %v", err)
	}

	h3Cert := utls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	h3Srv := &http3.Server{
		TLSConfig: &utls.Config{
			Certificates: []utls.Certificate{h3Cert},
			NextProtos:   []string{"h3"},
			MinVersion:   utls.VersionTLS13,
		},
		QUICConfig: &quic.Config{MaxIdleTimeout: 30 * time.Second},
		Handler:    s.countedH3(s.h3Handler()),
		ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
			s.conns.Add(1)
			return ctx
		},
	}

	go func() {
		if err := plainSrv.Serve(plain); err != nil {
			log.Fatalf("serve http: %v", err)
		}
	}()
	go func() {
		if err := h3Srv.Serve(udp); err != nil {
			log.Fatalf("serve h3: %v", err)
		}
	}()
	if err := tlsSrv.ServeTLS(secure, "", ""); err != nil {
		log.Fatalf("serve tls: %v", err)
	}
}

// ioDiscard drops server-side error logs so the benchmark output stays clean.
type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }
