// Command benchserver is the origin used by benchmarks/perf.py.
//
// It serves a tiny fixed body and a parameterised byte stream over HTTP/1.1
// (plain TCP) and over TLS with ALPN h2/http/1.1, so the benchmark can
// separate client overhead from network cost.  It prints the two listen
// addresses as JSON on stdout and then serves until killed.
package main

import (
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
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const smallBody = "hello benchmark"

type server struct {
	bytes map[int][]byte
	conns atomic.Int64
	reqs  atomic.Int64
}

// counted wraps a handler so /stats can report how many requests and
// connections a benchmark actually used (keep-alive reuse included).
func (s *server) counted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.reqs.Add(1)
		next.ServeHTTP(w, r)
	})
}

func (s *server) stats() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("reset") != "" {
			s.conns.Store(0)
			s.reqs.Store(0)
		}
		body, _ := json.Marshal(map[string]int64{
			"connections": s.conns.Load(),
			"requests":    s.reqs.Load(),
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}

func (s *server) connState(_ net.Conn, state http.ConnState) {
	if state == http.StateNew {
		s.conns.Add(1)
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/stats", s.stats())
	mux.HandleFunc("/small", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(smallBody))
	})
	mux.HandleFunc("/bytes/", func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimPrefix(r.URL.Path, "/bytes/")
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 8<<20 {
			http.Error(w, "bad size", http.StatusBadRequest)
			return
		}
		buf, ok := s.bytes[n]
		if !ok {
			buf = make([]byte, n)
			s.bytes[n] = buf
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(buf)
	})
	return mux
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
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
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func main() {
	httpAddr := flag.String("http", "127.0.0.1:0", "HTTP/1.1 listen address")
	tlsAddr := flag.String("tls", "127.0.0.1:0", "TLS listen address (h2 + http/1.1)")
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

	out := map[string]string{
		"http":  "http://" + plain.Addr().String(),
		"https": "https://" + secure.Addr().String(),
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
	cert, err := selfSigned()
	if err != nil {
		log.Fatalf("certificate: %v", err)
	}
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

	go func() {
		if err := plainSrv.Serve(plain); err != nil {
			log.Fatalf("serve http: %v", err)
		}
	}()
	if err := tlsSrv.ServeTLS(secure, "", ""); err != nil {
		log.Fatalf("serve tls: %v", err)
	}
}

// ioDiscard drops server-side error logs so the benchmark output stays clean.
type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }
