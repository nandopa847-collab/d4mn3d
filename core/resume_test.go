package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestSessionResumption(t *testing.T) {
	profiles := []string{
		"chrome_155",
		"firefox_155",
		"safari_26_0",
		"safari_26_0_1",
		"safari_ios_27_0",
	}

	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			var mu sync.Mutex
			var resumed []bool
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				resumed = append(resumed, r.TLS != nil && r.TLS.DidResume)
				mu.Unlock()
				_, _ = w.Write([]byte("ok"))
			})
			srv := httptest.NewUnstartedServer(mux)
			srv.Config.SetKeepAlivesEnabled(false)
			srv.StartTLS()
			defer srv.Close()

			get := func(s *Session) *Response {
				t.Helper()
				resp, err := s.Do(Request{Method: "GET", URL: srv.URL + "/"})
				if err != nil {
					t.Fatalf("GET: %v", err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.Status != 200 || string(body) != "ok" {
					t.Fatalf("GET -> %d %q", resp.Status, body)
				}
				if resp.ConnInfo.TLSVersion != "TLS 1.3" {
					t.Fatalf("tls version = %q, want TLS 1.3", resp.ConnInfo.TLSVersion)
				}
				return resp
			}

			s := newTestSession(t, profile)
			first := get(s)
			second := get(s)
			if first.ConnInfo.Resumed {
				t.Fatal("first connection unexpectedly resumed")
			}
			if !second.ConnInfo.Resumed {
				t.Fatal("second connection did not resume")
			}

			// The cache belongs to the session, not the process.
			fresh := newTestSession(t, profile)
			if get(fresh).ConnInfo.Resumed {
				t.Fatal("fresh session reused another session's cache")
			}

			mu.Lock()
			defer mu.Unlock()
			want := []bool{false, true, false}
			if len(resumed) != len(want) {
				t.Fatalf("handshakes = %v, want %v", resumed, want)
			}
			for i := range want {
				if resumed[i] != want[i] {
					t.Fatalf("handshakes = %v, want %v", resumed, want)
				}
			}
		})
	}
}

func TestSessionResumptionHTTP2(t *testing.T) {
	var mu sync.Mutex
	var resumed []bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		resumed = append(resumed, r.TLS != nil && r.TLS.DidResume)
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.Config.SetKeepAlivesEnabled(false)
	srv.StartTLS()
	defer srv.Close()

	verify := false
	s, err := NewSession(SessionConfig{
		Profile: "chrome_155",
		Verify:  &verify, // HTTP/2 auto
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	get := func() *Response {
		t.Helper()
		resp, err := s.Do(Request{Method: "GET", URL: srv.URL + "/"})
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Status != 200 || string(body) != "ok" {
			t.Fatalf("GET -> %d %q", resp.Status, body)
		}
		return resp
	}
	if get().ConnInfo.Resumed {
		t.Fatal("first connection unexpectedly resumed")
	}
	if !get().ConnInfo.Resumed {
		t.Fatal("second HTTP/2 connection did not resume")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(resumed) != 2 || resumed[0] || !resumed[1] {
		t.Fatalf("resumed = %v, want [false true]", resumed)
	}
}

func TestSessionResumptionHTTP3(t *testing.T) {
	srv := newH3TestServer(t)
	s := h3SessionForTest(t, "chrome_155", "3only")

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
		if resp.ConnInfo.ALPN != "h3" || resp.ConnInfo.TLSVersion != "TLS 1.3" {
			t.Fatalf("conn info = %+v", resp.ConnInfo)
		}
		return resp
	}

	if get().ConnInfo.Resumed {
		t.Fatal("first HTTP/3 connection unexpectedly resumed")
	}
	// Drop the QUIC connection but keep the session's TLS cache.
	_ = s.h3.Close()
	s.h3Dialer.closeAll()
	if err := s.buildH3Transport(); err != nil {
		t.Fatalf("rebuild h3 transport: %v", err)
	}
	if !get().ConnInfo.Resumed {
		t.Fatal("second HTTP/3 connection did not resume")
	}
}
