package core

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func BenchmarkDoH1KeepAlive(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          "chrome_155",
		Verify:           &verify,
		HTTPVersion:      "1.1",
		ConnectTimeoutMS: 2000,
		TimeoutMS:        5000,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()

	for i := 0; i < 100; i++ {
		resp, err := s.Do(Request{Method: "GET", URL: srv.URL + "/small"})
		if err != nil {
			b.Fatal(err)
		}
		_ = resp.Body.Close()
	}

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		resp, err := s.Do(Request{Method: "GET", URL: fmt.Sprintf("%s/small?%d", srv.URL, i)})
		if err != nil {
			b.Fatal(err)
		}
		_ = resp.Body.Close()
	}
}
