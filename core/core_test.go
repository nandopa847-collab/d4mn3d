package core

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	fhttp "github.com/bogdanfinn/fhttp"
)

func newTestSession(t *testing.T, profile string) *Session {
	t.Helper()
	verify := false
	s, err := NewSession(SessionConfig{
		Profile:     profile,
		Verify:      &verify,
		HTTPVersion: "1.1",
	})
	if err != nil {
		t.Fatalf("NewSession(%q): %v", profile, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestProfileHasFingerprint(t *testing.T) {
	for _, name := range []string{"chrome_133", "chrome", "firefox", "safari", "ios"} {
		p, err := ProfileByName(name)
		if err != nil {
			t.Fatalf("ProfileByName(%q): %v", name, err)
		}
		if p.HTTP2 == nil {
			t.Fatalf("%s: missing http2 spec", name)
		}
		if len(p.HTTP2.Settings) == 0 {
			t.Fatalf("%s: empty settings", name)
		}
		if len(p.HTTP2.PseudoOrder) == 0 {
			t.Fatalf("%s: empty pseudo header order", name)
		}
		if len(p.HeaderOrder) == 0 {
			t.Fatalf("%s: empty header order", name)
		}
	}

	if _, err := ProfileByName("netscape_4"); err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestHeaderOrderIsCanonicalThenExtras(t *testing.T) {
	s := newTestSession(t, "chrome_133")

	req, err := fhttp.NewRequest("GET", "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.applyHeaders(req, [][2]string{
		{"accept-language", "es-MX,es;q=0.9"},
		{"x-custom", "1"},
	})

	order := req.Header[fhttp.HeaderOrderKey]
	if len(order) == 0 {
		t.Fatal("no header order")
	}
	if order[0] != "sec-ch-ua" {
		t.Fatalf("first header = %q, want sec-ch-ua (%v)", order[0], order)
	}
	if got := req.Header.Get("accept-language"); got != "es-MX,es;q=0.9" {
		t.Fatalf("accept-language = %q", got)
	}
	// The user override must stay in its canonical slot, not jump to the front.
	if order[len(order)-1] != "x-custom" {
		t.Fatalf("last header = %q (%v)", order[len(order)-1], order)
	}
	for i, name := range order {
		if name == "accept-language" && i == 0 {
			t.Fatalf("accept-language moved to the front: %v", order)
		}
	}
}

func TestGetPostRedirectAndCookie(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-method", r.Method)
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte("ok:" + r.Method + ":" + string(body)))
	})
	mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/hello", http.StatusFound)
	})
	mux.HandleFunc("/set", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc123", Path: "/"})
		_, _ = w.Write([]byte("set"))
	})
	mux.HandleFunc("/cookie", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("cookie:" + c.Value))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	s := newTestSession(t, "chrome_133")

	resp, err := s.Do(Request{Method: "GET", URL: srv.URL + "/hello"})
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Status != 200 || string(body) != "ok:GET:" {
		t.Fatalf("GET -> %d %q", resp.Status, body)
	}
	if resp.Proto != "HTTP/1.1" {
		t.Fatalf("proto = %q", resp.Proto)
	}
	if resp.ConnInfo.TLSVersion != "TLS 1.3" {
		t.Fatalf("tls = %q", resp.ConnInfo.TLSVersion)
	}

	post, err := s.Do(Request{
		Method:  "POST",
		URL:     srv.URL + "/hello",
		BodyB64: "aG9sYQ==", // "hola"
		Headers: [][2]string{{"content-type", "text/plain"}},
	})
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	pbody, _ := io.ReadAll(post.Body)
	post.Body.Close()
	if string(pbody) != "ok:POST:hola" {
		t.Fatalf("POST -> %q", pbody)
	}

	redir, err := s.Do(Request{Method: "GET", URL: srv.URL + "/old"})
	if err != nil {
		t.Fatalf("redirect: %v", err)
	}
	io.Copy(io.Discard, redir.Body)
	redir.Body.Close()
	if redir.Status != 200 || !strings.HasSuffix(redir.FinalURL, "/hello") {
		t.Fatalf("redirect -> %d %q", redir.Status, redir.FinalURL)
	}

	// Cookies are the Python layer's job; the core only has to pass the
	// Cookie header through untouched and expose Set-Cookie on responses.
	set, err := s.Do(Request{Method: "GET", URL: srv.URL + "/set"})
	if err != nil {
		t.Fatalf("set cookie: %v", err)
	}
	io.Copy(io.Discard, set.Body)
	set.Body.Close()
	setCookie := ""
	for _, kv := range set.Headers {
		if strings.EqualFold(kv[0], "set-cookie") {
			setCookie = kv[1]
		}
	}
	if setCookie == "" {
		t.Fatalf("set-cookie missing from the response: %v", set.Headers)
	}

	ck, err := s.Do(Request{
		Method:  "GET",
		URL:     srv.URL + "/cookie",
		Headers: [][2]string{{"cookie", "sid=abc123"}},
	})
	if err != nil {
		t.Fatalf("cookie: %v", err)
	}
	ckBody, _ := io.ReadAll(ck.Body)
	ck.Body.Close()
	if ck.Status != 200 || string(ckBody) != "cookie:abc123" {
		t.Fatalf("cookie -> %d %q", ck.Status, ckBody)
	}
}

func TestGzipIsDecoded(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte("hola comprimida"))
		_ = gz.Close()
	}))
	defer srv.Close()

	s := newTestSession(t, "chrome_133")
	resp, err := s.Do(Request{Method: "GET", URL: srv.URL + "/"})
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hola comprimida" {
		t.Fatalf("body = %q", body)
	}
	for _, kv := range resp.Headers {
		if strings.EqualFold(kv[0], "content-encoding") {
			t.Fatal("content-encoding leaked to the caller")
		}
	}
	if resp.Size != -1 {
		t.Fatalf("size after decompression = %d, want -1", resp.Size)
	}
}

func TestSizeWithContentLength(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1234567890"))
	}))
	defer srv.Close()

	s := newTestSession(t, "chrome_133")
	resp, err := s.Do(Request{Method: "GET", URL: srv.URL + "/"})
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.Size != 10 {
		t.Fatalf("size = %d, want 10", resp.Size)
	}
}

func TestInvalidURLIsTyped(t *testing.T) {
	s := newTestSession(t, "chrome_133")
	_, err := s.Do(Request{Method: "GET", URL: "not a url"})
	if err == nil {
		t.Fatal("expected error")
	}
	tf, ok := err.(*Error)
	if !ok || tf.Kind != "invalid_url" {
		t.Fatalf("err = %#v", err)
	}
}

func TestSecCHUAMatchesRealChrome(t *testing.T) {
	// Ground truth captured from real Chrome/Libcurl-Impersonate traffic.
	cases := map[int]string{
		120: `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`,
		124: `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`,
		131: `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
		136: `"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"`,
		142: `"Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99"`,
		146: `"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"`,
		150: `"Not;A=Brand";v="8", "Chromium";v="150", "Google Chrome";v="150"`,
		151: `"Not=A?Brand";v="99", "Google Chrome";v="151", "Chromium";v="151"`,
		152: `"Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152"`,
	}
	for major, want := range cases {
		if got := secCHUA("Google Chrome", major); got != want {
			t.Errorf("secCHUA(%d) = %s, want %s", major, got, want)
		}
	}
}

func TestProfileShuffleAndPlatform(t *testing.T) {
	cases := []struct {
		name, platform string
		shuffle        bool
	}{
		{"chrome_152", "Linux", true},
		{"firefox_148", "Linux", false},
		{"safari_16_0", "macOS", false},
		{"safari_ios_18_5", "iOS", false},
	}
	for _, tc := range cases {
		p, err := ProfileByName(tc.name)
		if err != nil {
			t.Fatalf("ProfileByName(%q): %v", tc.name, err)
		}
		if p.Platform != tc.platform {
			t.Errorf("%s platform = %q, want %q", tc.name, p.Platform, tc.platform)
		}
		if p.ShuffleExtensions != tc.shuffle {
			t.Errorf("%s ShuffleExtensions = %v, want %v", tc.name, p.ShuffleExtensions, tc.shuffle)
		}
	}
	// Old Chromium builds (before Chrome 106) did not permute extensions.
	old, err := ProfileByName("chrome_103")
	if err != nil {
		t.Fatal(err)
	}
	if old.ShuffleExtensions {
		t.Error("chrome_103 must not shuffle extensions")
	}
}

func TestSafariIOSUserAgent(t *testing.T) {
	p, err := ProfileByName("safari_ios_18_5")
	if err != nil {
		t.Fatal(err)
	}
	ua := ""
	for _, kv := range p.DefaultHeaders {
		if kv[0] == "user-agent" {
			ua = kv[1]
		}
	}
	if !strings.HasSuffix(ua, "Version/18.5 Mobile/15E148 Safari/604.1") {
		t.Errorf("iOS UA = %q", ua)
	}
}
