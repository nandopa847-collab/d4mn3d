package core

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	fhttp2 "github.com/bogdanfinn/fhttp/http2"
	utls "github.com/bogdanfinn/utls"
)

// SessionConfig is the JSON payload of tf_session_new (CONTRACTS.md §4).
type SessionConfig struct {
	Profile          string      `json:"profile"`
	Proxy            string      `json:"proxy"`
	TimeoutMS        int         `json:"timeout_ms"`
	ConnectTimeoutMS int         `json:"connect_timeout_ms"`
	Verify           *bool       `json:"verify"`
	DefaultHeaders   [][2]string `json:"default_headers"`
	HeaderOrder      []string    `json:"header_order"`
	JA3              string      `json:"ja3"`
	ALPN             []string    `json:"alpn"`
	HTTPVersion      string      `json:"http_version"`
	DisableHTTP2     bool        `json:"disable_http2"`
	// DisableDefaultHeaders sends only what the caller asked for.
	DisableDefaultHeaders bool `json:"disable_default_headers"`
	// CACertFile is an optional PEM bundle used to verify servers instead of
	// the system roots (like requests' verify="/path/to/ca.pem").
	CACertFile string `json:"ca_cert"`
}

// Request is one HTTP call (CONTRACTS.md §1).
type Request struct {
	Method         string      `json:"method"`
	URL            string      `json:"url"`
	Headers        [][2]string `json:"headers"`
	BodyB64        string      `json:"body_b64"`
	TimeoutMS      int         `json:"timeout_ms"`
	AllowRedirects *bool       `json:"allow_redirects"`
	MaxRedirects   int         `json:"max_redirects"`
	Proxy          string      `json:"proxy"`
	HTTPVersion    string      `json:"http_version"`
	Stream         bool        `json:"stream"`
	// OmitHeaders suppresses profile default headers for this request (for
	// example sec-fetch-user after a redirect). User-supplied headers with the
	// same name still win.
	OmitHeaders []string `json:"omit_headers"`
}

// ConnInfo is what the TLS session actually negotiated.
type ConnInfo struct {
	TLSVersion  string `json:"tls_version"`
	CipherSuite string `json:"cipher_suite"`
	ALPN        string `json:"alpn"`
	ServerName  string `json:"server_name"`
	JA3         string `json:"ja3"`
	// Profile is the canonical upstream profile name that dialed the
	// connection (e.g. "chrome_154" even when the user asked for "chrome").
	Profile string `json:"profile"`
}

// Response is one HTTP response, body streamed.
type Response struct {
	Status   int
	Headers  [][2]string
	Body     io.ReadCloser
	FinalURL string
	Proto    string
	ConnInfo ConnInfo
	Size     int64
}

// Session owns one fingerprint and one connection pool.
type Session struct {
	profile *Profile
	cfg     SessionConfig

	verify         bool
	timeout        time.Duration
	connectTimeout time.Duration
	proxyURL       *url.URL
	rootCAs        *x509.CertPool

	headerOrder []string
	defaults    [][2]string
	hasDefaults bool
	mode        string

	connStates sync.Map // host -> utls.ConnectionState (fhttp drops it with DialTLSContext)

	h1     *fhttp.Transport
	h2     *fhttp2.Transport
	client *fhttp.Client
}

// router picks HTTP/2 when the profile has it, then falls back to HTTP/1.1.
type router struct {
	s    *Session
	mode string
}

func (r *router) RoundTrip(req *fhttp.Request) (*fhttp.Response, error) {
	s := r.s
	if r.mode == "1.1" || s.h2 == nil || req.URL.Scheme != "https" {
		return s.h1.RoundTrip(req)
	}
	if r.mode == "2" {
		return s.h2.RoundTrip(req)
	}

	resp, err := s.h2.RoundTrip(req)
	if err == nil {
		return resp, nil
	}
	// Server spoke HTTP/1.1 (or h2 failed before sending): retry on h1.
	if req.GetBody != nil {
		if rc, gerr := req.GetBody(); gerr == nil {
			req.Body = rc
		}
	}
	return s.h1.RoundTrip(req)
}

func msOr(v int, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return time.Duration(v) * time.Millisecond
}

// NewSession builds the transports and the cookie jar.
func NewSession(cfg SessionConfig) (*Session, error) {
	if strings.TrimSpace(cfg.JA3) != "" {
		return nil, &Error{Kind: "unknown", Msg: "custom ja3 is not supported yet; use a profile"}
	}

	profile, err := ProfileByName(cfg.Profile)
	if err != nil {
		return nil, err
	}

	s := &Session{
		profile:        profile,
		cfg:            cfg,
		verify:         true,
		timeout:        msOr(cfg.TimeoutMS, 30*time.Second),
		connectTimeout: msOr(cfg.ConnectTimeoutMS, 10*time.Second),
		headerOrder:    profile.HeaderOrder,
		defaults:       profile.DefaultHeaders,
		hasDefaults:    true,
		mode:           "auto",
	}

	if cfg.Verify != nil {
		s.verify = *cfg.Verify
	}
	if len(cfg.DefaultHeaders) > 0 {
		s.defaults = cfg.DefaultHeaders
		s.hasDefaults = true
	}
	if cfg.DisableDefaultHeaders {
		s.defaults = nil
		s.headerOrder = nil
		s.hasDefaults = false
	}
	if len(cfg.HeaderOrder) > 0 {
		s.headerOrder = lowerAll(cfg.HeaderOrder)
	}
	if cfg.Proxy != "" {
		u, perr := parseProxy(cfg.Proxy)
		if perr != nil {
			return nil, perr
		}
		s.proxyURL = u
	}
	if strings.TrimSpace(cfg.CACertFile) != "" {
		pem, rerr := os.ReadFile(cfg.CACertFile)
		if rerr != nil {
			return nil, &Error{Kind: "unknown", Msg: "ca_cert: " + rerr.Error()}
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, &Error{Kind: "unknown", Msg: "ca_cert: no PEM certificates in " + cfg.CACertFile}
		}
		s.rootCAs = pool
	}

	switch cfg.HTTPVersion {
	case "1.1", "http/1.1":
		s.mode = "1.1"
	case "2", "h2":
		s.mode = "2"
	}
	if cfg.DisableHTTP2 || profile.HTTP2 == nil {
		s.mode = "1.1"
	}

	if err := s.buildTransports(); err != nil {
		return nil, err
	}

	// Cookies are owned by the Python layer: it parses Set-Cookie, applies the
	// jar and sends a single Cookie header per request.  A second jar here
	// would duplicate every cookie on the wire.
	s.client = &fhttp.Client{
		Transport:     &router{s: s, mode: s.mode},
		CheckRedirect: s.checkRedirect(10),
	}
	return s, nil
}

func parseProxy(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, &Error{Kind: "proxy", Msg: "invalid proxy url: " + raw}
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, &Error{Kind: "proxy", Msg: "unsupported proxy scheme: " + u.Scheme}
	}
	return u, nil
}

func (s *Session) buildTransports() error {
	p := s.profile
	utlsCfg := &utls.Config{
		InsecureSkipVerify: !s.verify,
		NextProtos:         p.ALPN,
		RootCAs:            s.rootCAs,
	}

	s.h1 = &fhttp.Transport{
		DialContext:         s.dialRaw,
		DialTLSContext:      s.dialTLS,
		DisableCompression:  true,
		TLSClientConfig:     utlsCfg,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}

	if p.HTTP2 == nil || s.mode == "1.1" {
		return nil
	}

	h2 := &fhttp2.Transport{
		DialTLS: func(network, addr string, _ *utls.Config) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(context.Background(), s.connectTimeout+15*time.Second)
			defer cancel()
			return s.dialTLS(ctx, network, addr)
		},
		TLSClientConfig:    utlsCfg,
		ConnectionFlow:     p.HTTP2.WindowUpdate,
		HeaderPriority:     toH2PriorityParam(p.HTTP2.HeaderPriority),
		InitialStreamID:    p.HTTP2.InitialStreamID,
		HeaderTableSize:    p.HTTP2.HeaderTableSize,
		InitialWindowSize:  p.HTTP2.InitialWindowSize,
		Settings:           map[fhttp2.SettingID]uint32{},
		SettingsOrder:      make([]fhttp2.SettingID, 0, len(p.HTTP2.Settings)),
		PseudoHeaderOrder:  p.HTTP2.PseudoOrder,
		Priorities:         toH2Priorities(p.HTTP2.Priorities),
		PushHandler:        &fhttp2.DefaultPushHandler{},
		DisableCompression: true,
		IdleConnTimeout:    90 * time.Second,
	}
	for _, st := range p.HTTP2.Settings {
		h2.Settings[fhttp2.SettingID(st.ID)] = st.Value
		h2.SettingsOrder = append(h2.SettingsOrder, fhttp2.SettingID(st.ID))
	}
	s.h2 = h2
	return nil
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = strings.ToLower(v)
	}
	return out
}

// connState returns the TLS state recorded for host, if we dialed it.
func (s *Session) connState(host string) (utls.ConnectionState, bool) {
	v, ok := s.connStates.Load(strings.ToLower(host))
	if !ok {
		return utls.ConnectionState{}, false
	}
	st, ok := v.(utls.ConnectionState)
	return st, ok
}

// Close releases idle connections.
func (s *Session) Close() error {
	if s.h1 != nil {
		s.h1.CloseIdleConnections()
	}
	if s.h2 != nil {
		s.h2.CloseIdleConnections()
	}
	return nil
}

func (s *Session) checkRedirect(max int) func(*fhttp.Request, []*fhttp.Request) error {
	return func(req *fhttp.Request, via []*fhttp.Request) error {
		if max > 0 && len(via) >= max {
			return &Error{Kind: "too_many_redirects", Msg: fmt.Sprintf("stopped after %d redirects", max), URL: req.URL.String()}
		}
		if len(via) > 0 {
			prev := via[len(via)-1].URL.Scheme
			if prev == "https" && req.URL.Scheme == "http" {
				return &Error{Kind: "too_many_redirects", Msg: "refusing https -> http redirect", URL: req.URL.String()}
			}
		}
		return nil
	}
}

func (s *Session) clientFor(allow bool, max int) *fhttp.Client {
	if allow && max == 10 {
		return s.client
	}
	clone := *s.client
	if !allow {
		clone.CheckRedirect = func(*fhttp.Request, []*fhttp.Request) error {
			return fhttp.ErrUseLastResponse
		}
	} else {
		clone.CheckRedirect = s.checkRedirect(max)
	}
	return &clone
}
