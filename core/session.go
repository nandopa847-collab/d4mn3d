package core

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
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
	"github.com/bogdanfinn/quic-go-utls"
	"github.com/bogdanfinn/quic-go-utls/http3"
	utls "github.com/bogdanfinn/utls"
)

// SessionConfig is the JSON payload of damned_session_new (CONTRACTS.md §4).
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
	// CACertFile is an optional PEM bundle used instead of the system roots.
	CACertFile string `json:"ca_cert"`
	// ECH enables Encrypted Client Hello on profiles that offer it.
	ECH bool `json:"ech"`
	// DOH is the HTTPS endpoint used to resolve HTTPS/SVCB records.
	DOH string `json:"doh"`
	// ECHConfigB64 is an optional base64 ECHConfigList that skips DoH.
	ECHConfigB64 string `json:"ech_config_b64"`
}

// Request is one HTTP call (CONTRACTS.md §1).
type Request struct {
	Method           string      `json:"method"`
	URL              string      `json:"url"`
	Headers          [][2]string `json:"headers"`
	BodyB64          string      `json:"body_b64"`
	TimeoutMS        int         `json:"timeout_ms"`
	ConnectTimeoutMS int         `json:"connect_timeout_ms"`
	AllowRedirects   *bool       `json:"allow_redirects"`
	MaxRedirects     int         `json:"max_redirects"`
	Proxy            string      `json:"proxy"`
	HTTPVersion      string      `json:"http_version"`
	Stream           bool        `json:"stream"`
	// CancelID lets the bridge cancel this request from another thread.
	CancelID string `json:"cancel_id"`
	// ContentLength is set for streaming uploads (0 means unknown length).
	ContentLength int64 `json:"content_length"`
	// HTTPVersion on the request is a transport choice; this is the header preset.
	Mode        string `json:"mode"`
	ClientHints string `json:"client_hints"`
	// BodyStream is an upload pipe installed by the bridge (never JSON).
	BodyStream io.ReadCloser `json:"-"`
	// OmitHeaders suppresses profile defaults for this request.
	OmitHeaders []string `json:"omit_headers"`
}

// ConnInfo is what the TLS session actually negotiated.
type ConnInfo struct {
	TLSVersion  string `json:"tls_version"`
	CipherSuite string `json:"cipher_suite"`
	ALPN        string `json:"alpn"`
	ServerName  string `json:"server_name"`
	JA3         string `json:"ja3"`
	// Profile is the canonical profile name that dialed the connection.
	Profile string `json:"profile"`
	// Resumed is true when the handshake reused a cached PSK or ticket.
	Resumed bool `json:"resumed"`
	// ECH is true when Encrypted Client Hello was accepted by the server.
	ECH bool `json:"ech"`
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
	tlsCache       utls.ClientSessionCache
	h3Cache        utls.ClientSessionCache

	ech           bool
	dohURL        string
	echConfigList []byte
	echMu         sync.Mutex
	echCache      map[string]echCacheEntry

	headerOrder     []string
	defaults        [][2]string
	hasDefaults     bool
	profileDefaults bool
	customOrder     bool
	plan            *headerPlan
	modePlans       sync.Map // header mode -> *headerPlan
	mode            string

	acceptMu sync.Mutex
	acceptCH map[string]map[string]bool // origin -> accepted client hint tokens

	altSvc *altSvcCache // origin -> HTTP/3 alternative service

	connStates sync.Map // host -> utls.ConnectionState (fhttp drops it with DialTLSContext)

	transportMu sync.Mutex
	closed      bool

	h1       *fhttp.Transport
	h2       *fhttp2.Transport
	h2Ready  bool
	h3       *http3.Transport
	h3Dialer *h3Dialer
	h3Err    error
	h3Ready  bool
	client   *fhttp.Client
}

// router picks HTTP/2 when the profile has it, then falls back to HTTP/1.1.
type router struct {
	s    *Session
	mode string
}

func (r *router) RoundTrip(req *fhttp.Request) (*fhttp.Response, error) {
	s := r.s
	tlsURL := req.URL.Scheme == "https"
	switch r.mode {
	case "1.1":
		return s.roundTripH1(req)
	case "2":
		if !tlsURL {
			return s.roundTripH1(req)
		}
		h2, err := s.ensureH2()
		if err != nil {
			return nil, err
		}
		if h2 == nil {
			return s.roundTripH1(req)
		}
		return h2.RoundTrip(req)
	case "3", "3only":
		if !tlsURL {
			if r.mode == "3only" {
				return nil, &Error{Kind: "invalid_url", Msg: "http3: only https URLs are supported", URL: req.URL.String()}
			}
			return s.roundTripH1(req)
		}
		resp, err := s.roundTripH3(req)
		if err == nil {
			return resp, nil
		}
		if r.mode == "3only" || req.Context().Err() != nil {
			return nil, err
		}
		if req.Body != nil && req.GetBody == nil {
			// The body was consumed by the H3 attempt and cannot be replayed.
			return nil, err
		}
		// Fall back to the same proxy's TCP path if HTTP/3 fails early.
		h2, herr := s.ensureH2()
		if herr != nil {
			return nil, herr
		}
		if h2 != nil {
			resp, err = h2.RoundTrip(req)
			if err == nil {
				return resp, nil
			}
			if req.Body != nil && req.GetBody == nil {
				return nil, err
			}
			if req.GetBody != nil {
				if rc, gerr := req.GetBody(); gerr == nil {
					req.Body = rc
				}
			}
		}
		return s.roundTripH1(req)
	}

	if !tlsURL {
		return s.roundTripH1(req)
	}
	h2, err := s.ensureH2()
	if err != nil {
		return nil, err
	}
	if h2 == nil {
		return s.roundTripH1(req)
	}
	resp, err := h2.RoundTrip(req)
	if err == nil {
		return resp, nil
	}
	// Retry on HTTP/1.1 only when the body can be replayed.
	if req.Body != nil && req.GetBody == nil {
		return nil, err
	}
	if req.GetBody != nil {
		if rc, gerr := req.GetBody(); gerr == nil {
			req.Body = rc
		}
	}
	return s.roundTripH1(req)
}

func (s *Session) roundTripH1(req *fhttp.Request) (*fhttp.Response, error) {
	h1, err := s.ensureH1()
	if err != nil {
		return nil, err
	}
	return h1.RoundTrip(req)
}

// roundTripH3 attempts the request over QUIC/HTTP/3.
func (s *Session) roundTripH3(req *fhttp.Request) (*fhttp.Response, error) {
	h3, dialer, err := s.ensureH3()
	if err != nil {
		return nil, err
	}
	hreq := new(fhttp.Request)
	*hreq = *req
	host := strings.ToLower(req.URL.Hostname())
	if req.Body == nil && !dialer.zeroRTTDisabled(host) {
		// Idempotent requests may ride on 0-RTT when a QUIC ticket is cached;
		// the client rewrites the method back to GET/HEAD before sending.
		switch req.Method {
		case "GET":
			hreq.Method = http3.MethodGet0RTT
		case "HEAD":
			hreq.Method = http3.MethodHead0RTT
		}
	}
	if req.Header != nil {
		hreq.Header = req.Header.Clone()
	} else {
		hreq.Header = fhttp.Header{}
	}
	if _, ok := hreq.Header["User-Agent"]; !ok {
		// Avoid leaking quic-go's default User-Agent.
		hreq.Header["User-Agent"] = []string{""}
	}
	if req.Body != nil && req.GetBody != nil {
		rc, gerr := req.GetBody()
		if gerr != nil {
			return nil, gerr
		}
		hreq.Body = rc
	}
	hresp, err := h3.RoundTrip(hreq)
	if err != nil && errors.Is(err, quic.Err0RTTRejected) && hreq.Method != req.Method {
		// The server rejected early data: remember it for this host and retry
		// once at 1-RTT without sending the request in 0-RTT.
		dialer.disable0RTT(host)
		hreq.Method = req.Method
		hresp, err = h3.RoundTrip(hreq)
	}
	if err != nil {
		return nil, err
	}
	if hresp.TLS != nil {
		s.connStates.Store(strings.ToLower(req.URL.Hostname()), *hresp.TLS)
	}
	return hresp, nil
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
		profile:         profile,
		cfg:             cfg,
		verify:          true,
		timeout:         msOr(cfg.TimeoutMS, 30*time.Second),
		connectTimeout:  msOr(cfg.ConnectTimeoutMS, 10*time.Second),
		headerOrder:     profile.HeaderOrder,
		defaults:        profile.DefaultHeaders,
		hasDefaults:     true,
		profileDefaults: true,
		mode:            "auto",
		acceptCH:        make(map[string]map[string]bool),
		altSvc:          newAltSvcCache(),
		tlsCache:        utls.NewLRUClientSessionCache(64),
		h3Cache:         utls.NewLRUClientSessionCache(64),
		dohURL:          defaultDOHURL,
		echCache:        make(map[string]echCacheEntry),
	}

	if cfg.Verify != nil {
		s.verify = *cfg.Verify
	}
	if len(cfg.DefaultHeaders) > 0 {
		s.defaults = cfg.DefaultHeaders
		s.hasDefaults = true
		s.profileDefaults = false
	}
	if cfg.DisableDefaultHeaders {
		s.defaults = nil
		s.headerOrder = nil
		s.hasDefaults = false
		s.profileDefaults = false
	}
	if len(cfg.HeaderOrder) > 0 {
		s.headerOrder = lowerAll(cfg.HeaderOrder)
		s.customOrder = true
	}
	s.plan = buildHeaderPlan(s.profile, s.headerOrder, s.defaults)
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
	if doh := strings.TrimSpace(cfg.DOH); doh != "" {
		s.dohURL = doh
	}
	if cfg.ECH {
		if raw := strings.TrimSpace(cfg.ECHConfigB64); raw != "" {
			data, derr := base64.StdEncoding.DecodeString(raw)
			if derr != nil {
				return nil, &Error{Kind: "unknown", Msg: "ech_config: invalid base64"}
			}
			if !validECHConfigList(data) {
				return nil, &Error{Kind: "unknown", Msg: "ech_config: invalid ECHConfigList"}
			}
			s.echConfigList = data
		}
		s.ech = profile.ECH
	}

	switch strings.ToLower(strings.TrimSpace(cfg.HTTPVersion)) {
	case "1", "1.1", "http/1.1", "http1", "h1":
		s.mode = "1.1"
	case "2", "2.0", "http/2", "http/2.0", "h2":
		s.mode = "2"
	case "3", "3.0", "http/3", "http/3.0", "h3":
		s.mode = "3"
	case "3only", "h3only", "http/3only", "http/3-only":
		s.mode = "3only"
	}
	if s.mode != "3" && s.mode != "3only" && (cfg.DisableHTTP2 || profile.HTTP2 == nil) {
		s.mode = "1.1"
	}

	// Cookies are handled by the Python layer.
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

func (s *Session) tlsConfig() *utls.Config {
	return &utls.Config{
		InsecureSkipVerify: !s.verify,
		NextProtos:         s.profile.ALPN,
		RootCAs:            s.rootCAs,
		ClientSessionCache: s.tlsCache,
		OmitEmptyPsk:       true,
		AlwaysIncludePSK:   true,
	}
}

func (s *Session) ensureH1() (*fhttp.Transport, error) {
	s.transportMu.Lock()
	defer s.transportMu.Unlock()
	if s.h1 == nil {
		if s.closed {
			return nil, &Error{Kind: "unknown", Msg: "session is closed"}
		}
		s.initH1Transport()
	}
	return s.h1, nil
}

func (s *Session) initH1Transport() {
	s.h1 = &fhttp.Transport{
		DialContext:         s.dialRaw,
		DialTLSContext:      s.dialTLS,
		DisableCompression:  true,
		TLSClientConfig:     s.tlsConfig(),
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}
}

func (s *Session) ensureH2() (*fhttp2.Transport, error) {
	if s.profile.HTTP2 == nil || s.mode == "1.1" {
		return nil, nil
	}
	s.transportMu.Lock()
	defer s.transportMu.Unlock()
	if !s.h2Ready {
		if s.closed {
			return nil, &Error{Kind: "unknown", Msg: "session is closed"}
		}
		s.initH2Transport()
		s.h2Ready = true
	}
	return s.h2, nil
}

func (s *Session) initH2Transport() {
	p := s.profile
	h2 := &fhttp2.Transport{
		DialTLS: func(network, addr string, _ *utls.Config) (net.Conn, error) {
			ctx := withConnectTimeout(context.Background(), s.connectTimeout)
			return s.dialTLS(ctx, network, addr)
		},
		TLSClientConfig:    s.tlsConfig(),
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
	s.transportMu.Lock()
	s.closed = true
	h1, h2, h3, dialer := s.h1, s.h2, s.h3, s.h3Dialer
	s.transportMu.Unlock()
	if h1 != nil {
		h1.CloseIdleConnections()
	}
	if h2 != nil {
		h2.CloseIdleConnections()
	}
	if h3 != nil {
		_ = h3.Close()
	}
	if dialer != nil {
		dialer.closeAll()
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
