package core

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/textproto"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
	fhttp "github.com/bogdanfinn/fhttp"
	fhttp2 "github.com/bogdanfinn/fhttp/http2"
	utls "github.com/bogdanfinn/utls"
	"github.com/klauspost/compress/zstd"
)

func toH2PriorityParam(p *HTTP2Priority) *fhttp2.PriorityParam {
	if p == nil {
		return nil
	}
	return &fhttp2.PriorityParam{StreamDep: p.StreamDep, Exclusive: p.Exclusive, Weight: p.Weight}
}

func toH2Priorities(in []HTTP2Priority) []fhttp2.Priority {
	out := make([]fhttp2.Priority, 0, len(in))
	for _, p := range in {
		out = append(out, fhttp2.Priority{
			StreamID: p.StreamID,
			PriorityParam: fhttp2.PriorityParam{
				StreamDep: p.StreamDep,
				Exclusive: p.Exclusive,
				Weight:    p.Weight,
			},
		})
	}
	return out
}

// Do performs one request with a background context.
func (s *Session) Do(req Request) (*Response, error) {
	return s.DoContext(context.Background(), req)
}

// DoContext performs one request; cancelling ctx aborts it, including body reads.
func (s *Session) DoContext(parent context.Context, req Request) (resp *Response, err error) {
	if parent == nil {
		parent = context.Background()
	}
	defer func() {
		if r := recover(); r != nil {
			resp = nil
			err = &Error{Kind: "unknown", Msg: fmt.Sprintf("panic in request: %v", r), URL: req.URL}
		}
	}()

	// A per-request proxy gets its own short-lived session.
	if req.Proxy != "" && req.Proxy != s.cfg.Proxy {
		cfg := s.cfg
		cfg.Proxy = req.Proxy
		clone, cerr := NewSession(cfg)
		if cerr != nil {
			return nil, cerr
		}
		defer clone.Close()
		req.Proxy = ""
		return clone.DoContext(parent, req)
	}

	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" {
		return nil, &Error{Kind: "invalid_url", Msg: "empty url"}
	}
	parsed, perr := url.Parse(rawURL)
	if perr != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, &Error{Kind: "invalid_url", Msg: "invalid url: " + rawURL}
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, &Error{Kind: "invalid_url", Msg: "unsupported scheme: " + parsed.Scheme, URL: rawURL}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	headerMode, modeErr := canonicalHeaderMode(req.Mode)
	if modeErr != nil {
		return nil, &Error{Kind: "unknown", Msg: modeErr.Error(), URL: rawURL}
	}
	hints, disableLowHints, hintErr := s.hintsForRequest(req.ClientHints, parsed)
	if hintErr != nil {
		return nil, &Error{Kind: "unknown", Msg: hintErr.Error(), URL: rawURL}
	}

	var body []byte
	if req.BodyB64 != "" {
		body, err = base64.StdEncoding.DecodeString(req.BodyB64)
		if err != nil {
			return nil, &Error{Kind: "unknown", Msg: "invalid body_b64: " + err.Error(), URL: rawURL}
		}
	}

	timeout := s.timeout
	if req.TimeoutMS > 0 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	connectTimeout := s.connectTimeout
	if req.ConnectTimeoutMS > 0 {
		connectTimeout = time.Duration(req.ConnectTimeoutMS) * time.Millisecond
	}
	parent = withConnectTimeout(parent, connectTimeout)
	ctx, cancel := context.WithCancel(parent)
	control := newRequestControl(parent, cancel, timeout)

	var reader io.Reader
	if req.BodyStream != nil {
		reader = &progressReader{rc: req.BodyStream, onRead: control.touch}
	} else if body != nil {
		reader = &progressReader{rc: io.NopCloser(bytes.NewReader(body)), onRead: control.touch}
	}

	freq, rerr := fhttp.NewRequestWithContext(ctx, method, rawURL, reader)
	if rerr != nil {
		control.stopHeaderTimer()
		cancel()
		return nil, &Error{Kind: "invalid_url", Msg: rerr.Error(), URL: rawURL}
	}
	if req.BodyStream != nil {
		// Streaming upload: ContentLength 0 means unknown (chunked).
		freq.ContentLength = req.ContentLength
		if freq.ContentLength <= 0 {
			freq.ContentLength = -1
		}
	} else if body != nil {
		freq.ContentLength = int64(len(body))
		freq.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}
	}

	s.applyHeadersFor(freq, req.Headers, req.OmitHeaders, headerMode, hints, disableLowHints)

	allow := true
	if req.AllowRedirects != nil {
		allow = *req.AllowRedirects
	}
	max := req.MaxRedirects
	if max <= 0 {
		max = 10
	}
	client := s.clientFor(allow, max)

	mode := s.requestMode(req.HTTPVersion)
	usedAltSvc := false
	if mode == "auto" {
		if entry, ok := s.altSvcFor(parsed); ok {
			mode = "3"
			usedAltSvc = true
			applyAltUsed(freq, entry.authority)
		}
	}
	if mode != s.mode {
		clone := *client
		clone.Transport = &router{s: s, mode: mode}
		client = &clone
	}

	hresp, herr := client.Do(freq)
	control.stopHeaderTimer()
	if herr != nil {
		cancel()
		if usedAltSvc {
			s.altSvc.del(originOf(parsed))
		}
		if control.timedOut.Load() {
			return nil, control.timeoutError("response headers not received in time", herr)
		}
		return nil, control.localError(herr, rawURL)
	}
	respURL := parsed
	if hresp.Request != nil && hresp.Request.URL != nil {
		respURL = hresp.Request.URL
	}
	s.recordAcceptCH(respURL, hresp.Header)
	s.recordAltSvc(respURL, hresp.Header)

	// The body keeps the context alive until closed.
	bodyRC := io.ReadCloser(&cancelOnClose{ReadCloser: hresp.Body, cancel: cancel})
	bodyRC = &idleTimeoutBody{rc: bodyRC, timeout: timeout, control: control, rawURL: rawURL}

	encoding := headerGet(hresp.Header, "content-encoding")
	size := hresp.ContentLength
	decoded, usedEnc := decodeBody(bodyRC, encoding)
	if usedEnc != "" {
		size = -1
	}
	if size < 0 {
		size = -1
	}

	headers := flattenHeaders(hresp.Header)
	if usedEnc != "" {
		headers = dropHeader(headers, "content-encoding")
		headers = dropHeader(headers, "content-length")
	}

	ci := connInfo(hresp.TLS)
	if ci.TLSVersion == "" && parsed.Scheme == "https" {
		if st, ok := s.connState(parsed.Hostname()); ok {
			ci = connInfo(&st)
		}
	}
	ci.Profile = s.profile.Name

	return &Response{
		Status:   hresp.StatusCode,
		Headers:  headers,
		Body:     decoded,
		FinalURL: hresp.Request.URL.String(),
		Proto:    hresp.Proto,
		ConnInfo: ci,
		Size:     size,
	}, nil
}

func (s *Session) requestMode(v string) string {
	if v == "" {
		return s.mode
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "1.1", "http/1.1", "http1", "h1":
		return "1.1"
	case "2", "2.0", "h2", "http/2", "http/2.0":
		if s.profile.HTTP2 == nil {
			return "1.1"
		}
		return "2"
	case "3", "3.0", "h3", "http/3", "http/3.0":
		return "3"
	case "3only", "h3only", "http/3only", "http/3-only":
		return "3only"
	}
	return s.mode
}

// headerPlan is a per-session, read-only view of the profile's default headers.
type headerPlan struct {
	order         []string            // canonical order, lower-case
	extra         []string            // default headers that headerOrder does not list
	defaults      map[string][]string // lower-case name -> value
	canon         map[string]string   // lower-case name -> canonical form
	pseudo        []string            // HTTP/2 pseudo-header order, if any
	template      fhttp.Header        // headers for a request without overrides
	templateOrder []string            // header order matching template
}

func buildHeaderPlan(profile *Profile, order []string, defaults [][2]string) *headerPlan {
	if len(order) == 0 && len(defaults) == 0 {
		return nil
	}
	p := &headerPlan{
		defaults: make(map[string][]string, len(defaults)),
		canon:    make(map[string]string, len(defaults)+len(order)+8),
	}
	listed := make(map[string]bool, len(order))
	p.order = make([]string, 0, len(order))
	for _, name := range order {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "" {
			continue
		}
		p.order = append(p.order, lower)
		listed[lower] = true
		p.canon[lower] = canonHeader(lower)
	}
	for _, kv := range defaults {
		if len(kv) < 2 {
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(kv[0]))
		if lower == "" {
			continue
		}
		p.defaults[lower] = []string{kv[1]}
		if _, ok := p.canon[lower]; !ok {
			p.canon[lower] = canonHeader(lower)
		}
		if !listed[lower] {
			p.extra = append(p.extra, lower)
		}
	}
	if profile != nil && profile.HTTP2 != nil && len(profile.HTTP2.PseudoOrder) > 0 {
		p.pseudo = append([]string(nil), profile.HTTP2.PseudoOrder...)
	}
	p.template = make(fhttp.Header, len(p.defaults)+2)
	p.templateOrder = make([]string, 0, len(p.order)+len(p.extra))
	for _, name := range p.order {
		vals, ok := p.defaults[name]
		if !ok {
			continue
		}
		p.template[p.canon[name]] = vals
		p.templateOrder = append(p.templateOrder, name)
	}
	for _, name := range p.extra {
		canon := p.canon[name]
		if _, ok := p.template[canon]; ok {
			continue
		}
		p.template[canon] = p.defaults[name]
		p.templateOrder = append(p.templateOrder, name)
	}
	return p
}

func (p *headerPlan) canonical(name string) string {
	// With default_headers=False there is no plan; user headers are canonicalized.
	if p != nil {
		if c, ok := p.canon[name]; ok {
			return c
		}
	}
	return canonHeader(name)
}

// applyHeaders applies the profile's header order, then user headers.
func (s *Session) applyHeaders(freq *fhttp.Request, headers [][2]string, omit []string) {
	s.applyHeadersFor(freq, headers, omit, "navigate", nil, false)
}

func (s *Session) planForMode(mode string) *headerPlan {
	if mode == "" || mode == "navigate" {
		return s.plan
	}
	if !s.profileDefaults || !s.hasDefaults || s.profile == nil {
		return s.plan
	}
	if cached, ok := s.modePlans.Load(mode); ok {
		return cached.(*headerPlan)
	}
	pairs, order := defaultsForMode(s.profile, mode)
	if s.customOrder {
		order = s.headerOrder
	}
	plan := buildHeaderPlan(s.profile, order, pairs)
	s.modePlans.Store(mode, plan)
	return plan
}

func (s *Session) applyHeadersFor(freq *fhttp.Request, headers [][2]string, omit []string, mode string, hints map[string]string, disableLowHints bool) {
	plan := s.planForMode(mode)
	if plan != nil && len(headers) == 0 && len(omit) == 0 && len(hints) == 0 && !disableLowHints {
		hdr := make(fhttp.Header, len(plan.template)+2)
		for name, vals := range plan.template {
			hdr[name] = vals
		}
		order := make([]string, len(plan.templateOrder), len(plan.templateOrder)+1)
		copy(order, plan.templateOrder)
		hdr[fhttp.HeaderOrderKey] = order
		if len(plan.pseudo) > 0 {
			hdr[fhttp.PHeaderOrderKey] = plan.pseudo
		}
		freq.Header = hdr
		return
	}
	if disableLowHints {
		omit = append(append([]string(nil), omit...), "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform")
	}
	userVals := make(map[string][]string, len(headers))
	userOrder := make([]string, 0, len(headers))
	for _, kv := range headers {
		if len(kv) < 2 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(kv[0]))
		if name == "" || name == "content-length" {
			continue
		}
		if _, seen := userVals[name]; !seen {
			userOrder = append(userOrder, name)
		}
		userVals[name] = append(userVals[name], kv[1])
	}

	if host := userVals["host"]; len(host) > 0 {
		freq.Host = host[0]
		delete(userVals, "host")
	}

	// omitted is only used when a redirect drops headers.
	var omitted map[string]bool
	if len(omit) > 0 {
		omitted = make(map[string]bool, len(omit))
		for _, name := range omit {
			if n := strings.ToLower(strings.TrimSpace(name)); n != "" {
				omitted[n] = true
			}
		}
	}
	drop := func(name string) bool { return omitted != nil && omitted[name] }

	hdr := make(fhttp.Header, len(userVals)+8)
	order := make([]string, 0, len(userOrder)+8)

	if plan != nil {
		for _, name := range plan.order {
			if vals, ok := userVals[name]; ok {
				hdr[plan.canonical(name)] = vals
				delete(userVals, name)
				order = append(order, name)
				continue
			}
			if vals, ok := plan.defaults[name]; ok && !drop(name) {
				hdr[plan.canonical(name)] = vals
				order = append(order, name)
			}
		}
	}

	for _, name := range userOrder {
		vals, ok := userVals[name]
		if !ok {
			continue
		}
		hdr[plan.canonical(name)] = vals
		delete(userVals, name)
		order = append(order, name)
	}

	if plan != nil {
		for _, name := range plan.extra {
			if _, ok := hdr[plan.canonical(name)]; ok || drop(name) {
				continue
			}
			hdr[plan.canonical(name)] = plan.defaults[name]
			order = append(order, name)
		}
	}

	if len(hints) > 0 {
		insertAt := -1
		for i, name := range order {
			if name == "sec-ch-ua-platform" {
				insertAt = i + 1
				break
			}
		}
		if insertAt < 0 {
			for i, name := range order {
				if name == "sec-ch-ua" {
					insertAt = i + 1
					break
				}
			}
		}
		if insertAt < 0 {
			insertAt = len(order)
		}
		for _, token := range chromeHintTokens {
			name := "sec-ch-ua-" + token
			value, ok := hints[name]
			if !ok || drop(name) {
				continue
			}
			canon := canonHeader(name)
			if plan != nil {
				canon = plan.canonical(name)
			}
			if _, exists := hdr[canon]; exists {
				continue
			}
			hdr[canon] = []string{value}
			order = append(order, "")
			copy(order[insertAt+1:], order[insertAt:])
			order[insertAt] = name
			insertAt++
		}
	}

	hdr[fhttp.HeaderOrderKey] = order
	if plan != nil && len(plan.pseudo) > 0 {
		hdr[fhttp.PHeaderOrderKey] = plan.pseudo
	}

	freq.Header = hdr
}

func canonHeader(name string) string {
	return textproto.CanonicalMIMEHeaderKey(name)
}

func headerGet(h fhttp.Header, name string) string {
	if v := h[canonHeader(name)]; len(v) > 0 {
		return v[0]
	}
	if v := h[name]; len(v) > 0 {
		return v[0]
	}
	for key, values := range h {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

func flattenHeaders(h fhttp.Header) [][2]string {
	names := make([]string, 0, len(h))
	for name := range h {
		if strings.HasPrefix(name, "Header-Order") || strings.HasPrefix(name, "PHeader-Order") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([][2]string, 0, len(names))
	for _, name := range names {
		for _, v := range h[name] {
			out = append(out, [2]string{strings.ToLower(name), v})
		}
	}
	return out
}

func dropHeader(headers [][2]string, name string) [][2]string {
	out := headers[:0]
	for _, kv := range headers {
		if strings.EqualFold(kv[0], name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func connInfo(state *utls.ConnectionState) ConnInfo {
	if state == nil {
		return ConnInfo{}
	}
	return ConnInfo{
		TLSVersion:  tlsVersionName(state.Version),
		CipherSuite: utls.CipherSuiteName(state.CipherSuite),
		ALPN:        state.NegotiatedProtocol,
		ServerName:  state.ServerName,
		Resumed:     state.DidResume,
		ECH:         state.ECHAccepted,
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case utls.VersionTLS13:
		return "TLS 1.3"
	case utls.VersionTLS12:
		return "TLS 1.2"
	case utls.VersionTLS11:
		return "TLS 1.1"
	case utls.VersionTLS10:
		return "TLS 1.0"
	}
	return "unknown"
}

// cancelOnClose releases the request context when the body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
	once   bool
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	if !c.once {
		c.once = true
		c.cancel()
	}
	return err
}

type multiCloser struct {
	r       io.Reader
	closers []io.Closer
	body    io.ReadCloser
}

func (m *multiCloser) Read(p []byte) (int, error) { return m.r.Read(p) }

func (m *multiCloser) Close() error {
	var first error
	for _, c := range m.closers {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	if err := m.body.Close(); err != nil && first == nil {
		first = err
	}
	return first
}

// decodeBody applies content-encoding decoders in reverse order.
func decodeBody(body io.ReadCloser, encoding string) (io.ReadCloser, string) {
	if encoding == "" {
		return body, ""
	}
	var encs []string
	for _, part := range strings.Split(encoding, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" && part != "identity" {
			encs = append(encs, part)
		}
	}
	if len(encs) == 0 {
		return body, ""
	}

	var r io.Reader = body
	var closers []io.Closer

	for i := len(encs) - 1; i >= 0; i-- {
		switch encs[i] {
		case "gzip", "x-gzip":
			gz, err := gzip.NewReader(r)
			if err != nil {
				return body, ""
			}
			r = gz
			closers = append(closers, gz)
		case "deflate":
			zr, err := zlib.NewReader(r)
			if err != nil {
				return body, ""
			}
			r = zr
			closers = append(closers, zr)
		case "br":
			r = brotli.NewReader(r)
		case "zstd":
			zr, err := zstd.NewReader(r)
			if err != nil {
				return body, ""
			}
			rc := zr.IOReadCloser()
			r = rc
			closers = append(closers, rc)
		default:
			return body, ""
		}
	}

	return &multiCloser{r: r, closers: closers, body: body}, strings.Join(encs, ",")
}
