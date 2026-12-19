package core

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
)

const (
	wsGUID           = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxMessageSize = 64 << 20
	wsMaxRedirects   = 10

	wsOpContinuation byte = 0x0
	wsOpText         byte = 0x1
	wsOpBinary       byte = 0x2
	wsOpClose        byte = 0x8
	wsOpPing         byte = 0x9
	wsOpPong         byte = 0xA
)

// WebSocketConfig is the JSON payload of damned_ws_open.
type WebSocketConfig struct {
	URL              string      `json:"url"`
	Headers          [][2]string `json:"headers"`
	TimeoutMS        int         `json:"timeout_ms"`
	ConnectTimeoutMS int         `json:"connect_timeout_ms"`
	Proxy            string      `json:"proxy"`
	ProxyOverride    bool        `json:"proxy_override"`
	OmitHeaders      []string    `json:"omit_headers"`
	Compression      *bool       `json:"compression"`
	// FollowRedirects nil/true sigue 301/302/303/307/308; false devuelve
	// kind "redirect" con Status y Location para que el llamante decida.
	FollowRedirects *bool `json:"follow_redirects"`
	MaxRedirects    int   `json:"max_redirects"`
}

// WebSocketInfo describes the handshake response and negotiated connection.
type WebSocketInfo struct {
	Status      int         `json:"status"`
	Headers     [][2]string `json:"headers"`
	URL         string      `json:"url"`
	Conn        ConnInfo    `json:"conn"`
	Compression bool        `json:"compression"`
	Extensions  []string    `json:"extensions,omitempty"`
}

// WebSocket is an open WebSocket connection (RFC 6455).
type WebSocket struct {
	conn net.Conn
	br   *bufio.Reader
	url  string
	info WebSocketInfo
	comp *wsCompression

	readMu    sync.Mutex
	writeMu   sync.Mutex
	stateMu   sync.Mutex
	closed    bool
	closeSent bool
}

// wsTarget es un destino ws:// o wss:// ya validado.
type wsTarget struct {
	url    *url.URL
	text   string
	scheme string
	host   string
	port   string
	addr   string
}

// wsHop es el resultado de un intento de handshake: o un WebSocket abierto
// (ws != nil) o una redirección HTTP con su Location.
type wsHop struct {
	ws       *WebSocket
	status   int
	location string
}

func parseWebSocketTarget(raw string) (*wsTarget, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return nil, &Error{Kind: "invalid_url", Msg: "invalid websocket url: " + raw, URL: raw}
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, &Error{Kind: "invalid_url", Msg: "unsupported websocket scheme: " + scheme, URL: raw}
	}
	parsed.Scheme = scheme
	host := parsed.Hostname()
	if host == "" {
		return nil, &Error{Kind: "invalid_url", Msg: "websocket url has no host", URL: raw}
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return &wsTarget{
		url:    parsed,
		text:   raw,
		scheme: scheme,
		host:   host,
		port:   port,
		addr:   net.JoinHostPort(host, port),
	}, nil
}

func wsRedirectStatus(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// wsOrigin normaliza esquema, host y puerto efectivo para comparar orígenes.
func wsOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func dropHeaderPairs(pairs [][2]string, names ...string) [][2]string {
	drop := make(map[string]bool, len(names))
	for _, name := range names {
		drop[strings.ToLower(name)] = true
	}
	out := make([][2]string, 0, len(pairs))
	for _, kv := range pairs {
		if !drop[strings.ToLower(kv[0])] {
			out = append(out, kv)
		}
	}
	return out
}

// wsRetryable solo admite reintentar fallos de transporte (EOF, reset, etc.)
// antes del 101. TLS, proxy, timeout y respuestas HTTP de error no se reintentan.
func wsRetryable(err error) bool {
	ce, ok := err.(*Error)
	if !ok || ce.Kind != "connect" || ce.Cause == nil {
		return false
	}
	msg := strings.ToLower(ce.Msg)
	for _, token := range []string{"certificate", "x509", "tls", "proxy", "timeout", "no such host"} {
		if strings.Contains(msg, token) {
			return false
		}
	}
	return true
}

// DialWebSocket opens a WebSocket using the session's TLS fingerprint,
// profile headers, proxy and timeout settings.
func (s *Session) DialWebSocket(parent context.Context, cfg WebSocketConfig) (*WebSocket, error) {
	if parent == nil {
		parent = context.Background()
	}
	rawURL := strings.TrimSpace(cfg.URL)
	first, err := parseWebSocketTarget(rawURL)
	if err != nil {
		return nil, err
	}

	target := s
	var temporary *Session
	if cfg.Proxy != s.cfg.Proxy && (cfg.ProxyOverride || cfg.Proxy != "") {
		sc := s.cfg
		sc.Proxy = cfg.Proxy
		clone, cerr := NewSession(sc)
		if cerr != nil {
			return nil, cerr
		}
		temporary = clone
		target = clone
	}
	if temporary != nil {
		defer temporary.Close()
	}

	timeout := s.timeout
	if cfg.TimeoutMS > 0 {
		timeout = time.Duration(cfg.TimeoutMS) * time.Millisecond
	}
	connectTimeout := s.connectTimeout
	if cfg.ConnectTimeoutMS > 0 {
		connectTimeout = time.Duration(cfg.ConnectTimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	ctx = withConnectTimeout(ctx, connectTimeout)

	follow := cfg.FollowRedirects == nil || *cfg.FollowRedirects
	maxRedirects := cfg.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = wsMaxRedirects
	}
	compressionEnabled := cfg.Compression == nil || *cfg.Compression

	headers := append([][2]string(nil), cfg.Headers...)
	omit := append([]string(nil), cfg.OmitHeaders...)
	omit = append(omit,
		"accept", "upgrade-insecure-requests",
		"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
		"priority", "te",
	)

	current := first
	for redirects := 0; ; {
		hop, herr := target.wsHandshake(ctx, current, headers, omit, timeout, compressionEnabled)
		if herr != nil {
			return nil, herr
		}
		if hop.ws != nil {
			return hop.ws, nil
		}
		if !follow {
			return nil, &Error{
				Kind:     "redirect",
				Msg:      fmt.Sprintf("websocket handshake redirect: HTTP %d", hop.status),
				URL:      current.text,
				Status:   hop.status,
				Location: hop.location,
			}
		}
		if redirects >= maxRedirects {
			return nil, &Error{Kind: "too_many_redirects", Msg: fmt.Sprintf("stopped after %d redirects", maxRedirects), URL: current.text}
		}
		next, rerr := resolveWSRedirect(current, hop.location)
		if rerr != nil {
			return nil, rerr
		}
		if current.scheme == "wss" && next.scheme == "ws" {
			return nil, &Error{Kind: "too_many_redirects", Msg: "refusing wss -> ws redirect", URL: next.text}
		}
		if wsOrigin(current.url) != wsOrigin(next.url) {
			headers = dropHeaderPairs(headers, "authorization", "cookie", "proxy-authorization", "host")
			omit = append(omit, "authorization", "cookie", "proxy-authorization", "host")
		}
		current = next
		redirects++
	}
}

func resolveWSRedirect(base *wsTarget, location string) (*wsTarget, error) {
	loc := strings.TrimSpace(location)
	ref, err := url.Parse(loc)
	if err != nil {
		return nil, &Error{Kind: "invalid_url", Msg: "invalid websocket redirect location: " + loc, URL: base.text}
	}
	next := base.url.ResolveReference(ref)
	return parseWebSocketTarget(next.String())
}

// wsHandshake hace un intento de handshake y lo repite una sola vez si falla
// el transporte antes de recibir el 101.
func (s *Session) wsHandshake(ctx context.Context, target *wsTarget, headers [][2]string, omit []string, timeout time.Duration, compression bool) (*wsHop, error) {
	hop, err := s.wsHandshakeOnce(ctx, target, headers, omit, timeout, compression)
	if err == nil || !wsRetryable(err) || ctx.Err() != nil {
		return hop, err
	}
	return s.wsHandshakeOnce(ctx, target, headers, omit, timeout, compression)
}

func (s *Session) wsHandshakeOnce(ctx context.Context, target *wsTarget, headers [][2]string, omit []string, timeout time.Duration, compression bool) (*wsHop, error) {
	rawURL := target.text
	scheme := target.scheme
	host := target.host
	port := target.port
	addr := target.addr

	var conn net.Conn
	var err error
	if scheme == "wss" {
		conn, err = s.dialTLSWithALPN(ctx, "tcp", addr, []string{"http/1.1"})
	} else {
		conn, err = s.dialRaw(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, classify(err, rawURL)
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()

	deadline := time.Now().Add(timeout)
	if d, has := ctx.Deadline(); has && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, classify(err, rawURL)
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return nil, &Error{Kind: "unknown", Msg: "websocket: " + err.Error(), URL: rawURL}
	}
	key := base64.StdEncoding.EncodeToString(keyBytes[:])

	hopHeaders := append([][2]string(nil), headers...)
	hopHeaders = setHeaderPair(hopHeaders, "upgrade", "websocket")
	hopHeaders = setHeaderPair(hopHeaders, "connection", "Upgrade")
	hopHeaders = setHeaderPair(hopHeaders, "sec-websocket-key", key)
	hopHeaders = setHeaderPair(hopHeaders, "sec-websocket-version", "13")
	if compression && len(headerPairValues(hopHeaders, "sec-websocket-extensions")) == 0 {
		hopHeaders = append(hopHeaders, [2]string{"sec-websocket-extensions", "permessage-deflate; client_max_window_bits"})
	}

	targetURL := "http://" + addr
	if scheme == "wss" {
		targetURL = "https://" + addr
	}
	req, err := fhttp.NewRequest("GET", targetURL, nil)
	if err != nil {
		return nil, &Error{Kind: "invalid_url", Msg: "websocket: " + err.Error(), URL: rawURL}
	}
	originURL := *target.url
	if scheme == "ws" {
		originURL.Scheme = "http"
	} else {
		originURL.Scheme = "https"
	}
	hints, disableLowHints, hintErr := s.hintsForRequest("", &originURL)
	if hintErr != nil {
		return nil, &Error{Kind: "unknown", Msg: "websocket: " + hintErr.Error(), URL: rawURL}
	}
	s.applyHeadersFor(req, hopHeaders, omit, "navigate", hints, disableLowHints)

	hostHeader := host
	if (scheme == "ws" && port != "80") || (scheme == "wss" && port != "443") {
		hostHeader = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostHeader = "[" + host + "]"
	}
	path := target.url.EscapedPath()
	if path == "" {
		path = "/"
	}
	if target.url.RawQuery != "" {
		path += "?" + target.url.RawQuery
	}
	if strings.ContainsAny(path, "\r\n") {
		return nil, &Error{Kind: "invalid_url", Msg: "websocket path contains a newline", URL: rawURL}
	}

	var request strings.Builder
	fmt.Fprintf(&request, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&request, "Host: %s\r\n", hostHeader)
	order := req.Header[fhttp.HeaderOrderKey]
	for _, name := range order {
		lower := strings.ToLower(name)
		if lower == "host" || lower == "content-length" || lower == "transfer-encoding" {
			continue
		}
		values := req.Header[canonHeader(name)]
		for _, value := range values {
			if strings.ContainsAny(value, "\r\n") {
				return nil, &Error{Kind: "unknown", Msg: "websocket header contains a newline", URL: rawURL}
			}
			fmt.Fprintf(&request, "%s: %s\r\n", canonHeader(name), value)
		}
	}
	request.WriteString("\r\n")
	if _, err := io.WriteString(conn, request.String()); err != nil {
		return nil, classify(err, rawURL)
	}

	br := bufio.NewReader(conn)
	resp, err := fhttp.ReadResponse(br, req)
	if err != nil {
		return nil, classify(err, rawURL)
	}
	if wsRedirectStatus(resp.StatusCode) {
		if location := strings.TrimSpace(headerGet(resp.Header, "location")); location != "" {
			return &wsHop{status: resp.StatusCode, location: location}, nil
		}
	}
	if resp.StatusCode != 101 {
		return nil, &Error{
			Kind: "connect",
			Msg:  fmt.Sprintf("websocket handshake failed: HTTP %d", resp.StatusCode),
			URL:  rawURL,
		}
	}
	if !strings.EqualFold(strings.TrimSpace(headerGet(resp.Header, "upgrade")), "websocket") {
		return nil, &Error{Kind: "connect", Msg: "websocket handshake: missing Upgrade: websocket", URL: rawURL}
	}
	if !headerHasToken(headerGet(resp.Header, "connection"), "upgrade") {
		return nil, &Error{Kind: "connect", Msg: "websocket handshake: missing Connection: Upgrade", URL: rawURL}
	}
	expectedAccept := websocketAccept(key)
	if strings.TrimSpace(headerGet(resp.Header, "sec-websocket-accept")) != expectedAccept {
		return nil, &Error{Kind: "connect", Msg: "websocket handshake: invalid Sec-WebSocket-Accept", URL: rawURL}
	}
	offerHeader := strings.Join(headerPairValues(hopHeaders, "sec-websocket-extensions"), ", ")
	comp, extErr := negotiateWSDeflate(offerHeader, responseHeaderValues(resp.Header, "sec-websocket-extensions"))
	if extErr != nil {
		return nil, &Error{Kind: "connect", Msg: "websocket handshake: " + extErr.Error(), URL: rawURL}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, classify(err, rawURL)
	}

	ci := ConnInfo{Profile: s.profile.Name}
	if scheme == "wss" {
		if state, found := s.connState(host); found {
			ci = connInfo(&state)
			ci.Profile = s.profile.Name
		}
	}

	info := WebSocketInfo{
		Status:  101,
		Headers: flattenHeaders(resp.Header),
		URL:     rawURL,
		Conn:    ci,
	}
	if comp != nil {
		info.Compression = true
		info.Extensions = []string{"permessage-deflate"}
	}

	ok = true
	return &wsHop{ws: &WebSocket{
		conn: conn,
		br:   br,
		url:  rawURL,
		info: info,
		comp: comp,
	}}, nil
}

func headerPairValues(pairs [][2]string, name string) []string {
	var out []string
	for _, kv := range pairs {
		if strings.EqualFold(kv[0], name) {
			out = append(out, kv[1])
		}
	}
	return out
}

func websocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func setHeaderPair(pairs [][2]string, name, value string) [][2]string {
	out := make([][2]string, 0, len(pairs)+1)
	replaced := false
	for _, kv := range pairs {
		if strings.EqualFold(kv[0], name) {
			if !replaced {
				out = append(out, [2]string{name, value})
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, [2]string{name, value})
	}
	return out
}

func headerHasToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func (w *WebSocket) Info() WebSocketInfo {
	return w.info
}

func (w *WebSocket) URL() string {
	return w.url
}

func (w *WebSocket) isClosed() bool {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	return w.closed
}

func (w *WebSocket) closeConn() {
	w.stateMu.Lock()
	already := w.closed
	w.closed = true
	w.stateMu.Unlock()
	if !already {
		_ = w.conn.Close()
	}
}

func (w *WebSocket) setWriteDeadline(ctx context.Context, timeout time.Duration) {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	if ctx != nil {
		if d, ok := ctx.Deadline(); ok && (deadline.IsZero() || d.Before(deadline)) {
			deadline = d
		}
	}
	_ = w.conn.SetWriteDeadline(deadline)
}

func (w *WebSocket) setReadDeadline(ctx context.Context, timeout time.Duration) {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	if ctx != nil {
		if d, ok := ctx.Deadline(); ok && (deadline.IsZero() || d.Before(deadline)) {
			deadline = d
		}
	}
	_ = w.conn.SetReadDeadline(deadline)
}

// Send writes one text, binary or control frame (client frames are masked).
func (w *WebSocket) Send(ctx context.Context, opcode byte, data []byte, timeout time.Duration) error {
	switch opcode {
	case wsOpText, wsOpBinary:
	case wsOpPing, wsOpPong:
		if len(data) > 125 {
			return &Error{Kind: "unknown", Msg: "websocket: control frame payload exceeds 125 bytes", URL: w.url}
		}
	default:
		return &Error{Kind: "unknown", Msg: fmt.Sprintf("websocket: invalid opcode %d", opcode), URL: w.url}
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.isClosed() {
		return &Error{Kind: "connect", Msg: "websocket is closed", URL: w.url}
	}
	w.setWriteDeadline(ctx, timeout)
	if (opcode == wsOpText || opcode == wsOpBinary) && w.comp != nil && len(data) > 0 {
		compressed, err := w.comp.compress(data)
		if err != nil {
			return &Error{Kind: "unknown", Msg: "websocket: compress failed: " + err.Error(), URL: w.url}
		}
		if err := writeWSFrame(w.conn, true, opcode, compressed); err != nil {
			return classify(err, w.url)
		}
		return nil
	}
	if err := writeWSFrame(w.conn, false, opcode, data); err != nil {
		return classify(err, w.url)
	}
	return nil
}

// Recv reads the next complete data message. Ping frames are answered
// automatically; pong frames are ignored. A close frame is returned with
// opcode wsOpClose.
func (w *WebSocket) Recv(ctx context.Context, timeout time.Duration) (byte, []byte, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()
	if w.isClosed() {
		return 0, nil, &Error{Kind: "connect", Msg: "websocket is closed", URL: w.url}
	}
	w.setReadDeadline(ctx, timeout)

	var messageOpcode byte
	var messageCompressed bool
	var buffer []byte
	for {
		fin, rsv1, opcode, payload, err := readWSFrame(w.br)
		if err != nil {
			return 0, nil, classify(err, w.url)
		}
		if rsv1 {
			if opcode == wsOpContinuation || opcode >= 0x8 {
				return 0, nil, &Error{Kind: "connect", Msg: "websocket: reserved bit set on invalid frame", URL: w.url}
			}
			if w.comp == nil {
				return 0, nil, &Error{Kind: "connect", Msg: "websocket: compressed frame received without negotiation", URL: w.url}
			}
		}
		switch opcode {
		case wsOpPing:
			if err := w.sendControl(wsOpPong, payload); err != nil {
				return 0, nil, err
			}
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			w.replyClose(payload)
			return wsOpClose, payload, nil
		case wsOpContinuation:
			if messageOpcode == 0 {
				return 0, nil, &Error{Kind: "connect", Msg: "websocket: unexpected continuation frame", URL: w.url}
			}
			if len(buffer)+len(payload) > wsMaxMessageSize {
				return 0, nil, &Error{Kind: "connect", Msg: "websocket: message too large", URL: w.url}
			}
			buffer = append(buffer, payload...)
			if fin {
				return w.finishWSMessage(messageOpcode, messageCompressed, buffer)
			}
		case wsOpText, wsOpBinary:
			if messageOpcode != 0 {
				return 0, nil, &Error{Kind: "connect", Msg: "websocket: new data frame inside fragmented message", URL: w.url}
			}
			if len(payload) > wsMaxMessageSize {
				return 0, nil, &Error{Kind: "connect", Msg: "websocket: message too large", URL: w.url}
			}
			if fin {
				return w.finishWSMessage(opcode, rsv1, payload)
			}
			messageOpcode = opcode
			messageCompressed = rsv1
			buffer = append(buffer[:0], payload...)
		default:
			return 0, nil, &Error{Kind: "connect", Msg: fmt.Sprintf("websocket: unknown opcode 0x%x", opcode), URL: w.url}
		}
	}
}

func (w *WebSocket) finishWSMessage(opcode byte, compressed bool, payload []byte) (byte, []byte, error) {
	if !compressed {
		return opcode, payload, nil
	}
	if w.comp == nil {
		return 0, nil, &Error{Kind: "connect", Msg: "websocket: compressed frame received without negotiation", URL: w.url}
	}
	out, err := w.comp.decompress(payload)
	if err != nil {
		return 0, nil, &Error{Kind: "connect", Msg: "websocket: invalid compressed message: " + err.Error(), URL: w.url}
	}
	return opcode, out, nil
}

func (w *WebSocket) sendControl(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.isClosed() {
		return &Error{Kind: "connect", Msg: "websocket is closed", URL: w.url}
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := writeWSFrame(w.conn, false, opcode, payload); err != nil {
		return classify(err, w.url)
	}
	return nil
}

func (w *WebSocket) replyClose(payload []byte) {
	var reply []byte
	if len(payload) >= 2 {
		reply = append(reply, payload[0], payload[1])
	}
	w.writeMu.Lock()
	w.stateMu.Lock()
	already := w.closed || w.closeSent
	w.closeSent = true
	w.stateMu.Unlock()
	if !already {
		_ = w.conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = writeWSFrame(w.conn, false, wsOpClose, reply)
	}
	w.writeMu.Unlock()
	w.closeConn()
}

// Close sends a close frame and closes the connection.
func (w *WebSocket) Close(code int, reason string) error {
	if code == 0 {
		code = 1000
	}
	if len(reason) > 123 {
		reason = reason[:123]
	}
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload, uint16(code))
	copy(payload[2:], reason)

	w.writeMu.Lock()
	w.stateMu.Lock()
	already := w.closed || w.closeSent
	w.closeSent = true
	w.stateMu.Unlock()
	var writeErr error
	if !already {
		_ = w.conn.SetWriteDeadline(time.Now().Add(time.Second))
		if err := writeWSFrame(w.conn, false, wsOpClose, payload); err != nil {
			writeErr = classify(err, w.url)
		}
	}
	w.writeMu.Unlock()
	w.closeConn()
	return writeErr
}

func readWSFrame(br *bufio.Reader) (bool, bool, byte, []byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return false, false, 0, nil, err
	}
	fin := head[0]&0x80 != 0
	rsv1 := head[0]&0x40 != 0
	if head[0]&0x30 != 0 {
		return false, false, 0, nil, fmt.Errorf("websocket: reserved bits set")
	}
	opcode := head[0] & 0x0f
	masked := head[1]&0x80 != 0
	length := uint64(head[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return false, false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return false, false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
		if length>>63 != 0 {
			return false, false, 0, nil, fmt.Errorf("websocket: invalid 64-bit length")
		}
	}
	if length > wsMaxMessageSize {
		return false, false, 0, nil, fmt.Errorf("websocket: frame too large")
	}
	if opcode >= 0x8 && (!fin || length > 125) {
		return false, false, 0, nil, fmt.Errorf("websocket: invalid control frame")
	}
	var key [4]byte
	if masked {
		if _, err := io.ReadFull(br, key[:]); err != nil {
			return false, false, 0, nil, err
		}
	}
	payload := make([]byte, int(length))
	if length > 0 {
		if _, err := io.ReadFull(br, payload); err != nil {
			return false, false, 0, nil, err
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i&3]
		}
	}
	return fin, rsv1, opcode, payload, nil
}

func writeWSFrame(w io.Writer, rsv1 bool, opcode byte, payload []byte) error {
	var header [14]byte
	header[0] = 0x80 | (opcode & 0x0f)
	if rsv1 {
		header[0] |= 0x40
	}
	size := len(payload)
	offset := 2
	switch {
	case size <= 125:
		header[1] = 0x80 | byte(size)
	case size <= 65535:
		header[1] = 0x80 | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(size))
		offset = 4
	default:
		header[1] = 0x80 | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(size))
		offset = 10
	}
	var key [4]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	copy(header[offset:offset+4], key[:])
	offset += 4
	masked := make([]byte, size)
	for i := range payload {
		masked[i] = payload[i] ^ key[i&3]
	}
	if _, err := w.Write(header[:offset]); err != nil {
		return err
	}
	if size > 0 {
		if _, err := w.Write(masked); err != nil {
			return err
		}
	}
	return nil
}
