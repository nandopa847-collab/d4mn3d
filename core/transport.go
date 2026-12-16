package core

import (
	"bufio"
	"context"
	stdtls "crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	utls "github.com/bogdanfinn/utls"
	xproxy "golang.org/x/net/proxy"
)

// bufferedConn hands back bytes the CONNECT response reader already pulled
// from the socket, so the TLS handshake sees them.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// dialRaw opens a TCP connection to addr, tunnelling through the proxy if any.
func (s *Session) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	timeout := connectTimeoutFrom(ctx, s.connectTimeout)
	if s.proxyURL == nil {
		d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		return d.DialContext(ctx, network, addr)
	}

	switch strings.ToLower(s.proxyURL.Scheme) {
	case "socks5", "socks5h":
		var auth *xproxy.Auth
		if u := s.proxyURL.User; u != nil {
			pw, _ := u.Password()
			auth = &xproxy.Auth{User: u.Username(), Password: pw}
		}
		d, err := xproxy.SOCKS5("tcp", s.proxyURL.Host, auth, &net.Dialer{Timeout: timeout})
		if err != nil {
			return nil, fmt.Errorf("socks5: %w", err)
		}
		if cd, ok := d.(interface {
			DialContext(context.Context, string, string) (net.Conn, error)
		}); ok {
			return cd.DialContext(ctx, network, addr)
		}
		return d.Dial(network, addr)

	case "http", "https":
		return dialHTTPProxy(ctx, s.proxyURL, addr, timeout)
	}

	return nil, fmt.Errorf("unsupported proxy scheme %q", s.proxyURL.Scheme)
}

// dialHTTPProxy performs a CONNECT tunnel. Credentials go in Proxy-Authorization.
func dialHTTPProxy(ctx context.Context, proxy *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxy.Host)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	if timeout > 0 {
		// Cover proxy TLS and the CONNECT exchange, not just the TCP dial.
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	if strings.EqualFold(proxy.Scheme, "https") {
		host, _, _ := net.SplitHostPort(proxy.Host)
		tlsConn := stdtls.Client(conn, &stdtls.Config{ServerName: host, InsecureSkipVerify: false})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("proxy tls: %w", err)
		}
		conn = tlsConn
	}

	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if u := proxy.User; u != nil {
		pw, _ := u.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(u.Username() + ":" + pw))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")

	if _, err := conn.Write([]byte(b.String())); err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy connect write: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := fhttp.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("proxy connect read: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		conn.Close()
		return nil, fmt.Errorf("proxy connect: status %d", resp.StatusCode)
	}
	if timeout > 0 {
		// The tunnel is now a long-lived connection: clear the dial deadline.
		_ = conn.SetDeadline(time.Time{})
	}

	return &bufferedConn{Conn: conn, r: br}, nil
}

// dialTLS does TCP (or proxy tunnel) then a uTLS handshake with the profile's
// ClientHello. This is the function that decides JA3/JA4.
func (s *Session) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	connectTimeout := connectTimeoutFrom(ctx, s.connectTimeout)
	dialCtx := ctx
	var cancel context.CancelFunc
	if connectTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, connectTimeout)
		defer cancel()
	}
	raw, err := s.dialRaw(dialCtx, network, addr)
	if err != nil {
		return nil, err
	}

	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		host = addr
	}

	cfg := &utls.Config{
		ServerName:         host,
		InsecureSkipVerify: !s.verify,
		NextProtos:         s.profile.ALPN,
		RootCAs:            s.rootCAs,
	}

	// withDisableHttp3=true: we speak HTTP/2 over TCP, so the ClientHello must
	// not advertise h3 in ALPN (Chrome only offers h3 on QUIC).
	conn := utls.UClient(raw, cfg, s.profile.ClientHello, s.profile.ShuffleExtensions, s.mode == "1.1", true)
	if err := conn.HandshakeContext(dialCtx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	s.connStates.Store(strings.ToLower(host), conn.ConnectionState())
	return conn, nil
}
