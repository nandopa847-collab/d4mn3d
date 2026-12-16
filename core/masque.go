package core

import (
	"bufio"
	"context"
	stdtls "crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bogdanfinn/quic-go-utls/quicvarint"
)

// MASQUE CONNECT-UDP (RFC 9298) over an HTTP/2 proxy.  The proxy is reached
// over TCP (h2c for http://, TLS+ALPN h2 for https://) and the tunnel carries
// QUIC datagrams as RFC 9297 capsules: type DATAGRAM, length, raw UDP payload.
//
// One tunnel exists per QUIC connection, so the proxy only multiplexes a
// single target per stream and context 0 is always the target.  The client
// never opens a direct UDP socket on this path: if the proxy refuses
// CONNECT-UDP the request fails (or falls back to HTTP/2/1.1 over the same
// proxy for http_version="3"), it never leaks QUIC over the local network.

const (
	capsuleDatagram            = 0x00
	capsuleDatagramWithContext = 0x03

	// masqueMaxCapsule bounds a single capsule; the largest UDP payload is
	// 65507 bytes, so anything bigger is a broken or hostile peer.
	masqueMaxCapsule = 1 << 16
	// masqueQueue is how many datagrams may wait on either direction.
	masqueQueue = 256
)

// masquePath is the RFC 9298 URI template for one target.  The target is
// already resolved, so the proxy never does DNS for it (and a different DNS
// answer later cannot redirect the tunnel somewhere else).
func masquePath(target *net.UDPAddr) string {
	return "/.well-known/masque/udp/" + target.IP.String() + "/" +
		strconv.Itoa(target.Port) + "/"
}

// masquePacketConn exposes one CONNECT-UDP tunnel as a net.PacketConn, so
// quic-go treats it exactly like a UDP socket.  Reads come from the response
// stream (capsules) and writes go to the request stream.
type masquePacketConn struct {
	reader io.ReadCloser
	writer io.WriteCloser
	target *net.UDPAddr
	local  net.Addr

	packets chan []byte
	send    chan []byte
	closed  chan struct{}

	closeOnce sync.Once

	errMu   sync.Mutex
	readErr error

	deadlineMu    sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	// wakeRead/wakeWrite interrupt a blocked ReadFrom/WriteTo when the
	// deadline changes, the way a real UDP socket's SetDeadline does.  quic-go
	// uses that to unblock its reader when a connection shuts down.
	wakeRead  chan struct{}
	wakeWrite chan struct{}
}

func newMasquePacketConn(reader io.ReadCloser, writer io.WriteCloser, target *net.UDPAddr) *masquePacketConn {
	return &masquePacketConn{
		reader:  reader,
		writer:  writer,
		target:  target,
		local:   &net.UDPAddr{},
		packets: make(chan []byte, masqueQueue),
		send:    make(chan []byte, masqueQueue),
		closed:  make(chan struct{}),

		wakeRead:  make(chan struct{}, 1),
		wakeWrite: make(chan struct{}, 1),
	}
}

func (c *masquePacketConn) fail(err error) {
	c.errMu.Lock()
	if c.readErr == nil {
		c.readErr = err
	}
	c.errMu.Unlock()
	c.Close()
}

func (c *masquePacketConn) err() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return c.readErr
}

// readLoop decodes capsules from the response stream.  The whole payload is
// read into one buffer first, so an unknown capsule can be skipped without
// ever reading past its boundary.
func (c *masquePacketConn) readLoop() {
	br := bufio.NewReaderSize(c.reader, 32*1024)
	for {
		typ, err := quicvarint.Read(br)
		if err != nil {
			c.fail(fmt.Errorf("masque: read capsule: %w", err))
			return
		}
		size, err := quicvarint.Read(br)
		if err != nil {
			c.fail(fmt.Errorf("masque: read capsule length: %w", err))
			return
		}
		if size > masqueMaxCapsule {
			if _, err := io.CopyN(io.Discard, br, int64(size)); err != nil {
				c.fail(fmt.Errorf("masque: skip capsule: %w", err))
				return
			}
			continue
		}
		payload := make([]byte, size)
		if _, err := io.ReadFull(br, payload); err != nil {
			c.fail(fmt.Errorf("masque: read capsule payload: %w", err))
			return
		}

		switch typ {
		case capsuleDatagram:
			select {
			case c.packets <- payload:
			case <-c.closed:
				return
			}
		case capsuleDatagramWithContext:
			// A context ID only has meaning when the tunnel multiplexes
			// targets.  A datagram for another context must be dropped, not
			// delivered to this connection.
			ctxID, n, cerr := quicvarint.Parse(payload)
			if cerr != nil || ctxID != 0 || n >= len(payload) {
				continue
			}
			select {
			case c.packets <- payload[n:]:
			case <-c.closed:
				return
			}
		default:
			// REGISTER_DATAGRAM_CONTEXT, CLOSE_DATAGRAM_CONTEXT and GREASE
			// capsules are safe to ignore.
		}
	}
}

// writeLoop serialises datagrams onto the request stream, so WriteTo never
// blocks on HTTP/2 flow control and preserves ordering.
func (c *masquePacketConn) writeLoop() {
	var frame []byte
	for {
		select {
		case <-c.closed:
			return
		case pkt := <-c.send:
			frame = frame[:0]
			frame = quicvarint.Append(frame, capsuleDatagram)
			frame = quicvarint.Append(frame, uint64(len(pkt)))
			frame = append(frame, pkt...)
			if _, err := c.writer.Write(frame); err != nil {
				c.fail(fmt.Errorf("masque: write datagram: %w", err))
				return
			}
		}
	}
}

func (c *masquePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		deadline := c.currentReadDeadline()
		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, c.target, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timeout = timer.C
		}

		select {
		case packet := <-c.packets:
			stopTimer(timer)
			return copy(p, packet), c.target, nil
		case <-c.closed:
			stopTimer(timer)
			return 0, c.target, c.closedErr()
		case <-c.wakeRead:
			// The deadline moved; recompute it instead of returning early.
			stopTimer(timer)
		case <-timeout:
			// A SetReadDeadline that raced with the timer wins: only report a
			// timeout while the deadline is still the one this loop timed.
			if !c.currentReadDeadline().Equal(deadline) {
				continue
			}
			return 0, c.target, os.ErrDeadlineExceeded
		}
	}
}

func (c *masquePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if len(p) > masqueMaxCapsule-16 {
		return 0, fmt.Errorf("masque: datagram too large (%d bytes)", len(p))
	}
	// A closed tunnel must never absorb a datagram silently, even when the
	// send queue still has room.
	select {
	case <-c.closed:
		return 0, c.closedErr()
	default:
	}

	for {
		deadline := c.currentWriteDeadline()
		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timeout = timer.C
		}

		select {
		case c.send <- append([]byte(nil), p...):
			stopTimer(timer)
			return len(p), nil
		case <-c.closed:
			stopTimer(timer)
			return 0, c.closedErr()
		case <-c.wakeWrite:
			stopTimer(timer)
		case <-timeout:
			if !c.currentWriteDeadline().Equal(deadline) {
				continue
			}
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func stopTimer(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

// wake pokes a blocked operation so it re-reads its deadline.  The channel is
// one deep and stale wakes are harmless, so a failed send means a wake is
// already pending.
func wake(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// closedErr reports why the tunnel ended, or net.ErrClosed when it was a
// local Close rather than a proxy failure.
func (c *masquePacketConn) closedErr() error {
	if err := c.err(); err != nil {
		return err
	}
	return net.ErrClosed
}

func (c *masquePacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		// Closing the writer half-closes the request stream, so the proxy
		// sees END_STREAM and can release the target socket.
		_ = c.writer.Close()
		_ = c.reader.Close()
	})
	return nil
}

func (c *masquePacketConn) LocalAddr() net.Addr  { return c.local }
func (c *masquePacketConn) RemoteAddr() net.Addr { return c.target }

func (c *masquePacketConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	wake(c.wakeRead)
	wake(c.wakeWrite)
	return nil
}

func (c *masquePacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.deadlineMu.Unlock()
	wake(c.wakeRead)
	return nil
}

func (c *masquePacketConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	wake(c.wakeWrite)
	return nil
}

// SetReadBuffer and SetWriteBuffer exist so quic-go does not warn that the
// tunnel is not a *net.UDPConn.  Kernel socket buffers belong to the proxy
// connection, not to a per-connection datagram stream.
func (c *masquePacketConn) SetReadBuffer(int) error  { return nil }
func (c *masquePacketConn) SetWriteBuffer(int) error { return nil }

func (c *masquePacketConn) currentReadDeadline() time.Time {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	return c.readDeadline
}

func (c *masquePacketConn) currentWriteDeadline() time.Time {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	return c.writeDeadline
}

// dialMasqueUDP opens an HTTP/2 CONNECT-UDP tunnel to target through the
// session's http:// or https:// proxy.  It never opens a direct UDP socket:
// if the proxy cannot carry the tunnel the caller gets an Error{Kind:"proxy"}
// and, for http_version="3", the router falls back to HTTP/2/1.1 over the same
// proxy.
func (d *h3Dialer) dialMasqueUDP(ctx context.Context, proxy *url.URL, target *net.UDPAddr) (net.PacketConn, error) {
	s := d.s
	scheme := strings.ToLower(proxy.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, &Error{Kind: "proxy", Msg: fmt.Sprintf("masque: unsupported proxy scheme %q", scheme)}
	}

	host := proxy.Hostname()
	if host == "" {
		return nil, &Error{Kind: "proxy", Msg: "masque: proxy URL has no host"}
	}
	port := proxy.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	proxyAddr := net.JoinHostPort(host, port)
	timeout := connectTimeoutFrom(ctx, s.connectTimeout)

	dialer := &net.Dialer{Timeout: timeout}
	raw, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, &Error{Kind: "proxy", Msg: "masque: proxy dial: " + err.Error()}
	}

	conn := net.Conn(raw)
	if scheme == "https" {
		cfg := &stdtls.Config{
			ServerName:         host,
			NextProtos:         []string{"h2"},
			RootCAs:            s.rootCAs,
			InsecureSkipVerify: !s.verify,
			MinVersion:         stdtls.VersionTLS12,
		}
		tlsConn := stdtls.Client(raw, cfg)
		handshakeCtx := ctx
		var cancel context.CancelFunc
		if timeout > 0 {
			handshakeCtx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
			_ = raw.Close()
			return nil, &Error{Kind: "proxy", Msg: "masque: proxy tls: " + err.Error()}
		}
		if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != "h2" {
			_ = raw.Close()
			return nil, &Error{Kind: "proxy", Msg: fmt.Sprintf("masque: proxy negotiated %q, need h2", proto)}
		}
		conn = tlsConn
	}

	var extra [][2]string
	if u := proxy.User; u != nil {
		password, _ := u.Password()
		extra = append(extra, [2]string{
			"proxy-authorization",
			"Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+password)),
		})
	}

	tun := newH2Tunnel(conn)
	hctx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		hctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if err := tun.handshake(hctx, connectUDPFields(proxyAddr, scheme, masquePath(target), extra)); err != nil {
		_ = tun.Close()
		return nil, err
	}

	pc := newMasquePacketConn(tun, tun, target)
	go pc.readLoop()
	go pc.writeLoop()
	return pc, nil
}
