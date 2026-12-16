package core

// SOCKS5 UDP ASSOCIATE transport used by HTTP/3 (RFC 1928).

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"time"
)

const (
	socksUDPPacketLimit = 65535
	socksUDPHeaderLimit = 22
	socksHandshakeTTL   = 30 * time.Second
)

var socksUDPBuffers = sync.Pool{
	New: func() any {
		buf := make([]byte, socksUDPPacketLimit)
		return &buf
	},
}

type socksAuth struct {
	user string
	pass string
}

func socksAuthFromURL(u *url.URL) *socksAuth {
	if u == nil || u.User == nil {
		return nil
	}
	pass, _ := u.User.Password()
	return &socksAuth{user: u.User.Username(), pass: pass}
}

func socksNegotiate(conn net.Conn, auth *socksAuth) error {
	methods := []byte{0x00}
	if auth != nil {
		methods = append(methods, 0x02)
	}
	hello := make([]byte, 2+len(methods))
	hello[0] = 0x05
	hello[1] = byte(len(methods))
	copy(hello[2:], methods)
	if _, err := conn.Write(hello); err != nil {
		return fmt.Errorf("socks5 handshake: %w", err)
	}

	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fmt.Errorf("socks5 handshake: %w", err)
	}
	if reply[0] != 0x05 {
		return fmt.Errorf("socks5 handshake: unsupported version %d", reply[0])
	}
	switch reply[1] {
	case 0x00:
		return nil
	case 0x02:
		if auth == nil {
			return fmt.Errorf("socks5 handshake: authentication required")
		}
		return socksAuthenticate(conn, auth)
	case 0xFF:
		return fmt.Errorf("socks5 handshake: no acceptable authentication method")
	default:
		return fmt.Errorf("socks5 handshake: unsupported method 0x%02x", reply[1])
	}
}

func socksAuthenticate(conn net.Conn, auth *socksAuth) error {
	if len(auth.user) > 255 || len(auth.pass) > 255 {
		return fmt.Errorf("socks5 auth: credentials exceed 255 bytes")
	}
	msg := make([]byte, 3+len(auth.user)+len(auth.pass))
	msg[0] = 0x01
	msg[1] = byte(len(auth.user))
	copy(msg[2:], auth.user)
	msg[2+len(auth.user)] = byte(len(auth.pass))
	copy(msg[3+len(auth.user):], auth.pass)
	if _, err := conn.Write(msg); err != nil {
		return fmt.Errorf("socks5 auth: %w", err)
	}

	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fmt.Errorf("socks5 auth: %w", err)
	}
	if reply[1] != 0x00 {
		return fmt.Errorf("socks5 auth: rejected with status 0x%02x", reply[1])
	}
	return nil
}

func readSocksAddr(r io.Reader, atyp byte) (net.IP, uint16, error) {
	var ip net.IP
	switch atyp {
	case 0x01:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(r, raw); err != nil {
			return nil, 0, fmt.Errorf("socks5 udp associate: %w", err)
		}
		ip = net.IP(raw)
	case 0x04:
		raw := make([]byte, 16)
		if _, err := io.ReadFull(r, raw); err != nil {
			return nil, 0, fmt.Errorf("socks5 udp associate: %w", err)
		}
		ip = net.IP(raw)
	case 0x03:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return nil, 0, fmt.Errorf("socks5 udp associate: %w", err)
		}
		domain := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return nil, 0, fmt.Errorf("socks5 udp associate: %w", err)
		}
		resolved, err := net.ResolveIPAddr("ip", string(domain))
		if err != nil {
			return nil, 0, fmt.Errorf("socks5 udp associate: resolve %q: %w", domain, err)
		}
		ip = resolved.IP
	default:
		return nil, 0, fmt.Errorf("socks5 udp associate: unsupported address type 0x%02x", atyp)
	}

	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return nil, 0, fmt.Errorf("socks5 udp associate: %w", err)
	}
	return ip, binary.BigEndian.Uint16(port[:]), nil
}

// socks5UDPAssociate requests a UDP relay and returns the TCP control
// connection together with the relay address.
func socks5UDPAssociate(ctx context.Context, proxyAddr string, auth *socksAuth, client *net.UDPAddr) (net.Conn, *net.UDPAddr, error) {
	dialer := &net.Dialer{Timeout: socksHandshakeTTL}
	ctrl, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			ctrl.Close()
		}
	}()

	deadline := time.Now().Add(socksHandshakeTTL)
	if d, has := ctx.Deadline(); has && d.Before(deadline) {
		deadline = d
	}
	if err := ctrl.SetDeadline(deadline); err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: %w", err)
	}
	if err := socksNegotiate(ctrl, auth); err != nil {
		return nil, nil, err
	}

	addr := net.IPv4zero
	port := 0
	if client != nil && !client.IP.IsUnspecified() {
		addr = client.IP
		port = client.Port
	}
	req := []byte{0x05, 0x03, 0x00}
	if ip4 := addr.To4(); ip4 != nil {
		req = append(req, 0x01)
		req = append(req, ip4...)
	} else {
		req = append(req, 0x04)
		req = append(req, addr.To16()...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := ctrl.Write(req); err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: %w", err)
	}

	var head [4]byte
	if _, err := io.ReadFull(ctrl, head[:]); err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: %w", err)
	}
	if head[0] != 0x05 {
		return nil, nil, fmt.Errorf("socks5 udp associate: unsupported version %d", head[0])
	}
	if head[1] != 0x00 {
		return nil, nil, fmt.Errorf("socks5 udp associate: rejected with code 0x%02x", head[1])
	}
	bindIP, bindPort, err := readSocksAddr(ctrl, head[3])
	if err != nil {
		return nil, nil, err
	}
	if bindIP.IsUnspecified() {
		host, _, _ := net.SplitHostPort(proxyAddr)
		bindIP = net.ParseIP(host)
		if bindIP == nil {
			resolved, rerr := net.ResolveIPAddr("ip", host)
			if rerr != nil {
				return nil, nil, fmt.Errorf("socks5 udp associate: resolve relay %q: %w", host, rerr)
			}
			bindIP = resolved.IP
		}
	}
	if err := ctrl.SetDeadline(time.Time{}); err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: %w", err)
	}
	ok = true
	return ctrl, &net.UDPAddr{IP: bindIP, Port: int(bindPort)}, nil
}

// socks5PacketConn wraps a UDP socket behind a SOCKS5 relay.
// Do not expose SyscallConn or ReadMsgUDP: quic-go must not bypass the proxy.
type socks5PacketConn struct {
	udpConn     *net.UDPConn
	controlConn net.Conn
	relayAddr   *net.UDPAddr
	closeMu     sync.Mutex
	closed      bool
}

func (c *socks5PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("socks5PacketConn: unsupported address %T", addr)
	}
	if len(p) > socksUDPPacketLimit-socksUDPHeaderLimit {
		return 0, fmt.Errorf("socks5PacketConn: datagram too large (%d bytes)", len(p))
	}

	bufPtr := socksUDPBuffers.Get().(*[]byte)
	defer socksUDPBuffers.Put(bufPtr)
	buf := *bufPtr
	headerLen := socksEncodeUDPHeader(buf, udpAddr)
	payloadLen := copy(buf[headerLen:], p)
	if _, err := c.udpConn.WriteToUDP(buf[:headerLen+payloadLen], c.relayAddr); err != nil {
		return 0, err
	}
	return payloadLen, nil
}

func (c *socks5PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := socksUDPBuffers.Get().(*[]byte)
	defer socksUDPBuffers.Put(bufPtr)
	buf := *bufPtr

	for {
		n, src, err := c.udpConn.ReadFromUDP(buf)
		if err != nil {
			return 0, nil, err
		}
		if src == nil || !src.IP.Equal(c.relayAddr.IP) {
			continue
		}
		addr, offset, err := socksDecodeUDPHeader(buf[:n])
		if err != nil {
			continue
		}
		return copy(p, buf[offset:n]), addr, nil
	}
}

func (c *socks5PacketConn) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	udpErr := c.udpConn.Close()
	ctrlErr := c.controlConn.Close()
	if udpErr != nil {
		return udpErr
	}
	return ctrlErr
}

func (c *socks5PacketConn) LocalAddr() net.Addr                { return c.udpConn.LocalAddr() }
func (c *socks5PacketConn) SetDeadline(t time.Time) error      { return c.udpConn.SetDeadline(t) }
func (c *socks5PacketConn) SetReadDeadline(t time.Time) error  { return c.udpConn.SetReadDeadline(t) }
func (c *socks5PacketConn) SetWriteDeadline(t time.Time) error { return c.udpConn.SetWriteDeadline(t) }

func socksEncodeUDPHeader(dst []byte, addr *net.UDPAddr) int {
	dst[0], dst[1], dst[2] = 0x00, 0x00, 0x00
	offset := 4
	if ip4 := addr.IP.To4(); ip4 != nil {
		dst[3] = 0x01
		offset += copy(dst[offset:], ip4)
	} else {
		dst[3] = 0x04
		offset += copy(dst[offset:], addr.IP.To16())
	}
	binary.BigEndian.PutUint16(dst[offset:], uint16(addr.Port))
	return offset + 2
}

func socksDecodeUDPHeader(data []byte) (*net.UDPAddr, int, error) {
	if len(data) < 4 {
		return nil, 0, fmt.Errorf("socks5 udp: short header")
	}
	if data[2] != 0x00 {
		return nil, 0, fmt.Errorf("socks5 udp: fragmented datagram")
	}
	offset := 4
	var ip net.IP
	switch data[3] {
	case 0x01:
		if len(data) < offset+4+2 {
			return nil, 0, fmt.Errorf("socks5 udp: short IPv4 header")
		}
		ip = net.IP(append([]byte(nil), data[offset:offset+4]...))
		offset += 4
	case 0x04:
		if len(data) < offset+16+2 {
			return nil, 0, fmt.Errorf("socks5 udp: short IPv6 header")
		}
		ip = net.IP(append([]byte(nil), data[offset:offset+16]...))
		offset += 16
	default:
		return nil, 0, fmt.Errorf("socks5 udp: unsupported address type 0x%02x", data[3])
	}
	port := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	return &net.UDPAddr{IP: ip, Port: port}, offset + 2, nil
}
