package core

// SOCKS5 UDP ASSOCIATE support for HTTP/3 (RFC 1928, CMD=0x03).
//
// Adapted from github.com/bogdanfinn/tls-client@v1.18.1/socks5_udp.go
// (Copyright (c) 2023, Bogdan Finn; BSD-3-Clause).  The adaptation keeps only
// the protocol pieces tlsforge needs and wires them to the Session proxy URL.
//
// Not every SOCKS5 proxy implements UDP ASSOCIATE; many only support TCP
// CONNECT.  When the proxy rejects the command, HTTP/3 is unavailable over
// that proxy.  Callers must never fall back to sending UDP directly: the
// tlsforge router either retries the request over HTTP/2/HTTP/1.1 through the
// same proxy's TCP CONNECT path, or fails in strict HTTP/3-only mode.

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
	maxSocks5UDPPacketSize = 65535
	// RSV[2] + FRAG[1] + ATYP[1] + IPv6 address[16] + port[2].
	maxSocks5UDPHeaderSize = 22
	socks5ControlTimeout   = 30 * time.Second
)

var socks5BufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxSocks5UDPPacketSize)
		return &buf
	},
}

func socks5ControlDeadline(ctx context.Context) time.Time {
	if deadline, ok := ctx.Deadline(); ok {
		return deadline
	}
	return time.Now().Add(socks5ControlTimeout)
}

type socks5Auth struct {
	user     string
	password string
}

func socks5AuthFromURL(u *url.URL) *socks5Auth {
	if u == nil || u.User == nil {
		return nil
	}
	password, _ := u.User.Password()
	return &socks5Auth{user: u.User.Username(), password: password}
}

func socks5Handshake(conn net.Conn, auth *socks5Auth) error {
	methods := []byte{0x00}
	if auth != nil {
		methods = []byte{0x00, 0x02}
	}

	msg := make([]byte, 2+len(methods))
	msg[0] = 0x05
	msg[1] = byte(len(methods))
	copy(msg[2:], methods)
	if _, err := conn.Write(msg); err != nil {
		return fmt.Errorf("socks5 handshake: failed to send greeting: %w", err)
	}

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5 handshake: failed to read method selection: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5 handshake: unexpected version %d", resp[0])
	}
	switch resp[1] {
	case 0x00:
		return nil
	case 0x02:
		if auth == nil {
			return fmt.Errorf("socks5 handshake: server requires auth but no credentials provided")
		}
		return socks5UsernamePasswordAuth(conn, auth)
	case 0xFF:
		return fmt.Errorf("socks5 handshake: no acceptable authentication methods")
	default:
		return fmt.Errorf("socks5 handshake: unsupported auth method 0x%02x", resp[1])
	}
}

func socks5UsernamePasswordAuth(conn net.Conn, auth *socks5Auth) error {
	if len(auth.user) > 255 {
		return fmt.Errorf("socks5 auth: username of %d bytes exceeds the maximum of 255", len(auth.user))
	}
	if len(auth.password) > 255 {
		return fmt.Errorf("socks5 auth: password of %d bytes exceeds the maximum of 255", len(auth.password))
	}
	msg := make([]byte, 3+len(auth.user)+len(auth.password))
	msg[0] = 0x01
	msg[1] = byte(len(auth.user))
	copy(msg[2:], auth.user)
	msg[2+len(auth.user)] = byte(len(auth.password))
	copy(msg[3+len(auth.user):], auth.password)

	if _, err := conn.Write(msg); err != nil {
		return fmt.Errorf("socks5 auth: failed to send credentials: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5 auth: failed to read response: %w", err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5 auth: authentication failed (status 0x%02x)", resp[1])
	}
	return nil
}

// socks5UDPAssociate performs the SOCKS5 UDP ASSOCIATE command (CMD=0x03).
// It returns the TCP control connection (which must stay open for the lifetime
// of the association) and the proxy's UDP relay address.
func socks5UDPAssociate(ctx context.Context, proxyAddr string, auth *socks5Auth, clientUDPAddr *net.UDPAddr) (controlConn net.Conn, relayAddr *net.UDPAddr, err error) {
	d := &net.Dialer{Timeout: socks5ControlTimeout}
	tcpConn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: failed to connect to proxy: %w", err)
	}
	defer func() {
		if err != nil {
			tcpConn.Close()
		}
	}()

	if err = tcpConn.SetDeadline(socks5ControlDeadline(ctx)); err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: failed to set negotiation deadline: %w", err)
	}
	if err = socks5Handshake(tcpConn, auth); err != nil {
		return nil, nil, err
	}

	var dstAddr net.IP
	var dstPort int
	if clientUDPAddr != nil && !clientUDPAddr.IP.IsUnspecified() {
		dstAddr = clientUDPAddr.IP
		dstPort = clientUDPAddr.Port
	} else {
		dstAddr = net.IPv4zero
		dstPort = 0
	}

	req := []byte{0x05, 0x03, 0x00}
	if ip4 := dstAddr.To4(); ip4 != nil {
		req = append(req, 0x01)
		req = append(req, ip4...)
	} else {
		req = append(req, 0x04)
		req = append(req, dstAddr.To16()...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(dstPort))
	req = append(req, portBytes[:]...)

	if _, err = tcpConn.Write(req); err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: failed to send request: %w", err)
	}

	header := make([]byte, 4)
	if _, err = io.ReadFull(tcpConn, header); err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: failed to read reply header: %w", err)
	}
	if header[0] != 0x05 {
		return nil, nil, fmt.Errorf("socks5 udp associate: unexpected version %d", header[0])
	}
	if header[1] != 0x00 {
		return nil, nil, fmt.Errorf("socks5 udp associate: request failed with reply code 0x%02x", header[1])
	}

	var bndIP net.IP
	switch header[3] {
	case 0x01:
		addr := make([]byte, 4)
		if _, err = io.ReadFull(tcpConn, addr); err != nil {
			return nil, nil, fmt.Errorf("socks5 udp associate: failed to read BND.ADDR: %w", err)
		}
		bndIP = net.IP(addr)
	case 0x04:
		addr := make([]byte, 16)
		if _, err = io.ReadFull(tcpConn, addr); err != nil {
			return nil, nil, fmt.Errorf("socks5 udp associate: failed to read BND.ADDR: %w", err)
		}
		bndIP = net.IP(addr)
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err = io.ReadFull(tcpConn, lenBuf); err != nil {
			return nil, nil, fmt.Errorf("socks5 udp associate: failed to read domain length: %w", err)
		}
		domain := make([]byte, lenBuf[0])
		if _, err = io.ReadFull(tcpConn, domain); err != nil {
			return nil, nil, fmt.Errorf("socks5 udp associate: failed to read domain: %w", err)
		}
		ips, resolveErr := net.ResolveIPAddr("ip", string(domain))
		if resolveErr != nil {
			return nil, nil, fmt.Errorf("socks5 udp associate: failed to resolve BND.ADDR domain %q: %w", string(domain), resolveErr)
		}
		bndIP = ips.IP
	default:
		return nil, nil, fmt.Errorf("socks5 udp associate: unsupported ATYP 0x%02x", header[3])
	}

	portBuf := make([]byte, 2)
	if _, err = io.ReadFull(tcpConn, portBuf); err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: failed to read BND.PORT: %w", err)
	}
	bndPort := binary.BigEndian.Uint16(portBuf)

	if bndIP.IsUnspecified() {
		proxyHost, _, _ := net.SplitHostPort(proxyAddr)
		bndIP = net.ParseIP(proxyHost)
		if bndIP == nil {
			ips, resolveErr := net.ResolveIPAddr("ip", proxyHost)
			if resolveErr != nil {
				return nil, nil, fmt.Errorf("socks5 udp associate: failed to resolve proxy host %q: %w", proxyHost, resolveErr)
			}
			bndIP = ips.IP
		}
	}

	if err = tcpConn.SetDeadline(time.Time{}); err != nil {
		return nil, nil, fmt.Errorf("socks5 udp associate: failed to clear negotiation deadline: %w", err)
	}
	return tcpConn, &net.UDPAddr{IP: bndIP, Port: int(bndPort)}, nil
}

// socks5PacketConn wraps a UDP socket behind a SOCKS5 UDP ASSOCIATE relay.
//
// Do not add SyscallConn, ReadMsgUDP or WriteMsgUDP passthroughs to this type:
// that would make it satisfy quic.OOBCapablePacketConn and quic-go would
// bypass ReadFrom/WriteTo, leaking direct UDP packets outside the proxy.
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
		return 0, fmt.Errorf("socks5PacketConn: expected *net.UDPAddr, got %T", addr)
	}
	if len(p) > maxSocks5UDPPacketSize-maxSocks5UDPHeaderSize {
		return 0, fmt.Errorf("socks5PacketConn: payload of %d bytes is too large to encapsulate", len(p))
	}

	bufPtr := socks5BufferPool.Get().(*[]byte)
	defer socks5BufferPool.Put(bufPtr)
	buf := *bufPtr

	headerLen := encodeSocks5UDPHeader(buf, udpAddr)
	payloadLen := copy(buf[headerLen:], p)
	if _, err := c.udpConn.WriteToUDP(buf[:headerLen+payloadLen], c.relayAddr); err != nil {
		return 0, err
	}
	return payloadLen, nil
}

func (c *socks5PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := socks5BufferPool.Get().(*[]byte)
	defer socks5BufferPool.Put(bufPtr)
	buf := *bufPtr

	for {
		n, srcAddr, err := c.udpConn.ReadFromUDP(buf)
		if err != nil {
			return 0, nil, err
		}
		// Only accept datagrams from the relay IP; some proxies relay from a
		// different port than the announced BND.PORT.
		if srcAddr != nil && !srcAddr.IP.Equal(c.relayAddr.IP) {
			continue
		}
		udpAddr, dataOffset, decodeErr := decodeSocks5UDPHeader(buf[:n])
		if decodeErr != nil {
			continue
		}
		return copy(p, buf[dataOffset:n]), udpAddr, nil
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

func (c *socks5PacketConn) LocalAddr() net.Addr { return c.udpConn.LocalAddr() }
func (c *socks5PacketConn) SetDeadline(t time.Time) error {
	return c.udpConn.SetDeadline(t)
}
func (c *socks5PacketConn) SetReadDeadline(t time.Time) error {
	return c.udpConn.SetReadDeadline(t)
}
func (c *socks5PacketConn) SetWriteDeadline(t time.Time) error {
	return c.udpConn.SetWriteDeadline(t)
}

func encodeSocks5UDPHeader(dst []byte, addr *net.UDPAddr) int {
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

func decodeSocks5UDPHeader(data []byte) (addr *net.UDPAddr, dataOffset int, err error) {
	if len(data) < 4 {
		return nil, 0, fmt.Errorf("socks5 udp header too short: %d bytes", len(data))
	}
	if data[2] != 0x00 {
		return nil, 0, fmt.Errorf("socks5 udp header: fragmented datagrams are not supported (FRAG=0x%02x)", data[2])
	}
	atyp := data[3]
	offset := 4
	var ip net.IP
	switch atyp {
	case 0x01:
		if len(data) < offset+4+2 {
			return nil, 0, fmt.Errorf("socks5 udp header too short for IPv4")
		}
		ip = append(net.IP(nil), data[offset:offset+4]...)
		offset += 4
	case 0x04:
		if len(data) < offset+16+2 {
			return nil, 0, fmt.Errorf("socks5 udp header too short for IPv6")
		}
		ip = append(net.IP(nil), data[offset:offset+16]...)
		offset += 16
	case 0x03:
		return nil, 0, fmt.Errorf("socks5 udp header: unsupported ATYP 0x03 in a relayed datagram")
	default:
		return nil, 0, fmt.Errorf("unsupported ATYP 0x%02x", atyp)
	}
	if len(data) < offset+2 {
		return nil, 0, fmt.Errorf("socks5 udp header too short for port")
	}
	port := binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2
	return &net.UDPAddr{IP: ip, Port: int(port)}, offset, nil
}
