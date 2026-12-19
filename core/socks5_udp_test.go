package core

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// socks5UDPTestProxy is a minimal RFC 1928 SOCKS5 proxy that supports
// UDP ASSOCIATE. The TCP control connection negotiates auth and returns a
// UDP relay address; UDP datagrams are relayed to their SOCKS5-encapsulated
// destinations and replies are re-encapsulated for the client.
type socks5UDPTestProxy struct {
	t    *testing.T
	ln   net.Listener
	auth *socksAuth

	mu       sync.Mutex
	assoc    int
	requests []string
}

func newSocks5UDPTestProxy(t *testing.T, auth *socksAuth) *socks5UDPTestProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 udp proxy listen: %v", err)
	}
	p := &socks5UDPTestProxy{t: t, ln: ln, auth: auth}
	t.Cleanup(func() { _ = ln.Close() })
	go p.acceptLoop()
	return p
}

func (p *socks5UDPTestProxy) url(scheme string) string {
	host, port, _ := net.SplitHostPort(p.ln.Addr().String())
	if p.auth != nil {
		return fmt.Sprintf("%s://%s:%s@%s:%s", scheme, p.auth.user, p.auth.pass, host, port)
	}
	return fmt.Sprintf("%s://%s:%s", scheme, host, port)
}

func (p *socks5UDPTestProxy) record(target string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = append(p.requests, target)
}

func (p *socks5UDPTestProxy) snapshot() (assoc int, requests []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.assoc, append([]string(nil), p.requests...)
}

func (p *socks5UDPTestProxy) acceptLoop() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(conn)
	}
}

func socks5Reply(conn net.Conn, rep byte, bind net.Addr) error {
	udp, _ := bind.(*net.UDPAddr)
	if udp == nil {
		udp = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	}
	if ip4 := udp.IP.To4(); ip4 != nil {
		out := []byte{0x05, rep, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], 0, 0}
		binary.BigEndian.PutUint16(out[8:10], uint16(udp.Port))
		_, err := conn.Write(out)
		return err
	}
	out := make([]byte, 22)
	out[0], out[1], out[2], out[3] = 0x05, rep, 0x00, 0x04
	copy(out[4:20], udp.IP.To16())
	binary.BigEndian.PutUint16(out[20:22], uint16(udp.Port))
	_, err := conn.Write(out)
	return err
}

func (p *socks5UDPTestProxy) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	br := bufio.NewReader(conn)
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nmethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, int(nmethods))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	wantAuth := p.auth != nil
	chosen := byte(0xFF)
	for _, m := range methods {
		if wantAuth && m == 0x02 {
			chosen = 0x02
			break
		}
		if !wantAuth && m == 0x00 {
			chosen = 0x00
			break
		}
	}
	if _, err := conn.Write([]byte{0x05, chosen}); err != nil || chosen == 0xFF {
		return
	}
	if chosen == 0x02 {
		// Username/password subnegotiation (RFC 1929).
		sub, err := br.ReadByte()
		if err != nil || sub != 0x01 {
			return
		}
		ulen, err := br.ReadByte()
		if err != nil {
			return
		}
		user := make([]byte, int(ulen))
		if _, err := io.ReadFull(br, user); err != nil {
			return
		}
		plen, err := br.ReadByte()
		if err != nil {
			return
		}
		pass := make([]byte, int(plen))
		if _, err := io.ReadFull(br, pass); err != nil {
			return
		}
		if string(user) != p.auth.user || string(pass) != p.auth.pass {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	if head[0] != 0x05 || head[1] != 0x03 { // only UDP ASSOCIATE
		_ = socks5Reply(conn, 0x07, nil)
		return
	}
	// Skip the client address hint; the relay binds its own socket.
	if _, _, err := readSocksAddr(br, head[3]); err != nil {
		return
	}

	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = socks5Reply(conn, 0x01, nil)
		return
	}
	defer relay.Close()

	if err := socks5Reply(conn, 0x00, relay.LocalAddr()); err != nil {
		return
	}
	p.mu.Lock()
	p.assoc++
	p.mu.Unlock()

	_ = conn.SetDeadline(time.Time{})
	p.serveUDP(conn, relay)
}

type udpRelayTarget struct {
	conn *net.UDPConn
	addr *net.UDPAddr
}

func (p *socks5UDPTestProxy) serveUDP(control net.Conn, relay *net.UDPConn) {
	clientIP := control.RemoteAddr().(*net.TCPAddr).IP

	targets := make(map[string]*udpRelayTarget)
	var mu sync.Mutex
	defer func() {
		mu.Lock()
		for _, tgt := range targets {
			_ = tgt.conn.Close()
		}
		mu.Unlock()
	}()

	go func() {
		// The association ends when the TCP control connection closes.
		buf := make([]byte, 1)
		_, _ = control.Read(buf)
		_ = relay.Close()
	}()

	buf := make([]byte, socksUDPPacketLimit)
	for {
		n, src, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if src == nil || !src.IP.Equal(clientIP) {
			continue
		}
		addr, offset, err := socksDecodeUDPHeader(buf[:n])
		if err != nil {
			continue
		}
		payload := append([]byte(nil), buf[offset:n]...)
		p.record(addr.String())

		key := addr.String()
		mu.Lock()
		tgt, ok := targets[key]
		if !ok {
			conn, lerr := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if lerr == nil {
				tgt = &udpRelayTarget{conn: conn, addr: addr}
				targets[key] = tgt
				go p.relayResponses(relay, conn, addr, src)
			}
		}
		mu.Unlock()
		if tgt == nil {
			continue
		}
		if _, err := tgt.conn.WriteToUDP(payload, addr); err != nil {
			continue
		}
	}
}

// relayResponses forwards replies from one destination back to the client,
// wrapped in a SOCKS5 UDP header carrying the destination address.
func (p *socks5UDPTestProxy) relayResponses(relay, dst *net.UDPConn, target, client *net.UDPAddr) {
	buf := make([]byte, socksUDPPacketLimit)
	for {
		n, _, err := dst.ReadFromUDP(buf)
		if err != nil {
			return
		}
		out := make([]byte, socksUDPHeaderLimit+n)
		headerLen := socksEncodeUDPHeader(out, target)
		copy(out[headerLen:], buf[:n])
		_, _ = relay.WriteToUDP(out[:headerLen+n], client)
	}
}

func h3SocksSessionForTest(t *testing.T, proxy string) *Session {
	t.Helper()
	verify := false
	s, err := NewSession(SessionConfig{
		Profile:          "chrome_155",
		Proxy:            proxy,
		Verify:           &verify,
		HTTPVersion:      "3only",
		ConnectTimeoutMS: 3000,
		TimeoutMS:        10000,
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestHTTP3OverSocks5UDPAssociate(t *testing.T) {
	for _, scheme := range []string{"socks5h", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			h3srv := newH3TestServer(t)
			proxy := newSocks5UDPTestProxy(t, nil)
			s := h3SocksSessionForTest(t, proxy.url(scheme))

			resp, err := s.Do(Request{Method: "GET", URL: h3srv.url("/via-socks5")})
			if err != nil {
				t.Fatalf("Do over %s: %v", scheme, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "ok" || resp.Proto != "HTTP/3.0" {
				t.Fatalf("body=%q proto=%q", body, resp.Proto)
			}

			assoc, reqs := proxy.snapshot()
			if assoc != 1 {
				t.Fatalf("UDP ASSOCIATE count = %d, want 1", assoc)
			}
			if len(reqs) == 0 {
				t.Fatal("proxy relayed no UDP datagrams")
			}
			want := fmt.Sprintf("127.0.0.1:%d", h3srv.port)
			for _, r := range reqs {
				if r != want {
					t.Fatalf("relayed target = %q, want %q (all %v)", r, want, reqs)
				}
			}
		})
	}
}

func TestHTTP3OverSocks5UDPAssociateAuth(t *testing.T) {
	h3srv := newH3TestServer(t)
	proxy := newSocks5UDPTestProxy(t, &socksAuth{user: "u", pass: "p"})
	s := h3SocksSessionForTest(t, proxy.url("socks5h"))

	resp, err := s.Do(Request{Method: "GET", URL: h3srv.url("/auth")})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Status != 200 {
		t.Fatalf("status = %d", resp.Status)
	}
}

// TestSocks5UDPAssociateEcho exercises the SOCKS5 UDP ASSOCIATE packet path
// directly, without QUIC, to isolate relay bugs from HTTP/3 issues.
func TestSocks5UDPAssociateEcho(t *testing.T) {
	echo := newUDPEchoServer(t)
	proxy := newSocks5UDPTestProxy(t, nil)

	proxyAddr := proxy.ln.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	control, relayAddr, err := socks5UDPAssociate(ctx, proxyAddr, nil, nil)
	if err != nil {
		t.Fatalf("socks5UDPAssociate: %v", err)
	}
	defer control.Close()

	udpConn, err := listenUDPFor(relayAddr.IP)
	if err != nil {
		t.Fatalf("local udp socket: %v", err)
	}
	pc := &socks5PacketConn{udpConn: udpConn, controlConn: control, relayAddr: relayAddr}
	defer pc.Close()

	target := echo.LocalAddr().(*net.UDPAddr)
	if _, err := pc.WriteTo([]byte("ping"), target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "echo:ping" {
		t.Fatalf("datagram = %q, want echo:ping", buf[:n])
	}
	if addr.String() != target.String() {
		t.Fatalf("addr = %v, want %v", addr, target)
	}
}

func TestHTTP3OverSocks5UDPAssociateRejectsTCPCommand(t *testing.T) {
	proxy := newSocks5UDPTestProxy(t, nil)
	conn, err := net.DialTimeout("tcp", proxy.ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// Negotiate no-auth, then ask for CONNECT (0x01) instead of UDP ASSOCIATE.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("greeting: %v", err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil || method[1] != 0x00 {
		t.Fatalf("method reply = %v, err %v", method, err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50}
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if reply[1] != 0x07 {
		t.Fatalf("rep = 0x%02x, want 0x07 (command not supported)", reply[1])
	}
}
