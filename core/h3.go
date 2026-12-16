package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bogdanfinn/quic-go-utls"
	"github.com/bogdanfinn/quic-go-utls/http3"
	tls "github.com/bogdanfinn/utls"
)

// h3Dialer owns the per-connection QUIC transports and packet sockets created
// for HTTP/3.  Each HTTP/3 connection gets its own quic.Transport so that a
// profile with a zero-length source connection ID (Chromium) has a private
// packet route and cannot collide with other hosts in the session.
type h3Dialer struct {
	s *Session

	mu     sync.Mutex
	active map[*h3Resources]struct{}
	closed bool
}

type h3Resources struct {
	tr        *quic.Transport
	pc        net.PacketConn
	closeOnce sync.Once
}

func (r *h3Resources) close() {
	r.closeOnce.Do(func() {
		if r.tr != nil {
			_ = r.tr.Close()
		}
		if r.pc != nil {
			_ = r.pc.Close()
		}
	})
}

func newH3Dialer(s *Session) *h3Dialer {
	return &h3Dialer{s: s, active: make(map[*h3Resources]struct{})}
}

func (d *h3Dialer) add(res *h3Resources) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	d.active[res] = struct{}{}
	return true
}

func (d *h3Dialer) release(res *h3Resources) {
	res.close()
	d.mu.Lock()
	delete(d.active, res)
	d.mu.Unlock()
}

func (d *h3Dialer) closeAll() {
	d.mu.Lock()
	d.closed = true
	list := make([]*h3Resources, 0, len(d.active))
	for res := range d.active {
		list = append(list, res)
	}
	d.active = make(map[*h3Resources]struct{})
	d.mu.Unlock()
	for _, res := range list {
		res.close()
	}
}

func proxySupportsUDP(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "socks5", "socks5h", "http", "https":
		return true
	}
	return false
}

func resolveTargetUDP(ctx context.Context, host, portStr string) (*net.UDPAddr, error) {
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return nil, fmt.Errorf("http3: invalid port %q: %w", portStr, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var v6 *net.IPAddr
	for i := range ips {
		if ip4 := ips[i].IP.To4(); ip4 != nil {
			return &net.UDPAddr{IP: ip4, Port: port}, nil
		}
		if v6 == nil {
			v6 = &ips[i]
		}
	}
	if v6 != nil {
		return &net.UDPAddr{IP: v6.IP, Port: port, Zone: v6.Zone}, nil
	}
	return nil, fmt.Errorf("http3: no addresses for %s", host)
}

func listenUDPFor(ip net.IP) (*net.UDPConn, error) {
	if ip.To4() != nil {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	}
	return net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
}

// dialSocks5UDP opens a UDP ASSOCIATE tunnel through the session's SOCKS5
// proxy and returns the tunnel PacketConn plus the resolved target address.
func (d *h3Dialer) dialSocks5UDP(ctx context.Context, proxy *url.URL) (net.PacketConn, error) {
	host := proxy.Hostname()
	port := proxy.Port()
	if port == "" {
		port = "1080"
	}
	control, relayAddr, err := socks5UDPAssociate(ctx, net.JoinHostPort(host, port), socks5AuthFromURL(proxy), nil)
	if err != nil {
		return nil, err
	}
	udpConn, err := listenUDPFor(relayAddr.IP)
	if err != nil {
		control.Close()
		return nil, fmt.Errorf("socks5 udp: local socket: %w", err)
	}
	pc := &socks5PacketConn{
		udpConn:     udpConn,
		controlConn: control,
		relayAddr:   relayAddr,
	}
	// WriteTo wraps each datagram's target address in a SOCKS5 UDP header
	// for the relay. quic-go only sees the tunnel PacketConn.
	return pc, nil
}

func (d *h3Dialer) dial(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	s := d.s
	spec := s.profile.HTTP3
	if spec == nil {
		return nil, &Error{Kind: "unknown", Msg: "http3: profile has no HTTP/3 fingerprint"}
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, "443"
	}
	target, err := resolveTargetUDP(ctx, host, port)
	if err != nil {
		return nil, err
	}

	var pc net.PacketConn
	if s.proxyURL == nil {
		udpConn, lerr := listenUDPFor(target.IP)
		if lerr != nil {
			return nil, fmt.Errorf("http3: udp socket: %w", lerr)
		}
		pc = udpConn
	} else {
		scheme := strings.ToLower(s.proxyURL.Scheme)
		switch scheme {
		case "socks5", "socks5h":
			pc, err = d.dialSocks5UDP(ctx, s.proxyURL)
		case "http", "https":
			// MASQUE CONNECT-UDP over the proxy's HTTP/2 endpoint.  No direct
			// UDP socket is ever opened on this path.
			pc, err = d.dialMasqueUDP(ctx, s.proxyURL, target)
		default:
			return nil, &Error{
				Kind: "proxy",
				Msg:  fmt.Sprintf("http3: proxy scheme %q cannot carry UDP; use SOCKS5, http:// or https:// with MASQUE", scheme),
			}
		}
		if err != nil {
			return nil, err
		}
	}

	cidLen := spec.ConnectionIDLength
	if cidLen == 0 {
		// Chromium uses a zero-length source connection ID.  DialEarly/Dial on
		// a non-single-use Transport would otherwise substitute 4 bytes.
		cidLen = 0
	}
	tr := &quic.Transport{
		Conn:                         pc,
		ConnectionIDLength:           cidLen,
		AllowZeroLengthConnectionIDs: cidLen == 0,
	}
	res := &h3Resources{tr: tr, pc: pc}
	if !d.add(res) {
		res.close()
		return nil, &Error{Kind: "unknown", Msg: "http3: session is closed"}
	}

	dialCfg := *cfg
	connectTimeout := connectTimeoutFrom(ctx, s.connectTimeout)
	if connectTimeout > 0 {
		dialCfg.HandshakeIdleTimeout = connectTimeout
	} else if dialCfg.HandshakeIdleTimeout <= 0 {
		dialCfg.HandshakeIdleTimeout = s.connectTimeout
	}
	conn, err := tr.Dial(ctx, target, tlsCfg, &dialCfg)
	if err != nil {
		d.release(res)
		return nil, err
	}
	go func() {
		<-conn.Context().Done()
		d.release(res)
	}()
	return conn, nil
}

func h3QuicConfig(s *Session, p *Profile) *quic.Config {
	spec := p.HTTP3
	cfg := &quic.Config{
		Versions:             []quic.Version{quic.Version1},
		ClientHelloIDFactory: newQUICClientHelloFactory(p.Family),
		EnableDatagrams:      spec.EnableDatagrams,
		HandshakeIdleTimeout: s.connectTimeout,
		MaxIdleTimeout:       30 * time.Second,
		KeepAlivePeriod:      10 * time.Second,
	}
	switch {
	case p.Family == "firefox":
		cfg.InitialStreamReceiveWindow = 12582912
		cfg.MaxStreamReceiveWindow = 12582912
		cfg.InitialConnectionReceiveWindow = 25165824
		cfg.MaxConnectionReceiveWindow = 25165824
		cfg.MaxIncomingStreams = 100
		cfg.MaxIncomingUniStreams = 100
	case familyIsSafari(p.Family):
		cfg.InitialStreamReceiveWindow = 2097152
		cfg.MaxStreamReceiveWindow = 2097152
		cfg.InitialConnectionReceiveWindow = 10485760
		cfg.MaxConnectionReceiveWindow = 10485760
		cfg.MaxIncomingStreams = 100
		cfg.MaxIncomingUniStreams = 100
	default: // Chromium family
		cfg.InitialStreamReceiveWindow = 6291456
		cfg.MaxStreamReceiveWindow = 6291456
		cfg.InitialConnectionReceiveWindow = 15728640
		cfg.MaxConnectionReceiveWindow = 15728640
		cfg.MaxIncomingStreams = 100
		cfg.MaxIncomingUniStreams = 103
	}
	return cfg
}

func h3GreaseSettingID() uint64 {
	n := uint64(100000000) + uint64(randomUint32())%3900000000
	return 0x1f*n + 0x21
}

func cloneSettings(in map[uint64]uint64) map[uint64]uint64 {
	if in == nil {
		return nil
	}
	out := make(map[uint64]uint64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s *Session) buildH3Transport() error {
	p := s.profile
	spec := p.HTTP3
	if spec == nil {
		return nil
	}
	if s.proxyURL != nil && !proxySupportsUDP(s.proxyURL.Scheme) {
		s.h3 = nil
		s.h3Err = &Error{
			Kind: "proxy",
			Msg: fmt.Sprintf(
				"http3: proxy scheme %q cannot carry UDP; use SOCKS5 (UDP ASSOCIATE), http:// or https:// (MASQUE CONNECT-UDP)",
				s.proxyURL.Scheme,
			),
		}
		return nil
	}

	s.h3Dialer = newH3Dialer(s)
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !s.verify,
			RootCAs:            s.rootCAs,
		},
		QUICConfig:              h3QuicConfig(s, p),
		Dial:                    s.h3Dialer.dial,
		EnableDatagrams:         spec.EnableDatagrams,
		AdditionalSettings:      cloneSettings(spec.Settings),
		AdditionalSettingsOrder: append([]uint64(nil), spec.SettingsOrder...),
		PseudoHeaderOrder:       append([]string(nil), spec.PseudoOrder...),
		SendGreaseFrames:        spec.SendGreaseFrames,
		PriorityParam:           spec.PriorityParam,
		MaxResponseHeaderBytes:  spec.MaxResponseHeaderBytes,
		DisableCompression:      true,
	}
	if spec.GreaseSetting {
		tr.AdditionalSettingsGenerator = func() (map[uint64]uint64, []uint64) {
			id := h3GreaseSettingID()
			return map[uint64]uint64{id: uint64(randomUint32())}, []uint64{id}
		}
	}
	s.h3 = tr
	s.h3Err = nil
	return nil
}

func (s *Session) h3StrictError() error {
	if s.h3Err != nil {
		return s.h3Err
	}
	if s.profile.HTTP3 == nil {
		return &Error{Kind: "unknown", Msg: fmt.Sprintf("http3: profile %q has no HTTP/3 fingerprint", s.profile.Name)}
	}
	return errors.New("http3: transport is unavailable")
}
