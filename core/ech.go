package core

import (
	"bytes"
	"context"
	"crypto/rand"
	stdtls "crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

const (
	defaultDOHURL  = "https://cloudflare-dns.com/dns-query"
	dnsTypeHTTPS   = 65
	dnsTypeSVCB    = 64
	svcParamECH    = 5
	echListVersion = 0xfe0d
)

var errBadDNS = errors.New("dns: malformed message")

type echCacheEntry struct {
	config  []byte
	expires time.Time
}

// echEnabled reports whether this session may use ECH for this profile.
func (s *Session) echEnabled() bool {
	return s.ech && s.profile != nil && s.profile.ECH
}

// echConfigFor returns the ECHConfigList for host, or nil to connect without
// ECH. Results are cached per session while their DNS TTL is valid.
func (s *Session) echConfigFor(ctx context.Context, host string) []byte {
	if !s.echEnabled() {
		return nil
	}
	if len(s.echConfigList) > 0 {
		return s.echConfigList
	}
	if host == "" || net.ParseIP(strings.Trim(host, "[]")) != nil {
		return nil
	}
	queryHost, err := dnsQueryHost(host)
	if err != nil {
		return nil
	}

	now := time.Now()
	s.echMu.Lock()
	if entry, ok := s.echCache[queryHost]; ok && now.Before(entry.expires) {
		cfg := entry.config
		s.echMu.Unlock()
		return cfg
	}
	s.echMu.Unlock()

	cfg, ttl, err := s.fetchECHConfig(ctx, queryHost)
	entry := echCacheEntry{expires: now.Add(30 * time.Second)}
	if err == nil && len(cfg) > 0 {
		if ttl == 0 {
			ttl = 300
		}
		if ttl < 60 {
			ttl = 60
		}
		if ttl > 3600 {
			ttl = 3600
		}
		entry.config = cfg
		entry.expires = now.Add(time.Duration(ttl) * time.Second)
	}

	s.echMu.Lock()
	if s.echCache == nil {
		s.echCache = make(map[string]echCacheEntry)
	}
	s.echCache[queryHost] = entry
	s.echMu.Unlock()
	return entry.config
}

func dnsQueryHost(host string) (string, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || strings.HasSuffix(host, ".") {
		return "", errors.New("invalid host")
	}
	ascii := true
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if !ascii {
		var err error
		host, err = idna.Lookup.ToASCII(host)
		if err != nil {
			return "", err
		}
	}
	host = strings.ToLower(host)
	if len(host) > 253 {
		return "", errors.New("host name too long")
	}
	return host, nil
}

func (s *Session) fetchECHConfig(ctx context.Context, host string) ([]byte, uint32, error) {
	query, err := buildDoHQuery(host)
	if err != nil {
		return nil, 0, err
	}
	if err := checkDoHURL(s.dohURL); err != nil {
		return nil, 0, err
	}

	timeout := s.connectTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dohCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := s.dohTransport()
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(dohCtx, http.MethodPost, s.dohURL, bytes.NewReader(query))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")

	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("doh: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, 0, err
	}
	lists, ttl, err := parseDoHResponse(body)
	if err != nil {
		return nil, 0, err
	}
	cfg, err := mergeECHConfigLists(lists)
	if err != nil {
		return nil, 0, err
	}
	return cfg, ttl, nil
}

func checkDoHURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("doh: empty url")
	}
	if !strings.HasPrefix(strings.ToLower(raw), "https://") {
		return errors.New("doh: url must use https")
	}
	return nil
}

func (s *Session) dohTransport() *http.Transport {
	return &http.Transport{
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
		MaxIdleConns:       2,
		IdleConnTimeout:    30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialRaw(ctx, network, addr)
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := s.dialRaw(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host := addr
			if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
				host = h
			}
			cfg := &stdtls.Config{
				ServerName:         host,
				RootCAs:            s.rootCAs,
				InsecureSkipVerify: !s.verify,
				NextProtos:         []string{"http/1.1"},
			}
			conn := stdtls.Client(raw, cfg)
			if err := conn.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return conn, nil
		},
	}
}

func buildDoHQuery(host string) ([]byte, error) {
	qname, err := encodeDNSName(host)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 12)
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	copy(msg[0:2], id[:])
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // recursion desired
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(msg[10:12], 1)    // ARCOUNT (EDNS0)

	msg = append(msg, qname...)
	msg = binary.BigEndian.AppendUint16(msg, dnsTypeHTTPS)
	msg = binary.BigEndian.AppendUint16(msg, 1) // IN

	// EDNS0 OPT: root name, type 41, UDP payload 1232, TTL 0, empty rdata.
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 41)
	msg = binary.BigEndian.AppendUint16(msg, 1232)
	msg = binary.BigEndian.AppendUint32(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	return msg, nil
}

func encodeDNSName(host string) ([]byte, error) {
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return nil, errors.New("dns: empty name")
	}
	out := make([]byte, 0, len(host)+2)
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("dns: invalid label in %q", host)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	if len(out)+1 > 255 {
		return nil, fmt.Errorf("dns: name too long: %q", host)
	}
	return append(out, 0), nil
}

func skipDNSName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errBadDNS
		}
		l := msg[off]
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return 0, errBadDNS
			}
			return off + 2, nil
		case l&0xc0 != 0:
			return 0, errBadDNS
		default:
			off += 1 + int(l)
			if off > len(msg) {
				return 0, errBadDNS
			}
		}
	}
}

// parseDoHResponse extracts ech SvcParam values from HTTPS/SVCB records.
func parseDoHResponse(msg []byte) ([][]byte, uint32, error) {
	if len(msg) < 12 {
		return nil, 0, errBadDNS
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, 0, errors.New("dns: message is not a response")
	}
	if rcode := flags & 0x000f; rcode != 0 {
		return nil, 0, fmt.Errorf("dns: rcode %d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))

	off := 12
	for i := 0; i < qd; i++ {
		var err error
		off, err = skipDNSName(msg, off)
		if err != nil {
			return nil, 0, err
		}
		if off+4 > len(msg) {
			return nil, 0, errBadDNS
		}
		off += 4
	}

	var lists [][]byte
	var minTTL uint32
	for i := 0; i < an+ns+ar; i++ {
		var err error
		off, err = skipDNSName(msg, off)
		if err != nil {
			return nil, 0, err
		}
		if off+10 > len(msg) {
			return nil, 0, errBadDNS
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		class := binary.BigEndian.Uint16(msg[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		rstart := off + 10
		rend := rstart + rdlen
		if rend > len(msg) {
			return nil, 0, errBadDNS
		}
		if (typ == dnsTypeHTTPS || typ == dnsTypeSVCB) && class == 1 {
			vals, perr := parseSVCBECH(msg, rstart, rend)
			if perr != nil {
				return nil, 0, perr
			}
			for _, val := range vals {
				decoded, derr := decodeECHParam(val)
				if derr != nil {
					return nil, 0, derr
				}
				lists = append(lists, decoded)
				if minTTL == 0 || ttl < minTTL {
					minTTL = ttl
				}
			}
		}
		off = rend
	}
	if len(lists) == 0 {
		return nil, 0, errors.New("dns: no ech parameter in HTTPS records")
	}
	return lists, minTTL, nil
}

func parseSVCBECH(msg []byte, start, end int) ([][]byte, error) {
	if start+2 > end {
		return nil, errBadDNS
	}
	off, err := skipDNSName(msg, start+2)
	if err != nil {
		return nil, err
	}
	if off > end {
		return nil, errBadDNS
	}
	var vals [][]byte
	for off+4 <= end {
		key := binary.BigEndian.Uint16(msg[off : off+2])
		vlen := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
		off += 4
		if off+vlen > end {
			return nil, errBadDNS
		}
		if key == svcParamECH {
			vals = append(vals, msg[off:off+vlen])
		}
		off += vlen
	}
	if off != end {
		return nil, errBadDNS
	}
	return vals, nil
}

func decodeECHParam(value []byte) ([]byte, error) {
	if len(value) == 0 {
		return nil, errors.New("dns: empty ech parameter")
	}
	// On the wire the SvcParamValue is the ECHConfigList itself.
	if validECHConfigList(value) {
		return append([]byte(nil), value...), nil
	}
	// Accept base64 as well for servers that publish the presentation form.
	text := strings.TrimSpace(string(value))
	if text == "" {
		return nil, errors.New("dns: empty ech parameter")
	}
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(text)
		if err != nil {
			return nil, errors.New("dns: invalid ech parameter encoding")
		}
	}
	if !validECHConfigList(decoded) {
		return nil, errors.New("dns: invalid ECHConfigList in ech parameter")
	}
	return decoded, nil
}

func mergeECHConfigLists(lists [][]byte) ([]byte, error) {
	var body []byte
	for _, list := range lists {
		if !validECHConfigList(list) {
			return nil, errors.New("ech: invalid ECHConfigList")
		}
		body = append(body, list[2:]...)
	}
	if len(body) == 0 || len(body) > 65535 {
		return nil, errors.New("ech: empty or oversized ECHConfigList")
	}
	out := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(out[:2], uint16(len(body)))
	copy(out[2:], body)
	return out, nil
}

func validECHConfigList(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	n := int(binary.BigEndian.Uint16(data[:2]))
	if n == 0 || n != len(data)-2 {
		return false
	}
	rest := data[2:]
	hasECH := false
	for len(rest) > 0 {
		if len(rest) < 4 {
			return false
		}
		ver := binary.BigEndian.Uint16(rest[:2])
		clen := int(binary.BigEndian.Uint16(rest[2:4]))
		if clen == 0 || 4+clen > len(rest) {
			return false
		}
		if ver == echListVersion {
			hasECH = true
		}
		rest = rest[4+clen:]
	}
	return hasECH
}
