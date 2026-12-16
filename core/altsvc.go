package core

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
)

// altSvcMaxTTL caps how long an Alt-Svc entry is honored. Browsers cap it at
// 24 hours regardless of the ma parameter.
const altSvcMaxTTL = 24 * time.Hour

// altSvcEntry is one cached HTTP/3 alternative service for an origin.
type altSvcEntry struct {
	authority string
	expires   time.Time
}

// altSvcCache holds Alt-Svc entries keyed by origin ("https://host:port").
type altSvcCache struct {
	mu      sync.Mutex
	entries map[string]altSvcEntry
}

func newAltSvcCache() *altSvcCache {
	return &altSvcCache{entries: make(map[string]altSvcEntry)}
}

func (c *altSvcCache) get(origin string) (altSvcEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[origin]
	if !ok {
		return altSvcEntry{}, false
	}
	if !time.Now().Before(e.expires) {
		delete(c.entries, origin)
		return altSvcEntry{}, false
	}
	return e, true
}

func (c *altSvcCache) set(origin string, e altSvcEntry) {
	c.mu.Lock()
	c.entries[origin] = e
	c.mu.Unlock()
}

func (c *altSvcCache) del(origin string) {
	c.mu.Lock()
	delete(c.entries, origin)
	c.mu.Unlock()
}

// originOf returns "scheme://host:port" with the default port filled in.
func originOf(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// altSvcFor returns the cached HTTP/3 alternative for u when the session can
// actually speak it.
func (s *Session) altSvcFor(u *url.URL) (altSvcEntry, bool) {
	if s.altSvc == nil || s.h3 == nil || u == nil {
		return altSvcEntry{}, false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return altSvcEntry{}, false
	}
	if s.proxyURL != nil && !proxySupportsUDP(s.proxyURL.Scheme) {
		return altSvcEntry{}, false
	}
	return s.altSvc.get(originOf(u))
}

// recordAltSvc stores or clears the Alt-Svc state advertised by a response.
// Only same-host h3 alternatives are accepted: cross-origin alternatives need
// certificate checks against the origin that this client does not perform.
func (s *Session) recordAltSvc(u *url.URL, h fhttp.Header) {
	if s.altSvc == nil || u == nil || !strings.EqualFold(u.Scheme, "https") {
		return
	}
	values := responseHeaderValues(h, "alt-svc")
	if len(values) == 0 {
		return
	}
	origin := originOf(u)
	for _, raw := range values {
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if strings.EqualFold(item, "clear") {
				s.altSvc.del(origin)
				continue
			}
			e, ok := parseAltSvcItem(item)
			if !ok {
				continue
			}
			// Same host and port only: the QUIC dial reuses the request
			// authority, so a different target cannot be honored.
			if !sameAuthorityHost(e.authority, u.Hostname()) || authorityPortOf(e.authority) != originPortOf(u) {
				continue
			}
			e.authority = net.JoinHostPort(u.Hostname(), originPortOf(u))
			s.altSvc.set(origin, e)
		}
	}
}

// parseAltSvcItem parses one Alt-Svc entry, e.g. `h3=":443"; ma=86400`.
func parseAltSvcItem(item string) (altSvcEntry, bool) {
	fields := strings.Split(item, ";")
	proto, authority, ok := strings.Cut(strings.TrimSpace(fields[0]), "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(proto), "h3") {
		return altSvcEntry{}, false
	}
	authority = strings.Trim(strings.TrimSpace(authority), `"`)
	port, ok := authorityPort(authority)
	if !ok {
		return altSvcEntry{}, false
	}
	ttl := altSvcMaxTTL
	for _, param := range fields[1:] {
		key, value, ok := strings.Cut(strings.TrimSpace(param), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "ma") {
			continue
		}
		secs, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(value), `"`), 10, 64)
		if err != nil || secs <= 0 {
			// ma=0 tells the client to stop using the alternative.
			return altSvcEntry{}, false
		}
		if d := time.Duration(secs) * time.Second; d < ttl {
			ttl = d
		}
	}
	authority = net.JoinHostPort(hostOfAuthority(authority), port)
	return altSvcEntry{authority: authority, expires: time.Now().Add(ttl)}, true
}

// authorityPort validates an Alt-Svc authority and returns its port.
func authorityPort(authority string) (string, bool) {
	if authority == "" {
		return "", false
	}
	_, port, err := net.SplitHostPort(authority)
	if err != nil {
		return "", false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return "", false
	}
	return port, true
}

func hostOfAuthority(authority string) string {
	host, _, err := net.SplitHostPort(authority)
	if err != nil {
		return ""
	}
	return host
}

func authorityPortOf(authority string) string {
	_, port, err := net.SplitHostPort(authority)
	if err != nil {
		return ""
	}
	return port
}

// originPortOf returns the port of u with the scheme default filled in.
func originPortOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

func sameAuthorityHost(authority, host string) bool {
	altHost := hostOfAuthority(authority)
	// An empty host in Alt-Svc (e.g. ":443") means the origin host.
	return altHost == "" || strings.EqualFold(altHost, host)
}

// applyAltUsed records on the request that an alternative service is in use.
// Chrome sends Alt-Used at the end of the header list.
func applyAltUsed(freq *fhttp.Request, authority string) {
	if freq == nil || freq.Header == nil || authority == "" {
		return
	}
	freq.Header["Alt-Used"] = []string{authority}
	if order, ok := freq.Header[fhttp.HeaderOrderKey]; ok {
		next := make([]string, 0, len(order)+1)
		next = append(next, order...)
		next = append(next, "alt-used")
		freq.Header[fhttp.HeaderOrderKey] = next
	}
}
