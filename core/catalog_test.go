package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"testing"

	tls "github.com/bogdanfinn/utls"
)

// The expectations below come from real browser captures (curl_cffi 0.17 /
// tls.peet.ws) and are shared with tests/baselines.  They build the actual
// ClientHello with utls, so a bad cipher/extension/parameter fails offline.

type wireHello struct {
	legacyVersion uint16
	ciphers       []uint16
	extOrder      []uint16
	groups        []uint16
	points        []byte
	sigalgs       []uint16
	alpn          []string
	supportedVers []uint16
}

func parseWireHello(raw []byte) (*wireHello, error) {
	if len(raw) < 4 || raw[0] != 1 {
		return nil, fmt.Errorf("not a ClientHello")
	}
	b := raw[4:]
	h := &wireHello{legacyVersion: uint16(b[0])<<8 | uint16(b[1])}
	b = b[2:]
	if len(b) < 32+1 {
		return nil, fmt.Errorf("truncated ClientHello")
	}
	b = b[32:]
	sidLen := int(b[0])
	b = b[1+sidLen:]
	csLen := int(b[0])<<8 | int(b[1])
	b = b[2:]
	for i := 0; i < csLen; i += 2 {
		h.ciphers = append(h.ciphers, uint16(b[i])<<8|uint16(b[i+1]))
	}
	b = b[csLen:]
	compLen := int(b[0])
	b = b[1+compLen:]
	extLen := int(b[0])<<8 | int(b[1])
	b = b[2 : 2+extLen]
	for len(b) > 0 {
		id := uint16(b[0])<<8 | uint16(b[1])
		l := int(b[2])<<8 | int(b[3])
		data := b[4 : 4+l]
		b = b[4+l:]
		h.extOrder = append(h.extOrder, id)
		switch id {
		case 10:
			n := int(data[0])<<8 | int(data[1])
			for i := 0; i < n; i += 2 {
				h.groups = append(h.groups, uint16(data[2+i])<<8|uint16(data[3+i]))
			}
		case 11:
			n := int(data[0])
			h.points = append(h.points, data[1:1+n]...)
		case 13:
			n := int(data[0])<<8 | int(data[1])
			for i := 0; i < n; i += 2 {
				h.sigalgs = append(h.sigalgs, uint16(data[2+i])<<8|uint16(data[3+i]))
			}
		case 16:
			n := int(data[0])<<8 | int(data[1])
			d := data[2 : 2+n]
			for len(d) > 0 {
				pl := int(d[0])
				h.alpn = append(h.alpn, string(d[1:1+pl]))
				d = d[1+pl:]
			}
		case 43:
			n := int(data[0])
			for i := 0; i < n; i += 2 {
				h.supportedVers = append(h.supportedVers, uint16(data[1+i])<<8|uint16(data[2+i]))
			}
		}
	}
	return h, nil
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a }

func (h *wireHello) ja3() string {
	var cs, ex, gr, pt []string
	for _, c := range h.ciphers {
		if !isGREASE(c) {
			cs = append(cs, fmt.Sprint(c))
		}
	}
	for _, e := range h.extOrder {
		if !isGREASE(e) {
			ex = append(ex, fmt.Sprint(e))
		}
	}
	for _, g := range h.groups {
		if !isGREASE(g) {
			gr = append(gr, fmt.Sprint(g))
		}
	}
	for _, p := range h.points {
		pt = append(pt, fmt.Sprint(p))
	}
	return fmt.Sprintf("%d,%s,%s,%s,%s", h.legacyVersion,
		strings.Join(cs, "-"), strings.Join(ex, "-"), strings.Join(gr, "-"), strings.Join(pt, "-"))
}

func (h *wireHello) ja4() string {
	var ciph []string
	for _, c := range h.ciphers {
		if !isGREASE(c) {
			ciph = append(ciph, fmt.Sprintf("%04x", c))
		}
	}
	sort.Strings(ciph)
	cipherHash := sha256.Sum256([]byte(strings.Join(ciph, ",")))

	var exts []string
	seen := map[uint16]bool{}
	for _, e := range h.extOrder {
		if isGREASE(e) || e == 0 || e == 16 || seen[e] {
			continue
		}
		seen[e] = true
		exts = append(exts, fmt.Sprintf("%04x", e))
	}
	sort.Strings(exts)
	var sigs []string
	for _, s := range h.sigalgs {
		if !isGREASE(s) {
			sigs = append(sigs, fmt.Sprintf("%04x", s))
		}
	}
	extHash := sha256.Sum256([]byte(strings.Join(exts, ",") + "_" + strings.Join(sigs, ",")))

	version := "10"
	for _, v := range h.supportedVers {
		if v == tls.VersionTLS13 {
			version = "13"
		}
	}
	sni := "i"
	for _, e := range h.extOrder {
		if e == 0 {
			sni = "d"
		}
	}
	alpn := "00"
	if len(h.alpn) > 0 && h.alpn[0] == "h2" {
		alpn = "h2"
	} else if len(h.alpn) > 0 && h.alpn[0] == "http/1.1" {
		alpn = "h1"
	}
	extCount := 0
	for _, e := range h.extOrder {
		if !isGREASE(e) {
			extCount++
		}
	}
	a := fmt.Sprintf("t%s%s%02d%02d%s", version, sni, len(ciph), extCount, alpn)
	return fmt.Sprintf("%s_%s_%s", a, hex.EncodeToString(cipherHash[:])[:12], hex.EncodeToString(extHash[:])[:12])
}

func buildWireHello(t *testing.T, p *Profile) *wireHello {
	t.Helper()
	c := tls.UClient(&net.TCPConn{}, &tls.Config{ServerName: "example.com"}, p.ClientHello, p.ShuffleExtensions, false, true)
	if err := c.BuildHandshakeState(); err != nil {
		t.Fatalf("%s: BuildHandshakeState: %v", p.Name, err)
	}
	h, err := parseWireHello(c.HandshakeState.Hello.Raw)
	if err != nil {
		t.Fatalf("%s: parse ClientHello: %v", p.Name, err)
	}
	return h
}

func TestOwnedCatalogClientHelloFingerprints(t *testing.T) {
	const (
		ff147    = "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,4588-29-23-24-25-256-257,0"
		ff153    = "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,4588-29-23-24-25-256-257,0"
		ff155    = "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,4588-29-23-24-25-256-257,0"
		safari3  = "771,4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,0-23-65281-10-11-16-5-13-18-51-45-43-27,4588-29-23-24-25,0"
		safari26 = "771,4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,4588-29-23-24-25,0"
	)
	cases := []struct {
		profile string
		ja3     string // empty for Chromium: extension order is shuffled per connection
		ja4     string
	}{
		{"firefox_144", ff147, "t13d1717h2_5b57614c22b0_3cbfd9057e0d"},
		{"firefox_147", ff147, "t13d1717h2_5b57614c22b0_3cbfd9057e0d"},
		{"firefox_148", ff147, "t13d1717h2_5b57614c22b0_3cbfd9057e0d"},
		{"firefox_153", ff153, "t13d1617h2_86a278354501_3cbfd9057e0d"},
		{"firefox_154", ff155, "t13d1517h2_8daaf6152771_3cbfd9057e0d"},
		{"firefox_155", ff155, "t13d1517h2_8daaf6152771_3cbfd9057e0d"},
		{"safari_26_0", safari26, "t13d2014h2_a09f3c656075_d0a99439f9b1"},
		{"safari_26_0_1", safari3, "t13d2013h2_a09f3c656075_7f0f34a4126d"},
		{"safari_27_0", safari3, "t13d2013h2_a09f3c656075_7f0f34a4126d"},
		{"safari_27_2", safari3, "t13d2013h2_a09f3c656075_7f0f34a4126d"},
		{"safari_ios_27_0", safari3, "t13d2013h2_a09f3c656075_7f0f34a4126d"},
		{"chrome_155", "", "t13d1517h2_8daaf6152771_cb7bf5808d99"},
	}
	for _, tc := range cases {
		p, err := ProfileByName(tc.profile)
		if err != nil {
			t.Fatalf("ProfileByName(%q): %v", tc.profile, err)
		}
		h := buildWireHello(t, p)
		if got := h.ja4(); got != tc.ja4 {
			t.Errorf("%s JA4 = %s, want %s", tc.profile, got, tc.ja4)
		}
		if tc.ja3 != "" {
			if got := h.ja3(); got != tc.ja3 {
				t.Errorf("%s JA3 = %s, want %s", tc.profile, got, tc.ja3)
			}
		}
	}
}

func TestOwnedCatalogAliasesAndHTTP2(t *testing.T) {
	aliases := map[string]string{
		"":        "chrome_155",
		"chrome":  "chrome_155",
		"firefox": "firefox_155",
		"safari":  "safari_27_2",
		"ios":     "safari_ios_27_0",
		"default": "chrome_155",
	}
	for input, want := range aliases {
		if got := ResolveAlias(input); got != want {
			t.Errorf("ResolveAlias(%q) = %q, want %q", input, got, want)
		}
	}

	cases := []struct {
		name           string
		settings       string
		window         uint32
		pseudo         string
		priority       *HTTP2Priority
		headerPriority bool
	}{
		{
			"chrome_155",
			"[{1 65536} {2 0} {4 6291456} {6 262144}]",
			15663105,
			":method,:authority,:scheme,:path",
			&HTTP2Priority{Exclusive: true, Weight: 255},
			true,
		},
		{
			"firefox_155",
			"[{1 65536} {2 0} {4 131072} {5 16384}]",
			12517377,
			":method,:path,:authority,:scheme",
			&HTTP2Priority{Weight: 41},
			true,
		},
		{
			"safari_27_0",
			"[{2 0} {3 100} {4 2097152} {9 1}]",
			10420225,
			":method,:scheme,:authority,:path",
			&HTTP2Priority{},
			true,
		},
	}
	for _, tc := range cases {
		p, err := ProfileByName(tc.name)
		if err != nil {
			t.Fatalf("ProfileByName(%q): %v", tc.name, err)
		}
		if p.HTTP2 == nil {
			t.Fatalf("%s: no HTTP2 spec", tc.name)
		}
		if got := fmt.Sprint(p.HTTP2.Settings); got != tc.settings {
			t.Errorf("%s settings = %s, want %s", tc.name, got, tc.settings)
		}
		if p.HTTP2.WindowUpdate != tc.window {
			t.Errorf("%s window = %d, want %d", tc.name, p.HTTP2.WindowUpdate, tc.window)
		}
		if got := strings.Join(p.HTTP2.PseudoOrder, ","); got != tc.pseudo {
			t.Errorf("%s pseudo order = %s, want %s", tc.name, got, tc.pseudo)
		}
		if tc.headerPriority {
			if p.HTTP2.HeaderPriority == nil {
				t.Fatalf("%s: missing HeaderPriority", tc.name)
			}
			if *p.HTTP2.HeaderPriority != *tc.priority {
				t.Errorf("%s HeaderPriority = %+v, want %+v", tc.name, *p.HTTP2.HeaderPriority, *tc.priority)
			}
		}
	}
}

func TestOwnedCatalogDefaultHeaders(t *testing.T) {
	values := func(p *Profile) map[string]string {
		out := map[string]string{}
		for _, kv := range p.DefaultHeaders {
			out[kv[0]] = kv[1]
		}
		return out
	}

	chrome, err := ProfileByName("chrome_155")
	if err != nil {
		t.Fatal(err)
	}
	cv := values(chrome)
	if cv["cache-control"] != "max-age=0" {
		t.Errorf("chrome_155 cache-control = %q", cv["cache-control"])
	}
	if !strings.Contains(cv["sec-ch-ua"], `"Google Chrome";v="155"`) {
		t.Errorf("chrome_155 sec-ch-ua = %q", cv["sec-ch-ua"])
	}
	if last := chrome.HeaderOrder[len(chrome.HeaderOrder)-1]; last != "cache-control" {
		t.Errorf("chrome_155 last header = %q", last)
	}

	firefox, err := ProfileByName("firefox_155")
	if err != nil {
		t.Fatal(err)
	}
	fv := values(firefox)
	if fv["accept-language"] != "en-US,en;q=0.9" {
		t.Errorf("firefox_155 accept-language = %q", fv["accept-language"])
	}
	if fv["sec-fetch-dest"] != "document" || fv["upgrade-insecure-requests"] != "1" {
		t.Errorf("firefox_155 navigation headers = %v", fv)
	}

	ios, err := ProfileByName("safari_ios_27_0")
	if err != nil {
		t.Fatal(err)
	}
	iv := values(ios)
	if !strings.Contains(iv["user-agent"], "CPU iPhone OS 18_7 like Mac OS X") {
		t.Errorf("safari_ios_27_0 user-agent = %q", iv["user-agent"])
	}
	if last := ios.HeaderOrder[len(ios.HeaderOrder)-1]; last != "upgrade-insecure-requests" {
		t.Errorf("safari_ios_27_0 last header = %q", last)
	}

	safari, err := ProfileByName("safari_27_0")
	if err != nil {
		t.Fatal(err)
	}
	for name := range values(safari) {
		if name == "upgrade-insecure-requests" {
			t.Error("safari_27_0 must not send upgrade-insecure-requests")
		}
	}
}
