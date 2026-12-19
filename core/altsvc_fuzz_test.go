package core

import (
	"net"
	"net/url"
	"strings"
	"testing"

	fhttp "github.com/bogdanfinn/fhttp"
)

// FuzzParseAltSvcItem cubre el parseo de una entrada Alt-Svc suelta.
func FuzzParseAltSvcItem(f *testing.F) {
	seeds := []string{
		`h3=":443"`,
		`h3="example.com:8443"; ma=60`,
		`h3=":443"; ma=999999`,
		`h3="[::1]:443"; ma=3600`,
		`h3=":443"; ma=0`,
		`h3=":0"`,
		`h3=":65536"`,
		`h3="not-a-port:abc"`,
		`h3-29=":443"`,
		`clear`,
		`h3`,
		`h3=":443"; ma=-1`,
		`h3=":443"; ma=9223372036854775807`,
		`h3=":443"; ma="120"`,
		`h3=":443"; persist=1; ma=120`,
		`  h3 = " :443 " ; ma = 1 `,
		strings.Repeat("h3=\":443\";", 64),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, item string) {
		e, ok := parseAltSvcItem(item)
		if ok {
			// Cualquier entrada aceptada debe producir una autoridad con puerto válido.
			if _, _, err := net.SplitHostPort(e.authority); err != nil {
				t.Fatalf("parseAltSvcItem(%q) aceptó autoridad inválida %q: %v", item, e.authority, err)
			}
			if _, ok := authorityPort(e.authority); !ok {
				t.Fatalf("parseAltSvcItem(%q) aceptó puerto inválido en %q", item, e.authority)
			}
		}
		// Los helpers deben tolerar basura sin entrar en pánico.
		authorityPort(item)
		hostOfAuthority(item)
		authorityPortOf(item)
	})
}

// FuzzRecordAltSvc ejercita el cache y el filtro de entradas de cabecera.
func FuzzRecordAltSvc(f *testing.F) {
	f.Add("https://example.com/", `h3=":443"; ma=60`)
	f.Add("https://example.com:8443/", `h3=":8443"`)
	f.Add("https://example.com/", `clear`)
	f.Add("https://example.com/", `h3=":443", h3=":8443"; ma=10, clear`)
	f.Add("http://example.com/", `h3=":80"`)
	f.Add("https://example.com/", strings.Repeat("h3=\":443\",", 32))
	f.Add("://", `h3=":443"`)
	f.Fuzz(func(t *testing.T, rawURL, header string) {
		u, err := url.Parse(rawURL)
		if err != nil || u == nil {
			return
		}
		s := &Session{altSvc: newAltSvcCache()}
		h := fhttp.Header{"Alt-Svc": []string{header}}
		s.recordAltSvc(u, h)
		_ = originOf(u)
		// Las entradas guardadas deben seguir siendo coherentes.
		if e, ok := s.altSvc.get(originOf(u)); ok {
			if _, _, err := net.SplitHostPort(e.authority); err != nil {
				t.Fatalf("cache guardó autoridad inválida %q", e.authority)
			}
		}
	})
}
