package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// safariProfiles son los perfiles Safari con baseline capturada.
var safariProfiles = []string{
	"safari_26_0",
	"safari_26_0_1",
	"safari_27_0",
	"safari_27_2",
	"safari_ios_27_0",
}

func profileHeaderValues(p *Profile) map[string]string {
	out := make(map[string]string, len(p.DefaultHeaders))
	for _, kv := range p.DefaultHeaders {
		out[kv[0]] = kv[1]
	}
	return out
}

// TestSafariHeaderOrder comprueba el orden exacto de cabeceras de cada Safari.
func TestSafariHeaderOrder(t *testing.T) {
	modern := []string{
		"sec-fetch-dest", "user-agent", "accept", "sec-fetch-site",
		"sec-fetch-mode", "accept-language", "priority", "accept-encoding",
	}
	cases := []struct {
		name     string
		order    []string
		encoding string
		priority bool
	}{
		{"safari_26_0", modern, "gzip, deflate, br, zstd", true},
		{"safari_26_0_1", modern, "gzip, deflate, br, zstd", true},
		{"safari_27_0", modern, "gzip, deflate, br, zstd", true},
		{"safari_27_2", []string{
			"accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
			"user-agent", "accept-language", "accept-encoding",
		}, "gzip, deflate, br", false},
		{"safari_ios_27_0", append(append([]string(nil), modern...), "upgrade-insecure-requests"),
			"gzip, deflate, br, zstd", true},
	}
	for _, tc := range cases {
		p, err := ProfileByName(tc.name)
		if err != nil {
			t.Fatalf("ProfileByName(%q): %v", tc.name, err)
		}
		if got := strings.Join(p.HeaderOrder, ","); got != strings.Join(tc.order, ",") {
			t.Errorf("%s header order = %v, want %v", tc.name, p.HeaderOrder, tc.order)
		}
		vals := profileHeaderValues(p)
		if len(vals) != len(tc.order) {
			t.Errorf("%s sends %d headers, order lists %d: %v", tc.name, len(vals), len(tc.order), vals)
		}
		if _, ok := vals["priority"]; ok != tc.priority {
			t.Errorf("%s priority present = %v, want %v", tc.name, ok, tc.priority)
		}
		if got := vals["accept-encoding"]; got != tc.encoding {
			t.Errorf("%s accept-encoding = %q, want %q", tc.name, got, tc.encoding)
		}
		if got := vals["accept"]; !strings.HasPrefix(got, "text/html") {
			t.Errorf("%s accept = %q", tc.name, got)
		}
	}
}

// TestSafariHeadersMatchBaseline contrasta los perfiles con las capturas
// reales que usa benchmarks/fingerprint.py.
func TestSafariHeadersMatchBaseline(t *testing.T) {
	type baseline struct {
		UserAgent string `json:"user_agent"`
		HTTP2     struct {
			HeaderOrder []string `json:"header_order"`
			Headers     []string `json:"headers"`
		} `json:"http2"`
	}
	dir := filepath.Join("..", "python", "damned", "_data", "baselines")
	for _, name := range safariProfiles {
		raw, err := os.ReadFile(filepath.Join(dir, name+".json"))
		if err != nil {
			t.Skipf("sin baseline para %s: %v", name, err)
		}
		var base baseline
		if err := json.Unmarshal(raw, &base); err != nil {
			t.Fatalf("%s: baseline inválido: %v", name, err)
		}
		p, err := ProfileByName(name)
		if err != nil {
			t.Fatalf("ProfileByName(%q): %v", name, err)
		}
		if got := strings.Join(p.HeaderOrder, ","); got != strings.Join(base.HTTP2.HeaderOrder, ",") {
			t.Errorf("%s header order = %v, baseline %v", name, p.HeaderOrder, base.HTTP2.HeaderOrder)
		}
		// Solo nombres y orden: los valores dependen del contexto de captura.
		var names []string
		for _, line := range base.HTTP2.Headers {
			if strings.HasPrefix(line, ":") {
				continue // pseudo-cabeceras
			}
			header, _, ok := strings.Cut(line, ": ")
			if !ok {
				t.Fatalf("%s: cabecera de baseline inválida %q", name, line)
			}
			names = append(names, header)
		}
		if got := strings.Join(p.HeaderOrder, ","); got != strings.Join(names, ",") {
			t.Errorf("%s envía %v, baseline %v", name, p.HeaderOrder, names)
		}
		if len(profileHeaderValues(p)) != len(names) {
			t.Errorf("%s envía %d cabeceras, baseline %d", name, len(profileHeaderValues(p)), len(names))
		}
	}
}

// TestSafariModesKeepOrder comprueba que mode= reescribe valores sin mover
// las cabeceras de sitio.
func TestSafariModesKeepOrder(t *testing.T) {
	for _, name := range safariProfiles {
		p, err := ProfileByName(name)
		if err != nil {
			t.Fatalf("ProfileByName(%q): %v", name, err)
		}
		for _, mode := range []string{"fetch", "image", "script"} {
			pairs, order := defaultsForMode(p, mode)
			// Safari descarta priority y upgrade-insecure-requests fuera de navigate.
			want := make([]string, 0, len(p.HeaderOrder))
			for _, header := range p.HeaderOrder {
				if header == "priority" || header == "upgrade-insecure-requests" {
					continue
				}
				want = append(want, header)
			}
			if got := strings.Join(order, ","); got != strings.Join(want, ",") {
				t.Errorf("%s mode=%s order = %v, want %v", name, mode, order, want)
			}
			vals := make(map[string]string, len(pairs))
			for _, kv := range pairs {
				vals[kv[0]] = kv[1]
			}
			if mode != "navigate" && vals["priority"] != "" {
				t.Errorf("%s mode=%s keeps priority", name, mode)
			}
			if vals["sec-fetch-dest"] == "document" {
				t.Errorf("%s mode=%s keeps document dest", name, mode)
			}
		}
	}
}
