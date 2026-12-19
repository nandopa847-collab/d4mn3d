package core

import (
	"fmt"
	"net/url"
	"strings"

	fhttp "github.com/bogdanfinn/fhttp"
)

// Request header presets. "navigate" is the browser document preset and keeps
// the profile's default headers untouched.
func canonicalHeaderMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "navigate", "navigation", "document":
		return "navigate", nil
	case "fetch", "xhr", "api":
		return "fetch", nil
	case "image":
		return "image", nil
	case "script":
		return "script", nil
	}
	return "", fmt.Errorf("unknown request mode %q (try navigate, fetch, xhr, image or script)", mode)
}

type headerModeBuilder struct {
	vals  map[string]string
	order []string
}

func (b *headerModeBuilder) set(name, value string) {
	name = strings.ToLower(name)
	if _, ok := b.vals[name]; !ok {
		b.order = append(b.order, name)
	}
	b.vals[name] = value
}

func (b *headerModeBuilder) del(names ...string) {
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[strings.ToLower(name)] = true
		delete(b.vals, strings.ToLower(name))
	}
	kept := b.order[:0]
	for _, name := range b.order {
		if !wanted[name] {
			kept = append(kept, name)
		}
	}
	b.order = kept
}

func (b *headerModeBuilder) has(name string) bool {
	_, ok := b.vals[strings.ToLower(name)]
	return ok
}

func (b *headerModeBuilder) pairs() [][2]string {
	out := make([][2]string, 0, len(b.order))
	for _, name := range b.order {
		out = append(out, [2]string{name, b.vals[name]})
	}
	return out
}

// defaultsForMode returns the profile defaults adapted to a request type.
func defaultsForMode(profile *Profile, mode string) ([][2]string, []string) {
	basePairs := profile.DefaultHeaders
	baseOrder := profile.HeaderOrder
	if mode == "" || mode == "navigate" {
		return append([][2]string(nil), basePairs...), append([]string(nil), baseOrder...)
	}
	b := &headerModeBuilder{vals: make(map[string]string, len(basePairs)+2)}
	for _, kv := range basePairs {
		if len(kv) < 2 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(kv[0]))
		if name == "" {
			continue
		}
		b.vals[name] = kv[1]
	}
	for _, name := range baseOrder {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		if _, ok := b.vals[name]; ok {
			b.order = append(b.order, name)
		}
	}
	if len(b.order) == 0 {
		b.order = append(b.order, baseOrder...)
	}

	family := profile.Family
	switch mode {
	case "fetch":
		b.set("accept", "*/*")
		b.set("sec-fetch-dest", "empty")
		b.set("sec-fetch-mode", "cors")
		b.set("sec-fetch-site", "same-origin")
		b.del("upgrade-insecure-requests", "sec-fetch-user", "cache-control")
		if b.has("priority") {
			if family == "chrome" || family == "firefox" {
				b.set("priority", "u=1, i")
			} else {
				b.del("priority")
			}
		}
	case "image":
		b.set("accept", "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8")
		b.set("sec-fetch-dest", "image")
		b.set("sec-fetch-mode", "no-cors")
		b.set("sec-fetch-site", "same-origin")
		b.del("upgrade-insecure-requests", "sec-fetch-user", "cache-control", "priority")
	case "script":
		b.set("accept", "*/*")
		b.set("sec-fetch-dest", "script")
		b.set("sec-fetch-mode", "no-cors")
		b.set("sec-fetch-site", "same-origin")
		b.del("upgrade-insecure-requests", "sec-fetch-user", "cache-control", "priority")
	}

	return b.pairs(), append([]string(nil), b.order...)
}

// Client hints are a Chromium-only surface.
var chromeHintTokens = []string{
	"arch",
	"bitness",
	"full-version",
	"full-version-list",
	"model",
	"platform-version",
	"wow64",
}

func normalizeClientHintToken(raw string) (string, bool) {
	token := strings.ToLower(strings.TrimSpace(raw))
	token = strings.Trim(token, `"`)
	token = strings.TrimPrefix(token, "sec-ch-ua-")
	for _, known := range chromeHintTokens {
		if token == known {
			return known, true
		}
	}
	return "", false
}

func clientHintValue(profile *Profile, token string) (string, bool) {
	major := parseMajor(profile.Version)
	full := fmt.Sprintf("%d.0.0.0", major)
	arch, bitness, platformVersion, model, wow64 := "x86", "64", "6.8.0", "", "0"
	switch profile.Platform {
	case "Linux":
		arch, bitness, platformVersion, model, wow64 = "x86", "64", "6.8.0", "", "0"
	case "macOS":
		arch, bitness, platformVersion, model, wow64 = "arm", "64", "15.5.0", "", "0"
	case "Windows":
		arch, bitness, platformVersion, model, wow64 = "x86", "64", "10.0.0", "", "1"
	}
	switch token {
	case "arch":
		return `"` + arch + `"`, true
	case "bitness":
		return `"` + bitness + `"`, true
	case "full-version":
		return `"` + full + `"`, true
	case "full-version-list":
		return secCHUAFullList("Google Chrome", major), true
	case "model":
		return `"` + model + `"`, true
	case "platform-version":
		return `"` + platformVersion + `"`, true
	case "wow64":
		return `"` + wow64 + `"`, true
	}
	return "", false
}

func originKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "ws":
		scheme = "http"
	case "wss":
		scheme = "https"
	}
	return scheme + "://" + strings.ToLower(u.Host)
}

func responseHeaderValues(h fhttp.Header, name string) []string {
	// Las respuestas HTTP/1.1 usan claves canónicas y las HTTP/2 minúsculas;
	// probar ambas evita recorrer el mapa en el caso habitual.
	if values, ok := h[canonHeader(name)]; ok {
		return values
	}
	if values, ok := h[name]; ok {
		return values
	}
	var out []string
	for key, values := range h {
		if strings.EqualFold(key, name) {
			out = append(out, values...)
		}
	}
	return out
}

func (s *Session) recordAcceptCH(u *url.URL, h fhttp.Header) {
	values := responseHeaderValues(h, "accept-ch")
	if len(values) == 0 {
		return
	}
	var tokens []string
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if token, ok := normalizeClientHintToken(part); ok {
				tokens = append(tokens, token)
			}
		}
	}
	if len(tokens) == 0 {
		return
	}
	key := originKey(u)
	if key == "" {
		return
	}
	s.acceptMu.Lock()
	defer s.acceptMu.Unlock()
	if s.acceptCH == nil {
		s.acceptCH = make(map[string]map[string]bool)
	}
	set := s.acceptCH[key]
	if set == nil {
		set = make(map[string]bool)
		s.acceptCH[key] = set
	}
	for _, token := range tokens {
		set[token] = true
	}
}

func (s *Session) acceptedHints(key string) map[string]bool {
	s.acceptMu.Lock()
	defer s.acceptMu.Unlock()
	src := s.acceptCH[key]
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]bool, len(src))
	for token := range src {
		out[token] = true
	}
	return out
}

// hintsForRequest resolves explicit client_hints values or the Accept-CH set
// remembered for the target origin.
func (s *Session) hintsForRequest(spec string, u *url.URL) (map[string]string, bool, error) {
	clean := spec
	if clean != "" {
		clean = strings.ToLower(strings.TrimSpace(spec))
	}
	if clean == "none" {
		return nil, true, nil
	}
	if s.profile == nil || s.profile.Family != "chrome" {
		if clean != "" {
			return nil, false, fmt.Errorf("client hints are only available for Chromium profiles")
		}
		return nil, false, nil
	}
	var tokens map[string]bool
	switch {
	case clean == "all":
		tokens = make(map[string]bool, len(chromeHintTokens))
		for _, token := range chromeHintTokens {
			tokens[token] = true
		}
	case clean != "":
		tokens = make(map[string]bool, 4)
		for _, part := range strings.Split(clean, ",") {
			if token, ok := normalizeClientHintToken(part); ok {
				tokens[token] = true
			}
		}
	default:
		tokens = s.acceptedHints(originKey(u))
	}
	if len(tokens) == 0 {
		return nil, false, nil
	}
	hints := make(map[string]string, len(tokens))
	for _, token := range chromeHintTokens {
		if !tokens[token] {
			continue
		}
		if value, ok := clientHintValue(s.profile, token); ok {
			hints["sec-ch-ua-"+token] = value
		}
	}
	return hints, false, nil
}
