package core

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
)

// HTTP2Setting is one SETTINGS entry, kept in the exact wire order.
type HTTP2Setting struct {
	ID    uint16
	Value uint32
}

// HTTP2Priority is a PRIORITY frame emitted on connection start.
type HTTP2Priority struct {
	StreamID  uint32
	StreamDep uint32
	Weight    uint8
	Exclusive bool
}

// HTTP2Spec is the full HTTP/2 client fingerprint of a browser.
type HTTP2Spec struct {
	Settings          []HTTP2Setting
	WindowUpdate      uint32
	Priorities        []HTTP2Priority
	PseudoOrder       []string
	HeaderTableSize   uint32
	InitialWindowSize uint32
	HeaderPriority    *HTTP2Priority
	InitialStreamID   uint32
	MaxFrameSize      uint32
}

// Profile is a browser we can impersonate.
type Profile struct {
	Name           string
	Family         string
	Version        string
	ClientHello    tls.ClientHelloID
	ALPN           []string
	HTTP2          *HTTP2Spec
	HeaderOrder    []string
	DefaultHeaders [][2]string
}

// familiesByLen is longest-first so "safari_ios" wins over "safari".
var familiesByLen = []string{
	"safari_ios", "safari_ipad", "cloudscraper", "zalando_android_mobile",
	"zalando_ios_mobile", "nike_android_mobile", "nike_ios_mobile",
	"chrome", "firefox", "safari", "opera", "edge", "brave",
}

// aliases maps the short names to a family; the concrete version is the
// newest one upstream ships.
var aliases = map[string]string{
	"chrome":  "chrome",
	"firefox": "firefox",
	"safari":  "safari",
	"ios":     "safari_ios",
	"ipad":    "safari_ipad",
	"edge":    "edge",
	"opera":   "opera",
	"brave":   "brave",
	"android": "zalando_android_mobile",
	"default": "chrome",
}

var (
	latestOnce sync.Once
	latest     map[string]string
)

// latestByFamily picks the highest version per family from upstream's table.
func latestByFamily() map[string]string {
	latestOnce.Do(func() {
		latest = make(map[string]string)
		for name := range profiles.MappedTLSClients {
			fam := familyOf(name)
			cur, ok := latest[fam]
			if !ok || versionGreater(versionOf(name), versionOf(cur)) {
				latest[fam] = name
			}
		}
	})
	return latest
}

func versionGreater(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var ai, bi int
		if i < len(as) {
			ai, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			bi, _ = strconv.Atoi(bs[i])
		}
		if ai != bi {
			return ai > bi
		}
	}
	return false
}

func familyOf(name string) string {
	for _, fam := range familiesByLen {
		if strings.HasPrefix(name, fam) {
			rest := strings.TrimPrefix(name, fam)
			if rest == "" || strings.HasPrefix(rest, "_") {
				return fam
			}
		}
	}
	return name
}

func versionOf(name string) string {
	fam := familyOf(name)
	rest := strings.TrimPrefix(name, fam)
	rest = strings.TrimPrefix(rest, "_")
	rest = strings.TrimSuffix(rest, "_PSK")

	var nums []string
	for _, part := range strings.Split(rest, "_") {
		if _, err := strconv.Atoi(part); err != nil {
			break
		}
		nums = append(nums, part)
	}
	return strings.Join(nums, ".")
}

// ResolveAlias returns the canonical upstream name for name (or name itself).
func ResolveAlias(name string) string {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return latestByFamily()["chrome"]
	}
	if _, ok := profiles.MappedTLSClients[key]; ok {
		return key
	}
	if fam, ok := aliases[key]; ok {
		if exact, ok := latestByFamily()[fam]; ok {
			return exact
		}
	}
	// Accept "chrome133" / "chrome-133" style.
	normalized := strings.NewReplacer("-", "_", " ", "_").Replace(key)
	if _, ok := profiles.MappedTLSClients[normalized]; ok {
		return normalized
	}
	return key
}

// ProfileNames lists every canonical profile name, sorted.
func ProfileNames() []string {
	names := make([]string, 0, len(profiles.MappedTLSClients))
	for name := range profiles.MappedTLSClients {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ProfileByName builds the profile, including its header defaults.
func ProfileByName(name string) (*Profile, error) {
	key := ResolveAlias(name)
	cp, ok := profiles.MappedTLSClients[key]
	if !ok {
		return nil, &Error{Kind: "unknown", Msg: fmt.Sprintf("unknown profile %q (try %q)", name, latestByFamily()["chrome"])}
	}

	p := &Profile{
		Name:        key,
		Family:      familyOf(key),
		Version:     versionOf(key),
		ClientHello: cp.GetClientHelloId(),
		ALPN:        []string{"h2", "http/1.1"},
		HTTP2:       buildHTTP2Spec(cp),
	}
	p.DefaultHeaders, p.HeaderOrder = defaultsFor(key, p.Family, p.Version)
	return p, nil
}

func buildHTTP2Spec(cp profiles.ClientProfile) *HTTP2Spec {
	settings := cp.GetSettings()
	if len(settings) == 0 {
		return nil
	}

	spec := &HTTP2Spec{
		WindowUpdate:      cp.GetConnectionFlow(),
		PseudoOrder:       append([]string(nil), cp.GetPseudoHeaderOrder()...),
		HeaderTableSize:   settings[http2.SettingHeaderTableSize],
		InitialWindowSize: settings[http2.SettingInitialWindowSize],
		InitialStreamID:   cp.GetStreamID(),
	}

	seen := make(map[uint16]bool, len(settings))
	for _, id := range cp.GetSettingsOrder() {
		if v, ok := settings[id]; ok {
			spec.Settings = append(spec.Settings, HTTP2Setting{ID: uint16(id), Value: v})
			seen[uint16(id)] = true
		}
	}
	// Anything upstream forgot to order still has to go out; keep it stable.
	rest := make([]uint16, 0, len(settings))
	for id := range settings {
		if !seen[uint16(id)] {
			rest = append(rest, uint16(id))
		}
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i] < rest[j] })
	for _, id := range rest {
		spec.Settings = append(spec.Settings, HTTP2Setting{ID: id, Value: settings[http2.SettingID(id)]})
	}

	for _, pr := range cp.GetPriorities() {
		spec.Priorities = append(spec.Priorities, HTTP2Priority{
			StreamID:  pr.StreamID,
			StreamDep: pr.PriorityParam.StreamDep,
			Weight:    pr.PriorityParam.Weight,
			Exclusive: pr.PriorityParam.Exclusive,
		})
	}
	if hp := cp.GetHeaderPriority(); hp != nil {
		spec.HeaderPriority = &HTTP2Priority{
			StreamDep: hp.StreamDep,
			Weight:    hp.Weight,
			Exclusive: hp.Exclusive,
		}
	}
	return spec
}

// defaultsFor returns the header values and the canonical send order.
// The values are cosmetic next to the TLS/H2 fingerprint, but they must not
// contradict the browser we claim to be.
func defaultsFor(name, family, version string) ([][2]string, []string) {
	switch family {
	case "firefox":
		ua := fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64; rv:%s.0) Gecko/20100101 Firefox/%s.0", version, version)
		return [][2]string{
			{"user-agent", ua},
			{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			{"accept-language", "en-US,en;q=0.5"},
			{"accept-encoding", "gzip, deflate, br, zstd"},
			{"dnt", "1"},
			{"upgrade-insecure-requests", "1"},
			{"sec-fetch-dest", "document"},
			{"sec-fetch-mode", "navigate"},
			{"sec-fetch-site", "none"},
			{"sec-fetch-user", "?1"},
			{"priority", "u=0, i"},
			{"te", "trailers"},
		}, []string{
			"user-agent", "accept", "accept-language", "accept-encoding", "dnt",
			"upgrade-insecure-requests", "sec-fetch-dest", "sec-fetch-mode",
			"sec-fetch-site", "sec-fetch-user", "priority", "te",
		}

	case "safari_ios", "safari_ipad", "safari":
		device := "Macintosh; Intel Mac OS X 10_15_7"
		suffix := ""
		if family == "safari_ios" {
			device = fmt.Sprintf("iPhone; CPU iPhone OS %s like Mac OS X", strings.ReplaceAll(version, ".", "_"))
			suffix = " Mobile/15E148"
		} else if family == "safari_ipad" {
			device = fmt.Sprintf("iPad; CPU OS %s like Mac OS X", strings.ReplaceAll(version, ".", "_"))
			suffix = " Mobile/15E148"
		}
		ua := fmt.Sprintf("Mozilla/5.0 (%s) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s%s Safari/605.1.15", device, version, suffix)
		return [][2]string{
			{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			{"sec-fetch-site", "none"},
			{"sec-fetch-mode", "navigate"},
			{"sec-fetch-dest", "document"},
			{"user-agent", ua},
			{"accept-language", "en-US,en;q=0.9"},
			{"accept-encoding", "gzip, deflate, br"},
		}, []string{
			"accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
			"user-agent", "accept-language", "accept-encoding",
		}

	case "okhttp", "zalando_android_mobile", "nike_android_mobile", "mesh_android":
		return [][2]string{
			{"user-agent", "okhttp/4.12.0"},
			{"accept-encoding", "gzip"},
		}, []string{"user-agent", "accept-encoding"}
	}

	// Chrome / Chromium family: chrome, edge, opera, brave, zalando_ios...
	ua := fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36", version)
	secCH := fmt.Sprintf(`"Saturn";v="%s", "Chromium";v="%s", "Not_A Brand";v="24"`, version, version)
	switch family {
	case "edge":
		secCH = fmt.Sprintf(`"Microsoft Edge";v="%s", "Chromium";v="%s", "Not_A Brand";v="24"`, version, version)
		ua = fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36 Edg/%s.0.0.0", version, version)
	case "opera":
		secCH = fmt.Sprintf(`"Opera";v="%s", "Chromium";v="%s", "Not_A Brand";v="24"`, version, version)
		ua = fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36 OPR/%s.0.0.0", version, version)
	case "brave":
		secCH = fmt.Sprintf(`"Brave";v="%s", "Chromium";v="%s", "Not_A Brand";v="24"`, version, version)
	}

	return [][2]string{
		{"sec-ch-ua", secCH},
		{"sec-ch-ua-mobile", "?0"},
		{"sec-ch-ua-platform", `"Linux"`},
		{"upgrade-insecure-requests", "1"},
		{"user-agent", ua},
		{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		{"sec-fetch-site", "none"},
		{"sec-fetch-mode", "navigate"},
		{"sec-fetch-user", "?1"},
		{"sec-fetch-dest", "document"},
		{"accept-encoding", "gzip, deflate, br, zstd"},
		{"accept-language", "en-US,en;q=0.9"},
		{"priority", "u=0, i"},
	}, []string{
		"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
		"upgrade-insecure-requests", "user-agent", "accept",
		"sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
		"accept-encoding", "accept-language", "priority",
	}
}
