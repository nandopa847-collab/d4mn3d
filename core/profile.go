package core

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/bogdanfinn/fhttp/http2"
	tls "github.com/bogdanfinn/utls"
	profiles "tlsforge/internal/legacyprofiles"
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
	HTTP3          *HTTP3Spec
	HeaderOrder    []string
	DefaultHeaders [][2]string
	// Platform is the OS the profile claims to be ("Linux", "macOS", "iOS", ...).
	Platform string
	// ShuffleExtensions is true for Chromium profiles: real Chrome permutes
	// its TLS extension order on every connection (Chrome 106+), so JA3
	// changes while JA4 stays stable.  Firefox and Safari do not.
	ShuffleExtensions bool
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
	knownOnce  sync.Once
	known      map[string]bool
)

// knownProfiles is the set of canonical names: owned catalog plus legacy
// compatibility table.
func knownProfiles() map[string]bool {
	knownOnce.Do(func() {
		known = make(map[string]bool, len(ownCatalog)+len(profiles.MappedTLSClients))
		for name := range profiles.MappedTLSClients {
			known[name] = true
		}
		for name := range ownCatalog {
			known[name] = true
		}
	})
	return known
}

// latestByFamily picks the highest version per family, preferring an owned
// profile over a legacy one with the same version.
func latestByFamily() map[string]string {
	latestOnce.Do(func() {
		latest = make(map[string]string)
		consider := func(name string, owned bool) {
			if strings.HasSuffix(name, "_PSK") {
				return // PSK variants are resumption profiles, not aliases
			}
			fam := familyOf(name)
			cur, ok := latest[fam]
			if !ok || versionGreater(versionOf(name), versionOf(cur)) {
				latest[fam] = name
				return
			}
			if owned && versionOf(name) == versionOf(cur) {
				latest[fam] = name
			}
		}
		for name := range profiles.MappedTLSClients {
			consider(name, false)
		}
		for name := range ownCatalog {
			consider(name, true)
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
	if knownProfiles()[key] {
		return key
	}
	if fam, ok := aliases[key]; ok {
		if exact, ok := latestByFamily()[fam]; ok {
			return exact
		}
	}
	// Accept "chrome133" / "chrome-133" / "safari15_5" style.
	normalized := strings.NewReplacer("-", "_", " ", "_").Replace(key)
	if knownProfiles()[normalized] {
		return normalized
	}
	if separated := insertVersionSeparator(normalized); separated != normalized {
		if knownProfiles()[separated] {
			return separated
		}
	}
	return key
}

// insertVersionSeparator turns "chrome133" into "chrome_133" and
// "safari15_5" into "safari_15_5" (curl_cffi spells profiles that way).
func insertVersionSeparator(name string) string {
	for i := 1; i < len(name); i++ {
		prev, cur := name[i-1], name[i]
		if prev >= 'a' && prev <= 'z' && cur >= '0' && cur <= '9' {
			return name[:i] + "_" + name[i:]
		}
	}
	return name
}

// ProfileNames lists every canonical profile name, sorted.
func ProfileNames() []string {
	names := make([]string, 0, len(knownProfiles()))
	for name := range knownProfiles() {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ProfileByName builds the profile, including its header defaults.
func ProfileByName(name string) (*Profile, error) {
	key := ResolveAlias(name)
	// Owned catalog first: these profiles are verified against real captures.
	if owned, ok := catalogProfileByName(key); ok {
		return buildOwnedProfile(owned)
	}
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
		HTTP3:       buildLegacyHTTP3(key, cp),
	}
	p.DefaultHeaders, p.HeaderOrder = defaultsFor(key, p.Family, p.Version)
	p.Platform = platformFor(p.Family)
	p.ShuffleExtensions = isChromiumFamily(p.Family) && parseMajor(p.Version) >= 106
	return p, nil
}

func isChromiumFamily(family string) bool {
	switch family {
	case "chrome", "edge", "opera", "brave":
		return true
	}
	return false
}

func platformFor(family string) string {
	switch {
	case family == "safari_ios" || family == "safari_ipad":
		return "iOS"
	case family == "safari":
		return "macOS"
	case isChromiumFamily(family) || family == "firefox":
		return "Linux"
	}
	return ""
}

func parseMajor(version string) int {
	part := version
	if i := strings.IndexByte(part, '.'); i >= 0 {
		part = part[:i]
	}
	n, _ := strconv.Atoi(part)
	return n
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
//
// Values mirror real browsers for each major version: Chrome's sec-ch-ua
// GREASE brand/version is its deterministic algorithm (seed = major), the
// brand order and the presence of priority/zstd follow captured traffic, and
// Safari's iOS engine token is 604.1 (not 605.1.15).  Header order is part of
// the fingerprint: it is the exact order a fresh browser sends on navigation.
func defaultsFor(name, family, version string) ([][2]string, []string) {
	major := parseMajor(version)

	switch family {
	case "firefox":
		ua := fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64; rv:%s.0) Gecko/20100101 Firefox/%s.0", version, version)
		lang := "en-US,en;q=0.5"
		if major >= 147 {
			lang = "en-US,en;q=0.9"
		}
		return [][2]string{
			{"user-agent", ua},
			{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			{"accept-language", lang},
			{"accept-encoding", "gzip, deflate, br, zstd"},
			{"upgrade-insecure-requests", "1"},
			{"sec-fetch-dest", "document"},
			{"sec-fetch-mode", "navigate"},
			{"sec-fetch-site", "none"},
			{"sec-fetch-user", "?1"},
			{"priority", "u=0, i"},
			{"te", "trailers"},
		}, []string{
			"user-agent", "accept", "accept-language", "accept-encoding",
			"upgrade-insecure-requests", "sec-fetch-dest", "sec-fetch-mode",
			"sec-fetch-site", "sec-fetch-user", "priority", "te",
		}

	case "safari_ios", "safari_ipad", "safari":
		device := "Macintosh; Intel Mac OS X 10_15_7"
		suffix, engine := "", "605.1.15"
		if family == "safari_ios" {
			iosVersion := strings.ReplaceAll(version, ".", "_")
			if major >= 27 {
				// Safari 27 on iOS reports the 18_7 OS token.
				iosVersion = "18_7"
			}
			device = fmt.Sprintf("iPhone; CPU iPhone OS %s like Mac OS X", iosVersion)
			suffix, engine = " Mobile/15E148", "604.1"
		} else if family == "safari_ipad" {
			device = fmt.Sprintf("iPad; CPU OS %s like Mac OS X", strings.ReplaceAll(version, ".", "_"))
			suffix, engine = " Mobile/15E148", "604.1"
		}
		ua := fmt.Sprintf("Mozilla/5.0 (%s) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s%s Safari/%s", device, version, suffix, engine)
		enc := "gzip, deflate, br"
		if major >= 26 {
			enc += ", zstd"
		}
		if major >= 18 {
			pairs := [][2]string{
				{"sec-fetch-dest", "document"},
				{"user-agent", ua},
				{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
				{"sec-fetch-site", "none"},
				{"sec-fetch-mode", "navigate"},
				{"accept-language", "en-US,en;q=0.9"},
				{"priority", "u=0, i"},
				{"accept-encoding", enc},
			}
			order := []string{
				"sec-fetch-dest", "user-agent", "accept", "sec-fetch-site",
				"sec-fetch-mode", "accept-language", "priority", "accept-encoding",
			}
			if family == "safari_ios" && major >= 27 {
				pairs = append(pairs, [2]string{"upgrade-insecure-requests", "1"})
				order = append(order, "upgrade-insecure-requests")
			}
			return pairs, order
		}
		return [][2]string{
			{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			{"sec-fetch-site", "none"},
			{"accept-encoding", enc},
			{"sec-fetch-mode", "navigate"},
			{"user-agent", ua},
			{"accept-language", "en-US,en;q=0.9"},
			{"sec-fetch-dest", "document"},
		}, []string{
			"accept", "sec-fetch-site", "accept-encoding", "sec-fetch-mode",
			"user-agent", "accept-language", "sec-fetch-dest",
		}

	case "okhttp", "zalando_android_mobile", "nike_android_mobile", "mesh_android":
		return [][2]string{
			{"user-agent", "okhttp/4.12.0"},
			{"accept-encoding", "gzip"},
		}, []string{"user-agent", "accept-encoding"}
	}

	// Chrome / Chromium family: chrome, edge, opera, brave, zalando_ios...
	ua := fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36", version)
	product := "Google Chrome"
	switch family {
	case "edge":
		product = "Microsoft Edge"
		ua = fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36 Edg/%s.0.0.0", version, version)
	case "opera":
		product = "Opera"
		ua = fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36 OPR/%s.0.0.0", version, version)
	case "brave":
		product = "Brave"
	}

	pairs := [][2]string{
		{"sec-ch-ua", secCHUA(product, major)},
		{"sec-ch-ua-mobile", "?0"},
		{"sec-ch-ua-platform", `"Linux"`},
		{"upgrade-insecure-requests", "1"},
		{"user-agent", ua},
		{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		{"sec-fetch-site", "none"},
		{"sec-fetch-mode", "navigate"},
		{"sec-fetch-user", "?1"},
		{"sec-fetch-dest", "document"},
		{"accept-encoding", "gzip, deflate, br"},
		{"accept-language", "en-US,en;q=0.9"},
	}
	order := []string{
		"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "origin",
		"upgrade-insecure-requests", "user-agent", "accept",
		"sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
		"referer", "accept-encoding", "accept-language",
	}
	if major >= 123 {
		pairs[len(pairs)-2][1] = "gzip, deflate, br, zstd"
	}
	if major >= 124 {
		pairs = append(pairs, [2]string{"priority", "u=0, i"})
		order = append(order, "priority")
	}
	if major >= 152 {
		pairs = append(pairs, [2]string{"cache-control", "max-age=0"})
		order = append(order, "cache-control")
	}
	return pairs, order
}

// secCHUA builds the sec-ch-ua value Chrome sends for a major version.
//
// Chrome's algorithm (components/embedder_support/user_agent_utils.cc) builds
// the base list [GREASE brand, Chromium, product] and then permutes it with a
// stable permutation seeded by the major version.  Reproducing the algorithm
// instead of a per-version table keeps every future Chrome version exact:
//
//	version = {"8","99","24"}[major % 3]
//	name    = "Not" + c[major % 11] + "A" + c[(major+1) % 11] + "Brand"
//	shuffled[orders[major % 6][i]] = base[i]
func secCHUA(product string, major int) string {
	chars := []byte{' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_'}
	gver := []string{"8", "99", "24"}[major%3]
	grease := "Not" + string(chars[major%11]) + "A" + string(chars[(major+1)%11]) + "Brand"

	base := []string{
		fmt.Sprintf(`"%s";v="%s"`, grease, gver),
		fmt.Sprintf(`"Chromium";v="%d"`, major),
		fmt.Sprintf(`"%s";v="%d"`, product, major),
	}

	if product != "Google Chrome" {
		// Branded Chromium derivatives add their own brand; keep the
		// conventional order for them until each has a captured baseline.
		return strings.Join([]string{base[0], base[1], base[2]}, ", ")
	}

	orders := [6][3]int{
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
		{1, 2, 0}, {2, 0, 1}, {2, 1, 0},
	}
	order := orders[major%6]
	out := make([]string, 3)
	for i := 0; i < 3; i++ {
		out[order[i]] = base[i]
	}
	return strings.Join(out, ", ")
}
