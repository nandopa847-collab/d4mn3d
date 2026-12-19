package core

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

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
	Name        string
	Family      string
	Version     string
	ClientHello tls.ClientHelloID
	ALPN        []string
	HTTP2       *HTTP2Spec
	HTTP3       *HTTP3Spec
	// ECH is true when the profile offers Encrypted Client Hello.
	ECH            bool
	HeaderOrder    []string
	DefaultHeaders [][2]string
	// Platform is the OS the profile claims to be ("Linux", "macOS", "iOS", ...).
	Platform string
	// ShuffleExtensions is true for Chromium profiles, which randomize extension order.
	ShuffleExtensions bool
}

// familiesByLen is longest-first so "safari_ios" wins over "safari".
var familiesByLen = []string{"safari_ios", "chrome", "firefox", "safari"}

// aliases maps short profile names to their family.
var aliases = map[string]string{
	"chrome":  "chrome",
	"firefox": "firefox",
	"safari":  "safari",
	"ios":     "safari_ios",
	"default": "chrome",
}

var (
	latestOnce sync.Once
	latest     map[string]string
	knownOnce  sync.Once
	known      map[string]bool
)

// knownProfiles is the set of canonical profile names.
func knownProfiles() map[string]bool {
	knownOnce.Do(func() {
		known = make(map[string]bool, len(ownCatalog))
		for name := range ownCatalog {
			known[name] = true
		}
	})
	return known
}

// latestByFamily picks the newest version per family.
func latestByFamily() map[string]string {
	latestOnce.Do(func() {
		latest = make(map[string]string)
		for name := range ownCatalog {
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

	var nums []string
	for _, part := range strings.Split(rest, "_") {
		if _, err := strconv.Atoi(part); err != nil {
			break
		}
		nums = append(nums, part)
	}
	return strings.Join(nums, ".")
}

// ResolveAlias returns the canonical profile name for name (or name itself).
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
	// Accept "chrome155" / "chrome-155" / "safari27_2" style.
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

// insertVersionSeparator normalizes names like "chrome155" to "chrome_155".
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
	owned, ok := catalogProfileByName(key)
	if !ok {
		return nil, &Error{Kind: "unknown", Msg: fmt.Sprintf("unknown profile %q (try %q)", name, latestByFamily()["chrome"])}
	}
	return buildOwnedProfile(owned)
}

func isChromiumFamily(family string) bool {
	return family == "chrome"
}

func platformFor(family string) string {
	switch family {
	case "safari_ios":
		return "iOS"
	case "safari":
		return "macOS"
	case "chrome", "firefox":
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

// versionAtLeast reports whether version >= major.minor.
func versionAtLeast(version string, major, minor int) bool {
	parts := strings.Split(version, ".")
	gotMajor, _ := strconv.Atoi(parts[0])
	gotMinor := 0
	if len(parts) > 1 {
		gotMinor, _ = strconv.Atoi(parts[1])
	}
	if gotMajor != major {
		return gotMajor > major
	}
	return gotMinor >= minor
}

// defaultsFor returns the profile's default headers and their send order.
func defaultsFor(family, version string) ([][2]string, []string) {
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

	case "safari_ios", "safari":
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
		}
		ua := fmt.Sprintf("Mozilla/5.0 (%s) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s%s Safari/%s", device, version, suffix, engine)
		enc := "gzip, deflate, br"
		if major >= 26 {
			enc += ", zstd"
		}
		if major >= 18 {
			// Safari 27.2 vuelve al orden clásico: accept primero, sin priority
			// y con el accept-encoding de antes de 26 (sin zstd).
			if family == "safari" && versionAtLeast(version, 27, 2) {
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
			}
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
	}

	ua := fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36", version)
	pairs := [][2]string{
		{"sec-ch-ua", secCHUA("Google Chrome", major)},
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

type chromeBrand struct {
	name  string
	short string
	full  string
}

func chromeBrands(product string, major int) []chromeBrand {
	chars := []byte{' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_'}
	gver := []string{"8", "99", "24"}[major%3]
	grease := "Not" + string(chars[major%11]) + "A" + string(chars[(major+1)%11]) + "Brand"
	full := fmt.Sprintf("%d.0.0.0", major)

	base := []chromeBrand{
		{grease, gver, gver + ".0.0.0"},
		{"Chromium", fmt.Sprintf("%d", major), full},
		{product, fmt.Sprintf("%d", major), full},
	}
	if product != "Google Chrome" {
		return base
	}
	orders := [6][3]int{
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
		{1, 2, 0}, {2, 0, 1}, {2, 1, 0},
	}
	order := orders[major%6]
	out := make([]chromeBrand, 3)
	for i := 0; i < 3; i++ {
		out[order[i]] = base[i]
	}
	return out
}

// secCHUA builds the sec-ch-ua value Chrome sends for a major version.
func secCHUA(product string, major int) string {
	brands := chromeBrands(product, major)
	out := make([]string, len(brands))
	for i, brand := range brands {
		out[i] = fmt.Sprintf(`"%s";v="%s"`, brand.name, brand.short)
	}
	return strings.Join(out, ", ")
}

// secCHUAFullList builds the high-entropy full-version-list value.
func secCHUAFullList(product string, major int) string {
	brands := chromeBrands(product, major)
	out := make([]string, len(brands))
	for i, brand := range brands {
		out[i] = fmt.Sprintf(`"%s";v="%s"`, brand.name, brand.full)
	}
	return strings.Join(out, ", ")
}
