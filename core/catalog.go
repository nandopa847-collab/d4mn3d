package core

import (
	"errors"

	"github.com/bogdanfinn/fhttp/http2"
	tls "github.com/bogdanfinn/utls"
)

// This file is tlsforge's own browser profile catalog.
//
// Profiles declared here take precedence over the legacy compatibility table
// in internal/legacyprofiles.  Each profile is built from browser parameters
// (TLS ClientHello, HTTP/2 SETTINGS/window/pseudo-header order, default
// headers) and is verified against real browser captures with the baselines
// shipped under python/tlsforge/_data/baselines.

// catalogHTTP3 describes the HTTP/3 fingerprint fields we can reproduce today.
// The transport still negotiates QUIC TLS with standard Go TLS until
// quic-go-utls exposes utls.UQUICClient; the settings are recorded here so the
// catalog is ready for that patch.
type catalogHTTP3 struct {
	Settings         []uint64
	SettingsOrder    []uint64
	PriorityParam    uint32
	PseudoOrder      []string
	SendGreaseFrames bool
}

type catalogProfile struct {
	Name        string
	Family      string
	Version     string
	ClientHello tls.ClientHelloID
	HTTP2       *HTTP2Spec
	HTTP3       *catalogHTTP3
	// DefaultHeaders and HeaderOrder override defaultsFor when set.
	DefaultHeaders [][2]string
	HeaderOrder    []string
}

// h2Spec builds an HTTP2Spec from explicit wire-order SETTINGS.
func h2Spec(settings []HTTP2Setting, windowUpdate uint32, pseudo []string) *HTTP2Spec {
	spec := &HTTP2Spec{
		Settings:     append([]HTTP2Setting(nil), settings...),
		WindowUpdate: windowUpdate,
		PseudoOrder:  append([]string(nil), pseudo...),
	}
	for _, s := range spec.Settings {
		switch http2.SettingID(s.ID) {
		case http2.SettingHeaderTableSize:
			spec.HeaderTableSize = s.Value
		case http2.SettingInitialWindowSize:
			spec.InitialWindowSize = s.Value
		case http2.SettingMaxFrameSize:
			spec.MaxFrameSize = s.Value
		}
	}
	return spec
}

var (
	pseudoChrome  = []string{":method", ":authority", ":scheme", ":path"}
	pseudoSafari  = []string{":method", ":scheme", ":authority", ":path"}
	pseudoFirefox = []string{":method", ":path", ":authority", ":scheme"}

	// Chrome desktop (152-155): SETTINGS 1,2,4,6 and the fixed 15 MiB
	// connection window (15663105 = 0xef0001 - 1).
	chromeH2Settings = []HTTP2Setting{
		{ID: uint16(http2.SettingHeaderTableSize), Value: 65536},
		{ID: uint16(http2.SettingEnablePush), Value: 0},
		{ID: uint16(http2.SettingInitialWindowSize), Value: 6291456},
		{ID: uint16(http2.SettingMaxHeaderListSize), Value: 262144},
	}

	// Safari 26/27 desktop+iOS: SETTINGS wire order is 2,3,4,9 (no
	// HEADER_TABLE_SIZE entry, 2 MiB initial window, RFC 9218 priorities).
	safariH2Settings = []HTTP2Setting{
		{ID: uint16(http2.SettingEnablePush), Value: 0},
		{ID: uint16(http2.SettingMaxConcurrentStreams), Value: 100},
		{ID: uint16(http2.SettingInitialWindowSize), Value: 2097152},
		{ID: uint16(http2.SettingNoRFC7540Priorities), Value: 1},
	}

	// Firefox 147-155.
	firefoxH2Settings = []HTTP2Setting{
		{ID: uint16(http2.SettingHeaderTableSize), Value: 65536},
		{ID: uint16(http2.SettingEnablePush), Value: 0},
		{ID: uint16(http2.SettingInitialWindowSize), Value: 131072},
		{ID: uint16(http2.SettingMaxFrameSize), Value: 16384},
	}
)

// ownCatalog holds tlsforge's maintained profiles.  Legacy names still resolve
// through internal/legacyprofiles.
var ownCatalog = map[string]*catalogProfile{
	"chrome_155": {
		Name:        "chrome_155",
		Family:      "chrome",
		Version:     "155",
		ClientHello: tls.HelloChrome_155,
		HTTP2: &HTTP2Spec{
			Settings:          append([]HTTP2Setting(nil), chromeH2Settings...),
			WindowUpdate:      15663105,
			PseudoOrder:       append([]string(nil), pseudoChrome...),
			HeaderTableSize:   65536,
			InitialWindowSize: 6291456,
			// Real Chrome marks the first HEADERS frame with priority
			// weight 256, exclusive, depending on stream 0.
			HeaderPriority: &HTTP2Priority{Exclusive: true, Weight: 255},
		},
	},
}

func catalogProfileByName(key string) (*catalogProfile, bool) {
	cp, ok := ownCatalog[key]
	return cp, ok
}

// catalogNames returns the sorted names of owned profiles.
func catalogNames() []string {
	out := make([]string, 0, len(ownCatalog))
	for name := range ownCatalog {
		out = append(out, name)
	}
	return out
}

func buildOwnedProfile(cp *catalogProfile) (*Profile, error) {
	if cp == nil || (cp.ClientHello.Client == "" && cp.ClientHello.Version == "") {
		return nil, errors.New("invalid owned profile")
	}
	p := &Profile{
		Name:        cp.Name,
		Family:      cp.Family,
		Version:     cp.Version,
		ClientHello: cp.ClientHello,
		ALPN:        []string{"h2", "http/1.1"},
		HTTP2:       cp.HTTP2,
	}
	if cp.DefaultHeaders != nil {
		p.DefaultHeaders = cp.DefaultHeaders
		p.HeaderOrder = cp.HeaderOrder
	} else {
		p.DefaultHeaders, p.HeaderOrder = defaultsFor(cp.Name, cp.Family, cp.Version)
	}
	p.Platform = platformFor(p.Family)
	p.ShuffleExtensions = isChromiumFamily(p.Family) && parseMajor(p.Version) >= 106
	return p, nil
}
