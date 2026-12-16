package core

import (
	"strings"

	profiles "tlsforge/internal/legacyprofiles"
)

// HTTP/3 fingerprint fields of a browser profile.
//
// Settings/SettingsOrder are the non-RFC HTTP/3 SETTINGS the browser sends in
// its SETTINGS frame; quic-go fills in MAX_FIELD_SECTION_SIZE (0x6),
// H3_DATAGRAM (0x33) and ENABLE_CONNECT_PROTOCOL (0x8) from the fields below
// and writes everything in SettingsOrder order.
type HTTP3Spec struct {
	Settings               map[uint64]uint64
	SettingsOrder          []uint64
	PriorityParam          uint32
	PseudoOrder            []string
	SendGreaseFrames       bool
	MaxResponseHeaderBytes int
	EnableDatagrams        bool
	EnableExtendedConnect  bool
	// GreaseSetting adds one random Chrome-style GREASE HTTP/3 setting
	// (id 0x1f*N+0x21, random uint32 value) per connection at the end of
	// SettingsOrder.
	GreaseSetting bool
	// ConnectionIDLength is the QUIC source connection ID length in bytes;
	// 0 is Chromium's empty SCID.
	ConnectionIDLength int
}

// chromeHTTP3Spec matches captured Chromium 158 HTTP/3 traffic: SETTINGS
// 1=65536, 6=262144, 7=100, 0x33=1 plus a random GREASE setting, GREASE control
// frame and PRIORITY_UPDATE (984832), and a zero-length source connection ID.
func chromeHTTP3Spec() *HTTP3Spec {
	return &HTTP3Spec{
		Settings: map[uint64]uint64{
			1: 65536,
			7: 100,
		},
		SettingsOrder:          []uint64{1, 6, 7, 0x33},
		PriorityParam:          984832,
		PseudoOrder:            append([]string(nil), pseudoChrome...),
		SendGreaseFrames:       true,
		MaxResponseHeaderBytes: 262144,
		EnableDatagrams:        true,
		GreaseSetting:          true,
		ConnectionIDLength:     0,
	}
}

// firefoxHTTP3Spec matches captured Firefox 161 HTTP/3 traffic and the
// legacy Firefox table: fixed settings, no PRIORITY_UPDATE, GREASE control
// frame, and a 3-byte source connection ID.
func firefoxHTTP3Spec() *HTTP3Spec {
	settings := map[uint64]uint64{
		1:         65536,
		7:         20,
		727725890: 0,
		16765559:  1,
		8:         1,
	}
	return &HTTP3Spec{
		Settings:               settings,
		SettingsOrder:          []uint64{1, 7, 727725890, 16765559, 0x33, 8},
		PriorityParam:          0,
		PseudoOrder:            append([]string(nil), pseudoFirefox...),
		SendGreaseFrames:       true,
		MaxResponseHeaderBytes: -1,
		EnableDatagrams:        true,
		EnableExtendedConnect:  true,
		ConnectionIDLength:     3,
	}
}

// safariHTTP3Spec is a conservative Safari fingerprint built from the
// reference Safari H3 settings in the legacy table.  Safari's QUIC ClientHello
// and HTTP/3 frames have not been captured directly; see README/SPEC.
func safariHTTP3Spec() *HTTP3Spec {
	settings := map[uint64]uint64{
		1:         65536,
		7:         20,
		727725890: 0,
		16765559:  1,
		8:         1,
	}
	return &HTTP3Spec{
		Settings:               settings,
		SettingsOrder:          []uint64{1, 7, 727725890, 16765559, 0x33, 8},
		PriorityParam:          0,
		PseudoOrder:            append([]string(nil), pseudoSafari...),
		SendGreaseFrames:       true,
		MaxResponseHeaderBytes: -1,
		EnableDatagrams:        true,
		EnableExtendedConnect:  true,
		ConnectionIDLength:     8,
	}
}

func pseudoOrderForFamily(family string) []string {
	switch family {
	case "firefox":
		return append([]string(nil), pseudoFirefox...)
	case "safari", "safari_ios", "safari_ipad":
		return append([]string(nil), pseudoSafari...)
	default:
		return append([]string(nil), pseudoChrome...)
	}
}

func connectionIDLengthForFamily(family string) int {
	switch family {
	case "firefox":
		return 3
	case "safari", "safari_ios", "safari_ipad":
		return 8
	default:
		return 0
	}
}

func containsUint64(list []uint64, v uint64) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// buildLegacyHTTP3 converts the HTTP/3 fields of a legacy compatibility
// profile into an HTTP3Spec.  Profiles without HTTP/3 settings get nil.
func buildLegacyHTTP3(key string, cp profiles.ClientProfile) *HTTP3Spec {
	rawSettings := cp.GetHttp3Settings()
	order := cp.GetHttp3SettingsOrder()
	if len(rawSettings) == 0 && len(order) == 0 {
		return nil
	}
	family := familyOf(key)

	spec := &HTTP3Spec{
		Settings:               make(map[uint64]uint64, len(rawSettings)),
		PriorityParam:          cp.GetHttp3PriorityParam(),
		PseudoOrder:            append([]string(nil), cp.GetHttp3PseudoHeaderOrder()...),
		SendGreaseFrames:       cp.GetHttp3SendGreaseFrames(),
		MaxResponseHeaderBytes: -1,
		ConnectionIDLength:     connectionIDLengthForFamily(family),
	}
	if len(spec.PseudoOrder) == 0 {
		spec.PseudoOrder = pseudoOrderForFamily(family)
	}

	// SETTINGS_MAX_FIELD_SECTION_SIZE (0x6) and H3_DATAGRAM (0x33) are
	// carried by dedicated Transport fields; everything else (including
	// ENABLE_CONNECT_PROTOCOL 0x8) stays in AdditionalSettings.
	for id, val := range rawSettings {
		switch id {
		case 0x6, 0x33:
			continue
		}
		spec.Settings[id] = val
	}

	if len(order) == 0 {
		for id := range spec.Settings {
			spec.SettingsOrder = append(spec.SettingsOrder, id)
		}
	} else {
		spec.SettingsOrder = append([]uint64(nil), order...)
	}
	if containsUint64(spec.SettingsOrder, 0x6) || rawSettings[0x6] != 0 {
		spec.MaxResponseHeaderBytes = 262144
	}
	if containsUint64(spec.SettingsOrder, 0x33) || rawSettings[0x33] != 0 {
		spec.EnableDatagrams = true
	}
	if containsUint64(spec.SettingsOrder, 8) || rawSettings[8] != 0 {
		spec.EnableExtendedConnect = true
		if _, ok := spec.Settings[8]; !ok {
			spec.Settings[8] = 1
		}
	}
	if isChromiumFamily(family) {
		spec.GreaseSetting = true
	}
	// Keep the legacy fields reachable for profiles upstream forgot to order.
	seen := make(map[uint64]bool, len(spec.SettingsOrder))
	for _, id := range spec.SettingsOrder {
		seen[id] = true
	}
	for id := range rawSettings {
		if id == 0x6 || id == 0x33 || seen[id] {
			continue
		}
		// Deterministic order for unordered leftovers is unnecessary for
		// the shipped profiles (all list every id), but avoid duplicates.
		spec.SettingsOrder = append(spec.SettingsOrder, id)
		seen[id] = true
	}
	return spec
}

func familyIsSafari(family string) bool {
	f := strings.ToLower(family)
	return f == "safari" || strings.HasPrefix(f, "safari_")
}
