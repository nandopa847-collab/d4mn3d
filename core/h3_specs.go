package core

import (
	"strings"

	profiles "damned/internal/legacyprofiles"
)

// HTTP3Spec describes the HTTP/3 fingerprint fields of a profile.
type HTTP3Spec struct {
	Settings               map[uint64]uint64
	SettingsOrder          []uint64
	PriorityParam          uint32
	PseudoOrder            []string
	SendGreaseFrames       bool
	MaxResponseHeaderBytes int
	EnableDatagrams        bool
	EnableExtendedConnect  bool
	// GreaseSetting adds a random Chrome-style GREASE setting.
	GreaseSetting bool
	// ConnectionIDLength is the QUIC source connection ID length (0 = empty).
	ConnectionIDLength int
}

// chromeHTTP3Spec matches Chromium HTTP/3 traffic.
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

// firefoxHTTP3Spec matches Firefox HTTP/3 traffic.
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

// safariHTTP3Spec is a conservative Safari-like HTTP/3 layout.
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

// buildLegacyHTTP3 converts legacy HTTP/3 fields into an HTTP3Spec.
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

	// 0x6 and 0x33 live in dedicated Transport fields; the rest go in AdditionalSettings.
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
		// Avoid duplicate setting ids.
		spec.SettingsOrder = append(spec.SettingsOrder, id)
		seen[id] = true
	}
	return spec
}

func familyIsSafari(family string) bool {
	f := strings.ToLower(family)
	return f == "safari" || strings.HasPrefix(f, "safari_")
}
