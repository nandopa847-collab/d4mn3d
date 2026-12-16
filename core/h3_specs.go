package core

import (
	"strings"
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

func familyIsSafari(family string) bool {
	f := strings.ToLower(family)
	return f == "safari" || strings.HasPrefix(f, "safari_")
}
