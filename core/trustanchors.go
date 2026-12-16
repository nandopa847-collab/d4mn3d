package core

import (
	"encoding/binary"
	"encoding/hex"
)

// Chrome Root Store (v42) anchor IDs sent in the trust anchors extension
// (0xca34), in the ascending order used by Chrome 154 and later.
var chromeAnchorIDs = [...]string{
	"82df130201",
	"82df130206",
	"82df13020d",
	"82df13020e",
	"82df13020f",
	"82df130212",
	"82df130213",
	"82df130214",
	"839a648c9b2d0107",
	"839a648c9b2d0108",
	"839a648c9b2d0109",
	"839a648c9b2d010a",
	"839a648c9b2d010b",
	"839a648c9b2d010c",
	"839a648c9b2d010d",
	"839a648c9b2d0112",
	"839a648c9b2d0113",
	"d6790901",
	"d6790904",
	"d6790905",
	"d6790906",
	"d6790907",
	"d6790908",
	"d679090a",
	"d679090b",
	"d679090c",
	"d679090d",
	"d679090f",
}

func encodeTrustAnchors(ids []string) []byte {
	size := 0
	for _, id := range ids {
		size += 1 + len(id)/2
	}
	payload := make([]byte, 2, 2+size)
	binary.BigEndian.PutUint16(payload, uint16(size))
	for _, id := range ids {
		raw, err := hex.DecodeString(id)
		if err != nil || len(raw) > 255 {
			panic("core: invalid trust anchor ID")
		}
		payload = append(payload, byte(len(raw)))
		payload = append(payload, raw...)
	}
	return payload
}

var chromeTrustAnchorPayload = encodeTrustAnchors(chromeAnchorIDs[:])

func chromeTrustAnchors() []byte {
	return append([]byte(nil), chromeTrustAnchorPayload...)
}
