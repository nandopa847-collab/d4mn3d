package core

import (
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand"

	"github.com/bogdanfinn/quic-go-utls/quicvarint"
	tls "github.com/bogdanfinn/utls"
	"github.com/bogdanfinn/utls/dicttls"

	"tlsforge/internal/legacyprofiles/trust_anchors"
)

// QUIC / HTTP/3 ClientHello and transport parameter profiles.
//
// Browsers do not reuse their TCP TLS ClientHello on QUIC.  Real captures
// (Chromium 158 and Firefox 161) show TLS 1.3-only cipher suites, ALPN "h3",
// no GREASE ciphers/extensions/groups, no session_ticket / EMS /
// ec_point_formats, a different signature-algorithm list, and a custom
// quic_transport_parameters extension.  The builders below reproduce those
// captures.
//
// Chrome 152-155 uses the same Chromium QUIC layout as the 158 capture (the
// minor version delta is only reflected in the User-Agent).  Firefox 144-155
// uses the captured Firefox 161 layout.  Safari's QUIC ClientHello has not
// been captured directly (Safari over QUIC is hard to drive headlessly); its
// builder below is a conservative Safari-like TLS 1.3 layout and is documented
// as an assumption in README/SPEC.

const (
	quicParamInitialMaxIdleTimeout          = 0x01
	quicParamMaxUDPPayloadSize              = 0x03
	quicParamInitialMaxData                 = 0x04
	quicParamInitialMaxStreamDataBidiLocal  = 0x05
	quicParamInitialMaxStreamDataBidiRemote = 0x06
	quicParamInitialMaxStreamDataUni        = 0x07
	quicParamInitialMaxStreamsBidi          = 0x08
	quicParamInitialMaxStreamsUni           = 0x09
	quicParamMaxAckDelay                    = 0x0b
	quicParamActiveConnectionIDLimit        = 0x0e
	quicParamInitialSourceConnectionID      = 0x0f
	quicParamVersionInformation             = 0x11
	quicParamMaxDatagramFrameSize           = 0x20
)

// randomBytes returns n cryptographically random bytes.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("tlsforge: crypto/rand failed: " + err.Error())
	}
	return b
}

// randomUint32 returns a cryptographically random 32-bit value.
func randomUint32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("tlsforge: crypto/rand failed: " + err.Error())
	}
	return binary.BigEndian.Uint32(b[:])
}

// greaseVersion returns a QUIC/TLS reserved "GREASE" version of the form
// 0x?a?a?a?a.
func greaseVersion() uint32 {
	var b [4]byte
	randomBytesInto(b[:])
	for i := range b {
		b[i] = (b[i] & 0xf0) | 0x0a
	}
	return binary.BigEndian.Uint32(b[:])
}

func randomBytesInto(b []byte) {
	if _, err := rand.Read(b); err != nil {
		panic("tlsforge: crypto/rand failed: " + err.Error())
	}
}

// shuffleStrings and shuffleExtensions permute in place.
func shuffleExtensions(in []tls.TLSExtension) {
	mrand.Shuffle(len(in), func(i, j int) { in[i], in[j] = in[j], in[i] })
}

func shuffleQUICParams(in []quicParamEntry) {
	mrand.Shuffle(len(in), func(i, j int) { in[i], in[j] = in[j], in[i] })
}

type quicParamEntry struct {
	id   uint64
	data []byte
}

func varintBytes(v uint64) []byte {
	return quicvarint.Append(nil, v)
}

func quicTPVarint(id, value uint64) quicParamEntry {
	return quicParamEntry{id: id, data: varintBytes(value)}
}

func quicTPBytes(id uint64, data []byte) quicParamEntry {
	return quicParamEntry{id: id, data: data}
}

func encodeQUICParams(entries []quicParamEntry) []byte {
	var out []byte
	for _, e := range entries {
		out = quicvarint.Append(out, e.id)
		out = quicvarint.Append(out, uint64(len(e.data)))
		out = append(out, e.data...)
	}
	return out
}

// quicSourceCID extracts initial_source_connection_id (0x0f) from the
// transport parameters marshaled by quic-go and handed to
// ClientHelloIDFactory.
func quicSourceCID(params []byte) []byte {
	for len(params) > 0 {
		id, n, err := quicvarint.Parse(params)
		if err != nil {
			return nil
		}
		params = params[n:]
		length, m, err := quicvarint.Parse(params)
		if err != nil || length > uint64(len(params)-m) {
			return nil
		}
		params = params[m:]
		data := params[:length]
		params = params[length:]
		if id == quicParamInitialSourceConnectionID {
			return append([]byte(nil), data...)
		}
	}
	return nil
}

// chromeQUICTransportParameters mirrors Chromium's QUIC TP layout: the fixed
// set of entries plus one random GREASE parameter, in random order.
func chromeQUICTransportParameters(scid []byte) []byte {
	versions := [2][4]byte{}
	binary.BigEndian.PutUint32(versions[0][:], 1)
	binary.BigEndian.PutUint32(versions[1][:], greaseVersion())
	// Chrome sends chosen_version=1 and two available versions (1 and a
	// random GREASE) in random order.
	if randomUint32()&1 == 0 {
		versions[0], versions[1] = versions[1], versions[0]
	}
	vi := make([]byte, 0, 12)
	vi = binary.BigEndian.AppendUint32(vi, 1)
	vi = append(vi, versions[0][:]...)
	vi = append(vi, versions[1][:]...)

	greaseID := uint64(27) + 31*(uint64(randomUint32())&0x00ffffff)
	greaseLen := 8 + int(randomUint32()%9) // 8..16 bytes
	greaseData := randomBytes(greaseLen)

	entries := []quicParamEntry{
		quicTPVarint(quicParamInitialMaxIdleTimeout, 30000),
		quicTPVarint(quicParamMaxUDPPayloadSize, 1472),
		quicTPVarint(quicParamInitialMaxData, 15728640),
		quicTPVarint(quicParamInitialMaxStreamDataBidiLocal, 6291456),
		quicTPVarint(quicParamInitialMaxStreamDataBidiRemote, 6291456),
		quicTPVarint(quicParamInitialMaxStreamDataUni, 6291456),
		quicTPVarint(quicParamInitialMaxStreamsBidi, 100),
		quicTPVarint(quicParamInitialMaxStreamsUni, 103),
		quicTPBytes(quicParamInitialSourceConnectionID, scid),
		quicTPBytes(quicParamVersionInformation, vi),
		quicTPVarint(quicParamMaxDatagramFrameSize, 65536),
		quicTPBytes(0x3128, []byte("ORIG")), // Chrome connection options
		quicTPBytes(greaseID, greaseData),
	}
	shuffleQUICParams(entries)
	return encodeQUICParams(entries)
}

// firefoxQUICTransportParameters mirrors Firefox's fixed QUIC TP order.
func firefoxQUICTransportParameters(scid []byte) []byte {
	vi := make([]byte, 0, 16)
	vi = binary.BigEndian.AppendUint32(vi, 1)
	vi = binary.BigEndian.AppendUint32(vi, greaseVersion())
	vi = binary.BigEndian.AppendUint32(vi, 0x6b3343cf) // draft-29
	vi = binary.BigEndian.AppendUint32(vi, 1)

	entries := []quicParamEntry{
		quicTPVarint(quicParamInitialMaxIdleTimeout, 30000),
		quicTPVarint(quicParamInitialMaxData, 25165824),
		quicTPVarint(quicParamInitialMaxStreamDataBidiLocal, 12582912),
		quicTPVarint(quicParamInitialMaxStreamDataBidiRemote, 1048576),
		quicTPVarint(quicParamInitialMaxStreamDataUni, 1048576),
		quicTPVarint(quicParamInitialMaxStreamsBidi, 100),
		quicTPVarint(quicParamInitialMaxStreamsUni, 100),
		quicTPVarint(quicParamMaxAckDelay, 20),
		quicTPVarint(quicParamActiveConnectionIDLimit, 8),
		quicTPBytes(quicParamInitialSourceConnectionID, scid),
		quicTPBytes(quicParamVersionInformation, vi),
		quicTPBytes(0x1d, nil), // draft-29 reserved/unknown empty parameter
		quicTPVarint(0xff02de1a, 1000),
		quicTPVarint(quicParamMaxDatagramFrameSize, 65535),
	}
	return encodeQUICParams(entries)
}

// safariQUICTransportParameters is a conservative Safari-like layout.  It is
// valid QUIC (streams/flow-control/SCID present) but has not been captured.
func safariQUICTransportParameters(scid []byte) []byte {
	entries := []quicParamEntry{
		quicTPVarint(quicParamInitialMaxIdleTimeout, 30000),
		quicTPVarint(quicParamMaxUDPPayloadSize, 1452),
		quicTPVarint(quicParamInitialMaxData, 10485760),
		quicTPVarint(quicParamInitialMaxStreamDataBidiLocal, 2097152),
		quicTPVarint(quicParamInitialMaxStreamDataBidiRemote, 2097152),
		quicTPVarint(quicParamInitialMaxStreamDataUni, 2097152),
		quicTPVarint(quicParamInitialMaxStreamsBidi, 100),
		quicTPVarint(quicParamInitialMaxStreamsUni, 100),
		quicTPVarint(quicParamActiveConnectionIDLimit, 8),
		quicTPBytes(quicParamInitialSourceConnectionID, scid),
		quicTPVarint(quicParamMaxDatagramFrameSize, 65535),
	}
	return encodeQUICParams(entries)
}

func chromeQUICExtensions(tp []byte) []tls.TLSExtension {
	return []tls.TLSExtension{
		&tls.SNIExtension{},
		&tls.ALPNExtension{AlpnProtocols: []string{"h3"}},
		&tls.ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h3"}},
		&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		}},
		&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
			{Group: tls.X25519MLKEM768},
			{Group: tls.X25519},
		}},
		&tls.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13}},
		&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
			tls.ECDSAWithP256AndSHA256,
			tls.PSSWithSHA256,
			tls.PKCS1WithSHA256,
			tls.ECDSAWithP384AndSHA384,
			tls.PSSWithSHA384,
			tls.PKCS1WithSHA384,
			tls.PSSWithSHA512,
			tls.PKCS1WithSHA512,
			tls.ECDSAWithSHA1,
		}},
		&tls.PSKKeyExchangeModesExtension{Modes: []uint8{tls.PskModeDHE}},
		&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
			tls.CertCompressionBrotli,
		}},
		&tls.GREASEEncryptedClientHelloExtension{
			CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
				{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
			},
			CandidatePayloadLens: []uint16{128, 160, 192, 224},
		},
		&tls.GenericExtension{Id: 0xca34, Data: trust_anchors.ChromeSorted()},
		&tls.GenericExtension{Id: 57, Data: tp},
	}
}

func firefoxQUICExtensions(tp []byte) []tls.TLSExtension {
	return []tls.TLSExtension{
		&tls.ALPNExtension{AlpnProtocols: []string{"h3"}},
		&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		}},
		&tls.DelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
			tls.ECDSAWithP256AndSHA256,
			tls.ECDSAWithP384AndSHA384,
			tls.ECDSAWithP521AndSHA512,
			tls.ECDSAWithSHA1,
		}},
		&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
		&tls.PSKKeyExchangeModesExtension{Modes: []uint8{tls.PskModeDHE}},
		&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
			{Group: tls.X25519MLKEM768},
			{Group: tls.X25519},
			{Group: tls.CurveP256},
		}},
		&tls.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13}},
		&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
			tls.ECDSAWithP256AndSHA256,
			tls.ECDSAWithP384AndSHA384,
			tls.ECDSAWithP521AndSHA512,
			tls.ECDSAWithSHA1,
			tls.PSSWithSHA256,
			tls.PSSWithSHA384,
			tls.PSSWithSHA512,
			tls.PKCS1WithSHA256,
			tls.PKCS1WithSHA384,
			tls.PKCS1WithSHA512,
			tls.PKCS1WithSHA1,
		}},
		&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
			tls.CertCompressionZlib,
			tls.CertCompressionBrotli,
			tls.CertCompressionZstd,
		}},
		&tls.ExtendedMasterSecretExtension{},
		&tls.StatusRequestExtension{},
		&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
		&tls.SNIExtension{},
		&tls.GenericExtension{Id: 57, Data: tp},
		&tls.GREASEEncryptedClientHelloExtension{
			CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
				{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
			},
			CandidatePayloadLens: []uint16{128, 160, 192, 224},
		},
	}
}

// safariQUICExtensions is a conservative Safari-like TLS 1.3 extension set.
// See the comment at the top of this file: Safari's QUIC ClientHello is not
// captured, so this reuses Safari's signature algorithms, curves, status/SCT
// extensions and zlib-only certificate compression without TCP-only
// extensions and without GREASE.
func safariQUICExtensions(tp []byte) []tls.TLSExtension {
	return []tls.TLSExtension{
		&tls.SNIExtension{},
		&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		}},
		&tls.ALPNExtension{AlpnProtocols: []string{"h3"}},
		&tls.StatusRequestExtension{},
		&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
		&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
			tls.ECDSAWithP256AndSHA256,
			tls.PSSWithSHA256,
			tls.PKCS1WithSHA256,
			tls.ECDSAWithP384AndSHA384,
			tls.PSSWithSHA384,
			// Safari really sends rsa_pss_rsae_sha384 twice.
			tls.PSSWithSHA384,
			tls.PKCS1WithSHA384,
			tls.PSSWithSHA512,
			tls.PKCS1WithSHA512,
			tls.PKCS1WithSHA1,
		}},
		&tls.SCTExtension{},
		&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
			{Group: tls.X25519MLKEM768},
			{Group: tls.X25519},
		}},
		&tls.PSKKeyExchangeModesExtension{Modes: []uint8{tls.PskModeDHE}},
		&tls.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13}},
		&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
			tls.CertCompressionZlib,
		}},
		&tls.GenericExtension{Id: 57, Data: tp},
	}
}

// newQUICClientHelloFactory returns the quic.Config.ClientHelloIDFactory for
// a profile family.  It is invoked by the patched quic-go fork once per QUIC
// connection with the marshaled client transport parameters, so the
// ClientHello can embed the real source connection ID in
// initial_source_connection_id.
func newQUICClientHelloFactory(family string) func([]byte) *tls.ClientHelloID {
	return func(params []byte) *tls.ClientHelloID {
		scid := quicSourceCID(params)
		switch family {
		case "firefox":
			return &tls.ClientHelloID{
				Client:  "Firefox",
				Version: "h3",
				SpecFactory: func() (tls.ClientHelloSpec, error) {
					tp := firefoxQUICTransportParameters(scid)
					return tls.ClientHelloSpec{
						TLSVersMin:         tls.VersionTLS13,
						TLSVersMax:         tls.VersionTLS13,
						CipherSuites:       []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_256_GCM_SHA384},
						CompressionMethods: []byte{tls.CompressionNone},
						Extensions:         firefoxQUICExtensions(tp),
					}, nil
				},
			}
		case "safari", "safari_ios", "safari_ipad":
			return &tls.ClientHelloID{
				Client:  "Safari",
				Version: "h3",
				SpecFactory: func() (tls.ClientHelloSpec, error) {
					tp := safariQUICTransportParameters(scid)
					return tls.ClientHelloSpec{
						TLSVersMin:         tls.VersionTLS13,
						TLSVersMax:         tls.VersionTLS13,
						CipherSuites:       []uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_128_GCM_SHA256},
						CompressionMethods: []byte{tls.CompressionNone},
						Extensions:         safariQUICExtensions(tp),
					}, nil
				},
			}
		default: // chromium family (chrome, edge, opera, brave, ...)
			return &tls.ClientHelloID{
				Client:  "Chrome",
				Version: "h3",
				SpecFactory: func() (tls.ClientHelloSpec, error) {
					tp := chromeQUICTransportParameters(scid)
					exts := chromeQUICExtensions(tp)
					shuffleExtensions(exts)
					return tls.ClientHelloSpec{
						TLSVersMin:         tls.VersionTLS13,
						TLSVersMax:         tls.VersionTLS13,
						CipherSuites:       []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256},
						CompressionMethods: []byte{tls.CompressionNone},
						Extensions:         exts,
					}, nil
				},
			}
		}
	}
}
