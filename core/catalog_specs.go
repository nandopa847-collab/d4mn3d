package core

import (
	"strconv"

	tls "github.com/bogdanfinn/utls"
	"github.com/bogdanfinn/utls/dicttls"
)

// ClientHelloSpec builders for owned profiles.  Values come from captures of
// current browsers (curl_cffi 0.17 / real browser transcripts) and are checked
// by the baselines in python/tlsforge/_data/baselines.

func customHello(client, version string, spec func() (tls.ClientHelloSpec, error)) tls.ClientHelloID {
	return tls.ClientHelloID{
		Client:      client,
		Version:     version,
		SpecFactory: spec,
	}
}

// firefoxCipherSuites returns Firefox's exact TLS cipher list by major version.
//
//	<= 147: 17 suites (ECDSA CBC included, no DHE suites)
//	153:    16 suites (ECDHE_ECDSA AES-128-CBC dropped)
//	>= 154: 15 suites (ECDHE_ECDSA AES-256-CBC dropped too)
func firefoxCipherSuites(major int) []uint16 {
	ciphers := []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	if major < 154 {
		ciphers = append(ciphers, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA)
	}
	if major < 153 {
		ciphers = append(ciphers, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA)
	}
	ciphers = append(ciphers,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	)
	return ciphers
}

func firefoxClientHelloSpec(major int) (tls.ClientHelloSpec, error) {
	return tls.ClientHelloSpec{
		CipherSuites:       firefoxCipherSuites(major),
		CompressionMethods: []byte{tls.CompressionNone},
		Extensions: []tls.TLSExtension{
			&tls.SNIExtension{},
			&tls.ExtendedMasterSecretExtension{},
			&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
			&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
				tls.X25519MLKEM768,
				tls.X25519,
				tls.CurveP256,
				tls.CurveP384,
				tls.CurveP521,
				tls.FAKEFFDHE2048,
				tls.FAKEFFDHE3072,
			}},
			&tls.SupportedPointsExtension{SupportedPoints: []byte{tls.PointFormatUncompressed}},
			&tls.SessionTicketExtension{},
			&tls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&tls.StatusRequestExtension{},
			&tls.DelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
				tls.ECDSAWithP256AndSHA256,
				tls.ECDSAWithP384AndSHA384,
				tls.ECDSAWithP521AndSHA512,
				tls.ECDSAWithSHA1,
			}},
			&tls.SCTExtension{},
			&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
				{Group: tls.X25519MLKEM768},
				{Group: tls.X25519},
				{Group: tls.CurveP256},
			}},
			&tls.SupportedVersionsExtension{Versions: []uint16{
				tls.VersionTLS13,
				tls.VersionTLS12,
			}},
			&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
				tls.ECDSAWithP256AndSHA256,
				tls.ECDSAWithP384AndSHA384,
				tls.ECDSAWithP521AndSHA512,
				tls.PSSWithSHA256,
				tls.PSSWithSHA384,
				tls.PSSWithSHA512,
				tls.PKCS1WithSHA256,
				tls.PKCS1WithSHA384,
				tls.PKCS1WithSHA512,
				tls.ECDSAWithSHA1,
				tls.PKCS1WithSHA1,
			}},
			&tls.PSKKeyExchangeModesExtension{Modes: []uint8{tls.PskModeDHE}},
			&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
			&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
				tls.CertCompressionZlib,
				tls.CertCompressionBrotli,
				tls.CertCompressionZstd,
			}},
			&tls.GREASEEncryptedClientHelloExtension{
				// Real Firefox/Chrome GREASE ECH uses one AES-128-GCM suite
				// and wire payload lengths 144/176/208/240 (utls adds the
				// 16-byte AEAD tag, hence 128/160/192/224 here).
				CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
				},
				CandidatePayloadLens: []uint16{128, 160, 192, 224},
			},
		},
	}, nil
}

// safariClientHelloSpec is Safari's ClientHello (macOS and iOS share it).
// Safari 26.0 sends session_ticket; 26.0.1 and 27.x omit it.
func safariClientHelloSpec(sessionTicket bool) (tls.ClientHelloSpec, error) {
	exts := []tls.TLSExtension{
		&tls.UtlsGREASEExtension{},
		&tls.SNIExtension{},
		&tls.ExtendedMasterSecretExtension{},
		&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
		&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
			tls.GREASE_PLACEHOLDER,
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		}},
		&tls.SupportedPointsExtension{SupportedPoints: []byte{tls.PointFormatUncompressed}},
	}
	if sessionTicket {
		exts = append(exts, &tls.SessionTicketExtension{})
	}
	exts = append(exts,
		&tls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
		&tls.StatusRequestExtension{},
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
			{Group: tls.CurveID(tls.GREASE_PLACEHOLDER), Data: []byte{0}},
			{Group: tls.X25519MLKEM768},
			{Group: tls.X25519},
		}},
		&tls.PSKKeyExchangeModesExtension{Modes: []uint8{tls.PskModeDHE}},
		&tls.SupportedVersionsExtension{Versions: []uint16{
			tls.GREASE_PLACEHOLDER,
			tls.VersionTLS13,
			tls.VersionTLS12,
		}},
		&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
			tls.CertCompressionZlib,
		}},
		&tls.UtlsGREASEExtension{},
	)
	return tls.ClientHelloSpec{
		CipherSuites: []uint16{
			tls.GREASE_PLACEHOLDER,
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
		CompressionMethods: []byte{tls.CompressionNone},
		Extensions:         exts,
	}, nil
}

func init() {
	for _, v := range []int{144, 147, 148, 153, 154, 155} {
		ver := strconv.Itoa(v)
		major := v
		h2 := h2Spec(firefoxH2Settings, 12517377, pseudoFirefox)
		// Firefox derives the HEADERS priority weight from the RFC 9218
		// urgency header; our navigation defaults send "u=0, i".
		h2.HeaderPriority = &HTTP2Priority{Weight: 41}
		ownCatalog["firefox_"+ver] = &catalogProfile{
			Name:    "firefox_" + ver,
			Family:  "firefox",
			Version: ver,
			ClientHello: customHello("Firefox", ver, func() (tls.ClientHelloSpec, error) {
				return firefoxClientHelloSpec(major)
			}),
			HTTP2: h2,
			HTTP3: firefoxHTTP3Spec(),
		}
	}
	safariH2 := func() *HTTP2Spec {
		h2 := h2Spec(safariH2Settings, 10420225, pseudoSafari)
		// Safari sends no PRIORITY flag on HEADERS. A non-nil zero
		// HeaderPriority makes fhttp's http2 framer omit the flag.
		h2.HeaderPriority = &HTTP2Priority{}
		return h2
	}
	safariSpecs := []struct {
		profile       *catalogProfile
		sessionTicket bool
	}{
		{&catalogProfile{Name: "safari_26_0", Family: "safari", Version: "26.0"}, true},
		{&catalogProfile{Name: "safari_26_0_1", Family: "safari", Version: "26.0.1"}, false},
		{&catalogProfile{Name: "safari_27_0", Family: "safari", Version: "27.0"}, false},
		{&catalogProfile{Name: "safari_27_2", Family: "safari", Version: "27.2"}, false},
		{&catalogProfile{Name: "safari_ios_27_0", Family: "safari_ios", Version: "27.0"}, false},
	}
	for _, s := range safariSpecs {
		p := s.profile
		ticket := s.sessionTicket
		p.ClientHello = customHello("Safari", p.Version, func() (tls.ClientHelloSpec, error) {
			return safariClientHelloSpec(ticket)
		})
		p.HTTP2 = safariH2()
		p.HTTP3 = safariHTTP3Spec()
		ownCatalog[p.Name] = p
	}
}
