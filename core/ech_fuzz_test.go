package core

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

// validECHListSeed arma una ECHConfigList mínima válida (versión 0xfe0d).
func validECHListSeed() []byte {
	return []byte{0x00, 0x06, 0xfe, 0x0d, 0x00, 0x02, 0xaa, 0xbb}
}

// dnsHTTPSResponseSeed arma una respuesta DNS con un registro HTTPS y un
// SvcParam ech que contiene value.
func dnsHTTPSResponseSeed(value []byte) []byte {
	rdata := []byte{0x00, 0x01, 0x00} // prioridad 1, target root
	rdata = binary.BigEndian.AppendUint16(rdata, svcParamECH)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(value)))
	rdata = append(rdata, value...)

	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[2:4], 0x8180) // respuesta, no error
	binary.BigEndian.PutUint16(msg[6:8], 1)      // ANCOUNT
	msg = append(msg, 0x00)                      // owner root
	msg = binary.BigEndian.AppendUint16(msg, dnsTypeHTTPS)
	msg = binary.BigEndian.AppendUint16(msg, 1) // IN
	msg = binary.BigEndian.AppendUint32(msg, 60)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rdata)))
	return append(msg, rdata...)
}

func FuzzParseDoHResponse(f *testing.F) {
	valid := validECHListSeed()
	f.Add(dnsHTTPSResponseSeed(valid))
	f.Add(dnsHTTPSResponseSeed([]byte("not-base64!")))
	f.Add([]byte{})
	f.Add(make([]byte, 12))
	f.Add([]byte{0x00, 0x00, 0x81, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, msg []byte) {
		lists, _, err := parseDoHResponse(msg)
		if err != nil {
			return
		}
		if len(lists) == 0 {
			t.Fatal("parseDoHResponse devolvió éxito sin listas ECH")
		}
		for _, list := range lists {
			if !validECHConfigList(list) {
				t.Fatalf("parseDoHResponse devolvió una lista ECH inválida: %x", list)
			}
		}
	})
}

func FuzzParseSVCBECH(f *testing.F) {
	valid := validECHListSeed()
	msg := dnsHTTPSResponseSeed(valid)
	f.Add(msg, 12, len(msg))
	f.Add(msg, len(msg)-1, len(msg))
	f.Add(msg, 0, 0)
	f.Add([]byte{0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00}, 0, 7)
	f.Fuzz(func(t *testing.T, msg []byte, start, end int) {
		n := len(msg)
		start = clampFuzzIndex(start, n)
		end = clampFuzzIndex(end, n)
		if start > end {
			start, end = end, start
		}
		vals, err := parseSVCBECH(msg, start, end)
		if err != nil {
			return
		}
		for _, v := range vals {
			if len(v) > end-start {
				t.Fatalf("parseSVCBECH devolvió %d bytes para un rango de %d", len(v), end-start)
			}
		}
	})
}

func clampFuzzIndex(v, n int) int {
	if n <= 0 {
		return 0
	}
	// uint evita el desbordamiento de -MinInt.
	return int(uint(v) % uint(n+1))
}

func FuzzDecodeECHParam(f *testing.F) {
	valid := validECHListSeed()
	f.Add(valid)
	f.Add([]byte(""))
	f.Add([]byte("not-base64!"))
	f.Add([]byte(base64.StdEncoding.EncodeToString(valid))) // presentación base64 válida
	f.Add([]byte{0x00})
	f.Fuzz(func(t *testing.T, value []byte) {
		out, err := decodeECHParam(value)
		if err != nil {
			return
		}
		if !validECHConfigList(out) {
			t.Fatalf("decodeECHParam aceptó una lista inválida: %x", out)
		}
	})
}

func FuzzValidECHConfigList(f *testing.F) {
	f.Add(validECHListSeed())
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x00})
	f.Add([]byte{0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		ok := validECHConfigList(data)
		if !ok {
			return
		}
		if len(data) < 2 {
			t.Fatal("validECHConfigList aceptó una lista demasiado corta")
		}
		if n := int(binary.BigEndian.Uint16(data[:2])); n != len(data)-2 {
			t.Fatalf("validECHConfigList aceptó longitud %d para %d bytes", n, len(data)-2)
		}
	})
}

func FuzzMergeECHConfigLists(f *testing.F) {
	valid := validECHListSeed()
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x06, 0xfe, 0x0d, 0x00, 0x02, 0xaa, 0xbb, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		lists := [][]byte{data}
		if len(data) > 2 {
			lists = append(lists, data[:len(data)/2], data[len(data)/2:])
		}
		out, err := mergeECHConfigLists(lists)
		if err != nil {
			return
		}
		if !validECHConfigList(out) {
			t.Fatalf("mergeECHConfigLists produjo una lista inválida: %x", out)
		}
	})
}

func FuzzBuildDoHQuery(f *testing.F) {
	f.Add("example.com")
	f.Add(".")
	f.Add("")
	f.Add(strings.Repeat("a", 63) + ".example.com")
	f.Add(strings.Repeat("a", 64) + ".example.com")
	f.Add("xn--bcher-kva.example")
	f.Add("bücher.example")
	f.Fuzz(func(t *testing.T, host string) {
		query, err := buildDoHQuery(host)
		if err != nil {
			return
		}
		if len(query) < 12+1+4 {
			t.Fatalf("consulta DNS demasiado corta: %d bytes", len(query))
		}
		if qd := binary.BigEndian.Uint16(query[4:6]); qd != 1 {
			t.Fatalf("QDCOUNT = %d, se esperaba 1", qd)
		}
		off, err := skipDNSName(query, 12)
		if err != nil {
			t.Fatalf("la consulta generada tiene un QNAME inválido: %v", err)
		}
		if off+4 > len(query) {
			t.Fatalf("la consulta generada no contiene QTYPE/QCLASS (off=%d, len=%d)", off, len(query))
		}
		if typ := binary.BigEndian.Uint16(query[off : off+2]); typ != dnsTypeHTTPS {
			t.Fatalf("QTYPE = %d, se esperaba %d", typ, dnsTypeHTTPS)
		}
	})
}

func FuzzEncodeDNSName(f *testing.F) {
	f.Add("example.com")
	f.Add("a")
	f.Add(".")
	f.Add("")
	f.Add(strings.Repeat("a", 63) + ".com")
	f.Add(strings.Repeat("a", 64) + ".com")
	f.Add(strings.Repeat("a.", 128) + "a")
	f.Fuzz(func(t *testing.T, host string) {
		out, err := encodeDNSName(host)
		if err != nil {
			return
		}
		if len(out) == 0 || len(out) > 255 {
			t.Fatalf("encodeDNSName devolvió %d bytes", len(out))
		}
		if out[len(out)-1] != 0 {
			t.Fatalf("el nombre DNS no termina en cero: %x", out)
		}
		end, err := skipDNSName(out, 0)
		if err != nil {
			t.Fatalf("skipDNSName rechazó un nombre generado: %v", err)
		}
		if end != len(out) {
			t.Fatalf("skipDNSName terminó en %d, se esperaba %d", end, len(out))
		}
	})
}

func FuzzSkipDNSName(f *testing.F) {
	f.Add([]byte{0x03, 'w', 'w', 'w', 0x00}, 0)
	f.Add([]byte{0xc0, 0x00}, 0)
	f.Add([]byte{0xc0}, 0)
	f.Add([]byte{0x40, 0x00}, 0)
	f.Add([]byte{0x03, 'w'}, 0)
	f.Add([]byte{}, 0)
	f.Fuzz(func(t *testing.T, msg []byte, off int) {
		off = clampFuzzIndex(off, len(msg))
		end, err := skipDNSName(msg, off)
		if err != nil {
			return
		}
		if end <= off {
			t.Fatalf("skipDNSName no avanzó: off=%d end=%d", off, end)
		}
		if end > len(msg) {
			t.Fatalf("skipDNSName se salió del buffer: end=%d len=%d", end, len(msg))
		}
	})
}

func FuzzDNSQueryHost(f *testing.F) {
	f.Add("example.com")
	f.Add("example.com.")
	f.Add("")
	f.Add(".")
	f.Add("bücher.example")
	f.Add(strings.Repeat("a", 254))
	f.Fuzz(func(t *testing.T, host string) {
		out, err := dnsQueryHost(host)
		if err != nil {
			return
		}
		if out == "" {
			t.Fatal("dnsQueryHost devolvió vacío sin error")
		}
		if len(out) > 253 {
			t.Fatalf("dnsQueryHost devolvió %d bytes", len(out))
		}
		if strings.HasSuffix(out, ".") {
			t.Fatalf("dnsQueryHost conservó el punto final: %q", out)
		}
	})
}
