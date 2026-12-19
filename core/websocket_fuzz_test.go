package core

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"
)

// declaredWSFrameLen devuelve la longitud declarada por una cabecera completa.
func declaredWSFrameLen(data []byte) (uint64, bool) {
	if len(data) < 2 {
		return 0, false
	}
	length := uint64(data[1] & 0x7f)
	switch length {
	case 126:
		if len(data) < 4 {
			return 0, false
		}
		length = uint64(binary.BigEndian.Uint16(data[2:4]))
	case 127:
		if len(data) < 10 {
			return 0, false
		}
		length = binary.BigEndian.Uint64(data[2:10])
	}
	return length, true
}

// FuzzReadWSFrame cubre el parseo de frames RFC 6455 (longitudes, masking y
// frames de control). Se evita el tramo que reservaría hasta 64 MiB por
// iteración; los tamaños mayores al límite se rechazan antes de reservar.
func FuzzReadWSFrame(f *testing.F) {
	f.Add([]byte{0x81, 0x05, 'h', 'e', 'l', 'l', 'o'})
	f.Add([]byte{0x81, 0x85, 1, 2, 3, 4, 'h' ^ 1, 'e' ^ 2, 'l' ^ 3, 'l' ^ 4, 'o' ^ 1})
	f.Add([]byte{0x88, 0x02, 0x03, 0xe8}) // close 1000
	f.Add([]byte{0x89, 0x00})             // ping vacío
	f.Add([]byte{0x8a, 0x7e, 0x00, 0x7e})
	f.Add([]byte{0x91, 0x00}) // bits reservados
	f.Add([]byte{0x82, 0x7f, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x82, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01})
	f.Add([]byte{0x81, 0x7e, 0x00, 0x02, 'o', 'k'})
	f.Add([]byte{0x81})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if length, complete := declaredWSFrameLen(data); complete && length > 1<<16 && length <= wsMaxMessageSize {
			return // evitar reservas de decenas de MiB por iteración
		}
		fin, rsv1, opcode, payload, err := readWSFrame(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			return
		}
		if length, _ := declaredWSFrameLen(data); uint64(len(payload)) != length {
			t.Fatalf("payload de %d bytes para una longitud declarada de %d", len(payload), length)
		}
		if opcode >= 0x8 && (!fin || len(payload) > 125) {
			t.Fatalf("se aceptó un frame de control inválido: fin=%v opcode=0x%x len=%d", fin, opcode, len(payload))
		}
		_ = rsv1
	})
}

// FuzzWSFrameRoundTrip comprueba que writeWSFrame/readWSFrame son inversos.
func FuzzWSFrameRoundTrip(f *testing.F) {
	f.Add([]byte("hello"))
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{'a'}, 125))
	f.Add(bytes.Repeat([]byte{'b'}, 126))
	f.Add(bytes.Repeat([]byte{'c'}, 65535))
	f.Add(bytes.Repeat([]byte{'d'}, 65536))
	f.Fuzz(func(t *testing.T, data []byte) {
		var buf bytes.Buffer
		if err := writeWSFrame(&buf, false, wsOpBinary, data); err != nil {
			t.Fatalf("writeWSFrame: %v", err)
		}
		fin, rsv1, opcode, payload, err := readWSFrame(bufio.NewReader(&buf))
		if err != nil {
			t.Fatalf("readWSFrame rechazó su propia codificación: %v", err)
		}
		if !fin || rsv1 || opcode != wsOpBinary {
			t.Fatalf("roundtrip cambió la cabecera: fin=%v rsv1=%v opcode=0x%x", fin, rsv1, opcode)
		}
		if !bytes.Equal(payload, data) {
			t.Fatalf("roundtrip cambió el payload (%d -> %d bytes)", len(data), len(payload))
		}
	})
}

// FuzzParseWSExtensions cubre el parseo de Sec-WebSocket-Extensions.
func FuzzParseWSExtensions(f *testing.F) {
	f.Add("permessage-deflate")
	f.Add("permessage-deflate; client_max_window_bits")
	f.Add("permessage-deflate; server_no_context_takeover; client_no_context_takeover")
	f.Add("permessage-deflate; server_max_window_bits=10")
	f.Add(`permessage-deflate; server_max_window_bits="10"`)
	f.Add("permessage-deflate; client_max_window_bits=8, x-test")
	f.Add("permessage-deflate;")
	f.Add("permessage-deflate; x=1; x=2")
	f.Add("permessage-deflate; a=\"unterminated")
	f.Add("  ,  ")
	f.Add("")
	f.Fuzz(func(t *testing.T, header string) {
		exts, err := parseWSExtensions(header)
		if err != nil {
			return
		}
		for _, ext := range exts {
			if ext.name == "" {
				t.Fatal("parseWSExtensions devolvió una extensión sin nombre")
			}
			if ext.name != strings.ToLower(ext.name) {
				t.Fatalf("nombre de extensión no normalizado: %q", ext.name)
			}
		}
	})
}

// FuzzNegotiateWSDeflate valida la negociación RFC 7692 y el roundtrip de
// compresión cuando la negociación tiene éxito.
func FuzzNegotiateWSDeflate(f *testing.F) {
	f.Add("permessage-deflate; client_max_window_bits", "permessage-deflate")
	f.Add("permessage-deflate; client_max_window_bits; server_max_window_bits",
		"permessage-deflate; client_max_window_bits=10; server_max_window_bits=12")
	f.Add("permessage-deflate", "permessage-deflate; server_no_context_takeover; client_no_context_takeover")
	f.Add("", "permessage-deflate")
	f.Add("permessage-deflate", "")
	f.Add("permessage-deflate", "permessage-deflate; server_max_window_bits=8")
	f.Add("permessage-deflate; client_max_window_bits", "permessage-deflate; client_max_window_bits=7")
	f.Fuzz(func(t *testing.T, offer, response string) {
		comp, err := negotiateWSDeflate(offer, []string{response})
		if err != nil || comp == nil {
			return
		}
		if comp.params.clientMaxWindowBits < 8 || comp.params.clientMaxWindowBits > 15 {
			t.Fatalf("client_max_window_bits fuera de rango: %d", comp.params.clientMaxWindowBits)
		}
		if comp.params.serverMaxWindowBits < 8 || comp.params.serverMaxWindowBits > 15 {
			t.Fatalf("server_max_window_bits fuera de rango: %d", comp.params.serverMaxWindowBits)
		}
		compressed, err := comp.compress([]byte("hello"))
		if err != nil {
			t.Fatalf("compress: %v", err)
		}
		out, err := comp.decompress(compressed)
		if err != nil {
			t.Fatalf("decompress de nuestra propia salida: %v", err)
		}
		if string(out) != "hello" {
			t.Fatalf("roundtrip devolvió %q", out)
		}
	})
}

// FuzzWSDecompress cubre la descompresión de mensajes permessage-deflate
// arbitrarios y el estado del diccionario entre mensajes.
func FuzzWSDecompress(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, payload []byte) {
		comp := &wsCompression{params: wsDeflateParams{serverMaxWindowBits: 15, clientMaxWindowBits: 15}}
		out, err := comp.decompress(payload)
		if err != nil {
			return
		}
		if len(out) > wsMaxMessageSize {
			t.Fatalf("decompress devolvió %d bytes", len(out))
		}
		if len(comp.readDict) > wsWindowSize {
			t.Fatalf("diccionario de %d bytes (límite %d)", len(comp.readDict), wsWindowSize)
		}
	})
}

// FuzzAppendWSWindow comprueba que la ventana deslizante nunca crece de más y
// conserva los últimos bytes.
func FuzzAppendWSWindow(f *testing.F) {
	f.Add([]byte("history"), []byte("data"))
	f.Add([]byte{}, []byte{})
	f.Add(bytes.Repeat([]byte{'a'}, wsWindowSize), []byte("x"))
	f.Add([]byte("x"), bytes.Repeat([]byte{'b'}, wsWindowSize))
	f.Add(bytes.Repeat([]byte{'c'}, wsWindowSize+10), bytes.Repeat([]byte{'d'}, 100))
	f.Fuzz(func(t *testing.T, history, data []byte) {
		out := appendWSWindow(history, data)
		if len(out) > wsWindowSize {
			t.Fatalf("appendWSWindow devolvió %d bytes", len(out))
		}
		want := len(history) + len(data)
		if want > wsWindowSize {
			want = wsWindowSize
		}
		if len(out) != want {
			t.Fatalf("appendWSWindow devolvió %d bytes, se esperaban %d", len(out), want)
		}
		if !bytes.HasSuffix(out, data) {
			t.Fatalf("appendWSWindow no conservó los últimos bytes de datos")
		}
	})
}

// FuzzParseWindowBits cubre la validación de *_max_window_bits.
func FuzzParseWindowBits(f *testing.F) {
	f.Add("15")
	f.Add("8")
	f.Add("7")
	f.Add("16")
	f.Add("016")
	f.Add("+8")
	f.Add("-8")
	f.Add("")
	f.Fuzz(func(t *testing.T, value string) {
		bits, err := parseWindowBits(value)
		if err != nil {
			return
		}
		if bits < 8 || bits > 15 {
			t.Fatalf("parseWindowBits aceptó %d", bits)
		}
		if strconv.Itoa(bits) != value {
			t.Fatalf("parseWindowBits aceptó la forma no canónica %q", value)
		}
	})
}
