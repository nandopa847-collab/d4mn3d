package core

import (
	"bytes"
	"testing"
)

// FuzzSocksDecodeUDPHeader cubre la cabecera SOCKS5 UDP (RFC 1928 sección 7).
func FuzzSocksDecodeUDPHeader(f *testing.F) {
	f.Add([]byte{0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x35, 'h', 'i'})
	f.Add([]byte{0x00, 0x00, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 53})
	f.Add([]byte{0x00, 0x00, 0x00, 0x03, 0x01})
	f.Add([]byte{0x00, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0x00, 0x00, 0x00, 0x01, 1, 2, 3})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		addr, off, err := socksDecodeUDPHeader(data)
		if err != nil {
			return
		}
		if addr == nil {
			t.Fatal("socksDecodeUDPHeader devolvió nil sin error")
		}
		if off > len(data) {
			t.Fatalf("offset %d fuera de un datagrama de %d bytes", off, len(data))
		}
		// Volver a codificar y decodificar debe conservar dirección y puerto.
		buf := make([]byte, socksUDPHeaderLimit)
		n := socksEncodeUDPHeader(buf, addr)
		addr2, off2, err := socksDecodeUDPHeader(buf[:n])
		if err != nil {
			t.Fatalf("socksDecodeUDPHeader rechazó su propia codificación: %v", err)
		}
		if off2 != n {
			t.Fatalf("roundtrip devolvió offset %d, se esperaba %d", off2, n)
		}
		if !addr2.IP.Equal(addr.IP) || addr2.Port != addr.Port {
			t.Fatalf("roundtrip cambió la dirección: %v -> %v", addr, addr2)
		}
	})
}

// FuzzReadSocksAddr cubre direcciones IPv4/IPv6 del handshake. No se usa
// ATYP 0x03 (dominio) para no disparar resoluciones DNS durante el fuzzing.
func FuzzReadSocksAddr(f *testing.F) {
	f.Add([]byte{127, 0, 0, 1, 0x00, 0x35}, uint8(0))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0xbb}, uint8(1))
	f.Add([]byte{127, 0, 0}, uint8(0))
	f.Add([]byte{}, uint8(1))
	f.Fuzz(func(t *testing.T, data []byte, kind uint8) {
		atyp := byte(0x01)
		wantLen := 4
		if kind&1 != 0 {
			atyp = 0x04
			wantLen = 16
		}
		ip, _, err := readSocksAddr(bytes.NewReader(data), atyp)
		if err != nil {
			return
		}
		if ip == nil || len(ip) != wantLen {
			t.Fatalf("readSocksAddr(ATYP=0x%02x) devolvió IP %v", atyp, ip)
		}
	})
}
