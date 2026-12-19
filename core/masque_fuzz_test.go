package core

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

// fuzzNetConn es un net.Conn sin red: lee de un buffer y descarta escrituras.
type fuzzNetConn struct {
	r *bytes.Reader
	w io.Writer
}

func (c *fuzzNetConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *fuzzNetConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *fuzzNetConn) Close() error                     { return nil }
func (c *fuzzNetConn) LocalAddr() net.Addr              { return fuzzNetAddr{} }
func (c *fuzzNetConn) RemoteAddr() net.Addr             { return fuzzNetAddr{} }
func (c *fuzzNetConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzNetConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzNetConn) SetWriteDeadline(time.Time) error { return nil }

type fuzzNetAddr struct{}

func (fuzzNetAddr) Network() string { return "fuzz" }
func (fuzzNetAddr) String() string  { return "fuzz" }

type fuzzReadCloser struct{ io.Reader }

func (fuzzReadCloser) Close() error { return nil }

type fuzzWriteCloser struct{ io.Writer }

func (fuzzWriteCloser) Close() error { return nil }

// FuzzMasqueReadLoop alimenta el decodificador de cápsulas RFC 9297 con bytes
// arbitrarios. Un goroutine drena la cola para que un flujo con muchas
// cápsulas no bloquee al lector.
func FuzzMasqueReadLoop(f *testing.F) {
	f.Add([]byte{0x00, 0x04, 'p', 'i', 'n', 'g'})
	f.Add([]byte{0x03, 0x05, 0x00, 'p', 'i', 'n', 'g'})
	f.Add([]byte{0x03, 0x01, 0x00})             // contexto 0 sin carga
	f.Add([]byte{0x00, 0x00})                   // DATAGRAM vacío
	f.Add([]byte{0x00, 0x80, 0x00, 0x01})       // longitud enorme y truncada
	f.Add([]byte{0x40, 0x00, 0x00, 0x00, 0x00}) // varint truncado
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		pc := newMasquePacketConn(
			fuzzReadCloser{bytes.NewReader(data)},
			fuzzWriteCloser{io.Discard},
			&net.UDPAddr{},
		)
		done := make(chan struct{})
		go func() {
			pc.readLoop()
			close(done)
		}()
		go func() {
			for {
				select {
				case <-pc.packets:
				case <-done:
					return
				}
			}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("masque readLoop no terminó con una entrada finita")
		}
	})
}

// FuzzParseH2Status cubre el parseo del pseudo-header :status del proxy.
func FuzzParseH2Status(f *testing.F) {
	f.Add("200")
	f.Add("101")
	f.Add("")
	f.Add("000")
	f.Add("999999999999999999999")
	f.Add("20a")
	f.Add("-1")
	f.Add(" 200")
	f.Fuzz(func(t *testing.T, v string) {
		status, err := parseH2Status(v)
		if err != nil {
			return
		}
		if v == "" {
			t.Fatal("parseH2Status aceptó un status vacío")
		}
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				t.Fatalf("parseH2Status aceptó %q", v)
			}
		}
		if status < 0 {
			t.Fatalf("parseH2Status devolvió %d", status)
		}
	})
}

// FuzzH2ReadLoop cubre el framing HTTP/2 del túnel CONNECT-UDP. Se drena readCh
// para que los DATA frames no bloqueen al lector.
func FuzzH2ReadLoop(f *testing.F) {
	// SETTINGS vacío, PING, DATA en el stream 1 y un frame truncado.
	f.Add([]byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x00, 0x00, 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 'p', 'i', 'n', 'g'})
	f.Add([]byte{0x00, 0x00, 0x00, 0x04})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		conn := &fuzzNetConn{r: bytes.NewReader(data), w: io.Discard}
		tun := newH2Tunnel(conn)
		done := make(chan struct{})
		go func() {
			tun.readLoop()
			close(done)
		}()
		go func() {
			for {
				select {
				case <-tun.readCh:
				case <-done:
					return
				}
			}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("h2Tunnel.readLoop no terminó con una entrada finita")
		}
	})
}

// FuzzConnectUDPFields valida que los pseudo-headers de CONNECT-UDP se puedan
// codificar con HPACK para valores arbitrarios.
func FuzzConnectUDPFields(f *testing.F) {
	f.Add("example.com:443", "https", "/.well-known/masque/udp/127.0.0.1/53/")
	f.Add("", "", "")
	f.Add("h\x00st:443", "https", "/\r\n")
	f.Fuzz(func(t *testing.T, authority, scheme, path string) {
		fields := connectUDPFields(authority, scheme, path, [][2]string{{"proxy-authorization", "Basic x"}})
		var buf bytes.Buffer
		enc := hpack.NewEncoder(&buf)
		for _, field := range fields {
			if err := enc.WriteField(field); err != nil {
				return
			}
		}
	})
}
