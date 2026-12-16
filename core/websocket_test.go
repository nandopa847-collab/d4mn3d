package core

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func wsTestAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func wsTestReadFrame(t *testing.T, r io.Reader) (byte, []byte, bool) {
	t.Helper()
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		t.Errorf("server read header: %v", err)
		return 0, nil, false
	}
	masked := head[1]&0x80 != 0
	length := uint64(head[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			t.Errorf("server read length: %v", err)
			return 0, nil, false
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			t.Errorf("server read length: %v", err)
			return 0, nil, false
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var key [4]byte
	if masked {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			t.Errorf("server read mask: %v", err)
			return 0, nil, false
		}
	}
	payload := make([]byte, int(length))
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			t.Errorf("server read payload: %v", err)
			return 0, nil, false
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i&3]
		}
	}
	return head[0] & 0x0f, payload, masked
}

func wsTestWriteFrame(w io.Writer, fin bool, opcode byte, payload []byte) error {
	head := []byte{opcode & 0x0f, 0}
	if fin {
		head[0] |= 0x80
	}
	size := len(payload)
	if size <= 125 {
		head[1] = byte(size)
	} else if size <= 65535 {
		head[1] = 126
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(size))
		head = append(head, ext[:]...)
	} else {
		head[1] = 127
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(size))
		head = append(head, ext[:]...)
	}
	if _, err := w.Write(append(head, payload...)); err != nil {
		return err
	}
	return nil
}

func wsTestServer(t *testing.T, pongCh chan []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "upgrade required", http.StatusBadRequest)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijack not supported")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsTestAccept(key))
		if err := rw.Flush(); err != nil {
			return
		}

		if r.URL.Path == "/frag" {
			_ = wsTestWriteFrame(conn, false, wsOpText, []byte("ho"))
			_ = wsTestWriteFrame(conn, true, wsOpPing, []byte("pi"))
			op, payload, _ := wsTestReadFrame(t, rw)
			if op != wsOpPong {
				t.Errorf("server expected pong, got opcode %d", op)
			}
			if pongCh != nil {
				pongCh <- append([]byte(nil), payload...)
			}
			_ = wsTestWriteFrame(conn, true, wsOpContinuation, []byte("la"))
		}

		if r.URL.Path == "/close" {
			payload := []byte{0x03, 0xe8}
			payload = append(payload, []byte("bye")...)
			_ = wsTestWriteFrame(conn, true, wsOpClose, payload)
		}

		for {
			op, payload, masked := wsTestReadFrame(t, rw)
			if !masked && op != 0 {
				// Client frames must always be masked.
				t.Errorf("server received unmasked client frame opcode %d", op)
			}
			if masked == false {
				return
			}
			switch op {
			case wsOpText, wsOpBinary:
				_ = wsTestWriteFrame(conn, true, op, payload)
			case wsOpPing:
				_ = wsTestWriteFrame(conn, true, wsOpPong, payload)
			case wsOpPong:
			case wsOpClose:
				_ = wsTestWriteFrame(conn, true, wsOpClose, payload)
				return
			default:
				return
			}
		}
	}))
}

func testSession(t *testing.T, verify bool) *Session {
	t.Helper()
	s, err := NewSession(SessionConfig{Profile: "chrome_155", Verify: &verify, TimeoutMS: 5000})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestWebSocketEcho(t *testing.T) {
	server := wsTestServer(t, nil)
	defer server.Close()
	s := testSession(t, false)
	ws, err := s.DialWebSocket(context.Background(), WebSocketConfig{
		URL:     "ws" + strings.TrimPrefix(server.URL, "http") + "/echo",
		Headers: [][2]string{{"origin", "https://example.test"}},
	})
	if err != nil {
		t.Fatalf("DialWebSocket: %v", err)
	}
	defer ws.Close(1000, "")

	info := ws.Info()
	if info.Status != 101 {
		t.Fatalf("status = %d", info.Status)
	}

	for _, text := range []string{"hola", strings.Repeat("x", 200), strings.Repeat("y", 70000)} {
		if err := ws.Send(context.Background(), wsOpText, []byte(text), 0); err != nil {
			t.Fatalf("Send: %v", err)
		}
		op, payload, err := ws.Recv(context.Background(), 5*time.Second)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		if op != wsOpText || string(payload) != text {
			t.Fatalf("echo mismatch: op=%d len=%d", op, len(payload))
		}
	}

	binaryPayload := []byte{0, 1, 2, 255}
	if err := ws.Send(context.Background(), wsOpBinary, binaryPayload, 0); err != nil {
		t.Fatalf("Send binary: %v", err)
	}
	op, payload, err := ws.Recv(context.Background(), 5*time.Second)
	if err != nil {
		t.Fatalf("Recv binary: %v", err)
	}
	if op != wsOpBinary || string(payload) != string(binaryPayload) {
		t.Fatalf("binary echo mismatch: op=%d payload=%v", op, payload)
	}
}

func TestWebSocketFragmentedAndPing(t *testing.T) {
	pong := make(chan []byte, 1)
	server := wsTestServer(t, pong)
	defer server.Close()
	s := testSession(t, false)
	ws, err := s.DialWebSocket(context.Background(), WebSocketConfig{URL: "ws" + strings.TrimPrefix(server.URL, "http") + "/frag"})
	if err != nil {
		t.Fatalf("DialWebSocket: %v", err)
	}
	defer ws.Close(1000, "")

	op, payload, err := ws.Recv(context.Background(), 5*time.Second)
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if op != wsOpText || string(payload) != "hola" {
		t.Fatalf("fragmented message = op %d %q", op, payload)
	}
	select {
	case got := <-pong:
		if string(got) != "pi" {
			t.Fatalf("pong payload = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not receive pong")
	}
}

func TestWebSocketServerClose(t *testing.T) {
	server := wsTestServer(t, nil)
	defer server.Close()
	s := testSession(t, false)
	ws, err := s.DialWebSocket(context.Background(), WebSocketConfig{URL: "ws" + strings.TrimPrefix(server.URL, "http") + "/close"})
	if err != nil {
		t.Fatalf("DialWebSocket: %v", err)
	}
	defer ws.Close(1000, "")

	op, payload, err := ws.Recv(context.Background(), 5*time.Second)
	if err != nil {
		t.Fatalf("Recv close: %v", err)
	}
	if op != wsOpClose || len(payload) < 2 || binary.BigEndian.Uint16(payload[:2]) != 1000 {
		t.Fatalf("close payload = op %d %v", op, payload)
	}
}

func TestWebSocketTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsTestAccept(r.Header.Get("Sec-WebSocket-Key")))
		_ = rw.Flush()
		op, payload, _ := wsTestReadFrame(t, rw)
		if op == wsOpText {
			_ = wsTestWriteFrame(conn, true, wsOpText, payload)
		}
	}))
	defer server.Close()

	s := testSession(t, false)
	ws, err := s.DialWebSocket(context.Background(), WebSocketConfig{
		URL: "wss" + strings.TrimPrefix(server.URL, "https") + "/echo",
	})
	if err != nil {
		t.Fatalf("DialWebSocket TLS: %v", err)
	}
	defer ws.Close(1000, "")
	if ws.Info().Conn.ALPN != "http/1.1" {
		t.Fatalf("ALPN = %q", ws.Info().Conn.ALPN)
	}
	if err := ws.Send(context.Background(), wsOpText, []byte("tls"), 0); err != nil {
		t.Fatalf("Send: %v", err)
	}
	_, payload, err := ws.Recv(context.Background(), 5*time.Second)
	if err != nil || string(payload) != "tls" {
		t.Fatalf("Recv = %q, %v", payload, err)
	}
}

func TestWebSocketInvalidHandshake(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer server.Close()
	s := testSession(t, false)
	_, err := s.DialWebSocket(context.Background(), WebSocketConfig{URL: "ws" + strings.TrimPrefix(server.URL, "http") + "/"})
	if err == nil {
		t.Fatal("expected handshake error")
	}
	ce, ok := err.(*Error)
	if !ok || ce.Kind != "connect" || !strings.Contains(ce.Msg, "HTTP 403") {
		t.Fatalf("unexpected error: %#v", err)
	}
}

func TestWebSocketMissingServerUpgrade(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	}()
	s := testSession(t, false)
	_, err = s.DialWebSocket(context.Background(), WebSocketConfig{URL: "ws://" + ln.Addr().String() + "/"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 200") {
		t.Fatalf("unexpected error: %v", err)
	}
}
