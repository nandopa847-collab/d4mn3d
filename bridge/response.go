package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"unsafe"

	"damned/core"
)

// responseHandle wraps a core.Response for the C ABI.
//
// The body is read through a mutex because the ABI hands out a raw pointer and
// nothing stops a caller from reading from two threads.
type responseHandle struct {
	mu sync.Mutex

	body     io.ReadCloser
	status   int
	headers  [][2]string
	finalURL string
	proto    string
	conn     core.ConnInfo

	// knownSize is core.Response.Size: body length after decompression, or -1.
	knownSize int64

	// prefetch is set when the caller did not ask for streaming: small bodies
	// can then travel with the metadata and skip the read round trips.
	prefetch bool

	// pendingErr keeps a read error that came together with data, so the next
	// call reports it instead of losing it.
	pendingErr error
	readErr    string
	closed     bool

	// cleanup releases the request's cancellation registration and keeps its
	// context alive until the response body is closed. It is set by
	// damned_request when a cancel_id is present.
	cleanup func()
}

func newResponseHandle(resp *core.Response, prefetch bool) *responseHandle {
	h := &responseHandle{
		status:    resp.Status,
		headers:   resp.Headers,
		finalURL:  resp.FinalURL,
		proto:     resp.Proto,
		conn:      resp.ConnInfo,
		knownSize: resp.Size,
		prefetch:  prefetch,
	}
	if h.knownSize < 0 {
		h.knownSize = -1
	}
	if resp.Body != nil {
		h.body = resp.Body
	} else {
		h.body = io.NopCloser(strings.NewReader(""))
	}
	return h
}

func (h *responseHandle) setReadError(msg string) {
	// Read errors also feed the global damned_last_error.
	recordError(msg)
	h.mu.Lock()
	h.readErr = msg
	h.mu.Unlock()
}

// errText returns the last read error recorded by this response.
func (h *responseHandle) errText() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.readErr
}

// read copies up to len(dst) bytes into dst.
// Returns >0 bytes, 0 on EOF and -1 on error.
func (h *responseHandle) read(dst []byte) int {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		h.readErr = "response closed"
		return -1
	}

	if h.pendingErr != nil {
		err := h.pendingErr
		h.pendingErr = nil
		if err == io.EOF {
			return 0
		}
		h.readErr = errJSON(err)
		return -1
	}

	n, err := h.body.Read(dst)
	if n > 0 {
		if err != nil {
			h.pendingErr = err
		}
		return n
	}
	if err != nil {
		if err == io.EOF {
			return 0
		}
		h.readErr = errJSON(err)
		return -1
	}
	return 0
}

func (h *responseHandle) close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	body := h.body
	cleanup := h.cleanup
	h.cleanup = nil
	h.mu.Unlock()

	if body != nil {
		_ = body.Close()
	}
	if cleanup != nil {
		cleanup()
	}
}

// damned_response_status returns the HTTP status code (0 for an invalid handle).
//
//export damned_response_status
func damned_response_status(r unsafe.Pointer) (status C.int) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_response_status", r))
			status = 0
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return 0
	}
	return C.int(h.status)
}

// damned_response_headers returns the headers as JSON: [["name","value"], ...] in
// wire order, duplicates preserved. Never NULL.
//
//export damned_response_headers
func damned_response_headers(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("damned_response_headers", rec))
			out = C.CString("[]")
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil || len(h.headers) == 0 {
		return toCString("[]")
	}
	b, err := json.Marshal(h.headers)
	if err != nil {
		return toCString("[]")
	}
	return C.CString(string(b))
}

//export damned_response_url
func damned_response_url(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("damned_response_url", rec))
			out = C.CString("")
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return toCString("")
	}
	return toCString(h.finalURL)
}

//export damned_response_proto
func damned_response_proto(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("damned_response_proto", rec))
			out = C.CString("")
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return toCString("")
	}
	return toCString(h.proto)
}

// damned_response_conn returns the ConnInfo JSON (tls_version, cipher_suite, alpn,
// server_name, ja3). Never NULL.
//
//export damned_response_conn
func damned_response_conn(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("damned_response_conn", rec))
			out = C.CString("{}")
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return toCString("{}")
	}
	b, err := json.Marshal(h.conn)
	if err != nil {
		return toCString("{}")
	}
	return C.CString(string(b))
}

// responseMeta is the metadata damned_response_meta returns next to the body
// prefix. It travels as a compact binary blob instead of JSON: a small response
// then costs one ctypes crossing and no encode/decode on either side.
//
// Layout (little endian):
//
//	u8  flags        bit0: whole body included, bit1: error present
//	i32 status
//	u32 header count, then per header: u32 name len, name, u32 value len, value
//	u32 url len, url
//	u32 proto len, proto
//	u32 tls version len, tls version
//	u32 cipher suite len, cipher suite
//	u32 alpn len, alpn
//	u32 server name len, server name
//	u32 ja3 len, ja3
//	u32 profile len, profile
//	[u32 error len, error]   (only when flags bit1 is set)
type responseMeta struct {
	Status  int
	Headers [][2]string
	URL     string
	Proto   string
	Conn    core.ConnInfo
	EOF     bool
	Error   string
}

const (
	metaFlagEOF   = 1 << 0
	metaFlagError = 1 << 1
)

func appendMetaString(dst []byte, s string) []byte {
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(s)))
	dst = append(dst, size[:]...)
	return append(dst, s...)
}

func (m *responseMeta) appendBinary(dst []byte) []byte {
	var flags byte
	if m.EOF {
		flags |= metaFlagEOF
	}
	if m.Error != "" {
		flags |= metaFlagError
	}
	dst = append(dst, flags)
	var num [4]byte
	binary.LittleEndian.PutUint32(num[:], uint32(m.Status))
	dst = append(dst, num[:]...)
	binary.LittleEndian.PutUint32(num[:], uint32(len(m.Headers)))
	dst = append(dst, num[:]...)
	for _, kv := range m.Headers {
		dst = appendMetaString(dst, kv[0])
		dst = appendMetaString(dst, kv[1])
	}
	dst = appendMetaString(dst, m.URL)
	dst = appendMetaString(dst, m.Proto)
	dst = appendMetaString(dst, m.Conn.TLSVersion)
	dst = appendMetaString(dst, m.Conn.CipherSuite)
	dst = appendMetaString(dst, m.Conn.ALPN)
	dst = appendMetaString(dst, m.Conn.ServerName)
	dst = appendMetaString(dst, m.Conn.JA3)
	dst = appendMetaString(dst, m.Conn.Profile)
	if m.Error != "" {
		dst = appendMetaString(dst, m.Error)
	}
	return dst
}

// metaPrefixCap is how much body damned_response_meta will hand back with the
// metadata. It only reads bodies whose Content-Length is known and fits, so a
// streaming/SSE response is never blocked waiting for more bytes.
const metaPrefixCap = 64 << 10

// damned_response_meta returns status, headers, final URL, protocol, connection
// info and (when the whole body fits) the body itself, in one allocation:
//
//	[8 bytes little-endian meta length][meta][body]
//
// *total receives the buffer length; free it with damned_free_string.
// Returns NULL on an invalid handle or allocation failure.
//
//export damned_response_meta
func damned_response_meta(r unsafe.Pointer, total *C.longlong) (out *C.char) {
	if total != nil {
		*total = 0
	}
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("damned_response_meta", rec))
			if total != nil {
				*total = 0
			}
			out = nil
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil || total == nil {
		return nil
	}

	h.mu.Lock()
	meta := responseMeta{
		Status:  h.status,
		Headers: h.headers,
		URL:     h.finalURL,
		Proto:   h.proto,
		Conn:    h.conn,
	}
	size := h.knownSize
	closed := h.closed
	prefetch := h.prefetch
	h.mu.Unlock()
	if closed {
		meta.Error = "response closed"
	}

	var body []byte
	if meta.Error == "" && prefetch && size >= 0 && size <= metaPrefixCap {
		if size > 0 {
			body = make([]byte, size)
			read := 0
			for read < len(body) {
				n := h.read(body[read:])
				if n < 0 {
					meta.Error = h.errText()
					body = nil
					break
				}
				if n == 0 {
					break // short body: trust what the server sent
				}
				read += n
			}
			body = body[:read]
		}
		meta.EOF = meta.Error == ""
	}

	metaBlob := meta.appendBinary(make([]byte, 0, 512+256))
	bufLen := 8 + len(metaBlob) + len(body)
	raw := C.malloc(C.size_t(bufLen))
	if raw == nil {
		return nil
	}
	dst := unsafe.Slice((*byte)(raw), bufLen)
	binary.LittleEndian.PutUint64(dst[:8], uint64(len(metaBlob)))
	copy(dst[8:], metaBlob)
	copy(dst[8+len(metaBlob):], body)
	*total = C.longlong(bufLen)
	return (*C.char)(raw)
}

// damned_response_read reads up to cap bytes into buf.
//
//	>0 bytes read
//	 0 EOF
//	-1 error
//
// With buf == NULL && cap == 0 it returns core.Response.Size (body size after
// decompression) or -1 when the core does not know it.
//
//export damned_response_read
func damned_response_read(r unsafe.Pointer, buf *C.char, capacity C.longlong) (n C.longlong) {
	h, ok := lookupHandle[*responseHandle](r)

	defer func() {
		if rec := recover(); rec != nil {
			msg := panicJSON("damned_response_read", rec)
			if ok && h != nil {
				h.setReadError(msg)
			} else {
				recordError(msg)
			}
			n = -1
		}
	}()

	if !ok || h == nil {
		return -1
	}

	// Size probe: buf == NULL && cap == 0.
	if buf == nil && capacity == 0 {
		h.mu.Lock()
		size := h.knownSize
		h.mu.Unlock()
		if size < 0 {
			return -1
		}
		return C.longlong(size)
	}

	if buf == nil || capacity < 0 {
		h.setReadError("damned_response_read: invalid buffer")
		return -1
	}
	if capacity == 0 {
		return 0
	}

	dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), int(capacity))
	return C.longlong(h.read(dst))
}

// damned_response_error returns the last read error ("" if none). Never NULL.
//
//export damned_response_error
func damned_response_error(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("damned_response_error", rec))
			out = C.CString("")
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return toCString("")
	}
	h.mu.Lock()
	msg := h.readErr
	h.mu.Unlock()
	return toCString(msg)
}

// damned_response_close closes the body and releases the handle (idempotent).
//
//export damned_response_close
func damned_response_close(r unsafe.Pointer) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("damned_response_close", rec))
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return
	}
	releaseHandle(r)
	h.close()
}
