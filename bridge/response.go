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

	// prefetch lets small bodies travel with the metadata.
	prefetch bool

	// pendingErr stores a read error that came with data.
	pendingErr error
	readErr    string
	closed     bool

	// cleanup releases the request's cancellation registration.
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

// read copies up to len(dst) bytes; returns bytes, 0 on EOF, -1 on error.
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

// damned_response_status returns the HTTP status code.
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

// damned_response_headers returns headers as JSON [[name, value], ...].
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

// damned_response_conn returns connection info JSON.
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

// responseMeta is the binary metadata returned by damned_response_meta.
//
// Layout v2 (little endian): u8 flags (bit 2 marca el formato), i32 status,
// u32 headerLen + headers como name\0value\0... y un bloque con 8 cadenas
// separadas por NUL (url, proto, tlsVersion, cipherSuite, alpn, serverName,
// ja3, profile), u8 resumed, u8 ech y, si hay error, longitud + mensaje.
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
	metaFlagBlob  = 1 << 2
)

func appendMetaString(dst []byte, s string) []byte {
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(s)))
	dst = append(dst, size[:]...)
	return append(dst, s...)
}

func (m *responseMeta) appendBinary(dst []byte) []byte {
	var flags byte = metaFlagBlob
	if m.EOF {
		flags |= metaFlagEOF
	}
	if m.Error != "" {
		flags |= metaFlagError
	}
	var num [4]byte
	dst = append(dst, flags)
	binary.LittleEndian.PutUint32(num[:], uint32(m.Status))
	dst = append(dst, num[:]...)

	// Headers as one NUL-separated blob.
	sizePos := len(dst)
	dst = append(dst, 0, 0, 0, 0)
	blobStart := len(dst)
	for i, kv := range m.Headers {
		if i > 0 {
			dst = append(dst, 0)
		}
		dst = append(dst, kv[0]...)
		dst = append(dst, 0)
		dst = append(dst, kv[1]...)
	}
	binary.LittleEndian.PutUint32(dst[sizePos:], uint32(len(dst)-blobStart))

	// Fixed fields as a second NUL-separated blob (8 fields, 7 separators).
	sizePos = len(dst)
	dst = append(dst, 0, 0, 0, 0)
	blobStart = len(dst)
	fields := [8]string{
		m.URL, m.Proto,
		m.Conn.TLSVersion, m.Conn.CipherSuite, m.Conn.ALPN,
		m.Conn.ServerName, m.Conn.JA3, m.Conn.Profile,
	}
	for i, value := range fields {
		if i > 0 {
			dst = append(dst, 0)
		}
		dst = append(dst, value...)
	}
	binary.LittleEndian.PutUint32(dst[sizePos:], uint32(len(dst)-blobStart))

	if m.Conn.Resumed {
		dst = append(dst, 1)
	} else {
		dst = append(dst, 0)
	}
	if m.Conn.ECH {
		dst = append(dst, 1)
	} else {
		dst = append(dst, 0)
	}
	if m.Error != "" {
		dst = appendMetaString(dst, m.Error)
	}
	return dst
}

// metaPrefixCap is how much body damned_response_meta returns inline.
const metaPrefixCap = 64 << 10

// metaBufferPool reuses the temporary buffer copied into the C response.
var metaBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 1024)
		return &b
	},
}

// damned_response_meta returns [u64 metaLen][meta][body] in one allocation.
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

	bufp := metaBufferPool.Get().(*[]byte)
	buf := appendResponseMeta((*bufp)[:0], h)
	raw := C.malloc(C.size_t(len(buf)))
	if raw == nil {
		*bufp = buf[:0]
		metaBufferPool.Put(bufp)
		return nil
	}
	dst := unsafe.Slice((*byte)(raw), len(buf))
	copy(dst, buf)
	*bufp = buf[:0]
	metaBufferPool.Put(bufp)
	*total = C.longlong(len(buf))
	return (*C.char)(raw)
}

// prepareResponseMeta snapshots the handle and prefetches a small body.
func prepareResponseMeta(h *responseHandle) (responseMeta, []byte) {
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
			readFailed := false
			for read < len(body) {
				n := h.read(body[read:])
				if n < 0 {
					meta.Error = h.errText()
					readFailed = true
					break
				}
				if n == 0 {
					break // short body: trust what the server sent
				}
				read += n
			}
			if readFailed {
				body = nil
			} else {
				body = body[:read]
			}
		}
		meta.EOF = meta.Error == ""
	}
	return meta, body
}

// buildResponseMeta serializes metadata and prefetches a small body when enabled.
func buildResponseMeta(h *responseHandle) ([]byte, []byte) {
	meta, body := prepareResponseMeta(h)
	return meta.appendBinary(make([]byte, 0, 512+256)), body
}

// appendResponseMeta writes [u64 metaLen][meta][body] into dst.
func appendResponseMeta(dst []byte, h *responseHandle) []byte {
	meta, body := prepareResponseMeta(h)
	pos := len(dst)
	dst = append(dst, 0, 0, 0, 0, 0, 0, 0, 0)
	start := len(dst)
	dst = meta.appendBinary(dst)
	binary.LittleEndian.PutUint64(dst[pos:], uint64(len(dst)-start))
	return append(dst, body...)
}

// damned_response_read reads up to cap bytes into buf (>0, 0 EOF, -1 error).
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

// damned_response_error returns the last read error, or "".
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

// damned_response_close closes the body and releases the handle.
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
