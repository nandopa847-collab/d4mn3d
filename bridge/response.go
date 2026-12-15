package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"io"
	"strings"
	"sync"
	"unsafe"

	"tlsforge/core"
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

	// pendingErr keeps a read error that came together with data, so the next
	// call reports it instead of losing it.
	pendingErr error
	readErr    string
	closed     bool
}

func newResponseHandle(resp *core.Response) *responseHandle {
	h := &responseHandle{
		status:    resp.Status,
		headers:   resp.Headers,
		finalURL:  resp.FinalURL,
		proto:     resp.Proto,
		conn:      resp.ConnInfo,
		knownSize: resp.Size,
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
	// Read errors also feed the global tf_last_error.
	recordError(msg)
	h.mu.Lock()
	h.readErr = msg
	h.mu.Unlock()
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
		h.readErr = err.Error()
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
		h.readErr = err.Error()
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
	h.mu.Unlock()

	if body != nil {
		_ = body.Close()
	}
}

// tf_response_status returns the HTTP status code (0 for an invalid handle).
//
//export tf_response_status
func tf_response_status(r unsafe.Pointer) (status C.int) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("tf_response_status", r))
			status = 0
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return 0
	}
	return C.int(h.status)
}

// tf_response_headers returns the headers as JSON: [["name","value"], ...] in
// wire order, duplicates preserved. Never NULL.
//
//export tf_response_headers
func tf_response_headers(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("tf_response_headers", rec))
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

//export tf_response_url
func tf_response_url(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("tf_response_url", rec))
			out = C.CString("")
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return toCString("")
	}
	return toCString(h.finalURL)
}

//export tf_response_proto
func tf_response_proto(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("tf_response_proto", rec))
			out = C.CString("")
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return toCString("")
	}
	return toCString(h.proto)
}

// tf_response_conn returns the ConnInfo JSON (tls_version, cipher_suite, alpn,
// server_name, ja3). Never NULL.
//
//export tf_response_conn
func tf_response_conn(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("tf_response_conn", rec))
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

// tf_response_read reads up to cap bytes into buf.
//
//	>0 bytes read
//	 0 EOF
//	-1 error
//
// With buf == NULL && cap == 0 it returns core.Response.Size (body size after
// decompression) or -1 when the core does not know it.
//
//export tf_response_read
func tf_response_read(r unsafe.Pointer, buf *C.char, capacity C.longlong) (n C.longlong) {
	h, ok := lookupHandle[*responseHandle](r)

	defer func() {
		if rec := recover(); rec != nil {
			msg := panicJSON("tf_response_read", rec)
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
		h.setReadError("tf_response_read: invalid buffer")
		return -1
	}
	if capacity == 0 {
		return 0
	}

	dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), int(capacity))
	return C.longlong(h.read(dst))
}

// tf_response_error returns the last read error ("" if none). Never NULL.
//
//export tf_response_error
func tf_response_error(r unsafe.Pointer) (out *C.char) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("tf_response_error", rec))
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

// tf_response_close closes the body and releases the handle (idempotent).
//
//export tf_response_close
func tf_response_close(r unsafe.Pointer) {
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("tf_response_close", rec))
		}
	}()

	h, ok := lookupHandle[*responseHandle](r)
	if !ok || h == nil {
		return
	}
	releaseHandle(r)
	h.close()
}
