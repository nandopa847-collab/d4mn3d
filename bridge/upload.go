package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"io"
	"sync"
	"unsafe"
)

// uploadHandle is the streaming request-body pipe shared by the Python producer
// thread (damned_upload_write / damned_upload_close) and the Go request reader.
//
// damned_upload_write blocks when the transport's buffers are full, giving natural
// backpressure. Closing the read side (request cancelled, early response or
// session closed) makes the next write fail, which stops the producer thread.
type uploadHandle struct {
	id unsafe.Pointer
	pr *io.PipeReader
	pw *io.PipeWriter

	writerOnce  sync.Once
	readerOnce  sync.Once
	releaseOnce sync.Once
}

func newUploadHandle() *uploadHandle {
	pr, pw := io.Pipe()
	return &uploadHandle{pr: pr, pw: pw}
}

// closeReader closes the read side and releases the ABI handle. The handle id
// must stay valid until the request has looked it up: the producer thread can
// finish (or fail) before the request even starts, so the writer-side calls
// only close their end of the pipe and never release the id.
func (h *uploadHandle) closeReader() {
	h.readerOnce.Do(func() { _ = h.pr.Close() })
	h.releaseOnce.Do(func() {
		if h.id != nil {
			releaseHandle(h.id)
		}
	})
}

func (h *uploadHandle) closeWriter() {
	h.writerOnce.Do(func() { _ = h.pw.Close() })
}

func (h *uploadHandle) failWriter(err error) {
	h.writerOnce.Do(func() { _ = h.pw.CloseWithError(err) })
}

// uploadReader is the io.ReadCloser handed to the request transport.
type uploadReader struct {
	h *uploadHandle
}

func (r *uploadReader) Read(p []byte) (int, error) { return r.h.pr.Read(p) }

func (r *uploadReader) Close() error {
	r.h.closeReader()
	return nil
}

// damned_upload_new creates a streaming upload handle (NULL on failure).
//
//export damned_upload_new
func damned_upload_new() (out unsafe.Pointer) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_upload_new", r))
			out = nil
		}
	}()
	h := newUploadHandle()
	h.id = registerHandle(h)
	return h.id
}

// damned_upload_write writes n bytes into the upload pipe, blocking until the
// request transport consumes them. Returns the number of bytes written or -1
// if the handle is gone/closed or the write was aborted.
//
//export damned_upload_write
func damned_upload_write(u unsafe.Pointer, buf *C.char, n C.longlong) (written C.longlong) {
	defer func() {
		if r := recover(); r != nil {
			msg := panicJSON("damned_upload_write", r)
			recordError(msg)
			written = -1
		}
	}()

	h, ok := lookupHandle[*uploadHandle](u)
	if !ok || h == nil {
		recordError(errorJSON(errorKindUnknown, "damned_upload_write: invalid upload handle", ""))
		return -1
	}
	if n <= 0 || buf == nil {
		return 0
	}
	if n > 1<<30 {
		recordError(errorJSON(errorKindUnknown, "damned_upload_write: chunk too large", ""))
		return -1
	}
	data := C.GoBytes(unsafe.Pointer(buf), C.int(n))
	w, err := h.pw.Write(data)
	if err != nil {
		recordError(errorJSON(errorKindUnknown, "damned_upload_write: "+err.Error(), ""))
		return -1
	}
	return C.longlong(w)
}

// damned_upload_fail aborts the upload with an error, so the transport sees a
// failed request body read instead of a clean (truncated) EOF. The handle stays
// registered until the request closes its read side (or damned_upload_release).
//
//export damned_upload_fail
func damned_upload_fail(u unsafe.Pointer, message *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_upload_fail", r))
		}
	}()
	h, ok := lookupHandle[*uploadHandle](u)
	if !ok || h == nil {
		return
	}
	msg := C.GoString(message)
	if msg == "" {
		msg = "upload aborted"
	}
	h.failWriter(errors.New(msg))
}

// damned_upload_close closes the write end (EOF to the transport). The handle stays
// registered until the request closes its read side (or damned_upload_release), so
// the producer cannot invalidate the id before damned_request looks it up.
//
//export damned_upload_close
func damned_upload_close(u unsafe.Pointer) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_upload_close", r))
		}
	}()
	h, ok := lookupHandle[*uploadHandle](u)
	if !ok || h == nil {
		return
	}
	h.closeWriter()
}

// damned_upload_release releases an upload handle that may never have reached
// damned_request (for example a request rejected before the bridge looked it up).
// Safe to call after a normal request too: it is a no-op once released.
//
//export damned_upload_release
func damned_upload_release(u unsafe.Pointer) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_upload_release", r))
		}
	}()
	h, ok := lookupHandle[*uploadHandle](u)
	if !ok || h == nil {
		return
	}
	// Closing the read side unblocks a producer stuck in damned_upload_write.
	h.closeReader()
}
