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

// uploadHandle is the streaming request-body pipe shared by Python and Go.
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

// closeReader closes the read side; writer-side calls never release the id.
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

// damned_upload_new creates a streaming upload handle.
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

// damned_upload_write writes n bytes, blocking on backpressure.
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

// damned_upload_fail aborts the upload with an error.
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

// damned_upload_close closes the write end (EOF to the transport).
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

// damned_upload_release releases an upload handle.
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
