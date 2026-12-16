package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"strconv"
	"sync"
	"unsafe"

	"damned/core"
)

// sessionHandle wraps a core.Session plus the bits the ABI needs.
//
// core.Session.Do is documented as safe for concurrent use.
type sessionHandle struct {
	id   string
	sess *core.Session

	mu        sync.Mutex
	lastErr   string
	inflight  map[string]context.CancelFunc
	cancelled map[string]bool
}

func (h *sessionHandle) setError(msg string) {
	// Every session error is also the global "last error" (damned_last_error).
	recordError(msg)
	if h == nil {
		return
	}
	h.mu.Lock()
	h.lastErr = msg
	h.mu.Unlock()
}

func (h *sessionHandle) error() string {
	if h == nil {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastErr
}

// beginCancel registers a cancel id and returns the request context plus a
// cleanup that removes it. If damned_request_cancel already arrived for this id,
// the returned context is cancelled immediately.
func (h *sessionHandle) beginCancel(id string) (context.Context, func()) {
	if id == "" {
		return context.Background(), func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.mu.Lock()
	if h.inflight == nil {
		h.inflight = make(map[string]context.CancelFunc)
	}
	if h.cancelled[id] {
		delete(h.cancelled, id)
		h.mu.Unlock()
		cancel()
		return ctx, func() { cancel() }
	}
	h.inflight[id] = cancel
	h.mu.Unlock()
	cleanup := func() {
		h.mu.Lock()
		delete(h.inflight, id)
		h.mu.Unlock()
		cancel()
	}
	return ctx, cleanup
}

func (h *sessionHandle) cancelRequest(id string) {
	if h == nil || id == "" {
		return
	}
	h.mu.Lock()
	if cancel, ok := h.inflight[id]; ok {
		h.mu.Unlock()
		cancel()
		return
	}
	if h.cancelled == nil || len(h.cancelled) > 1024 {
		h.cancelled = make(map[string]bool)
	}
	h.cancelled[id] = true
	h.mu.Unlock()
}

func (h *sessionHandle) cancelAll() {
	if h == nil {
		return
	}
	h.mu.Lock()
	list := make([]context.CancelFunc, 0, len(h.inflight))
	for _, cancel := range h.inflight {
		list = append(list, cancel)
	}
	h.inflight = make(map[string]context.CancelFunc)
	h.mu.Unlock()
	for _, cancel := range list {
		cancel()
	}
}

// damned_session_new parses the session config JSON (CONTRACTS.md §4), builds a
// core.Session and returns its opaque handle. NULL on any failure; the reason
// is available through damned_last_error (there is no session to ask).
//
//export damned_session_new
func damned_session_new(configJSON *C.char) (out unsafe.Pointer) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_session_new", r))
			out = nil
		}
	}()

	if configJSON == nil {
		recordError(errorJSON(errorKindUnknown, "damned_session_new: nil config json", ""))
		return nil
	}

	raw := C.GoString(configJSON)
	cfg := core.SessionConfig{}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			recordError(errorJSON(errorKindUnknown, "damned_session_new: invalid config json: "+err.Error(), ""))
			return nil
		}
	}

	sess, err := core.NewSession(cfg)
	if err != nil {
		recordError(errJSON(err))
		return nil
	}
	if sess == nil {
		recordError(errorJSON(errorKindUnknown, "damned_session_new: core returned a nil session", ""))
		return nil
	}

	return registerHandle(&sessionHandle{
		id:   shortID(),
		sess: sess,
	})
}

//export damned_session_free
func damned_session_free(s unsafe.Pointer) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_session_free", r))
		}
	}()

	h, ok := lookupHandle[*sessionHandle](s)
	if !ok || h == nil {
		return
	}
	// Cancel in-flight requests before tearing down transports.
	h.cancelAll()
	// Remove first so a panicking Close() cannot leave a dangling handle.
	releaseHandle(s)
	if h.sess != nil {
		_ = h.sess.Close()
	}
}

//export damned_session_error
func damned_session_error(s unsafe.Pointer) (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			out = C.CString(recordError(panicJSON("damned_session_error", r)))
		}
	}()

	h, _ := lookupHandle[*sessionHandle](s)
	return toCString(h.error())
}

//export damned_session_id
func damned_session_id(s unsafe.Pointer) (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			out = C.CString(recordError(panicJSON("damned_session_id", r)))
		}
	}()

	h, ok := lookupHandle[*sessionHandle](s)
	if !ok || h == nil {
		return toCString("")
	}
	return toCString(h.id)
}

// damned_request performs a blocking request (one in flight per calling thread;
// core.Session.Do is the synchronization point) and returns a response handle.
// NULL on error, with the reason left in damned_session_error(s).
//
//export damned_request
func damned_request(s unsafe.Pointer, requestJSON *C.char) (out unsafe.Pointer) {
	h, ok := lookupHandle[*sessionHandle](s)

	defer func() {
		if r := recover(); r != nil {
			h.setError(panicJSON("damned_request", r))
			out = nil
		}
	}()

	if !ok || h == nil || h.sess == nil {
		h.setError(errorJSON(errorKindUnknown, "damned_request: invalid session handle", ""))
		return nil
	}
	if requestJSON == nil {
		h.setError(errorJSON(errorKindUnknown, "damned_request: nil request json", ""))
		return nil
	}

	var body bridgeRequestJSON
	if err := json.Unmarshal([]byte(C.GoString(requestJSON)), &body); err != nil {
		h.setError(errorJSON(errorKindUnknown, "damned_request: invalid request json: "+err.Error(), ""))
		return nil
	}
	req := body.Request
	var upload *uploadHandle
	if body.BodyUpload != "" {
		id, perr := strconv.ParseUint(body.BodyUpload, 10, 64)
		if perr != nil {
			h.setError(errorJSON(errorKindUnknown, "damned_request: invalid body_upload handle", ""))
			return nil
		}
		u, ok := lookupHandle[*uploadHandle](ptrFromID(uintptr(id)))
		if !ok || u == nil {
			h.setError(errorJSON(errorKindUnknown, "damned_request: unknown body_upload handle", ""))
			return nil
		}
		upload = u
		req.BodyStream = &uploadReader{h: upload}
	}

	ctx, cancelCleanup := h.beginCancel(req.CancelID)
	var cleanups []func()
	if upload != nil {
		// The upload reader must stay open until the transport is done with
		// the request body. Closing it here when the response headers arrive
		// races with a still-finishing request write (the transport needs to
		// read EOF from the pipe) and aborts the connection. Ownership is
		// transferred to the response handle instead.
		cleanups = append(cleanups, upload.closeReader)
	}
	if cancelCleanup != nil {
		cleanups = append(cleanups, cancelCleanup)
	}
	transferred := false
	runCleanups := func() {
		for _, fn := range cleanups {
			if fn != nil {
				fn()
			}
		}
	}
	defer func() {
		if !transferred {
			runCleanups()
		}
	}()

	resp, err := h.sess.DoContext(ctx, req)
	if err != nil {
		transferred = true
		runCleanups()
		h.setError(errJSON(err))
		return nil
	}
	if resp == nil {
		transferred = true
		runCleanups()
		h.setError(errorJSON(errorKindUnknown, "damned_request: core returned a nil response", ""))
		return nil
	}

	rh := newResponseHandle(resp, !req.Stream)
	// Keep the cancel_id registered and the upload reader open while the
	// body is still being read. Closing the response releases both.
	rh.cleanup = runCleanups
	transferred = true
	return registerHandle(rh)
}

// requestJSON is the wire payload of damned_request. BodyUpload is an opaque
// damned_upload_new handle id; it is never part of core.Request.
type bridgeRequestJSON struct {
	core.Request
	BodyUpload string `json:"body_upload"`
}

// damned_request_cancel cancels an in-flight request by its cancel_id. If the
// request has not registered yet, the cancellation is remembered briefly.
//
//export damned_request_cancel
func damned_request_cancel(s unsafe.Pointer, cancelID *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_request_cancel", r))
		}
	}()
	h, ok := lookupHandle[*sessionHandle](s)
	if !ok || h == nil || cancelID == nil {
		return
	}
	h.cancelRequest(C.GoString(cancelID))
}
