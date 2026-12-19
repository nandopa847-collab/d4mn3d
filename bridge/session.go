package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"sync"
	"unsafe"

	"damned/core"
)

// sessionHandle wraps a core.Session for the C ABI.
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

// beginCancel registers a cancel id and returns its context and cleanup.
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

// damned_session_new parses the config JSON and returns a session handle.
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

// execRequest runs the blocking request and returns the response handle
// wrapper plus its cleanup. errPayload is "" on success.
func execRequest(h *sessionHandle, body bridgeRequestJSON) (*responseHandle, func(), string) {
	req := body.Request
	var upload *uploadHandle
	if body.BodyUpload != "" {
		id, perr := strconv.ParseUint(body.BodyUpload, 10, 64)
		if perr != nil {
			return nil, nil, errorJSON(errorKindUnknown, "damned_request: invalid body_upload handle", "")
		}
		u, ok := lookupHandle[*uploadHandle](ptrFromID(uintptr(id)))
		if !ok || u == nil {
			return nil, nil, errorJSON(errorKindUnknown, "damned_request: unknown body_upload handle", "")
		}
		upload = u
		req.BodyStream = &uploadReader{h: upload}
	}

	ctx, cancelCleanup := h.beginCancel(req.CancelID)
	var cleanups []func()
	if upload != nil {
		// The upload reader must stay open until the transport finishes the body;
		// its ownership is transferred to the response handle.
		cleanups = append(cleanups, upload.closeReader)
	}
	if cancelCleanup != nil {
		cleanups = append(cleanups, cancelCleanup)
	}
	runCleanups := func() {
		for _, fn := range cleanups {
			if fn != nil {
				fn()
			}
		}
	}

	resp, err := h.sess.DoContext(ctx, req)
	if err != nil {
		runCleanups()
		return nil, nil, errJSON(err)
	}
	if resp == nil {
		runCleanups()
		return nil, nil, errorJSON(errorKindUnknown, "damned_request: core returned a nil response", "")
	}

	rh := newResponseHandle(resp, !req.Stream)
	// Keep cancel_id and the upload reader until the response is closed.
	rh.cleanup = runCleanups
	return rh, runCleanups, ""
}

// parseRequestBody decodes the JSON payload shared by the request exports.
func parseRequestBody(h *sessionHandle, requestJSON *C.char) (bridgeRequestJSON, string) {
	if requestJSON == nil {
		return bridgeRequestJSON{}, errorJSON(errorKindUnknown, "damned_request: nil request json", "")
	}
	var body bridgeRequestJSON
	if err := json.Unmarshal([]byte(C.GoString(requestJSON)), &body); err != nil {
		return bridgeRequestJSON{}, errorJSON(errorKindUnknown, "damned_request: invalid request json: "+err.Error(), "")
	}
	return body, ""
}

// damned_request performs a blocking request and returns a response handle.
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
	body, errPayload := parseRequestBody(h, requestJSON)
	if errPayload != "" {
		h.setError(errPayload)
		return nil
	}

	rh, _, errPayload := execRequest(h, body)
	if errPayload != "" {
		h.setError(errPayload)
		return nil
	}
	return registerHandle(rh)
}

// damned_request_meta performs a blocking request and returns
// [u64 metaLen][meta][u64 handle][body] in one allocation: the same
// metadata blob as damned_response_meta, then the response handle id
// (0 when the request failed) and any inline body prefix.
//
//export damned_request_meta
func damned_request_meta(s unsafe.Pointer, requestJSON *C.char, total *C.longlong) (out *C.char) {
	if total != nil {
		*total = 0
	}
	defer func() {
		if rec := recover(); rec != nil {
			recordError(panicJSON("damned_request_meta", rec))
			if total != nil {
				*total = 0
			}
			out = nil
		}
	}()

	h, ok := lookupHandle[*sessionHandle](s)
	if !ok || h == nil || h.sess == nil || total == nil {
		return nil
	}
	body, errPayload := parseRequestBody(h, requestJSON)
	if errPayload != "" {
		h.setError(errPayload)
		return nil
	}

	rh, _, errPayload := execRequest(h, body)
	if errPayload != "" {
		h.setError(errPayload)
		return nil
	}

	handleID := registerHandleID(rh)
	meta, prefix := prepareResponseMeta(rh)

	mbuf := meta.appendBinary(make([]byte, 0, 512+256))
	raw := C.malloc(C.size_t(16 + len(mbuf) + len(prefix)))
	if raw == nil {
		releaseHandle(ptrFromID(handleID))
		rh.cleanup()
		return nil
	}
	dst := unsafe.Slice((*byte)(raw), 16+len(mbuf)+len(prefix))
	binary.LittleEndian.PutUint64(dst[0:8], uint64(len(mbuf)))
	copy(dst[8:8+len(mbuf)], mbuf)
	binary.LittleEndian.PutUint64(dst[8+len(mbuf):16+len(mbuf)], uint64(handleID))
	copy(dst[16+len(mbuf):], prefix)
	*total = C.longlong(len(dst))
	return (*C.char)(raw)
}

// requestJSON is the wire payload of damned_request.
type bridgeRequestJSON struct {
	core.Request
	BodyUpload string `json:"body_upload"`
}

// damned_request_cancel cancels an in-flight request by cancel_id.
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
