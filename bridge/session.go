package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"sync"
	"unsafe"

	"tlsforge/core"
)

// sessionHandle wraps a core.Session plus the bits the ABI needs.
//
// core.Session.Do is documented as safe for concurrent use, so the only shared
// mutable field here is lastErr (and it is guarded).
type sessionHandle struct {
	id   string
	sess *core.Session

	mu      sync.Mutex
	lastErr string
}

func (h *sessionHandle) setError(msg string) {
	// Every session error is also the global "last error" (tf_last_error).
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

// tf_session_new parses the session config JSON (CONTRACTS.md §4), builds a
// core.Session and returns its opaque handle. NULL on any failure; the reason
// is available through tf_last_error (there is no session to ask).
//
//export tf_session_new
func tf_session_new(configJSON *C.char) (out unsafe.Pointer) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("tf_session_new", r))
			out = nil
		}
	}()

	if configJSON == nil {
		recordError(errorJSON(errorKindUnknown, "tf_session_new: nil config json", ""))
		return nil
	}

	raw := C.GoString(configJSON)
	cfg := core.SessionConfig{}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			recordError(errorJSON(errorKindUnknown, "tf_session_new: invalid config json: "+err.Error(), ""))
			return nil
		}
	}

	sess, err := core.NewSession(cfg)
	if err != nil {
		recordError(errJSON(err))
		return nil
	}
	if sess == nil {
		recordError(errorJSON(errorKindUnknown, "tf_session_new: core returned a nil session", ""))
		return nil
	}

	return registerHandle(&sessionHandle{
		id:   shortID(),
		sess: sess,
	})
}

//export tf_session_free
func tf_session_free(s unsafe.Pointer) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("tf_session_free", r))
		}
	}()

	h, ok := lookupHandle[*sessionHandle](s)
	if !ok || h == nil {
		return
	}
	// Remove first so a panicking Close() cannot leave a dangling handle.
	releaseHandle(s)
	if h.sess != nil {
		_ = h.sess.Close()
	}
}

//export tf_session_error
func tf_session_error(s unsafe.Pointer) (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			out = C.CString(recordError(panicJSON("tf_session_error", r)))
		}
	}()

	h, _ := lookupHandle[*sessionHandle](s)
	return toCString(h.error())
}

//export tf_session_id
func tf_session_id(s unsafe.Pointer) (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			out = C.CString(recordError(panicJSON("tf_session_id", r)))
		}
	}()

	h, ok := lookupHandle[*sessionHandle](s)
	if !ok || h == nil {
		return toCString("")
	}
	return toCString(h.id)
}

// tf_request performs a blocking request (one in flight per calling thread;
// core.Session.Do is the synchronization point) and returns a response handle.
// NULL on error, with the reason left in tf_session_error(s).
//
//export tf_request
func tf_request(s unsafe.Pointer, requestJSON *C.char) (out unsafe.Pointer) {
	h, ok := lookupHandle[*sessionHandle](s)

	defer func() {
		if r := recover(); r != nil {
			h.setError(panicJSON("tf_request", r))
			out = nil
		}
	}()

	if !ok || h == nil || h.sess == nil {
		h.setError(errorJSON(errorKindUnknown, "tf_request: invalid session handle", ""))
		return nil
	}
	if requestJSON == nil {
		h.setError(errorJSON(errorKindUnknown, "tf_request: nil request json", ""))
		return nil
	}

	var req core.Request
	if err := json.Unmarshal([]byte(C.GoString(requestJSON)), &req); err != nil {
		h.setError(errorJSON(errorKindUnknown, "tf_request: invalid request json: "+err.Error(), ""))
		return nil
	}

	resp, err := h.sess.Do(req)
	if err != nil {
		h.setError(errJSON(err))
		return nil
	}
	if resp == nil {
		h.setError(errorJSON(errorKindUnknown, "tf_request: core returned a nil response", ""))
		return nil
	}

	return registerHandle(newResponseHandle(resp))
}
