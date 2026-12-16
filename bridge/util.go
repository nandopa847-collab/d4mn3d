package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"damned/core"
)

const errorKindUnknown = "unknown"

// lastErr is the error reported by damned_last_error: the most recent error from
// ANY export (including damned_session_new, where there is no session to ask).
// It is the only mutable global besides the handle counter, and it is guarded.
var (
	lastErrMu sync.Mutex
	lastErr   string
)

// recordError stores msg as the global last error and returns it unchanged.
func recordError(msg string) string {
	lastErrMu.Lock()
	lastErr = msg
	lastErrMu.Unlock()
	return msg
}

// lastError returns the global last error ("" when none happened yet).
func lastError() string {
	lastErrMu.Lock()
	defer lastErrMu.Unlock()
	return lastErr
}

// sessionError is the wire shape of the error reported by damned_session_error
// (and stored per response by damned_response_error when reads fail).
//
// CONTRACTS.md does not pin the exact format of damned_session_error, but it does
// require the panic path to carry kind "unknown" and core documents
// *core.Error{Kind, Msg, URL}; emitting that triple as JSON keeps every kind
// machine-readable for the Python layer while staying a plain string.
type sessionError struct {
	Kind string `json:"kind"`
	Msg  string `json:"msg"`
	URL  string `json:"url"`
}

// errorJSON builds the JSON error string; it never fails.
func errorJSON(kind, msg, url string) string {
	if kind == "" {
		kind = errorKindUnknown
	}
	b, err := json.Marshal(sessionError{Kind: kind, Msg: msg, URL: url})
	if err != nil {
		return `{"kind":"unknown","msg":"error serialization failed","url":""}`
	}
	return string(b)
}

// errJSON converts a Go error into the JSON error string. *core.Error keeps
// its kind; anything else is reported as "unknown".
func errJSON(err error) string {
	if err == nil {
		return ""
	}
	var ce *core.Error
	if errors.As(err, &ce) && ce != nil {
		return errorJSON(ce.Kind, ce.Msg, ce.URL)
	}
	return errorJSON(errorKindUnknown, err.Error(), "")
}

// panicJSON reports a recovered panic as a session error of kind "unknown".
func panicJSON(where string, r any) string {
	return errorJSON(errorKindUnknown, fmt.Sprintf("%s: panic: %v", where, r), "")
}

// shortID returns a short random identifier for debug output (damned_session_id).
func shortID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand does not fail in practice; keep a deterministic fallback
		// rather than leaving the session id empty.
		return fmt.Sprintf("%016x", handleSeq)
	}
	return hex.EncodeToString(b[:])
}
