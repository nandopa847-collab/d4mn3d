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

// lastErr is the most recent error from any export.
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

// sessionError is the error shape returned by damned_session_error and response reads.
type sessionError struct {
	Kind     string `json:"kind"`
	Msg      string `json:"msg"`
	URL      string `json:"url"`
	Status   int    `json:"status,omitempty"`
	Location string `json:"location,omitempty"`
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

// errJSON converts a Go error to the JSON error string.
func errJSON(err error) string {
	if err == nil {
		return ""
	}
	var ce *core.Error
	if errors.As(err, &ce) && ce != nil {
		if ce.Status != 0 || ce.Location != "" {
			// Redirección no seguida: el llamante necesita status y location.
			b, merr := json.Marshal(sessionError{
				Kind: ce.Kind, Msg: ce.Msg, URL: ce.URL,
				Status: ce.Status, Location: ce.Location,
			})
			if merr == nil {
				return string(b)
			}
		}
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
		// Fallback if crypto/rand fails.
		return fmt.Sprintf("%016x", handleSeq)
	}
	return hex.EncodeToString(b[:])
}
