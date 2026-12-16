// Package main implements the C ABI (c-shared) of damned.
//
// CONTRACTS.md §2 is the source of truth for every symbol exported here.
// The whole point of this file set is that nothing Go-owned ever crosses the
// ABI: sessions and responses are integers in a sync.Map, strings are
// malloc'd copies freed by damned_free_string.
package main

/*
#include <stdlib.h>
*/
import "C"

import "unsafe"

// Version is the library version reported by damned_version.
// Override at link time: -ldflags "-X main.Version=1.2.3".
var Version = "0.1.0-dev"

// main is required by -buildmode=c-shared; it never runs.
func main() {}

// toCString always returns a non-NULL, malloc'd C string. Callers own it and
// must release it with damned_free_string (which is C.free).
func toCString(s string) *C.char {
	return C.CString(s)
}

//export damned_version
func damned_version() (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_version", r))
			out = C.CString("")
		}
	}()
	return C.CString(Version)
}

// damned_last_error returns the last error of any export as JSON
// ({"kind","msg","url"}), or "" when nothing failed yet. Unlike
// damned_session_error it also covers damned_session_new returning NULL.
//
//export damned_last_error
func damned_last_error() (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			out = C.CString(errorJSON(errorKindUnknown, "damned_last_error: panic", ""))
		}
	}()
	return toCString(lastError())
}

//export damned_free_string
func damned_free_string(p *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_free_string", r))
		}
	}()
	if p == nil {
		return
	}
	C.free(unsafe.Pointer(p))
}
