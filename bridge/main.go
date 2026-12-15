// Package main implements the C ABI (c-shared) of tlsforge.
//
// CONTRACTS.md §2 is the source of truth for every symbol exported here.
// The whole point of this file set is that nothing Go-owned ever crosses the
// ABI: sessions and responses are integers in a sync.Map, strings are
// malloc'd copies freed by tf_free_string.
package main

/*
#include <stdlib.h>
*/
import "C"

import "unsafe"

// Version is the library version reported by tf_version.
// Override at link time: -ldflags "-X main.Version=1.2.3".
var Version = "0.1.0-dev"

// main is required by -buildmode=c-shared; it never runs.
func main() {}

// toCString always returns a non-NULL, malloc'd C string. Callers own it and
// must release it with tf_free_string (which is C.free).
func toCString(s string) *C.char {
	return C.CString(s)
}

//export tf_version
func tf_version() (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("tf_version", r))
			out = C.CString("")
		}
	}()
	return C.CString(Version)
}

// tf_last_error returns the last error of any export as JSON
// ({"kind","msg","url"}), or "" when nothing failed yet. Unlike
// tf_session_error it also covers tf_session_new returning NULL.
//
//export tf_last_error
func tf_last_error() (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			out = C.CString(errorJSON(errorKindUnknown, "tf_last_error: panic", ""))
		}
	}()
	return toCString(lastError())
}

//export tf_free_string
func tf_free_string(p *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("tf_free_string", r))
		}
	}()
	if p == nil {
		return
	}
	C.free(unsafe.Pointer(p))
}
