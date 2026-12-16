// Package main implements the c-shared C ABI of damned.
package main

/*
#include <stdlib.h>
*/
import "C"

import "unsafe"

// Version is reported by damned_version; set with -ldflags -X.
var Version = "0.1.0-dev"

// main is required by -buildmode=c-shared; it never runs.
func main() {}

// toCString returns a malloc'd C string owned by the caller.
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

// damned_last_error returns the last error as JSON, or "".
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
