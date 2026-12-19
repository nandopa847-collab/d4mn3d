package main

import (
	"sync"
	"sync/atomic"
	"unsafe"
)

// handleSeq is the global handle counter.
var handleSeq uintptr

// handles maps numeric handle ids to Go values.
var handles sync.Map

// ptrFromID converts a handle id to an opaque void* for the C ABI.
func ptrFromID(id uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&id))
}

// registerHandleID stores v and returns its numeric id.
func registerHandleID(v any) uintptr {
	id := atomic.AddUintptr(&handleSeq, 1)
	handles.Store(id, v)
	return id
}

// registerHandle stores v and returns its id as an opaque C pointer.
func registerHandle(v any) unsafe.Pointer {
	return ptrFromID(registerHandleID(v))
}

// lookupHandle resolves an id to its value, with the expected Go type.
func lookupHandle[T any](p unsafe.Pointer) (T, bool) {
	var zero T
	if p == nil {
		return zero, false
	}
	v, ok := handles.Load(uintptr(p))
	if !ok {
		return zero, false
	}
	t, ok := v.(T)
	if !ok {
		return zero, false
	}
	return t, true
}

// releaseHandle removes an id from the map (idempotent).
func releaseHandle(p unsafe.Pointer) {
	if p == nil {
		return
	}
	handles.Delete(uintptr(p))
}
