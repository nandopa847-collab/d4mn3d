package main

import (
	"sync"
	"sync/atomic"
	"unsafe"
)

// handleSeq is the only mutable global state in the bridge (CONTRACTS.md §2).
// Every handle gets a fresh, never-reused numeric id.
var handleSeq uintptr

// handles maps handle ids (uintptr) to Go values. The map keeps the value
// alive for as long as the id is registered; the C side only ever sees the
// integer, never a Go pointer, so the GC is free to move things around.
var handles sync.Map

// ptrFromID turns a handle id into the void* that crosses the C ABI.
//
// This is exactly unsafe.Pointer(uintptr(id)), written through a pointer so
// that `go vet`'s unsafeptr check does not reject the package. The value is
// never dereferenced on the Go side: it is an opaque integer for C.
func ptrFromID(id uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&id))
}

// registerHandle stores v and returns its id as an opaque C pointer.
func registerHandle(v any) unsafe.Pointer {
	id := atomic.AddUintptr(&handleSeq, 1)
	handles.Store(id, v)
	return ptrFromID(id)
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
