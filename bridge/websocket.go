package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"sync"
	"time"
	"unsafe"

	"damned/core"
)

type wsHandle struct {
	ws *core.WebSocket

	mu      sync.Mutex
	lastErr string
}

func (h *wsHandle) setError(msg string) {
	recordError(msg)
	if h == nil {
		return
	}
	h.mu.Lock()
	h.lastErr = msg
	h.mu.Unlock()
}

func (h *wsHandle) error() string {
	if h == nil {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastErr
}

func wsTimeout(ms C.longlong) time.Duration {
	if ms > 0 {
		return time.Duration(ms) * time.Millisecond
	}
	return 0
}

// damned_ws_open opens a WebSocket connection and returns its handle.
//
//export damned_ws_open
func damned_ws_open(s unsafe.Pointer, configJSON *C.char) (out unsafe.Pointer) {
	h, ok := lookupHandle[*sessionHandle](s)

	defer func() {
		if r := recover(); r != nil {
			msg := panicJSON("damned_ws_open", r)
			h.setError(msg)
			recordError(msg)
			out = nil
		}
	}()

	if !ok || h == nil || h.sess == nil {
		recordError(errorJSON(errorKindUnknown, "damned_ws_open: invalid session handle", ""))
		return nil
	}
	if configJSON == nil {
		h.setError(errorJSON(errorKindUnknown, "damned_ws_open: nil config json", ""))
		return nil
	}
	var cfg core.WebSocketConfig
	if err := json.Unmarshal([]byte(C.GoString(configJSON)), &cfg); err != nil {
		h.setError(errorJSON(errorKindUnknown, "damned_ws_open: invalid config json: "+err.Error(), cfg.URL))
		return nil
	}
	ws, err := h.sess.DialWebSocket(context.Background(), cfg)
	if err != nil {
		h.setError(errJSON(err))
		return nil
	}
	if ws == nil {
		h.setError(errorJSON(errorKindUnknown, "damned_ws_open: core returned a nil websocket", cfg.URL))
		return nil
	}
	return registerHandle(&wsHandle{ws: ws})
}

// damned_ws_info returns JSON with the handshake status, headers, URL and connection info.
//
//export damned_ws_info
func damned_ws_info(w unsafe.Pointer) (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_ws_info", r))
			out = C.CString("{}")
		}
	}()
	h, ok := lookupHandle[*wsHandle](w)
	if !ok || h == nil || h.ws == nil {
		return toCString("{}")
	}
	raw, err := json.Marshal(h.ws.Info())
	if err != nil {
		return toCString("{}")
	}
	return C.CString(string(raw))
}

// damned_ws_error returns the last error on this websocket as JSON, or "".
//
//export damned_ws_error
func damned_ws_error(w unsafe.Pointer) (out *C.char) {
	defer func() {
		if r := recover(); r != nil {
			out = C.CString(recordError(panicJSON("damned_ws_error", r)))
		}
	}()
	h, _ := lookupHandle[*wsHandle](w)
	return toCString(h.error())
}

// damned_ws_send sends one text/binary/control frame.
//
//export damned_ws_send
func damned_ws_send(w unsafe.Pointer, opcode C.int, data *C.char, length C.longlong, timeoutMS C.longlong) (sent C.longlong) {
	h, ok := lookupHandle[*wsHandle](w)

	defer func() {
		if r := recover(); r != nil {
			msg := panicJSON("damned_ws_send", r)
			h.setError(msg)
			sent = -1
		}
	}()

	if !ok || h == nil || h.ws == nil {
		recordError(errorJSON(errorKindUnknown, "damned_ws_send: invalid websocket handle", ""))
		return -1
	}
	if length < 0 || length > 1<<30 {
		h.setError(errorJSON(errorKindUnknown, "damned_ws_send: invalid payload length", ""))
		return -1
	}
	var payload []byte
	if length > 0 {
		if data == nil {
			h.setError(errorJSON(errorKindUnknown, "damned_ws_send: nil payload", ""))
			return -1
		}
		payload = C.GoBytes(unsafe.Pointer(data), C.int(length))
	}
	if err := h.ws.Send(context.Background(), byte(opcode), payload, wsTimeout(timeoutMS)); err != nil {
		h.setError(errJSON(err))
		return -1
	}
	h.mu.Lock()
	h.lastErr = ""
	h.mu.Unlock()
	return length
}

// damned_ws_recv receives the next complete message. Returns an allocated
// buffer (freed with damned_free_string), or NULL on error.
//
//export damned_ws_recv
func damned_ws_recv(w unsafe.Pointer, timeoutMS C.longlong, opcode *C.int, outLen *C.longlong) (out *C.char) {
	h, ok := lookupHandle[*wsHandle](w)

	defer func() {
		if r := recover(); r != nil {
			msg := panicJSON("damned_ws_recv", r)
			h.setError(msg)
			out = nil
		}
	}()

	if !ok || h == nil || h.ws == nil || opcode == nil || outLen == nil {
		recordError(errorJSON(errorKindUnknown, "damned_ws_recv: invalid arguments", ""))
		return nil
	}
	op, payload, err := h.ws.Recv(context.Background(), wsTimeout(timeoutMS))
	if err != nil {
		h.setError(errJSON(err))
		return nil
	}
	raw := C.malloc(C.size_t(len(payload) + 1))
	if raw == nil {
		h.setError(errorJSON(errorKindUnknown, "damned_ws_recv: out of memory", ""))
		return nil
	}
	buffer := unsafe.Slice((*byte)(raw), len(payload)+1)
	if len(payload) > 0 {
		copy(buffer, payload)
	}
	buffer[len(payload)] = 0
	*opcode = C.int(op)
	*outLen = C.longlong(len(payload))
	h.mu.Lock()
	h.lastErr = ""
	h.mu.Unlock()
	return (*C.char)(raw)
}

// damned_ws_close sends a close frame and closes the connection.
//
//export damned_ws_close
func damned_ws_close(w unsafe.Pointer, code C.int, reason *C.char) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_ws_close", r))
		}
	}()
	h, ok := lookupHandle[*wsHandle](w)
	if !ok || h == nil || h.ws == nil {
		return
	}
	text := ""
	if reason != nil {
		text = C.GoString(reason)
	}
	_ = h.ws.Close(int(code), text)
}

// damned_ws_free releases the websocket handle and closes it if still open.
//
//export damned_ws_free
func damned_ws_free(w unsafe.Pointer) {
	defer func() {
		if r := recover(); r != nil {
			recordError(panicJSON("damned_ws_free", r))
		}
	}()
	h, ok := lookupHandle[*wsHandle](w)
	if !ok || h == nil {
		return
	}
	releaseHandle(w)
	if h.ws != nil {
		_ = h.ws.Close(1000, "")
	}
}
