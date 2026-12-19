package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Error is the error type that crosses the ABI; Kind maps to Python exceptions.
type Error struct {
	Kind  string
	Msg   string
	URL   string
	Cause error
	// Status y Location describen una respuesta de redirección cuando el
	// llamante pidió no seguirla (kind "redirect").
	Status   int
	Location string
}

func (e *Error) Error() string {
	if e.URL != "" {
		return fmt.Sprintf("%s: %s (%s)", e.Kind, e.Msg, e.URL)
	}
	return e.Kind + ": " + e.Msg
}

func (e *Error) Unwrap() error { return e.Cause }

func newError(kind, msg, rawURL string, cause error) *Error {
	return &Error{Kind: kind, Msg: msg, URL: rawURL, Cause: cause}
}

// classify turns any transport error into a kind the Python side understands.
func classify(err error, rawURL string) *Error {
	if err == nil {
		return nil
	}
	var tf *Error
	if errors.As(err, &tf) {
		if tf.URL == "" {
			tf.URL = rawURL
		}
		return tf
	}

	kind := "unknown"
	msg := err.Error()

	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		msg = urlErr.Err.Error()
	}

	var netErr net.Error
	lowerMsg := strings.ToLower(msg)
	switch {
	case errors.Is(err, context.Canceled):
		kind = "cancelled"
	case errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout()) ||
		strings.Contains(lowerMsg, "timeout"):
		kind = "timeout"
	case strings.Contains(msg, "no such host"):
		kind = "connect"
	case strings.Contains(msg, "connection refused"),
		strings.Contains(msg, "network is unreachable"),
		strings.Contains(msg, "no route to host"),
		strings.Contains(msg, "connection reset"),
		strings.Contains(msg, "EOF"):
		kind = "connect"
	case strings.Contains(msg, "certificate"),
		strings.Contains(msg, "x509"),
		strings.Contains(msg, "tls:"),
		strings.Contains(msg, "handshake"):
		kind = "tls"
	case strings.Contains(msg, "socks"),
		strings.Contains(msg, "proxyconnect"),
		strings.Contains(msg, "proxy"):
		kind = "proxy"
	case strings.Contains(msg, "unsupported protocol scheme"),
		strings.Contains(msg, "invalid URL"):
		kind = "invalid_url"
	}

	return &Error{Kind: kind, Msg: msg, URL: rawURL, Cause: err}
}
