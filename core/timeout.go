package core

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// connectTimeoutKey passes a per-request connect timeout via context.
type connectTimeoutKey struct{}

func withConnectTimeout(ctx context.Context, d time.Duration) context.Context {
	if d <= 0 {
		return ctx
	}
	return context.WithValue(ctx, connectTimeoutKey{}, d)
}

func connectTimeoutFrom(ctx context.Context, fallback time.Duration) time.Duration {
	if ctx != nil {
		if d, ok := ctx.Value(connectTimeoutKey{}).(time.Duration); ok && d > 0 {
			return d
		}
	}
	return fallback
}

const (
	phaseHeaders = iota
	phaseBody
)

// requestControl coordinates response-header and body-idle deadlines with cancellation.
type requestControl struct {
	mu           sync.Mutex
	phase        int
	timedOut     atomic.Bool
	cancel       context.CancelFunc
	parent       context.Context
	timer        *time.Timer
	timeout      time.Duration
	lastActivity time.Time
}

func newRequestControl(parent context.Context, cancel context.CancelFunc, timeout time.Duration) *requestControl {
	c := &requestControl{
		phase:        phaseHeaders,
		cancel:       cancel,
		parent:       parent,
		timeout:      timeout,
		lastActivity: time.Now(),
	}
	if timeout > 0 {
		c.timer = time.AfterFunc(timeout, c.onHeaderTimeout)
	}
	return c
}

func (c *requestControl) touch() {
	if c.timeout <= 0 {
		return
	}
	c.mu.Lock()
	if c.phase == phaseHeaders {
		c.lastActivity = time.Now()
	}
	c.mu.Unlock()
}

func (c *requestControl) onHeaderTimeout() {
	c.mu.Lock()
	if c.phase != phaseHeaders {
		c.mu.Unlock()
		return
	}
	// Reschedule if upload progress extended the deadline.
	if remaining := time.Until(c.lastActivity.Add(c.timeout)); remaining > time.Millisecond {
		if c.timer != nil {
			c.timer.Reset(remaining)
		}
		c.mu.Unlock()
		return
	}
	c.timedOut.Store(true)
	cancel := c.cancel
	c.mu.Unlock()
	cancel()
}

func (c *requestControl) stopHeaderTimer() {
	c.mu.Lock()
	c.phase = phaseBody
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
}

func (c *requestControl) timeoutError(msg string, cause error) *Error {
	return &Error{Kind: "timeout", Msg: msg, Cause: cause}
}

// localError classifies request errors by timeout or cancellation.
func (c *requestControl) localError(err error, rawURL string) error {
	if err == nil {
		return nil
	}
	if e, ok := err.(*Error); ok {
		if e.URL == "" {
			e.URL = rawURL
		}
		return e
	}
	if c.timedOut.Load() {
		msg := err.Error()
		if msg == "" {
			msg = "request timed out"
		}
		return &Error{Kind: "timeout", Msg: msg, URL: rawURL, Cause: err}
	}
	if c.parent != nil && c.parent.Err() != nil {
		kind := "cancelled"
		if errors.Is(c.parent.Err(), context.DeadlineExceeded) {
			kind = "timeout"
		}
		return &Error{Kind: kind, Msg: kind, URL: rawURL, Cause: err}
	}
	return classify(err, rawURL)
}

// progressReader reports upload progress to the deadline tracker.
type progressReader struct {
	rc     io.ReadCloser
	onRead func()
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if n > 0 && r.onRead != nil {
		r.onRead()
	}
	return n, err
}

func (r *progressReader) Close() error { return r.rc.Close() }

// idleTimeoutBody applies the read timeout to each body read.
type idleTimeoutBody struct {
	rc       io.ReadCloser
	timeout  time.Duration
	control  *requestControl
	rawURL   string
	finished atomic.Bool
}

func (b *idleTimeoutBody) Read(p []byte) (int, error) {
	if b.timeout <= 0 {
		n, err := b.rc.Read(p)
		if err != nil && err != io.EOF {
			return n, b.control.localError(err, b.rawURL)
		}
		return n, err
	}
	timer := time.AfterFunc(b.timeout, func() {
		if b.finished.Load() {
			return
		}
		b.control.timedOut.Store(true)
		b.control.cancel()
	})
	n, err := b.rc.Read(p)
	stopped := timer.Stop()
	if !stopped {
		b.control.timedOut.Store(true)
		b.control.cancel()
		return n, b.control.timeoutError("body read timed out", err)
	}
	if err != nil && err != io.EOF {
		return n, b.control.localError(err, b.rawURL)
	}
	return n, err
}

func (b *idleTimeoutBody) Close() error {
	b.finished.Store(true)
	return b.rc.Close()
}
