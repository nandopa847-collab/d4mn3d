package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"sync"
	"sync/atomic"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2Tunnel is a minimal HTTP/2 client for one extended CONNECT stream
// (RFC 8441/RFC 9220) carrying an RFC 9298 CONNECT-UDP tunnel.
//
// It exists because Go's net/http client validates request header names
// before the HTTP/2 layer can treat ":protocol" as a pseudo-header, so the
// standard transport cannot be asked for an extended CONNECT.  The frame
// handling here is deliberately small: one stream, no multiplexing.
//
// Flow control: the receive side advertises a 1 MiB stream window and
// replenishes it as datagrams are queued; the send side waits on the peer's
// connection and stream windows, so a slow proxy applies backpressure instead
// of buffering without bound.

const (
	h2RecvWindow      = 1 << 20
	h2DefaultWindow   = 65535
	h2DefaultMaxFrame = 16384
)

type h2Tunnel struct {
	conn   net.Conn
	fr     *http2.Framer
	stream uint32

	wmu sync.Mutex

	fcMu         sync.Mutex
	fcCond       *sync.Cond
	sendWindow   int64
	streamWindow int64
	initialWin   int64
	maxFrame     int
	fcClosed     bool

	settingsOnce sync.Once
	settingsCh   chan struct{}

	statusCh chan int
	closed   chan struct{}

	readCh   chan []byte
	leftover []byte

	opened    atomic.Bool
	closeOnce sync.Once
	errMu     sync.Mutex
	readErr   error
}

func newH2Tunnel(conn net.Conn) *h2Tunnel {
	t := &h2Tunnel{
		conn:         conn,
		stream:       1,
		settingsCh:   make(chan struct{}),
		statusCh:     make(chan int, 1),
		closed:       make(chan struct{}),
		readCh:       make(chan []byte, 64),
		sendWindow:   h2DefaultWindow,
		streamWindow: h2DefaultWindow,
		initialWin:   h2DefaultWindow,
		maxFrame:     h2DefaultMaxFrame,
	}
	t.fr = http2.NewFramer(conn, conn)
	t.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	t.fcCond = sync.NewCond(&t.fcMu)
	return t
}

// StreamID reports the HTTP/2 stream that carries the tunnel.
func (t *h2Tunnel) StreamID() uint32 { return t.stream }

func (t *h2Tunnel) err() error {
	t.errMu.Lock()
	defer t.errMu.Unlock()
	return t.readErr
}

func (t *h2Tunnel) fail(err error) {
	t.closeOnce.Do(func() {
		t.errMu.Lock()
		t.readErr = err
		t.errMu.Unlock()
		t.fcMu.Lock()
		t.fcClosed = true
		t.fcCond.Broadcast()
		t.fcMu.Unlock()
		close(t.closed)
		_ = t.conn.Close()
	})
}

// Close ends the stream cleanly (so the proxy can release the target socket)
// and closes the proxy connection.
func (t *h2Tunnel) Close() error {
	select {
	case <-t.closed:
	default:
		if t.opened.Load() {
			_ = t.writeFrame(func() error { return t.fr.WriteData(t.stream, true, nil) })
		}
	}
	t.fail(nil)
	return nil
}

func (t *h2Tunnel) writeFrame(f func() error) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	return f()
}

// handshake sends the client preface, waits for the proxy's SETTINGS and
// opens the CONNECT-UDP stream.  A refusal is reported as Error{proxy} and a
// timeout as Error{timeout}.
func (t *h2Tunnel) handshake(ctx context.Context, fields []hpack.HeaderField) error {
	if err := t.writeFrame(func() error {
		if _, err := t.conn.Write([]byte(http2.ClientPreface)); err != nil {
			return err
		}
		if err := t.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2RecvWindow}); err != nil {
			return err
		}
		// The connection-level window starts at 64 KiB; open it to match the
		// stream window so a burst of datagrams is not stalled.
		return t.fr.WriteWindowUpdate(0, h2RecvWindow-h2DefaultWindow)
	}); err != nil {
		t.fail(err)
		return t.wrappedErr()
	}

	go t.readLoop()

	// Wait for the server's first SETTINGS (the HTTP/2 server preface) so its
	// frame size and window limits apply before the request is written.
	select {
	case <-t.settingsCh:
	case <-t.closed:
		return t.wrappedErr()
	case <-ctx.Done():
		t.fail(ctx.Err())
		return t.wrappedErr()
	}

	block := make([]byte, 0, 256)
	enc := hpack.NewEncoder(&sliceWriter{&block})
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			t.fail(err)
			return t.wrappedErr()
		}
	}
	if err := t.writeFrame(func() error {
		return t.fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      t.stream,
			BlockFragment: block,
			EndHeaders:    true,
		})
	}); err != nil {
		t.fail(err)
		return t.wrappedErr()
	}

	select {
	case status := <-t.statusCh:
		if status != stdhttp.StatusOK {
			t.fail(fmt.Errorf("masque: proxy refused CONNECT-UDP: %d %s", status, stdhttp.StatusText(status)))
			return t.wrappedErr()
		}
		t.opened.Store(true)
		return nil
	case <-t.closed:
		// A refusal can arrive with END_STREAM, which closes the tunnel right
		// after the status is queued; prefer the status when it is there.
		select {
		case status := <-t.statusCh:
			if status != stdhttp.StatusOK {
				return &Error{Kind: "proxy", Msg: fmt.Sprintf("masque: proxy refused CONNECT-UDP: %d %s", status, stdhttp.StatusText(status))}
			}
			t.opened.Store(true)
			return nil
		default:
			return t.wrappedErr()
		}
	case <-ctx.Done():
		t.fail(ctx.Err())
		return t.wrappedErr()
	}
}

// wrappedErr reports a handshake failure as a proxy, timeout or cancelled
// Error.
func (t *h2Tunnel) wrappedErr() error {
	err := t.err()
	if err == nil {
		err = errors.New("masque: tunnel closed")
	}
	kind := "proxy"
	switch {
	case errors.Is(err, context.Canceled):
		kind = "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		kind = "timeout"
	}
	return &Error{Kind: kind, Msg: err.Error()}
}

func (t *h2Tunnel) readLoop() {
	for {
		f, err := t.fr.ReadFrame()
		if err != nil {
			t.fail(fmt.Errorf("masque: read frame: %w", err))
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			if err := t.applySettings(f); err != nil {
				t.fail(err)
				return
			}
			if err := t.writeFrame(t.fr.WriteSettingsAck); err != nil {
				t.fail(err)
				return
			}
			t.settingsOnce.Do(func() { close(t.settingsCh) })

		case *http2.WindowUpdateFrame:
			t.addWindow(f.StreamID, int64(f.Increment))

		case *http2.PingFrame:
			if !f.Flags.Has(http2.FlagPingAck) {
				if err := t.writeFrame(func() error { return t.fr.WritePing(true, f.Data) }); err != nil {
					t.fail(err)
					return
				}
			}

		case *http2.MetaHeadersFrame:
			if f.StreamID != t.stream {
				continue
			}
			status, perr := parseH2Status(f.PseudoValue("status"))
			if perr != nil {
				t.fail(perr)
				return
			}
			select {
			case t.statusCh <- status:
			default:
			}
			if f.StreamEnded() && status != stdhttp.StatusOK {
				t.fail(fmt.Errorf("masque: proxy closed the tunnel with status %d", status))
				return
			}

		case *http2.DataFrame:
			if f.StreamID != t.stream {
				continue
			}
			data := f.Data()
			if len(data) > 0 {
				payload := make([]byte, len(data))
				copy(payload, data)
				select {
				case t.readCh <- payload:
				case <-t.closed:
					return
				}
				// The payload is queued, so grant the window back now; the
				// queue bounds how far the peer may run ahead.
				if err := t.writeWindowUpdate(uint32(len(data))); err != nil {
					t.fail(err)
					return
				}
			}
			if f.StreamEnded() {
				t.fail(io.EOF)
				return
			}

		case *http2.RSTStreamFrame:
			if f.StreamID == t.stream {
				t.fail(fmt.Errorf("masque: tunnel reset by proxy (code %v)", f.ErrCode))
				return
			}

		case *http2.GoAwayFrame:
			t.fail(fmt.Errorf("masque: proxy sent GOAWAY (code %v)", f.ErrCode))
			return
		}
	}
}

func (t *h2Tunnel) writeWindowUpdate(consumed uint32) error {
	return t.writeFrame(func() error {
		if err := t.fr.WriteWindowUpdate(0, consumed); err != nil {
			return err
		}
		return t.fr.WriteWindowUpdate(t.stream, consumed)
	})
}

func (t *h2Tunnel) applySettings(f *http2.SettingsFrame) error {
	return f.ForeachSetting(func(s http2.Setting) error {
		switch s.ID {
		case http2.SettingInitialWindowSize:
			if s.Val > 1<<31-1 {
				return fmt.Errorf("masque: proxy sent an invalid initial window %d", s.Val)
			}
			t.fcMu.Lock()
			t.streamWindow += int64(s.Val) - t.initialWin
			t.initialWin = int64(s.Val)
			t.fcCond.Broadcast()
			t.fcMu.Unlock()
		case http2.SettingMaxFrameSize:
			if s.Val < 16384 || s.Val > 1<<24-1 {
				return fmt.Errorf("masque: proxy sent an invalid max frame size %d", s.Val)
			}
			t.fcMu.Lock()
			t.maxFrame = int(s.Val)
			t.fcMu.Unlock()
		}
		return nil
	})
}

func (t *h2Tunnel) addWindow(stream uint32, incr int64) {
	t.fcMu.Lock()
	switch stream {
	case 0:
		t.sendWindow += incr
	case t.stream:
		t.streamWindow += incr
	}
	t.fcCond.Broadcast()
	t.fcMu.Unlock()
}

// Write sends capsule bytes as DATA frames, respecting the peer's flow
// control windows.  It blocks while the peer's window is exhausted.
func (t *h2Tunnel) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := len(p)

		t.fcMu.Lock()
		for !t.fcClosed && (t.sendWindow <= 0 || t.streamWindow <= 0) {
			t.fcCond.Wait()
		}
		if t.fcClosed {
			t.fcMu.Unlock()
			return written, net.ErrClosed
		}
		if int64(n) > t.sendWindow {
			n = int(t.sendWindow)
		}
		if int64(n) > t.streamWindow {
			n = int(t.streamWindow)
		}
		if n > t.maxFrame {
			n = t.maxFrame
		}
		t.sendWindow -= int64(n)
		t.streamWindow -= int64(n)
		t.fcMu.Unlock()

		chunk := p[:n]
		if err := t.writeFrame(func() error { return t.fr.WriteData(t.stream, false, chunk) }); err != nil {
			t.fail(err)
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// Read returns stream bytes in the order the proxy sent them.
func (t *h2Tunnel) Read(p []byte) (int, error) {
	for len(t.leftover) == 0 {
		// Prefer bytes that are already queued over the closed signal.
		select {
		case buf := <-t.readCh:
			t.leftover = buf
			continue
		default:
		}
		select {
		case buf := <-t.readCh:
			t.leftover = buf
		case <-t.closed:
			return 0, t.readErrOrEOF()
		}
	}
	n := copy(p, t.leftover)
	t.leftover = t.leftover[n:]
	return n, nil
}

func (t *h2Tunnel) readErrOrEOF() error {
	if err := t.err(); err != nil {
		return err
	}
	return net.ErrClosed
}

// connectUDPFields lists the extended CONNECT pseudo-headers plus the
// capsule-protocol indicator (RFC 9297 §3).  Extra headers such as proxy
// authorization go after the pseudo-headers, as HTTP/2 requires.
func connectUDPFields(authority, scheme, path string, extra [][2]string) []hpack.HeaderField {
	fields := make([]hpack.HeaderField, 0, 6+len(extra))
	fields = append(fields,
		hpack.HeaderField{Name: ":method", Value: "CONNECT"},
		hpack.HeaderField{Name: ":protocol", Value: "connect-udp"},
		hpack.HeaderField{Name: ":scheme", Value: scheme},
		hpack.HeaderField{Name: ":authority", Value: authority},
		hpack.HeaderField{Name: ":path", Value: path},
		hpack.HeaderField{Name: "capsule-protocol", Value: "?1"},
	)
	for _, kv := range extra {
		fields = append(fields, hpack.HeaderField{Name: kv[0], Value: kv[1]})
	}
	return fields
}

func parseH2Status(v string) (int, error) {
	if v == "" {
		return 0, errors.New("masque: proxy response has no :status")
	}
	n := 0
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' || n > 100000 {
			return 0, fmt.Errorf("masque: proxy sent an invalid :status %q", v)
		}
		n = n*10 + int(v[i]-'0')
	}
	return n, nil
}

// sliceWriter appends to a byte slice, so hpack can encode into a plain
// buffer without pulling in bytes.Buffer.
type sliceWriter struct{ b *[]byte }

func (w *sliceWriter) Write(p []byte) (int, error) {
	*w.b = append(*w.b, p...)
	return len(p), nil
}
