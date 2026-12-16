package core

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestRequestControlUploadProgressExtendsHeaderDeadline(t *testing.T) {
	parent := context.Background()
	ctx, cancel := context.WithCancel(parent)
	control := newRequestControl(parent, cancel, 60*time.Millisecond)
	defer cancel()

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				control.touch()
			}
		}
	}()

	time.Sleep(150 * time.Millisecond)
	if control.timedOut.Load() {
		t.Fatal("header timeout fired despite active upload progress")
	}
	select {
	case <-ctx.Done():
		t.Fatal("request context was cancelled despite upload progress")
	default:
	}
	close(stop)
	<-done

	select {
	case <-ctx.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("header timeout did not fire after upload progress stopped")
	}
	if !control.timedOut.Load() {
		t.Fatal("timedOut flag was not set on header timeout")
	}
}

func TestIdleTimeoutBodyAllowsTrickleAndTimesOutStall(t *testing.T) {
	_, cancel := context.WithCancel(context.Background())
	control := newRequestControl(context.Background(), cancel, 0)
	defer cancel()
	pr, pw := io.Pipe()
	body := &idleTimeoutBody{
		rc:      pr,
		timeout: 50 * time.Millisecond,
		control: control,
		rawURL:  "http://example.test/trickle",
	}
	go func() {
		for _, chunk := range []string{"a", "b", "c"} {
			time.Sleep(15 * time.Millisecond)
			_, _ = pw.Write([]byte(chunk))
		}
		time.Sleep(15 * time.Millisecond)
		_ = pw.Close()
	}()
	data, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		t.Fatalf("trickling body failed: %v", err)
	}
	if string(data) != "abc" {
		t.Fatalf("got %q, want %q", data, "abc")
	}

	_, cancel2 := context.WithCancel(context.Background())
	control2 := newRequestControl(context.Background(), cancel2, 0)
	defer cancel2()
	pr2, pw2 := io.Pipe()
	body2 := &idleTimeoutBody{
		rc:      pr2,
		timeout: 50 * time.Millisecond,
		control: control2,
		rawURL:  "http://example.test/stall",
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = pw2.Close()
	}()
	_, err = body2.Read(make([]byte, 8))
	_ = body2.Close()
	_ = pw2.Close()
	var tfErr *Error
	if !errors.As(err, &tfErr) || tfErr.Kind != "timeout" {
		t.Fatalf("got error %v, want timeout *Error", err)
	}
	if !control2.timedOut.Load() {
		t.Fatal("timedOut flag was not set after body stall")
	}
}
