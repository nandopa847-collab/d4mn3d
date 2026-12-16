package main

import (
	"bytes"
	"errors"
	"testing"

	"damned/core"
)

type failingBody struct {
	data []byte
}

func (f *failingBody) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		return 0, errors.New("connection dropped")
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

func (f *failingBody) Close() error { return nil }

func TestResponseMetaReadErrorReportsErrorWithoutPanic(t *testing.T) {
	body := &failingBody{data: make([]byte, 8192)}
	resp := &core.Response{
		Status:   200,
		Headers:  [][2]string{{"content-type", "text/plain"}},
		Body:     body,
		FinalURL: "https://example.test/",
		Proto:    "HTTP/2.0",
		Size:     10000,
	}
	meta, prefetched := buildResponseMeta(newResponseHandle(resp, true))
	if len(meta) == 0 {
		t.Fatal("empty metadata")
	}
	if meta[0]&metaFlagError == 0 {
		t.Fatal("expected error flag in metadata")
	}
	if !bytes.Contains(meta, []byte("connection dropped")) {
		t.Fatalf("read error missing from metadata: %q", string(meta))
	}
	if prefetched != nil {
		t.Fatalf("expected no body after read error, got %d bytes", len(prefetched))
	}
}
