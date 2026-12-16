package core

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/klauspost/compress/flate"
)

const wsDeflateTail = "\x00\x00\xff\xff"
const wsWindowSize = 32 << 10

type wsExtension struct {
	name   string
	params map[string]string
}

type wsDeflateParams struct {
	serverNoContextTakeover bool
	clientNoContextTakeover bool
	serverMaxWindowBits     int
	clientMaxWindowBits     int
}

type wsCompression struct {
	params   wsDeflateParams
	writeBuf bytes.Buffer
	writer   *flate.Writer
	readDict []byte
}

func isWSTokenByte(c byte) bool {
	if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

func readWSToken(s string, i *int) (string, error) {
	start := *i
	for *i < len(s) && isWSTokenByte(s[*i]) {
		*i++
	}
	if *i == start {
		return "", fmt.Errorf("expected token")
	}
	return s[start:*i], nil
}

// parseWSExtensions parses a comma-separated Sec-WebSocket-Extensions value.
func parseWSExtensions(header string) ([]wsExtension, error) {
	var out []wsExtension
	i := 0
	n := len(header)
	skipOWS := func() {
		for i < n && (header[i] == ' ' || header[i] == '\t') {
			i++
		}
	}
	skipOWS()
	if i >= n {
		return nil, nil
	}
	for {
		skipOWS()
		name, err := readWSToken(header, &i)
		if err != nil {
			return nil, fmt.Errorf("invalid extension name: %w", err)
		}
		ext := wsExtension{name: strings.ToLower(name), params: make(map[string]string)}
		for {
			skipOWS()
			if i >= n {
				break
			}
			if header[i] == ';' {
				i++
				skipOWS()
				rawName, err := readWSToken(header, &i)
				if err != nil {
					return nil, fmt.Errorf("invalid extension parameter: %w", err)
				}
				pname := strings.ToLower(rawName)
				if _, dup := ext.params[pname]; dup {
					return nil, fmt.Errorf("duplicate extension parameter %q", pname)
				}
				skipOWS()
				value := ""
				if i < n && header[i] == '=' {
					i++
					skipOWS()
					if i < n && header[i] == '"' {
						i++
						var b strings.Builder
						closed := false
						for i < n {
							c := header[i]
							i++
							if c == '\\' {
								if i >= n {
									break
								}
								b.WriteByte(header[i])
								i++
								continue
							}
							if c == '"' {
								closed = true
								break
							}
							if c < 0x20 && c != '\t' {
								return nil, fmt.Errorf("invalid character in quoted parameter")
							}
							b.WriteByte(c)
						}
						if !closed {
							return nil, fmt.Errorf("unterminated quoted parameter")
						}
						value = b.String()
					} else {
						v, err := readWSToken(header, &i)
						if err != nil {
							return nil, fmt.Errorf("invalid parameter value: %w", err)
						}
						value = v
					}
				}
				ext.params[pname] = value
				continue
			}
			if header[i] == ',' {
				i++
				skipOWS()
				if i >= n {
					return nil, fmt.Errorf("trailing comma")
				}
				break
			}
			return nil, fmt.Errorf("unexpected character %q", header[i])
		}
		out = append(out, ext)
		skipOWS()
		if i >= n {
			break
		}
	}
	return out, nil
}

func parseWindowBits(value string) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < 8 || n > 15 || strconv.Itoa(n) != value {
		return 0, fmt.Errorf("invalid window bits %q", value)
	}
	return n, nil
}

// negotiateWSDeflate validates the server's Sec-WebSocket-Extensions response
// against what the client offered and builds the compression state.
func negotiateWSDeflate(offerHeader string, responseValues []string) (*wsCompression, error) {
	joined := ""
	for _, value := range responseValues {
		if strings.TrimSpace(value) == "" {
			continue
		}
		if joined != "" {
			joined += ", "
		}
		joined += value
	}
	if strings.TrimSpace(joined) == "" {
		return nil, nil
	}
	responses, err := parseWSExtensions(joined)
	if err != nil {
		return nil, fmt.Errorf("invalid Sec-WebSocket-Extensions response: %w", err)
	}
	if len(responses) != 1 {
		return nil, fmt.Errorf("server selected %d extensions; only one is supported", len(responses))
	}
	ext := responses[0]
	if ext.name != "permessage-deflate" {
		return nil, fmt.Errorf("server selected unsupported extension %q", ext.name)
	}
	offers, err := parseWSExtensions(offerHeader)
	if err != nil {
		return nil, fmt.Errorf("invalid Sec-WebSocket-Extensions offer: %w", err)
	}
	var offer *wsExtension
	for i := range offers {
		if offers[i].name == "permessage-deflate" {
			offer = &offers[i]
			break
		}
	}
	if offer == nil {
		return nil, fmt.Errorf("server selected permessage-deflate without an offer")
	}

	params := wsDeflateParams{
		serverMaxWindowBits: 15,
		clientMaxWindowBits: 15,
	}
	for name, value := range ext.params {
		switch name {
		case "server_no_context_takeover", "client_no_context_takeover":
			if value != "" {
				return nil, fmt.Errorf("%s must not have a value", name)
			}
			if name == "server_no_context_takeover" {
				params.serverNoContextTakeover = true
			} else {
				params.clientNoContextTakeover = true
			}
		case "server_max_window_bits", "client_max_window_bits":
			offerValue, offered := offer.params[name]
			if !offered {
				return nil, fmt.Errorf("%s was not offered", name)
			}
			bits, err := parseWindowBits(value)
			if err != nil {
				return nil, err
			}
			if offerValue != "" {
				limit, err := parseWindowBits(offerValue)
				if err != nil {
					return nil, err
				}
				if bits > limit {
					return nil, fmt.Errorf("%s=%d exceeds offered %d", name, bits, limit)
				}
			}
			if name == "server_max_window_bits" {
				params.serverMaxWindowBits = bits
			} else {
				params.clientMaxWindowBits = bits
			}
		default:
			return nil, fmt.Errorf("unsupported permessage-deflate parameter %q", name)
		}
	}

	comp := &wsCompression{params: params}
	writer, err := flate.NewWriterWindow(&comp.writeBuf, 1<<params.clientMaxWindowBits)
	if err != nil {
		return nil, fmt.Errorf("permessage-deflate: %w", err)
	}
	comp.writer = writer
	return comp, nil
}

func (c *wsCompression) compress(payload []byte) ([]byte, error) {
	c.writeBuf.Reset()
	if c.params.clientNoContextTakeover {
		c.writer.Reset(&c.writeBuf)
	}
	if _, err := c.writer.Write(payload); err != nil {
		return nil, err
	}
	if err := c.writer.Flush(); err != nil {
		return nil, err
	}
	out := c.writeBuf.Bytes()
	if len(out) < 4 || string(out[len(out)-4:]) != wsDeflateTail {
		return nil, fmt.Errorf("flate: missing sync flush marker")
	}
	out = out[:len(out)-4]
	result := make([]byte, len(out))
	copy(result, out)
	return result, nil
}

func (c *wsCompression) decompress(payload []byte) ([]byte, error) {
	var dict []byte
	if !c.params.serverNoContextTakeover {
		dict = c.readDict
	}
	data := make([]byte, len(payload)+4)
	copy(data, payload)
	copy(data[len(payload):], wsDeflateTail)
	reader := flate.NewReaderDict(bytes.NewReader(data), dict)
	out, err := io.ReadAll(io.LimitReader(reader, wsMaxMessageSize+1))
	_ = reader.Close()
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(out) > wsMaxMessageSize {
		return nil, fmt.Errorf("message exceeds %d bytes after decompression", wsMaxMessageSize)
	}
	if !c.params.serverNoContextTakeover {
		c.readDict = appendWSWindow(c.readDict, out)
	}
	return out, nil
}

func appendWSWindow(history, data []byte) []byte {
	if len(data) >= wsWindowSize {
		out := make([]byte, wsWindowSize)
		copy(out, data[len(data)-wsWindowSize:])
		return out
	}
	total := len(history) + len(data)
	if total > wsWindowSize {
		history = history[total-wsWindowSize:]
	}
	return append(history, data...)
}
