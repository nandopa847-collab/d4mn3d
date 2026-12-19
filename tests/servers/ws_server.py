#!/usr/bin/env python3
"""Local RFC 6455 WebSocket echo server for tests (no external deps)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import socket
import socketserver
import ssl
import struct
import sys
import threading
import zlib
from urllib.parse import parse_qs, urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


class WSClosed(Exception):
    pass


def _read_exact(rfile, size: int) -> bytes:
    data = rfile.read(size)
    if data is None or len(data) != size:
        raise WSClosed()
    return data


def _read_frame(rfile):
    try:
        head = _read_exact(rfile, 2)
    except WSClosed:
        return None
    fin = bool(head[0] & 0x80)
    rsv1 = bool(head[0] & 0x40)
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _read_exact(rfile, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _read_exact(rfile, 8))[0]
    mask = _read_exact(rfile, 4) if masked else b""
    payload = bytearray(_read_exact(rfile, length) if length else b"")
    if masked:
        for index in range(length):
            payload[index] ^= mask[index & 3]
    return fin, rsv1, opcode, bytes(payload), masked


def _write_frame(
    wfile, opcode: int, payload: bytes = b"", *, fin: bool = True, rsv1: bool = False
) -> None:
    head = bytearray(
        [(0x80 if fin else 0) | (0x40 if rsv1 else 0) | (opcode & 0x0F)]
    )
    size = len(payload)
    if size <= 125:
        head.append(size)
    elif size <= 65535:
        head.append(126)
        head.extend(struct.pack("!H", size))
    else:
        head.append(127)
        head.extend(struct.pack("!Q", size))
    wfile.write(bytes(head) + payload)
    wfile.flush()


def _close_frame(code: int, reason: str) -> bytes:
    return struct.pack("!H", int(code)) + reason.encode("utf-8")


class _Deflate:
    """permessage-deflate state for one connection (server side)."""

    def __init__(self, *, server_no_context: bool = False, client_no_context: bool = False,
                 client_window_bits: int = 15) -> None:
        self.server_no_context = server_no_context
        self.client_no_context = client_no_context
        self.client_window_bits = client_window_bits
        self._compressor = None
        self._decompressor = None

    def compress(self, payload: bytes) -> bytes:
        if self._compressor is None or self.server_no_context:
            self._compressor = zlib.compressobj(
                zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15
            )
        data = self._compressor.compress(payload) + self._compressor.flush(zlib.Z_SYNC_FLUSH)
        if data.endswith(b"\x00\x00\xff\xff"):
            data = data[:-4]
        return data

    def decompress(self, payload: bytes) -> bytes:
        if self._decompressor is None or self.client_no_context:
            self._decompressor = zlib.decompressobj(-self.client_window_bits)
        return self._decompressor.decompress(payload + b"\x00\x00\xff\xff")


class WSHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:  # noqa: C901 - small protocol state machine
        sock = self.request
        if isinstance(sock, ssl.SSLSocket):
            selected = sock.selected_alpn_protocol()
            if selected is not None:
                self.server.alpn.append(selected)
                if selected != "http/1.1":
                    return
        try:
            rfile = sock.makefile("rb")
            wfile = sock.makefile("wb")
        except OSError:
            return
        try:
            request_line = rfile.readline(8192)
            if not request_line:
                return
            headers: list = []
            while True:
                line = rfile.readline(8192)
                if line in (b"\r\n", b"\n", b""):
                    break
                text = line.decode("latin-1").rstrip("\r\n")
                name, _, value = text.partition(":")
                headers.append((name.strip(), value.strip()))
            header_map = {name.lower(): value for name, value in headers}
            parts = request_line.decode("latin-1").split()
            target_url = urlsplit(parts[1]) if len(parts) >= 2 else urlsplit("/")
            path = target_url.path
            query = parse_qs(target_url.query)
            key = header_map.get("sec-websocket-key", "")
            if not key or header_map.get("upgrade", "").lower() != "websocket":
                wfile.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                wfile.flush()
                return
            if path.startswith("/redirect"):
                if path.startswith("/redirect-loop"):
                    location = "/redirect-loop"
                elif path.startswith("/redirect-relative"):
                    location = "headers"
                elif path.startswith("/redirect307"):
                    location = (query.get("to") or ["/echo"])[0]
                elif path.startswith("/redirect-cross"):
                    location = (query.get("to") or [""])[0]
                else:
                    location = (query.get("to") or ["/echo"])[0]
                if not location or "\r" in location or "\n" in location:
                    wfile.write(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
                    )
                    wfile.flush()
                    return
                reason = (
                    "307 Temporary Redirect"
                    if path.startswith("/redirect307")
                    else "302 Found"
                )
                wfile.write(
                    (
                        f"HTTP/1.1 {reason}\r\nLocation: {location}\r\n"
                        "Content-Length: 0\r\nConnection: close\r\n\r\n"
                    ).encode("latin-1")
                )
                wfile.flush()
                return
            if path.startswith("/flaky"):
                with self.server.flaky_lock:
                    self.server.flaky_attempts += 1
                    attempt = self.server.flaky_attempts
                if attempt == 1:
                    # Corta la primera conexión con RST antes de responder.
                    try:
                        sock.setsockopt(
                            socket.SOL_SOCKET,
                            socket.SO_LINGER,
                            struct.pack("ii", 1, 0),
                        )
                    except OSError:
                        pass
                    return
            if path.startswith("/reject"):
                wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                wfile.flush()
                return
            accept = base64.b64encode(
                hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            offered = [
                token.strip()
                for token in header_map.get("sec-websocket-protocol", "").split(",")
                if token.strip()
            ]
            selected = ""
            if path.startswith("/wrong-proto"):
                selected = "unexpected"
            elif offered and not path.startswith("/no-proto"):
                selected = offered[0]

            ext_offer = header_map.get("sec-websocket-extensions", "")
            response_ext = ""
            deflate = None
            if path.startswith("/bad-param"):
                response_ext = "permessage-deflate; client_max_window_bits=7"
            elif path.startswith("/bad-server-bits"):
                response_ext = "permessage-deflate; server_max_window_bits=12"
            elif path.startswith("/unsupported-extension"):
                response_ext = "permessage-deflate, x-bogus"
            elif path.startswith("/window-bits"):
                response_ext = "permessage-deflate; client_max_window_bits=9"
                deflate = _Deflate(client_window_bits=9)
            elif path.startswith("/no-context"):
                response_ext = (
                    "permessage-deflate; server_no_context_takeover; "
                    "client_no_context_takeover"
                )
                deflate = _Deflate(server_no_context=True, client_no_context=True)
            elif "permessage-deflate" in ext_offer and not path.startswith("/no-compression"):
                response_ext = "permessage-deflate"
                deflate = _Deflate()
            if path.startswith("/bad-") or path.startswith("/unsupported-"):
                deflate = None

            lines = [
                "HTTP/1.1 101 Switching Protocols",
                "Upgrade: websocket",
                "Connection: Upgrade",
                f"Sec-WebSocket-Accept: {accept}",
            ]
            if selected:
                lines.append(f"Sec-WebSocket-Protocol: {selected}")
            if response_ext:
                lines.append(f"Sec-WebSocket-Extensions: {response_ext}")
            if path.startswith("/cookie"):
                lines.append("Set-Cookie: ws=local; Path=/")
            wfile.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            wfile.flush()

            if path.startswith("/bad-") or path.startswith("/unsupported-"):
                # Invalid extension responses must make the client close the socket.
                while _read_frame(rfile) is not None:
                    pass
                return
            if path.startswith("/close"):
                _write_frame(wfile, OP_CLOSE, _close_frame(4001, "bye"))
                return
            if "/headers" in path:
                payload = json.dumps(
                    {
                        "request_line": request_line.decode("latin-1").strip(),
                        "path": path,
                        "headers": headers,
                    }
                ).encode("utf-8")
                _write_frame(wfile, OP_TEXT, payload)
            if path.startswith("/frag-compressed") and deflate is not None:
                raw = deflate.compress(b"compressed-fragment")
                cut = len(raw) // 2
                _write_frame(wfile, OP_TEXT, raw[:cut], fin=False, rsv1=True)
                _write_frame(wfile, OP_PING, b"pz")
                for _ in range(4):
                    frame = _read_frame(rfile)
                    if frame is None:
                        return
                    _, _, opcode, _, _ = frame
                    if opcode == OP_PONG:
                        break
                _write_frame(wfile, OP_CONT, raw[cut:], fin=True)
            elif path.startswith("/frag"):
                _write_frame(wfile, OP_TEXT, b"ho", fin=False)
                _write_frame(wfile, OP_PING, b"pi")
                for _ in range(4):
                    frame = _read_frame(rfile)
                    if frame is None:
                        return
                    _, _, opcode, _, _ = frame
                    if opcode == OP_PONG:
                        break
                _write_frame(wfile, OP_CONT, b"la", fin=True)

            while True:
                frame = _read_frame(rfile)
                if frame is None:
                    return
                _, rsv1, opcode, payload, masked = frame
                if not masked:
                    _write_frame(wfile, OP_CLOSE, _close_frame(1002, "unmasked"))
                    return
                if opcode >= 0x8 and rsv1:
                    _write_frame(wfile, OP_CLOSE, _close_frame(1002, "rsv1 control"))
                    return
                if opcode == OP_CLOSE:
                    reply = payload[:2] if len(payload) >= 2 else b""
                    _write_frame(wfile, OP_CLOSE, reply)
                    return
                if opcode == OP_PING:
                    _write_frame(wfile, OP_PONG, payload)
                elif opcode == OP_PONG:
                    continue
                elif opcode in (OP_TEXT, OP_BINARY):
                    if path.startswith("/require-compressed") and payload and not rsv1:
                        _write_frame(wfile, OP_CLOSE, _close_frame(1002, "expected compressed"))
                        return
                    if rsv1:
                        if deflate is None:
                            _write_frame(wfile, OP_CLOSE, _close_frame(1002, "unexpected rsv1"))
                            return
                        try:
                            payload = deflate.decompress(payload)
                        except zlib.error:
                            _write_frame(wfile, OP_CLOSE, _close_frame(1007, "bad deflate"))
                            return
                    if deflate is not None and payload:
                        compressed = deflate.compress(payload)
                        _write_frame(wfile, opcode, compressed, rsv1=True)
                    else:
                        _write_frame(wfile, opcode, payload)
                else:
                    _write_frame(wfile, OP_CLOSE, _close_frame(1003, "unsupported"))
                    return
        except (OSError, WSClosed):
            return
        finally:
            try:
                rfile.close()
            except Exception:
                pass
            try:
                wfile.close()
            except Exception:
                pass


class WSServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, ssl_context=None, quiet=True):
        self.ssl_context = ssl_context
        self.quiet = quiet
        self.alpn: list[str] = []
        self.flaky_attempts = 0
        self.flaky_lock = threading.Lock()
        super().__init__(address, WSHandler)

    def get_request(self):
        sock, address = super().get_request()
        if self.ssl_context is not None:
            sock = self.ssl_context.wrap_socket(sock, server_side=True)
        return sock, address

    def handle_error(self, request, client_address):
        if not self.quiet:
            super().handle_error(request, client_address)


def make_ws_server(
    host: str = "127.0.0.1",
    port: int = 0,
    certfile: str | None = None,
    keyfile: str | None = None,
    quiet: bool = True,
):
    """Create (do not start) a local WebSocket echo server."""

    context = None
    if certfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        context.set_alpn_protocols(["h2", "http/1.1"])
    return WSServer((host, port), ssl_context=context, quiet=quiet)


def start_ws_server(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def ws_url(server, path: str = "", *, tls: bool = False, host: str | None = None) -> str:
    addr_host, addr_port = server.server_address[:2]
    scheme = "wss" if tls else "ws"
    return f"{scheme}://{host or addr_host}:{addr_port}{path}"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Local WebSocket echo server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--cert")
    parser.add_argument("--key")
    args = parser.parse_args(argv)
    server = make_ws_server(args.host, args.port, args.cert, args.key)
    host, port = server.server_address[:2]
    scheme = "wss" if args.cert else "ws"
    print(json.dumps({"listening": f"{scheme}://{host}:{port}"}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
