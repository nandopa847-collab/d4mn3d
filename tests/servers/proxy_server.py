#!/usr/bin/env python3
"""Local HTTP CONNECT and SOCKS5 proxy servers for tests (no external deps)."""

from __future__ import annotations

import base64
import json
import socket
import socketserver
import struct
import threading
from urllib.parse import urlsplit


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        data = sock.recv(size - len(chunks))
        if not data:
            raise ConnectionError("peer closed")
        chunks.extend(data)
    return bytes(chunks)


def _relay(left: socket.socket, right: socket.socket, initial: bytes = b"") -> None:
    if initial:
        try:
            right.sendall(initial)
        except OSError:
            return

    def pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    thread = threading.Thread(target=pump, args=(left, right), daemon=True)
    thread.start()
    pump(right, left)
    thread.join(timeout=5)


def _split_authority(authority: str) -> tuple[str, int]:
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        port = int(rest.lstrip(":") or "80")
        return host, port
    host, _, port = authority.rpartition(":")
    if not host:
        return authority, 80
    return host, int(port)


class _SocksHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock = self.request
        server: Socks5Server = self.server
        upstream = None
        try:
            sock.settimeout(10)
            version, count = _recv_exact(sock, 2)
            if version != 5:
                return
            methods = _recv_exact(sock, count)
            auth = server.auth
            if auth is not None:
                if 2 not in methods:
                    sock.sendall(b"\x05\xff")
                    return
                sock.sendall(b"\x05\x02")
                sub_version, user_len = _recv_exact(sock, 2)
                if sub_version != 1:
                    sock.sendall(b"\x01\x01")
                    return
                username = _recv_exact(sock, user_len).decode("utf-8", "replace")
                (pass_len,) = _recv_exact(sock, 1)
                password = _recv_exact(sock, pass_len).decode("utf-8", "replace")
                if (username, password) != auth:
                    sock.sendall(b"\x01\x01")
                    return
                sock.sendall(b"\x01\x00")
            else:
                if 0 not in methods:
                    sock.sendall(b"\x05\xff")
                    return
                sock.sendall(b"\x05\x00")

            ver, cmd, _rsv, atyp = _recv_exact(sock, 4)
            if ver != 5 or cmd != 1:
                sock.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            if atyp == 1:
                host = socket.inet_ntoa(_recv_exact(sock, 4))
            elif atyp == 3:
                (length,) = _recv_exact(sock, 1)
                host = _recv_exact(sock, length).decode("idna")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, _recv_exact(sock, 16))
            else:
                sock.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            (port,) = struct.unpack("!H", _recv_exact(sock, 2))
            server.record("SOCKS5", f"{host}:{port}", sock.getpeername()[0])

            upstream = socket.create_connection((host, port), timeout=10)
            sock.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            sock.settimeout(None)
            upstream.settimeout(None)
            _relay(sock, upstream)
        except (OSError, ConnectionError, ValueError):
            return
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass


class Socks5Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address=("127.0.0.1", 0), auth=None):
        self.auth = auth
        self.stats: list[dict] = []
        self._stats_lock = threading.Lock()
        super().__init__(address, _SocksHandler)

    def record(self, kind: str, target: str, peer: str) -> None:
        with self._stats_lock:
            self.stats.append({"kind": kind, "target": target, "peer": peer})


class _HTTPProxyHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        server: HTTPProxyServer = self.server
        upstream = None
        try:
            request_line = self.rfile.readline(8192)
            if not request_line:
                return
            headers: list[tuple[str, str]] = []
            while True:
                line = self.rfile.readline(8192)
                if line in (b"\r\n", b"\n", b""):
                    break
                text = line.decode("latin-1").rstrip("\r\n")
                name, _, value = text.partition(":")
                headers.append((name.strip(), value.strip()))
            header_map = {name.lower(): value for name, value in headers}
            parts = request_line.decode("latin-1").split()
            if len(parts) < 3:
                return
            method, target, version = parts[0], parts[1], parts[2]

            if server.auth is not None:
                expected = "Basic " + base64.b64encode(
                    ("%s:%s" % server.auth).encode("utf-8")
                ).decode("ascii")
                if header_map.get("proxy-authorization") != expected:
                    body = b"proxy auth required"
                    self.wfile.write(
                        (
                            "HTTP/1.1 407 Proxy Authentication Required\r\n"
                            "Proxy-Authenticate: Basic realm=\"test\"\r\n"
                            "Content-Length: %d\r\nConnection: close\r\n\r\n"
                            % len(body)
                        ).encode("latin-1")
                        + body
                    )
                    self.wfile.flush()
                    return

            if method.upper() == "CONNECT":
                host, port = _split_authority(target)
                server.record("CONNECT", "%s:%d" % (host, port))
                upstream = socket.create_connection((host, port), timeout=10)
                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.wfile.flush()
                self.connection.settimeout(None)
                upstream.settimeout(None)
                _relay(self.connection, upstream)
                return

            parsed = urlsplit(target)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                body = b"absolute URL required"
                self.wfile.write(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: %d\r\n"
                    b"Connection: close\r\n\r\n" % len(body) + body
                )
                self.wfile.flush()
                return
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            server.record("HTTP", "%s:%d" % (host, port))
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            upstream = socket.create_connection((host, port), timeout=10)
            lines = ["%s %s %s" % (method, path, "HTTP/1.1")]
            for name, value in headers:
                lower = name.lower()
                if lower in ("proxy-authorization", "proxy-connection", "connection"):
                    continue
                lines.append("%s: %s" % (name, value))
            lines.append("Connection: close")
            upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            length = header_map.get("content-length")
            if length and length.isdigit():
                body = self.rfile.read(int(length))
                if body:
                    upstream.sendall(body)
            while True:
                data = upstream.recv(65536)
                if not data:
                    break
                self.wfile.write(data)
                self.wfile.flush()
        except (OSError, ConnectionError, ValueError):
            return
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass


class HTTPProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address=("127.0.0.1", 0), auth=None):
        self.auth = auth
        self.stats: list[dict] = []
        self._stats_lock = threading.Lock()
        super().__init__(address, _HTTPProxyHandler)

    def record(self, kind: str, target: str) -> None:
        with self._stats_lock:
            self.stats.append({"kind": kind, "target": target})


def make_http_proxy(auth=None, host: str = "127.0.0.1", port: int = 0) -> HTTPProxyServer:
    return HTTPProxyServer((host, port), auth=auth)


def make_socks5_proxy(auth=None, host: str = "127.0.0.1", port: int = 0) -> Socks5Server:
    return Socks5Server((host, port), auth=auth)


def start_proxy(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def proxy_url(server, scheme: str = "http", username: str | None = None, password: str | None = None) -> str:
    host, port = server.server_address[:2]
    if username is None:
        return "%s://%s:%d" % (scheme, host, port)
    return "%s://%s:%s@%s:%d" % (scheme, username, password or "", host, port)


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Local HTTP CONNECT and SOCKS5 proxy.")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--auth", help="usuario:clave")
    args = parser.parse_args()
    auth = tuple(args.auth.split(":", 1)) if args.auth else None
    http_server = make_http_proxy(port=args.port)
    socks_server = make_socks5_proxy(auth=auth, port=args.port + 1 if args.port else 0)
    start_proxy(http_server)
    start_proxy(socks_server)
    print(json.dumps({
        "http": proxy_url(http_server),
        "socks5": proxy_url(socks_server, "socks5"),
    }), flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
