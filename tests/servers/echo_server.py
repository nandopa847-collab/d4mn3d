#!/usr/bin/env python3
"""Servidor HTTP de eco local, sin dependencias, para tests sin red.

Devuelve un JSON con lo que recibió, incluyendo las cabeceras **en el orden en
que llegaron** (``raw_items()`` conserva el orden de la petición), el cuerpo tal
cual (texto + base64) y la versión HTTP.

Uso como proceso:

    python tests/servers/echo_server.py --port 8765
    # -> {"listening": "http://127.0.0.1:8765"}
    curl -s http://127.0.0.1:8765/hola?x=1 -H 'X-Alpha: 1' -d 'body'

Uso desde pytest (puerto efímero):

    import echo_server
    server = echo_server.make_server(port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]

Respuesta:

    {
      "method": "POST",
      "path": "/hola?x=1",
      "path_only": "/hola",
      "query": "x=1",
      "http_version": "HTTP/1.1",
      "headers": [["Host", "127.0.0.1:8765"], ["X-Alpha", "1"], ...],
      "header_names": ["Host", "X-Alpha", ...],
      "body": "body",
      "body_b64": "Ym9keQ==",
      "body_len": 4,
      "remote": "127.0.0.1:54321",
      "server": "127.0.0.1:8765"
    }
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 10 * 1024 * 1024  # 10 MiB, suficiente para tests


class EchoHandler(BaseHTTPRequestHandler):
    """Handler que refleja la petición como JSON."""

    protocol_version = "HTTP/1.1"
    server_version = "tlsforge-echo/1.0"
    sys_version = ""

    # -- lectura del cuerpo -------------------------------------------------

    def _read_chunked(self) -> bytes:
        chunks = []
        total = 0
        while True:
            line = self.rfile.readline(65536).strip()
            if not line:
                break
            if b";" in line:  # extensión de chunk ("1a;foo=bar")
                line = line.split(b";", 1)[0]
            try:
                size = int(line, 16)
            except ValueError:
                break
            if size == 0:
                # Consumir trailers hasta la línea vacía.
                while True:
                    trailer = self.rfile.readline(65536)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            total += size
            if total > MAX_BODY:
                raise ValueError("cuerpo demasiado grande")
            chunks.append(self.rfile.read(size))
            self.rfile.read(2)  # CRLF tras el chunk
        return b"".join(chunks)

    def _read_body(self) -> bytes:
        transfer_encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in transfer_encoding:
            return self._read_chunked()
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return b""
        try:
            length = int(length_header)
        except ValueError:
            return b""
        if length <= 0:
            return b""
        if length > MAX_BODY:
            return b""
        return self.rfile.read(length)

    # -- respuesta ----------------------------------------------------------

    def _handle(self) -> None:
        try:
            body = self._read_body()
        except (ValueError, OSError):
            self.send_error(413, "body too large")
            return

        parsed = urlsplit(self.path)
        path = parsed.path

        # /redirect/<n>: 302 chain ending at /redirect/0 (JSON echo).
        if path.startswith("/redirect/"):
            try:
                remaining = int(path.rsplit("/", 1)[1])
            except ValueError:
                remaining = 0
            if remaining > 0:
                self.send_response(302)
                self.send_header("Location", "/redirect/%d" % (remaining - 1))
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

        # /redirect-to?to=<url>: redirect anywhere (cross-origin header tests).
        if path == "/redirect-to":
            target = (parse_qs(parsed.query).get("to") or [""])[0]
            status = 307 if self.command not in ("GET", "HEAD") else 302
            self.send_response(status)
            self.send_header("Location", target)
            if self.command not in ("GET", "HEAD"):
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_header("Content-Length", "0")
                self.end_headers()
            return

        # /set-many: several Set-Cookie headers, including awkward values.
        if path == "/set-many":
            cookies = [
                "a=1; Path=/",
                'weird="x y"; Path=/',
                "jwt=k=v==; Path=/",
                "scoped=1; Path=/echo",
            ]
            self.send_response(200)
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            body = b"cookies set"
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            return

        # /redirect-cookie: a 302 that also sets cookies on the way out.
        if path == "/redirect-cookie":
            self.send_response(302)
            self.send_header("Location", "/echo")
            self.send_header("Set-Cookie", "hop=1; Path=/")
            self.send_header("Set-Cookie", 'hopq="a b"; Path=/')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        # /delete-cookie: removes "a" (set by /set-many) from the jar.
        if path == "/delete-cookie":
            self.send_response(200)
            self.send_header("Set-Cookie", "a=; Max-Age=0; Path=/")
            body = b"deleted"
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            return

        # /set-cookie: installs a cookie so the client jar can be exercised.
        if path == "/set-cookie":
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=abc123; Path=/; HttpOnly")
            body = b"cookie set"
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            return

        headers = [[name, value] for name, value in self.headers.raw_items()]
        server_host, server_port = self.server.server_address[:2]

        payload = {
            "method": self.command,
            "path": self.path,
            "path_only": parsed.path,
            "query": parsed.query,
            "http_version": self.request_version,
            "headers": headers,
            "header_names": [name for name, _ in headers],
            "body": body.decode("utf-8", "replace"),
            "body_b64": base64.b64encode(body).decode("ascii"),
            "body_len": len(body),
            "remote": "%s:%s" % self.client_address[:2],
            "server": "%s:%s" % (server_host, server_port),
        }
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_OPTIONS = _handle
    do_HEAD = _handle

    def log_message(self, fmt, *args):  # noqa: A003 (firma de la stdlib)
        if not getattr(self.server, "quiet", True):
            super().log_message(fmt, *args)


def make_server(host: str = "127.0.0.1", port: int = 0, quiet: bool = True):
    """Crea (sin arrancar) un ThreadingHTTPServer con el handler de eco."""
    server = ThreadingHTTPServer((host, port), EchoHandler)
    server.daemon_threads = True
    server.quiet = quiet
    return server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="echo_server.py",
        description="Servidor HTTP local que devuelve la petición como JSON.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="interfaz (def: %(default)s)")
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="puerto; 0 elige uno libre (def: %(default)s)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="escribir cada petición en stderr",
    )
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        server = make_server(args.host, args.port, quiet=not args.verbose)
    except OSError as exc:
        print("error: no se pudo escuchar en %s:%s: %s" % (args.host, args.port, exc),
              file=sys.stderr)
        return 1

    host, port = server.server_address[:2]
    print(json.dumps({"listening": "http://%s:%s" % (host, port)}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
