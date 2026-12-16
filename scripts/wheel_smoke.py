#!/usr/bin/env python3
"""Smoke test for an *installed* damned wheel.

Starts a local HTTP server (no network) and checks that the packaged
native engine (``libdamned.so``/``libdamned.dylib``/``damned.dll``) loads and
that a request goes through both the Session and the
``damned.requests`` facade.  Used by ``scripts/check_wheel.sh`` and by the
release workflow after ``pip install`` of the built wheel.
"""

from __future__ import annotations

import http.server
import json
import sys
import threading


def main() -> int:
    import damned
    from damned import Session, requests

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802 - http.server hook
            body = json.dumps({"ok": True, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):  # noqa: D102 - silence test output
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/smoke"

    try:
        with Session(impersonate="chrome_155", timeout=10) as session:
            response = session.get(url)
            if response.status_code != 200:
                raise AssertionError(f"status {response.status_code}")
            if response.json() != {"ok": True, "path": "/smoke"}:
                raise AssertionError(f"body {response.content!r}")
            conn = response.conn_info or {}
            if conn.get("profile") != "chrome_155":
                raise AssertionError(f"profile {conn.get('profile')!r}")

        facade = requests.get(url, impersonate="firefox_155")
        if facade.status_code != 200:
            raise AssertionError(f"facade status {facade.status_code}")
    finally:
        server.shutdown()
        server.server_close()

    print(
        f"wheel ok: damned {damned.__version__} "
        f"({damned.__file__}) via {sys.version.split()[0]}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
