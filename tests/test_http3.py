"""HTTP/3 (QUIC) end-to-end tests.

Local tests run without external network.  The direct QUIC test is marked
``network`` because it reaches a public HTTP/3-only endpoint.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

import echo_server
from tlsforge import Session, TlsForgeError

LIB = os.environ.get("TLSFORGE_LIB", "")
pytestmark = pytest.mark.skipif(
    not LIB or not Path(LIB).is_file(),
    reason="libtlsforge.so no compilada (exporta TLSFORGE_LIB)",
)


@pytest.fixture()
def base_url():
    server = echo_server.make_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield "http://%s:%s" % (host, port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http3_mode_falls_back_to_http1_for_http_urls(base_url) -> None:
    with Session(impersonate="chrome_155", http_version="3", timeout=10) as session:
        response = session.get(base_url + "/echo")
    assert response.status_code == 200
    assert response.http_version == "HTTP/1.1"


def test_http3_strict_rejects_plain_http(base_url) -> None:
    with Session(impersonate="chrome_155", http_version="3only", timeout=10) as session:
        with pytest.raises(TlsForgeError, match="only https"):
            session.get(base_url + "/echo")


@pytest.mark.network
def test_http3_direct_network_request() -> None:
    with Session(impersonate="chrome_155", http_version="3only", timeout=20) as session:
        response = session.get("https://cloudflare-quic.com/")
        assert response.status_code == 200
        assert response.http_version == "HTTP/3.0"
        assert response.conn_info["alpn"] == "h3"
