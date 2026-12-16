"""HTTP/3 (QUIC) end-to-end tests.

Local tests run without external network.  The direct QUIC test is marked
``network`` because it reaches a public HTTP/3-only endpoint.
"""

from __future__ import annotations

import os
import socket
import threading
from pathlib import Path

import pytest

import echo_server
from damned import DamnedError, DamnedProxyError, Session

LIB = os.environ.get("DAMNED_LIB", "")
pytestmark = pytest.mark.skipif(
    not LIB or not Path(LIB).is_file(),
    reason="libdamned.so no compilada (exporta DAMNED_LIB)",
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
        with pytest.raises(DamnedError, match="only https"):
            session.get(base_url + "/echo")


@pytest.mark.network
def test_http3_direct_network_request() -> None:
    with Session(impersonate="chrome_155", http_version="3only", timeout=20) as session:
        response = session.get("https://cloudflare-quic.com/")
        assert response.status_code == 200
        assert response.http_version == "HTTP/3.0"
        assert response.conn_info["alpn"] == "h3"


def test_http3_over_http_proxy_never_goes_direct() -> None:
    """HTTP/3 por un proxy ``http://`` va por MASQUE CONNECT-UDP.

    Si el túnel no se puede abrir, la petición falla en vez de mandar QUIC
    directo a la red local.  El puerto se reserva y se cierra, así el dial al
    proxy se rechaza de inmediato y el error es de proxy, no de timeout.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    url = "https://127.0.0.1:%d/" % port
    with Session(
        impersonate="chrome_155",
        proxy="http://127.0.0.1:%d" % port,
        http_version="3only",
        timeout=5,
        verify=False,
    ) as session:
        with pytest.raises(DamnedProxyError) as excinfo:
            session.get(url)
    assert excinfo.value.kind == "proxy"
    assert "masque" in str(excinfo.value).lower()
