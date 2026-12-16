"""Real HTTP CONNECT and SOCKS5 proxy tests against local servers."""

from __future__ import annotations

import asyncio
import os
import threading
from pathlib import Path

import pytest

import echo_server
import proxy_server
import ws_server

LIB = os.environ.get("DAMNED_LIB", "")
pytestmark = pytest.mark.skipif(
    not LIB or not Path(LIB).is_file(),
    reason="libdamned.so no compilada (exporta DAMNED_LIB)",
)

from damned import AsyncSession, DamnedError, DamnedProxyError, Session  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
CERT = FIXTURES / "localhost-cert.pem"
KEY = FIXTURES / "localhost-key.pem"


@pytest.fixture()
def echo_url():
    server = echo_server.make_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield server, "http://%s:%s" % (host, port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture()
def ws_servers():
    plain = ws_server.make_ws_server()
    plain_thread = ws_server.start_ws_server(plain)
    secure = ws_server.make_ws_server(certfile=str(CERT), keyfile=str(KEY))
    secure_thread = ws_server.start_ws_server(secure)
    try:
        yield {
            "ws": ws_server.ws_url(plain),
            "wss": ws_server.ws_url(secure, tls=True),
            "secure_port": secure.server_address[1],
        }
    finally:
        for server, thread in ((plain, plain_thread), (secure, secure_thread)):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def _start(server):
    thread = proxy_server.start_proxy(server)
    return thread


def _stop(server, thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def test_http_proxy_absolute_form_and_auth(echo_url) -> None:
    _echo, base = echo_url
    proxy = proxy_server.make_http_proxy(auth=("user", "pw"))
    thread = _start(proxy)
    try:
        with Session(
            impersonate="chrome_155",
            proxy=proxy_server.proxy_url(proxy, "http", "user", "pw"),
            timeout=10,
        ) as session:
            response = session.get(base + "/echo")
        assert response.status_code == 200
        assert response.json()["path_only"] == "/echo"
        host, port = base.rsplit("://", 1)[1].split(":")
        assert {"kind": "CONNECT", "target": "%s:%s" % (host, port)} in proxy.stats
    finally:
        _stop(proxy, thread)


def test_http_proxy_connect_tunnels_wss_and_authenticates(ws_servers) -> None:
    proxy = proxy_server.make_http_proxy(auth=("user", "pw"))
    thread = _start(proxy)
    try:
        with Session(
            impersonate="chrome_155",
            proxy=proxy_server.proxy_url(proxy, "http", "user", "pw"),
            verify=str(CERT),
            timeout=10,
        ) as session:
            ws = session.websocket(ws_servers["wss"] + "/echo")
            assert ws.conn_info["tls_version"] == "TLS 1.3"
            ws.send("via-connect")
            assert ws.recv() == "via-connect"
            ws.close()
        assert proxy.stats[-1] == {
            "kind": "CONNECT",
            "target": "127.0.0.1:%d" % ws_servers["secure_port"],
        }

        with Session(
            impersonate="chrome_155",
            proxy=proxy_server.proxy_url(proxy, "http", "user", "wrong"),
            timeout=10,
        ) as session:
            with pytest.raises(DamnedError) as caught:
                session.websocket(ws_servers["wss"] + "/echo")
        assert caught.value.kind == "proxy"
    finally:
        _stop(proxy, thread)


def test_proxies_mapping_route_ws_and_wss(echo_url, ws_servers) -> None:
    plain_proxy = proxy_server.make_http_proxy()
    secure_proxy = proxy_server.make_http_proxy()
    plain_thread = _start(plain_proxy)
    secure_thread = _start(secure_proxy)
    try:
        with Session(
            impersonate="chrome_155",
            proxies={
                "http": proxy_server.proxy_url(plain_proxy),
                "https": proxy_server.proxy_url(secure_proxy),
            },
            verify=str(CERT),
            timeout=10,
        ) as session:
            ws = session.websocket(ws_servers["ws"] + "/echo")
            ws.send("plain")
            assert ws.recv() == "plain"
            ws.close()

            wss = session.websocket(ws_servers["wss"] + "/echo")
            wss.send("secure")
            assert wss.recv() == "secure"
            wss.close()
        assert plain_proxy.stats and secure_proxy.stats
    finally:
        _stop(plain_proxy, plain_thread)
        _stop(secure_proxy, secure_thread)


def test_socks5_proxy_with_and_without_auth(echo_url, ws_servers) -> None:
    noauth = proxy_server.make_socks5_proxy()
    auth = proxy_server.make_socks5_proxy(auth=("u", "s3cret"))
    noauth_thread = _start(noauth)
    auth_thread = _start(auth)
    try:
        with Session(
            proxy=proxy_server.proxy_url(noauth, "socks5"), timeout=10
        ) as session:
            response = session.get(echo_url[1] + "/echo")
        assert response.status_code == 200
        assert response.json()["path_only"] == "/echo"
        assert any(stat["kind"] == "SOCKS5" for stat in noauth.stats)

        with Session(
            proxy=proxy_server.proxy_url(auth, "socks5", "u", "s3cret"),
            verify=str(CERT),
            timeout=10,
        ) as session:
            response = session.get(echo_url[1] + "/echo")
            assert response.status_code == 200
            ws = session.websocket(ws_servers["wss"] + "/echo")
            ws.send("socks")
            assert ws.recv() == "socks"
            ws.close()
        assert len([s for s in auth.stats if s["kind"] == "SOCKS5"]) >= 2

        with Session(
            proxy=proxy_server.proxy_url(auth, "socks5", "u", "bad"),
            timeout=5,
        ) as session:
            with pytest.raises(DamnedProxyError):
                session.get(echo_url[1] + "/echo")
    finally:
        _stop(noauth, noauth_thread)
        _stop(auth, auth_thread)


def test_proxy_list_round_robin(echo_url) -> None:
    first = proxy_server.make_http_proxy()
    second = proxy_server.make_http_proxy()
    first_thread = _start(first)
    second_thread = _start(second)
    try:
        with Session(
            proxy=[
                proxy_server.proxy_url(first),
                proxy_server.proxy_url(second),
            ],
            timeout=10,
        ) as session:
            for _ in range(4):
                assert session.get(echo_url[1] + "/echo").status_code == 200
        assert len(first.stats) == 2
        assert len(second.stats) == 2
    finally:
        _stop(first, first_thread)
        _stop(second, second_thread)


def test_async_session_and_websocket_through_proxies(echo_url, ws_servers) -> None:
    http_proxy = proxy_server.make_http_proxy()
    socks_proxy = proxy_server.make_socks5_proxy()
    http_thread = _start(http_proxy)
    socks_thread = _start(socks_proxy)
    try:
        async def run() -> None:
            async with AsyncSession(
                proxy=proxy_server.proxy_url(http_proxy),
                verify=str(CERT),
                timeout=10,
            ) as session:
                response = await session.get(echo_url[1] + "/echo")
                assert response.status_code == 200
                async with await session.websocket(ws_servers["wss"] + "/echo") as ws:
                    await ws.send("async-proxy")
                    assert await ws.recv() == "async-proxy"
            async with AsyncSession(
                proxy=proxy_server.proxy_url(socks_proxy, "socks5"),
                timeout=10,
            ) as session:
                response = await session.get(echo_url[1] + "/echo")
                assert response.status_code == 200

        asyncio.run(run())
        assert http_proxy.stats and socks_proxy.stats
    finally:
        _stop(http_proxy, http_thread)
        _stop(socks_proxy, socks_thread)
