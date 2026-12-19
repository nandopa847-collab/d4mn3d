"""End-to-end WebSocket tests against a local RFC 6455 server."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from urllib.parse import quote

import pytest

import ws_server

LIB = os.environ.get("DAMNED_LIB", "")
pytestmark = pytest.mark.skipif(
    not LIB or not Path(LIB).is_file(),
    reason="libdamned.so no compilada (exporta DAMNED_LIB)",
)

from damned import (  # noqa: E402
    AsyncSession,
    DamnedConnectError,
    DamnedError,
    DamnedRedirectError,
    Session,
    WebSocketClosed,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
CERT = FIXTURES / "localhost-cert.pem"
KEY = FIXTURES / "localhost-key.pem"


@pytest.fixture()
def ws_base():
    server = ws_server.make_ws_server()
    thread = ws_server.start_ws_server(server)
    try:
        yield ws_server.ws_url(server)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture()
def wss_base():
    server = ws_server.make_ws_server(certfile=str(CERT), keyfile=str(KEY))
    thread = ws_server.start_ws_server(server)
    try:
        yield ws_server.ws_url(server, tls=True)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _headers(payload: dict) -> dict:
    return {name.lower(): value for name, value in payload["headers"]}


def test_websocket_handshake_uses_profile_and_session_headers(ws_base) -> None:
    with Session(
        impersonate="chrome_155",
        headers={"x-session": "1", "user-agent": "Custom/1"},
        timeout=10,
    ) as session:
        session.cookies.set("pre", "1", domain="127.0.0.1", path="/")
        ws = session.websocket(
            ws_base + "/cookie/headers",
            headers={"x-req": "2"},
            subprotocols=["chat", "superchat"],
        )
        payload = json.loads(ws.recv())
        headers = _headers(payload)
        assert payload["request_line"].startswith("GET /cookie/headers HTTP/1.1")
        assert headers["upgrade"] == "websocket"
        assert headers["connection"] == "Upgrade"
        assert headers["sec-websocket-version"] == "13"
        assert len(headers["sec-websocket-key"]) >= 16
        assert headers["user-agent"] == "Custom/1"
        assert "sec-ch-ua" in headers
        assert headers["x-session"] == "1"
        assert headers["x-req"] == "2"
        assert headers["origin"] == ws_base.replace("ws://", "http://", 1)
        assert headers["sec-websocket-protocol"] == "chat, superchat"
        assert headers["cookie"] == "pre=1"
        assert ws.status_code == 101
        assert ws.subprotocol == "chat"
        assert ws.headers.get("sec-websocket-protocol") == "chat"
        assert session.cookies.get_dict().get("ws") == "local"
        assert ws.conn_info["profile"] == "chrome_155"
        ws.close()
        assert ws.closed


def test_websocket_local_echo_text_binary_large_and_ping(ws_base) -> None:
    with Session(impersonate="firefox_148", timeout=10) as session:
        with session.websocket(ws_base + "/echo") as ws:
            ws.send("hola")
            assert ws.recv() == "hola"

            ws.send("ñandú 🚀")
            assert ws.recv() == "ñandú 🚀"

            ws.send_bytes(b"\x00\x01\xffbin")
            assert ws.recv() == b"\x00\x01\xffbin"

            large = "x" * 70000
            ws.send(large)
            assert ws.recv() == large

            big_binary = bytes(range(256)) * 300
            ws.send_bytes(big_binary)
            assert ws.recv() == big_binary

            ws.send_json({"n": 1})
            assert ws.recv_json() == {"n": 1}

            ws.ping("p")
            ws.send("after-ping")
            assert ws.recv() == "after-ping"


def test_websocket_fragmentation_and_server_ping(ws_base) -> None:
    with Session(impersonate="safari_27_0", timeout=10) as session:
        ws = session.websocket(ws_base + "/frag")
        assert ws.recv() == "hola"
        ws.send("still-alive")
        assert ws.recv() == "still-alive"
        ws.close()


def test_websocket_server_close_and_rejection(ws_base) -> None:
    with Session(timeout=10) as session:
        ws = session.websocket(ws_base + "/close")
        with pytest.raises(WebSocketClosed) as caught:
            ws.recv()
        assert caught.value.code == 4001
        assert caught.value.reason == "bye"
        assert ws.closed

        with pytest.raises(DamnedConnectError, match="HTTP 403"):
            session.websocket(ws_base + "/reject")

        with pytest.raises(DamnedError, match="unoffered subprotocol"):
            session.websocket(ws_base + "/wrong-proto", subprotocols=["chat"])


def test_websocket_tls_verified_with_local_ca(wss_base) -> None:
    with Session(impersonate="chrome_155", verify=str(CERT), timeout=10) as session:
        ws = session.websocket(wss_base + "/echo")
        assert ws.conn_info["alpn"] == "http/1.1"
        assert ws.conn_info["tls_version"] == "TLS 1.3"
        ws.send("tls")
        assert ws.recv() == "tls"
        ws.close()


def test_websocket_tls_unverified_and_async(wss_base) -> None:
    async def run() -> None:
        async with AsyncSession(impersonate="chrome_155", verify=False, timeout=10) as session:
            async with await session.websocket(wss_base + "/echo") as ws:
                await ws.send("tls-async")
                assert await ws.recv() == "tls-async"
                await ws.send_bytes(b"\x01\x02")
                assert await ws.recv() == b"\x01\x02"

    asyncio.run(run())


def test_websocket_tls_offers_only_http11_alpn() -> None:
    server = ws_server.make_ws_server(certfile=str(CERT), keyfile=str(KEY))
    thread = ws_server.start_ws_server(server)
    try:
        with Session(impersonate="chrome_155", verify=str(CERT), timeout=10) as session:
            ws = session.websocket(ws_server.ws_url(server, tls=True) + "/echo")
            assert ws.conn_info["alpn"] == "http/1.1"
            ws.send("alpn")
            assert ws.recv() == "alpn"
            ws.close()
        assert server.alpn == ["http/1.1"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

def test_websocket_deflate_negotiated_and_context_takeover(ws_base) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        with session.websocket(ws_base + "/require-compressed") as ws:
            assert ws.compression is True
            assert ws.extensions == ["permessage-deflate"]
            assert ws.headers.get("sec-websocket-extensions") == "permessage-deflate"

            text = "deflate-" * 2000
            ws.send(text)
            assert ws.recv() == text
            # A second identical message exercises the sliding-window context.
            ws.send(text)
            assert ws.recv() == text
            binary = bytes(range(64)) * 1500
            ws.send_bytes(binary)
            assert ws.recv() == binary

            # Empty payloads go uncompressed and must not desync the context.
            ws.send("")
            assert ws.recv() == ""
            ws.send(text)
            assert ws.recv() == text
            ws.close()


def test_websocket_deflate_offer_can_be_disabled(ws_base) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        with session.websocket(ws_base + "/headers", compression=False) as ws:
            payload = json.loads(ws.recv())
            assert ws.compression is False
            assert ws.extensions == []
            assert "sec-websocket-extensions" not in _headers(payload)
            assert ws.headers.get("sec-websocket-extensions") is None
        with session.websocket(ws_base + "/headers") as ws:
            payload = json.loads(ws.recv())
            headers = _headers(payload)
            assert headers["sec-websocket-extensions"] == (
                "permessage-deflate; client_max_window_bits"
            )
            assert ws.compression is True


def test_websocket_deflate_no_context_takeover(ws_base) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        with session.websocket(ws_base + "/no-context") as ws:
            assert ws.headers.get("sec-websocket-extensions") == (
                "permessage-deflate; server_no_context_takeover; "
                "client_no_context_takeover"
            )
            for _ in range(3):
                text = "reset-" * 1200
                ws.send(text)
                assert ws.recv() == text
            ws.send_bytes(b"\x00" * 5000)
            assert ws.recv() == b"\x00" * 5000


def test_websocket_deflate_honors_client_window_bits(ws_base) -> None:
    with Session(impersonate="firefox", timeout=10) as session:
        with session.websocket(ws_base + "/window-bits") as ws:
            assert ws.headers.get("sec-websocket-extensions") == (
                "permessage-deflate; client_max_window_bits=9"
            )
            text = "abcdefgh" * 5000
            ws.send(text)
            assert ws.recv() == text
            ws.send(text)
            assert ws.recv() == text


def test_websocket_deflate_fragmented_server_message(ws_base) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        with session.websocket(ws_base + "/frag-compressed") as ws:
            assert ws.recv() == "compressed-fragment"
            ws.send("after-fragment")
            assert ws.recv() == "after-fragment"


def test_websocket_deflate_invalid_responses_fail(ws_base) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        for path, needle in (
            ("/bad-param", "window bits"),
            ("/bad-server-bits", "server_max_window_bits was not offered"),
            ("/unsupported-extension", "extensions"),
        ):
            with pytest.raises(DamnedConnectError, match=needle):
                session.websocket(ws_base + path)


def test_websocket_redirect_same_origin_keeps_headers(ws_base) -> None:
    with Session(
        impersonate="chrome_155",
        headers={"authorization": "Bearer same", "x-session": "1"},
        timeout=10,
    ) as session:
        session.cookies.set("jar", "1", domain="127.0.0.1", path="/")
        for path in (
            "/redirect?to=/headers",
            "/redirect307?to=/headers",
            "/redirect-relative",
        ):
            with session.websocket(ws_base + path) as ws:
                payload = json.loads(ws.recv())
                headers = _headers(payload)
                assert payload["path"] == "/headers"
                assert headers["authorization"] == "Bearer same"
                assert headers["x-session"] == "1"
                assert headers["cookie"] == "jar=1"
                assert ws.status_code == 101
                assert ws.url == ws_base + "/headers"


def test_websocket_redirect_cross_origin_drops_credentials(ws_base) -> None:
    target = ws_server.make_ws_server()
    thread = ws_server.start_ws_server(target)
    try:
        target_port = target.server_address[1]
        target_url = f"ws://localhost:{target_port}/headers"
        with Session(
            impersonate="chrome_155",
            headers={
                "authorization": "Bearer secret",
                "proxy-authorization": "Basic xyz",
                "cookie": "explicit=1",
            },
            timeout=10,
        ) as session:
            session.cookies.set("originjar", "old", domain="127.0.0.1", path="/")
            session.cookies.set("newhost", "1", domain="localhost", path="/")
            redirect = (
                ws_base + "/redirect-cross?to=" + quote(target_url, safe="")
            )
            with session.websocket(redirect, cookies={"extra": "2"}) as ws:
                payload = json.loads(ws.recv())
                headers = _headers(payload)
                assert payload["path"] == "/headers"
                assert "authorization" not in headers
                assert "proxy-authorization" not in headers
                assert headers["cookie"] == "newhost=1"
                assert headers["host"] == f"localhost:{target_port}"
                assert ws.url == target_url
                assert ws.status_code == 101
    finally:
        target.shutdown()
        target.server_close()
        thread.join(timeout=5)


def test_websocket_rejects_wss_to_ws_downgrade(wss_base, ws_base) -> None:
    downgrade = wss_base + "/redirect?to=" + quote(ws_base + "/echo", safe="")
    with Session(impersonate="chrome_155", verify=str(CERT), timeout=10) as session:
        with pytest.raises(DamnedRedirectError, match="refusing wss -> ws redirect"):
            session.websocket(downgrade)


def test_websocket_redirect_limit_and_opt_out(ws_base) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        with pytest.raises(DamnedRedirectError, match="exceeded 10 redirects"):
            session.websocket(ws_base + "/redirect-loop")
        with pytest.raises(DamnedRedirectError) as caught:
            session.websocket(
                ws_base + "/redirect?to=/echo", allow_redirects=False
            )
        assert caught.value.status == 302
        assert caught.value.location == "/echo"


def test_websocket_retries_transport_failure_once() -> None:
    server = ws_server.make_ws_server()
    thread = ws_server.start_ws_server(server)
    try:
        base = ws_server.ws_url(server)
        with Session(impersonate="chrome_155", timeout=10) as session:
            with session.websocket(base + "/flaky") as ws:
                assert ws.status_code == 101
                ws.send("retried")
                assert ws.recv() == "retried"
        assert server.flaky_attempts == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

