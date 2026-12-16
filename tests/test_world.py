"""Real-world checks against public endpoints (marked network)."""

from __future__ import annotations

import os

import pytest

pytestmark = pytest.mark.network

PROFILES = [
    "chrome_155",
    "firefox_144",
    "firefox_147",
    "firefox_148",
    "firefox_153",
    "firefox_154",
    "firefox_155",
    "safari_26_0",
    "safari_26_0_1",
    "safari_27_0",
    "safari_27_2",
    "safari_ios_27_0",
]
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
ECH_URL = "https://crypto.cloudflare.com/cdn-cgi/trace"
WS_ECHO_URL = os.environ.get("DAMNED_WS_ECHO_URL", "wss://ws.postman-echo.com/raw")
DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes=262144"


@pytest.fixture(scope="module")
def damned_module():
    return pytest.importorskip("damned", reason="damned no está instalado/compilado")


@pytest.mark.parametrize("profile", PROFILES)
def test_profile_reaches_real_https_h2(profile, damned_module) -> None:
    with damned_module.Session(impersonate=profile, timeout=20) as session:
        response = session.get(TRACE_URL)
    assert response.status_code == 200
    assert "h=www.cloudflare.com" in response.text
    assert response.http_version == "HTTP/2.0"
    assert response.conn_info["alpn"] == "h2"


@pytest.mark.parametrize("profile", ["chrome_155", "firefox_148", "safari_27_0"])
def test_real_websocket_echo(profile, damned_module) -> None:
    with damned_module.Session(impersonate=profile, timeout=20) as session:
        ws = session.websocket(WS_ECHO_URL)
        try:
            assert ws.status_code == 101
            assert ws.conn_info["alpn"] == "http/1.1"
            ws.send("hola-" + profile)
            assert ws.recv(timeout=15) == "hola-" + profile
            ws.send_bytes(b"\x00\xff\x01")
            assert ws.recv(timeout=15) == b"\x00\xff\x01"
        finally:
            ws.close()


@pytest.mark.parametrize("profile", ["chrome_155", "firefox_155"])
def test_real_ech_accepted(profile, damned_module) -> None:
    with damned_module.Session(impersonate=profile, ech=True, timeout=20) as session:
        response = session.get(ECH_URL)
    assert response.status_code == 200
    assert response.http_version == "HTTP/2.0"
    assert response.conn_info["ech"] is True


def test_real_ech_is_opt_in(damned_module) -> None:
    with damned_module.Session(impersonate="chrome_155", timeout=20) as session:
        response = session.get(ECH_URL)
    assert response.status_code == 200
    assert response.conn_info["ech"] is False


def test_real_https_download_returns_requested_size(damned_module) -> None:
    with damned_module.Session(impersonate="chrome_155", timeout=30) as session:
        response = session.get(DOWNLOAD_URL)
    assert response.status_code == 200
    assert len(response.content) == 262144
