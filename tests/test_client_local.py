"""End-to-end tests of the Python API against the local echo server.

They use the real ``libtlsforge.so`` (no external network), so they are skipped
unless ``TLSFORGE_LIB`` points at a built library.
"""

from __future__ import annotations

import base64
import os
import threading
from pathlib import Path

import pytest

import echo_server

LIB = os.environ.get("TLSFORGE_LIB", "")
pytestmark = pytest.mark.skipif(
    not LIB or not Path(LIB).is_file(),
    reason="libtlsforge.so no compilada (exporta TLSFORGE_LIB)",
)

from tlsforge import Session  # noqa: E402
from tlsforge import requests as tf_requests  # noqa: E402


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


def _header_names(payload: dict) -> list:
    return [name.lower() for name in payload["header_names"]]


def _header_values(payload: dict, wanted: str) -> list:
    return [value for name, value in payload["headers"] if name.lower() == wanted]


def test_default_headers_follow_the_profile(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        payload = session.get(base_url + "/echo", headers={"x-test": "1"}).json()

    names = _header_names(payload)
    assert names[0] == "sec-ch-ua"
    assert "user-agent" in names
    assert "x-test" in names
    # A user header must not jump to the front of the fingerprint.
    assert names.index("x-test") > names.index("accept-language")


def test_redirects_are_followed_with_history(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        response = session.get(base_url + "/redirect/3")

    assert response.status_code == 200
    assert [hop.status_code for hop in response.history] == [302, 302, 302]
    assert response.json()["path_only"] == "/redirect/0"
    assert response.elapsed is not None


def test_redirect_hop_headers_match_a_browser(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        response = session.get(base_url + "/redirect/2")
        payload = response.json()

    headers = {name.lower(): value for name, value in payload["headers"]}
    assert headers["referer"] == base_url + "/redirect/1"
    assert headers["sec-fetch-site"] == "same-origin"
    assert headers["sec-fetch-mode"] == "navigate"
    assert "sec-fetch-user" not in headers
    # Referer stays in Chrome's canonical position, not appended last.
    names = _header_names(payload)
    assert names.index("referer") > names.index("sec-fetch-dest")
    assert names.index("referer") < names.index("accept-encoding")


def test_cross_origin_redirect_headers(base_url, monkeypatch) -> None:
    host, port = base_url.rsplit(":", 1)[0].split("://")[1], base_url.rsplit(":", 1)[1]
    target = "http://localhost:%s/echo" % port
    if host == "localhost":  # pragma: no cover
        target = "http://127.0.0.1:%s/echo" % port
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    with Session(impersonate="chrome_133", timeout=10) as session:
        response = session.get(
            base_url + "/redirect-to?to=" + target,
            headers={"authorization": "Bearer x", "cookie": "hand=1"},
        )
        payload = response.json()

    headers = {name.lower(): value for name, value in payload["headers"]}
    assert headers["referer"] == base_url
    assert headers["sec-fetch-site"] == "cross-site"
    assert "authorization" not in headers
    assert "cookie" not in headers
    assert "sec-fetch-user" not in headers


def test_allow_redirects_false_returns_the_hop(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        response = session.get(base_url + "/redirect/2", allow_redirects=False)

    assert response.status_code == 302
    assert response.history == []
    assert response.headers["location"] == "/redirect/1"


def test_cookies_are_replayed(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        session.get(base_url + "/set-cookie")
        payload = session.get(base_url + "/echo").json()

    assert _header_values(payload, "cookie") == ["sid=abc123"]


def test_multipart_upload(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        payload = session.post(
            base_url + "/echo",
            data={"field": "value"},
            files={"upload": ("hello.txt", b"hola", "text/plain")},
        ).json()

    content_type = _header_values(payload, "content-type")[0]
    assert content_type.startswith("multipart/form-data; boundary=")
    body = base64.b64decode(payload["body_b64"])
    assert b'name="field"' in body and b"value" in body
    assert b'filename="hello.txt"' in body and b"hola" in body


def test_basic_auth_header(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        payload = session.get(base_url + "/echo", auth=("user", "pw")).json()

    assert _header_values(payload, "authorization") == ["Basic dXNlcjpwdw=="]


def test_curl_style_profile_names(base_url) -> None:
    # curl_cffi spells it "chrome120"; tlsforge resolves both forms.
    with Session(impersonate="chrome120", timeout=10) as session:
        payload = session.get(base_url + "/echo").json()

    user_agent = _header_values(payload, "user-agent")[0]
    assert "Chrome/120" in user_agent


def test_disable_default_headers(base_url) -> None:
    with Session(impersonate="chrome_133", default_headers=False, timeout=10) as session:
        payload = session.get(base_url + "/echo", headers={"x-only": "1"}).json()

    names = _header_names(payload)
    assert "sec-ch-ua" not in names
    assert "accept-language" not in names
    assert "x-only" in names


def test_requests_facade(base_url) -> None:
    response = tf_requests.get(base_url + "/echo", impersonate="firefox_148")
    payload = response.json()

    assert response.status_code == 200
    assert "Firefox/148" in _header_values(payload, "user-agent")[0]


def test_multiple_set_cookie_headers_and_order(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        response = session.get(base_url + "/set-many")
        assert response.cookies == {
            "a": "1",
            "weird": '"x y"',
            "jwt": "k=v==",
            "scoped": "1",
        }
        payload = session.get(base_url + "/echo").json()

    cookie = _header_values(payload, "cookie")[0]
    # longest path first (scoped=/echo), then creation order.
    assert cookie == 'scoped=1; a=1; weird="x y"; jwt=k=v=='


def test_cookie_deletion_in_jar(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        session.get(base_url + "/set-many")
        session.get(base_url + "/delete-cookie")
        payload = session.get(base_url + "/echo").json()

    cookie = _header_values(payload, "cookie")[0]
    assert cookie == 'scoped=1; weird="x y"; jwt=k=v=='


def test_redirect_hop_cookies_are_installed(base_url) -> None:
    with Session(impersonate="chrome_133", timeout=10) as session:
        response = session.get(base_url + "/redirect-cookie")
        payload = session.get(base_url + "/echo").json()

    assert response.status_code == 200
    assert [hop.status_code for hop in response.history] == [302]
    cookie = _header_values(payload, "cookie")[0]
    assert "hop=1" in cookie and 'hopq="a b"' in cookie


def test_programmatic_jar_and_per_request_cookies(base_url) -> None:
    from urllib.parse import urlsplit

    host = urlsplit(base_url).hostname
    with Session(impersonate="chrome_133", timeout=10) as session:
        session.cookies.set("jar", "yes", domain=host)
        session.cookies.set("override", "from-jar", domain=host)

        payload = session.get(
            base_url + "/echo", cookies={"override": "from-request"}
        ).json()
        cookie = _header_values(payload, "cookie")[0]
        assert "jar=yes" in cookie
        assert "override=from-request" in cookie
        assert "override=from-jar" not in cookie

        # An explicit Cookie header wins over the jar entirely.
        payload = session.get(
            base_url + "/echo", headers={"cookie": "manual=1"}
        ).json()
        assert _header_values(payload, "cookie") == ["manual=1"]


def test_diagnose_against_local_peet_compatible_server() -> None:
    import json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from tlsforge.diagnose import normalize_peet

    fixture = Path(__file__).resolve().parent / "fixtures" / "peet_all_example.json"
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    body = json.dumps(payload).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):  # noqa: A003
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    baseline = normalize_peet(payload, profile="fixture")
    try:
        with Session(impersonate="chrome_133", timeout=10) as session:
            diagnosis = session.diagnose(
                "http://%s:%s/api/all" % (host, port), baseline=baseline
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert diagnosis.ok is True
    assert diagnosis.fingerprint["tls"]["ja4"] == payload["tls"]["ja4"]
    assert "OK:" in str(diagnosis)


def test_session_headers_mutation_and_content(base_url) -> None:
    with Session(impersonate="chrome_133", headers={"x-init": "1"}, timeout=10) as session:
        first = session.get(base_url + "/echo").json()
        assert _header_values(first, "x-init") == ["1"]

        session.headers["x-live"] = "2"
        del session.headers["x-init"]
        second = session.post(
            base_url + "/echo",
            content=b"raw-body",
            referer=base_url + "/source",
            headers={"content-type": "text/plain"},
        ).json()

    assert _header_values(second, "x-init") == []
    assert _header_values(second, "x-live") == ["2"]
    assert _header_values(second, "referer") == [base_url + "/source"]
    assert base64.b64decode(second["body_b64"]) == b"raw-body"
    # The content-type header the user supplied overrides any session default
    # and sits where Chrome puts it, not appended at the end.
    assert _header_values(second, "content-type") == ["text/plain"]
