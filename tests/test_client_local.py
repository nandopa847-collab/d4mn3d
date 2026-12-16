"""End-to-end Python API tests against the local echo server."""

from __future__ import annotations

import asyncio
import base64
import io
import os
import socket
import threading
import time
from pathlib import Path
from urllib.parse import quote

import pytest

import echo_server

LIB = os.environ.get("DAMNED_LIB", "")
pytestmark = pytest.mark.skipif(
    not LIB or not Path(LIB).is_file(),
    reason="libdamned.so no compilada (exporta DAMNED_LIB)",
)

from damned import (  # noqa: E402
    AsyncSession,
    Session,
    DamnedCancelled,
    DamnedError,
    DamnedTimeout,
)
from damned import requests as damned_requests  # noqa: E402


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
    with Session(impersonate="chrome_155", timeout=10) as session:
        payload = session.get(base_url + "/echo", headers={"x-test": "1"}).json()

    names = _header_names(payload)
    assert names[0] == "sec-ch-ua"
    assert "user-agent" in names
    assert "x-test" in names
    # A user header must not jump to the front of the fingerprint.
    assert names.index("x-test") > names.index("accept-language")


def test_request_mode_fetch_preset(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        payload = session.get(base_url + "/echo", mode="fetch").json()
        plain = session.get(base_url + "/echo")

    headers = {name.lower(): value for name, value in payload["headers"]}
    assert headers["accept"] == "*/*"
    assert headers["sec-fetch-dest"] == "empty"
    assert headers["sec-fetch-mode"] == "cors"
    assert headers["sec-fetch-site"] == "same-origin"
    assert "sec-fetch-user" not in headers
    assert "upgrade-insecure-requests" not in headers
    # The default document preset stays untouched for later requests.
    assert plain.status_code == 200
    plain_headers = {name.lower(): value for name, value in plain.json()["headers"]}
    assert plain_headers["sec-fetch-dest"] == "document"
    assert plain_headers["sec-fetch-mode"] == "navigate"


def test_request_mode_image_and_script(base_url) -> None:
    with Session(impersonate="firefox", timeout=10) as session:
        image = session.get(base_url + "/echo", mode="image").json()
        script = session.get(base_url + "/echo", mode="script").json()
        xhr = session.get(base_url + "/echo", mode="xhr").json()

    image_headers = {name.lower(): value for name, value in image["headers"]}
    assert image_headers["sec-fetch-dest"] == "image"
    assert image_headers["sec-fetch-mode"] == "no-cors"
    assert image_headers["accept"].startswith("image/avif")
    script_headers = {name.lower(): value for name, value in script["headers"]}
    assert script_headers["sec-fetch-dest"] == "script"
    assert script_headers["accept"] == "*/*"
    xhr_headers = {name.lower(): value for name, value in xhr["headers"]}
    assert xhr_headers["sec-fetch-dest"] == "empty"
    assert xhr_headers["sec-fetch-mode"] == "cors"
    assert xhr_headers["accept"] == "*/*"


def test_request_mode_user_headers_win(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        payload = session.get(
            base_url + "/echo",
            mode="fetch",
            headers={"accept": "application/json", "x-custom": "1"},
        ).json()

    assert _header_values(payload, "accept") == ["application/json"]
    assert _header_values(payload, "x-custom") == ["1"]
    assert _header_values(payload, "sec-fetch-mode") == ["cors"]


def test_request_mode_invalid(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        with pytest.raises(DamnedError, match="unknown request mode"):
            session.get(base_url + "/echo", mode="websocket")


def test_client_hints_follow_accept_ch(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        first = session.get(base_url + "/echo").json()
        assert not any(
            name.lower().startswith("sec-ch-ua-")
            and name.lower() not in ("sec-ch-ua-mobile", "sec-ch-ua-platform")
            for name in _header_names(first)
        )
        assert session.get(base_url + "/accept-ch").status_code == 200
        second = session.get(base_url + "/echo").json()

    headers = {name.lower(): value for name, value in second["headers"]}
    assert headers["sec-ch-ua-full-version-list"] != ""
    assert headers["sec-ch-ua-platform-version"] == '"6.8.0"'
    assert headers["sec-ch-ua-model"] == '""'
    names = _header_names(second)
    assert names.index("sec-ch-ua-full-version-list") == names.index("sec-ch-ua-platform") + 1


def test_client_hints_explicit_and_none(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        payload = session.get(base_url + "/echo", client_hints="all").json()
        payload_none = session.get(base_url + "/echo", client_hints="none").json()

    headers = {name.lower(): value for name, value in payload["headers"]}
    assert headers["sec-ch-ua-arch"] == '"x86"'
    assert headers["sec-ch-ua-bitness"] == '"64"'
    assert headers["sec-ch-ua-full-version"] == '"155.0.0.0"'
    assert headers["sec-ch-ua-wow64"] == '"0"'
    none_headers = {name.lower(): value for name, value in payload_none["headers"]}
    assert "sec-ch-ua" not in none_headers
    assert "sec-ch-ua-mobile" not in none_headers
    assert "sec-ch-ua-platform" not in none_headers


def test_client_hints_user_header_wins(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        payload = session.get(
            base_url + "/echo",
            client_hints="arch",
            headers={"sec-ch-ua-arch": '"arm"'},
        ).json()

    assert _header_values(payload, "sec-ch-ua-arch") == ['"arm"']


def test_client_hints_require_chromium(base_url) -> None:
    with Session(impersonate="firefox", timeout=10) as session:
        with pytest.raises(DamnedError, match="Chromium"):
            session.get(base_url + "/echo", client_hints="arch")


def test_redirects_are_followed_with_history(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        response = session.get(base_url + "/redirect/3")

    assert response.status_code == 200
    assert [hop.status_code for hop in response.history] == [302, 302, 302]
    assert response.json()["path_only"] == "/redirect/0"
    assert response.elapsed is not None


def test_redirect_hop_headers_match_a_browser(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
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
    with Session(impersonate="chrome_155", timeout=10) as session:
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
    with Session(impersonate="chrome_155", timeout=10) as session:
        response = session.get(base_url + "/redirect/2", allow_redirects=False)

    assert response.status_code == 302
    assert response.history == []
    assert response.headers["location"] == "/redirect/1"


def test_cookies_are_replayed(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        session.get(base_url + "/set-cookie")
        payload = session.get(base_url + "/echo").json()

    assert _header_values(payload, "cookie") == ["sid=abc123"]


def test_multipart_upload(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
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
    with Session(impersonate="chrome_155", timeout=10) as session:
        payload = session.get(base_url + "/echo", auth=("user", "pw")).json()

    assert _header_values(payload, "authorization") == ["Basic dXNlcjpwdw=="]


def test_curl_style_profile_names(base_url) -> None:
    # curl_cffi spells it "chrome155"; damned resolves both forms.
    with Session(impersonate="chrome155", timeout=10) as session:
        payload = session.get(base_url + "/echo").json()

    user_agent = _header_values(payload, "user-agent")[0]
    assert "Chrome/155" in user_agent


def test_disable_default_headers(base_url) -> None:
    with Session(impersonate="chrome_155", default_headers=False, timeout=10) as session:
        payload = session.get(base_url + "/echo", headers={"x-only": "1"}).json()

    names = _header_names(payload)
    assert "sec-ch-ua" not in names
    assert "accept-language" not in names
    assert "x-only" in names


def test_requests_facade(base_url) -> None:
    response = damned_requests.get(base_url + "/echo", impersonate="firefox_148")
    payload = response.json()

    assert response.status_code == 200
    assert "Firefox/148" in _header_values(payload, "user-agent")[0]


def test_multiple_set_cookie_headers_and_order(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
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
    with Session(impersonate="chrome_155", timeout=10) as session:
        session.get(base_url + "/set-many")
        session.get(base_url + "/delete-cookie")
        payload = session.get(base_url + "/echo").json()

    cookie = _header_values(payload, "cookie")[0]
    assert cookie == 'scoped=1; weird="x y"; jwt=k=v=='


def test_redirect_hop_cookies_are_installed(base_url) -> None:
    with Session(impersonate="chrome_155", timeout=10) as session:
        response = session.get(base_url + "/redirect-cookie")
        payload = session.get(base_url + "/echo").json()

    assert response.status_code == 200
    assert [hop.status_code for hop in response.history] == [302]
    cookie = _header_values(payload, "cookie")[0]
    assert "hop=1" in cookie and 'hopq="a b"' in cookie


def test_programmatic_jar_and_per_request_cookies(base_url) -> None:
    from urllib.parse import urlsplit

    host = urlsplit(base_url).hostname
    with Session(impersonate="chrome_155", timeout=10) as session:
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

    from damned.diagnose import normalize_peet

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
        with Session(impersonate="chrome_155", timeout=10) as session:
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
    with Session(impersonate="chrome_155", headers={"x-init": "1"}, timeout=10) as session:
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
    # User content-type overrides the default and keeps its header position.
    assert _header_values(second, "content-type") == ["text/plain"]


class _LazyUpload:
    """Non-seekable file-like source that records the read sizes."""

    def __init__(self, data: bytes, fail_after=None) -> None:
        self.data = data
        self.pos = 0
        self.max_read = 0
        self.fail_after = fail_after

    def read(self, size: int = -1) -> bytes:
        if self.fail_after is not None and self.pos >= self.fail_after:
            raise OSError("source exploded")
        if size is None or size < 0:
            size = len(self.data) - self.pos
        if self.fail_after is not None:
            size = min(size, max(0, self.fail_after - self.pos))
        self.max_read = max(self.max_read, size)
        chunk = self.data[self.pos : self.pos + size]
        self.pos += len(chunk)
        return chunk


def _payload_headers(payload: dict) -> dict:
    return {name.lower(): value for name, value in payload["headers"]}


def test_streaming_multipart_large_non_seekable_upload(base_url) -> None:
    data = (b"0123456789abcdef" * 64) * 512  # 512 KiB
    source = _LazyUpload(data)
    with Session(impersonate="chrome_155", timeout=15) as session:
        response = session.post(
            base_url + "/echo",
            data={"field": "value"},
            files={"upload": ("big.bin", source, "application/octet-stream")},
        )
        payload = response.json()

    body = base64.b64decode(payload["body_b64"])
    assert payload["method"] == "POST"
    assert data in body
    assert body.count(data) == 1
    assert b'name="field"' in body and b"value" in body
    assert b'filename="big.bin"' in body
    assert 0 < source.max_read <= 64 * 1024
    headers = _payload_headers(payload)
    assert headers["content-type"].startswith("multipart/form-data; boundary=")
    assert headers.get("transfer-encoding", "").lower() == "chunked"
    assert "content-length" not in headers


def test_seekable_upload_replays_across_307_redirect(base_url) -> None:
    data = b"redirected-payload-" * 4096
    source = io.BytesIO(data)
    target = quote("/echo", safe="")
    with Session(impersonate="chrome_155", timeout=15) as session:
        response = session.post(
            base_url + "/redirect-to?to=" + target,
            files={"upload": ("replay.bin", source, "application/octet-stream")},
        )
        payload = response.json()

    assert response.status_code == 200
    assert [hop.status_code for hop in response.history] == [307]
    assert payload["path_only"] == "/echo"
    body = base64.b64decode(payload["body_b64"])
    assert data in body and body.count(data) == 1
    headers = _payload_headers(payload)
    assert int(headers["content-length"]) == len(body)


def test_non_seekable_upload_is_not_replayed_on_redirect(base_url) -> None:
    source = _LazyUpload(b"x" * 1000)
    target = quote("/echo", safe="")
    with Session(impersonate="chrome_155", timeout=10) as session:
        with pytest.raises(DamnedError, match="non-seekable"):
            session.post(
                base_url + "/redirect-to?to=" + target,
                files={"upload": ("once.bin", source, "application/octet-stream")},
            )


def test_upload_source_error_is_reported(base_url) -> None:
    source = _LazyUpload(b"y" * 400_000, fail_after=150_000)
    with Session(impersonate="chrome_155", timeout=10) as session:
        with pytest.raises(DamnedError) as caught:
            session.post(
                base_url + "/echo",
                files={"upload": ("broken.bin", source, "application/octet-stream")},
            )
    assert "source exploded" in str(caught.value)


def test_upload_source_error_before_request_starts_is_not_lost(base_url) -> None:
    # Producer failures must reach the caller before the handle is looked up.
    for _ in range(8):
        source = _LazyUpload(b"y" * 100, fail_after=0)
        with Session(impersonate="chrome_155", timeout=10) as session:
            with pytest.raises(DamnedError) as caught:
                session.post(
                    base_url + "/echo",
                    files={"upload": ("broken.bin", source, "application/octet-stream")},
                )
        assert "source exploded" in str(caught.value)


# timeouts and cancellation (local servers, no external network)
@pytest.fixture()
def slow_server():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    state = {"entered": threading.Event(), "release": threading.Event()}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # noqa: A003
            pass

        def _dispatch(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/stall-upload", "/slow-headers"):
                state["entered"].set()
                state["release"].wait(10)
                try:
                    body = b"ok"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                except OSError:
                    pass
                return
            if path == "/slow-body":
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.flush()
                except OSError:
                    return
                state["entered"].set()
                state["release"].wait(10)
                try:
                    self.wfile.write(b"ok")
                except OSError:
                    pass
                return
            if path == "/trickle":
                body = b"abcdef"
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    for index in range(0, len(body), 2):
                        self.wfile.write(body[index : index + 2])
                        self.wfile.flush()
                        if index + 2 < len(body):
                            time.sleep(0.15)
                except OSError:
                    pass
                return
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = _dispatch
        do_POST = _dispatch

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield "http://%s:%s" % (host, port), state
    finally:
        state["release"].set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_read_timeout_for_slow_headers_and_stalled_body(slow_server) -> None:
    base, _state = slow_server
    with Session(impersonate="chrome_155", timeout=(1.0, 5.0)) as session:
        started = time.monotonic()
        with pytest.raises(DamnedTimeout) as headers_error:
            session.get(base + "/slow-headers", timeout=(1.0, 0.3))
        headers_elapsed = time.monotonic() - started
        assert headers_error.value.kind == "timeout"
        assert headers_error.value.message == "response headers not received in time"
        assert 0.2 <= headers_elapsed < 1.5

        started = time.monotonic()
        with pytest.raises(DamnedTimeout) as body_error:
            session.get(base + "/slow-body", timeout=(1.0, 0.3))
        body_elapsed = time.monotonic() - started
        assert body_error.value.kind == "timeout"
        assert body_error.value.message == "body read timed out"
        assert 0.2 <= body_elapsed < 1.5


def test_body_read_timeout_is_idle_based_not_total(slow_server) -> None:
    base, _state = slow_server
    with Session(impersonate="chrome_155", timeout=10.0) as session:
        response = session.get(base + "/trickle", timeout=(1.0, 0.4))
    # Total transfer time exceeds the timeout, but no single read stalls.
    assert response.status_code == 200
    assert response.content == b"abcdef"


def test_connect_timeout_covers_stalled_proxy_connect() -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    accepted: list = []
    release = threading.Event()

    def accept_once() -> None:
        try:
            conn, _addr = listener.accept()
            accepted.append(conn)
            conn.recv(4096)
            release.wait(5)
        except OSError:
            pass

    thread = threading.Thread(target=accept_once, daemon=True)
    thread.start()
    port = listener.getsockname()[1]
    try:
        with Session(
            impersonate="chrome_155",
            proxy="http://127.0.0.1:%d" % port,
            timeout=(0.3, 5.0),
        ) as session:
            started = time.monotonic()
            with pytest.raises(DamnedTimeout) as caught:
                session.get("https://example.test/")
            elapsed = time.monotonic() - started
        assert caught.value.kind == "timeout"
        assert elapsed < 1.5
    finally:
        release.set()
        for conn in accepted:
            try:
                conn.close()
            except OSError:
                pass
        listener.close()
        thread.join(timeout=2)


def test_cancel_event_aborts_slow_headers_and_body(slow_server) -> None:
    base, state = slow_server
    with Session(impersonate="chrome_155", timeout=10.0) as session:
        for path in ("/slow-headers", "/slow-body"):
            state["entered"].clear()
            cancel_event = threading.Event()
            outcome: dict = {}

            def call(target=path, event=cancel_event, result=outcome) -> None:
                started = time.monotonic()
                try:
                    session.get(base + target, cancel_event=event)
                    result["result"] = "ok"
                except BaseException as exc:  # noqa: BLE001
                    result["error"] = exc
                    result["elapsed"] = time.monotonic() - started

            worker = threading.Thread(target=call)
            worker.start()
            assert state["entered"].wait(2.0)
            cancel_event.set()
            worker.join(3.0)
            assert not worker.is_alive(), path
            assert isinstance(outcome.get("error"), DamnedCancelled), outcome
            assert outcome["error"].kind == "cancelled"
            assert outcome["elapsed"] < 1.0


def test_cancel_event_aborts_stalled_upload_and_stops_producer(slow_server) -> None:
    base, state = slow_server
    source = _LazyUpload(b"z" * (4 * 1024 * 1024))
    cancel_event = threading.Event()
    outcome: dict = {}

    def call() -> None:
        try:
            with Session(impersonate="chrome_155", timeout=10.0) as session:
                session.post(
                    base + "/stall-upload",
                    files={"upload": ("big.bin", source)},
                    cancel_event=cancel_event,
                )
            outcome["result"] = "ok"
        except BaseException as exc:  # noqa: BLE001
            outcome["error"] = exc

    worker = threading.Thread(target=call)
    worker.start()
    assert state["entered"].wait(2.0)
    cancel_event.set()
    worker.join(3.0)
    assert not worker.is_alive()
    assert isinstance(outcome.get("error"), DamnedCancelled), outcome

    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        if not any(
            thread.name == "damned-upload" and thread.is_alive()
            for thread in threading.enumerate()
        ):
            break
        time.sleep(0.02)
    assert not any(
        thread.name == "damned-upload" and thread.is_alive()
        for thread in threading.enumerate()
    )


def test_async_session_task_cancel_aborts_request(slow_server) -> None:
    base, state = slow_server

    async def run() -> None:
        async with AsyncSession(impersonate="chrome_155", timeout=10.0) as session:
            task = asyncio.create_task(session.get(base + "/slow-headers"))
            deadline = time.monotonic() + 2.0
            while not state["entered"].is_set() and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
            assert state["entered"].is_set()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            # Session stays usable after cancellation.
            response = await session.get(base + "/ok")
            assert response.status_code == 200
            assert response.content == b"ok"

    asyncio.run(run())

@pytest.fixture()
def https_base():
    import ssl
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    fixtures = Path(__file__).resolve().parent / "fixtures"
    reused = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            reused.append(bool(self.connection.session_reused))
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        fixtures / "localhost-cert.pem", fixtures / "localhost-key.pem"
    )
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield "https://%s:%s" % (host, port), reused
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("profile", ["chrome_155", "firefox_155", "safari_26_0_1"])
def test_tls_session_resumption(https_base, profile) -> None:
    url, reused = https_base
    with Session(
        impersonate=profile, timeout=10, verify=False, http_version="1.1"
    ) as session:
        first = session.get(url + "/one")
        second = session.get(url + "/two")
        assert first.status_code == 200 and second.status_code == 200
        assert first.conn_info["resumed"] is False
        assert second.conn_info["resumed"] is True
    with Session(
        impersonate=profile, timeout=10, verify=False, http_version="1.1"
    ) as fresh:
        response = fresh.get(url + "/three")
        assert response.conn_info["resumed"] is False
    assert reused == [False, True, False]
