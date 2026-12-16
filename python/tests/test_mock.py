"""End-to-end tests for the Python layer against a fake ``libdamned.so``.

``mocklib.c`` implements the ``damned_*`` functions with fixed responses, so these
tests do not need the real Go engine.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

MOCK_SOURCE = Path(__file__).with_name("mocklib.c")
MOCK_DIR = Path("/tmp/damned_mock")
MOCK_LIBRARY = MOCK_DIR / "libdamned_mock.so"

# Allow running the tests from the repository root, not just from python/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

def _ensure_mock_library() -> bool:
    """Build the mock before any test can construct a Session.

    Pytest imports every module before running tests; other modules create a
    Session just to inspect method signatures, so the mock must already exist
    by then or they could load the real library and cache it for the process.
    """

    MOCK_DIR.mkdir(parents=True, exist_ok=True)
    stale = (
        not MOCK_LIBRARY.is_file()
        or MOCK_SOURCE.stat().st_mtime > MOCK_LIBRARY.stat().st_mtime
    )
    if stale:
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            return False
        subprocess.run(
            [
                gcc,
                "-shared",
                "-fPIC",
                "-O2",
                "-Wall",
                "-Wextra",
                "-o",
                str(MOCK_LIBRARY),
                str(MOCK_SOURCE),
            ],
            check=True,
        )
    return MOCK_LIBRARY.is_file()


_MOCK_BUILT = _ensure_mock_library()

# Must be set before the first Session() is created; _ffi loads lazily.
os.environ["DAMNED_LIB"] = str(MOCK_LIBRARY)

from damned import (  # noqa: E402  (env var must be set first)
    AsyncSession,
    HTTPError,
    Session,
    DamnedCancelled,
    DamnedConnectError,
    DamnedError,
    DamnedRedirectError,
    DamnedTimeout,
    DamnedTLSError,
)


@pytest.fixture(scope="session", autouse=True)
def mock_library() -> None:
    if not _MOCK_BUILT and not _ensure_mock_library():
        pytest.skip("gcc is required to build the mock library")
    assert MOCK_LIBRARY.is_file()


def _sent_request(response) -> dict:
    """The mock echoes the request JSON as the body of ``/echo`` URLs."""

    return response.json()


def _header_values(pairs, name: str):
    return [value for key, value in pairs if key.lower() == name.lower()]


# ---------------------------------------------------------------------------
# basics
# ---------------------------------------------------------------------------
def test_get_basic() -> None:
    with Session(impersonate="chrome_133") as session:
        response = session.get("https://example.test/")

        assert isinstance(response.status_code, int)
        assert response.status_code == 200
        assert response.ok
        assert response.text == "hola mundo"
        assert response.content == b"hola mundo"
        assert response.url == "https://example.test/"
        assert response.http_version == "HTTP/2.0"
        assert response.conn_info["tls_version"] == "TLS 1.3"
        assert response.conn_info["alpn"] == "h2"


def test_response_headers_are_case_insensitive_and_multi_value() -> None:
    with Session() as session:
        response = session.get("https://example.test/")

        assert response.headers["CONTENT-TYPE"] == "text/plain; charset=utf-8"
        assert response.headers["content-type"] == "text/plain; charset=utf-8"
        assert "Set-Cookie" in response.headers
        assert response.headers.get_all("x-multi") == ["a", "b"]
        assert response.headers["x-multi"] == "a, b"
        assert response.headers.get("nope", "fallback") == "fallback"
        with pytest.raises(KeyError):
            _ = response.headers["nope"]

        assert ("x-multi", "a") in response.raw_headers
        assert ("x-multi", "b") in response.raw_headers
        assert list(response.headers) == [
            "content-type",
            "x-multi",
            "set-cookie",
            "x-mock",
        ]


def test_params_doseq_and_existing_query() -> None:
    with Session() as session:
        response = session.get(
            "https://example.test/echo?keep=1",
            params={"a": 1, "b": [2, 3]},
        )
        sent = _sent_request(response)

        assert sent["method"] == "GET"
        assert sent["url"] == "https://example.test/echo?keep=1&a=1&b=2&b=3"


def test_json_body() -> None:
    with Session() as session:
        response = session.post(
            "https://example.test/echo",
            json={"x": "ñ", "n": 1},
        )
        sent = _sent_request(response)

        assert sent["method"] == "POST"
        decoded = base64.b64decode(sent["body_b64"]).decode("utf-8")
        assert json.loads(decoded) == {"x": "ñ", "n": 1}
        assert _header_values(sent["headers"], "content-type") == ["application/json"]


def test_form_body() -> None:
    with Session() as session:
        response = session.post(
            "https://example.test/echo",
            data={"a": "1", "b": "dos"},
        )
        sent = _sent_request(response)

        assert base64.b64decode(sent["body_b64"]) == b"a=1&b=dos"
        assert _header_values(sent["headers"], "content-type") == [
            "application/x-www-form-urlencoded"
        ]


def test_bytes_body_untouched() -> None:
    with Session() as session:
        response = session.put("https://example.test/echo", data=b"\x00\x01\x02")
        sent = _sent_request(response)

        assert sent["method"] == "PUT"
        assert base64.b64decode(sent["body_b64"]) == b"\x00\x01\x02"
        assert _header_values(sent["headers"], "content-type") == []


def test_header_order_is_preserved() -> None:
    with Session() as session:
        response = session.get(
            "https://example.test/echo",
            headers={"X-One": "1", "accept": "*/*", "X-Two": "2"},
        )
        sent = _sent_request(response)

        assert [name for name, _ in sent["headers"]] == ["X-One", "accept", "X-Two"]


def test_request_options_reach_the_bridge() -> None:
    with Session(timeout=5.0) as session:
        response = session.get(
            "https://example.test/echo",
            allow_redirects=False,
            max_redirects=3,
            timeout=1.5,
            http_version="1.1",
            proxy="http://127.0.0.1:9999",
        )
        sent = _sent_request(response)

        assert sent["timeout_ms"] == 1500
        assert sent["http_version"] == "1.1"
        assert sent["proxy"] == "http://127.0.0.1:9999"
        # The Python layer follows redirects itself (for `.history`), so the
        # bridge is always told not to follow.  stream=False lets the bridge
        # prefetch a small body along with the metadata.
        assert sent["allow_redirects"] is False
        assert sent["max_redirects"] == 0
        assert sent["stream"] is False


class _LazySource:
    """Non-seekable source that records the largest read it was asked for."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.max_read = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = len(self.data) - self.pos
        self.max_read = max(self.max_read, size)
        chunk = self.data[self.pos : self.pos + size]
        self.pos += len(chunk)
        return chunk


def test_multipart_large_file_is_streamed_in_chunks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = b"0123456789abcdef" * (20 * 1024)  # 320 KiB, several read chunks
    source = _LazySource(data)
    with Session() as session:
        chunks = _capture_upload(monkeypatch, session)
        response = session.post(
            "https://example.test/echo",
            data={"field": "value"},
            files={"big": ("big.bin", source, "application/octet-stream")},
        )
        sent = _sent_request(response)
        body = b"".join(chunks)

    assert sent["body_b64"] == ""
    assert sent["body_upload"].isdigit()
    # Unknown length: no content_length field and the transport sends chunked.
    assert "content_length" not in sent
    assert _header_values(sent["headers"], "content-type")[0].startswith(
        "multipart/form-data; boundary="
    )
    assert data in body
    assert body.count(data) == 1
    # Never read the whole file at once, and each pipe write is bounded too.
    assert 0 < source.max_read <= 64 * 1024
    assert max(len(chunk) for chunk in chunks) <= 64 * 1024


def test_multipart_content_length_is_computed_for_seekable_files(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io

    with Session() as session:
        chunks = _capture_upload(monkeypatch, session)
        response = session.post(
            "https://example.test/echo",
            files={"doc": ("doc.bin", io.BytesIO(b"abc" * 5000), "application/octet-stream")},
        )
        sent = _sent_request(response)
        body = b"".join(chunks)

    assert sent["content_length"] == len(body)
    assert sent["content_length"] > 15000


def test_request_timeout_tuple_reaches_the_bridge() -> None:
    with Session(timeout=(1.25, 4.5)) as session:
        sent = _sent_request(session.get("https://example.test/echo"))
        assert sent["connect_timeout_ms"] == 1250
        assert sent["timeout_ms"] == 4500

        sent = _sent_request(
            session.get("https://example.test/echo", timeout=(0.5, 2.0))
        )
        assert sent["connect_timeout_ms"] == 500
        assert sent["timeout_ms"] == 2000


def test_cancel_event_already_set_skips_native_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading

    event = threading.Event()
    event.set()
    with Session() as session:
        called: list = []
        monkeypatch.setattr(session._lib, "request", lambda *a, **k: called.append(1))
        with pytest.raises(DamnedCancelled) as caught:
            session.get("https://example.test/echo", cancel_event=event)

    assert caught.value.kind == "cancelled"
    assert called == []


def test_invalid_cancel_event_is_rejected() -> None:
    with Session() as session, pytest.raises(TypeError):
        session.get("https://example.test/echo", cancel_event=object())


# ---------------------------------------------------------------------------
# cookies
# ---------------------------------------------------------------------------
def test_cookies_are_kept_between_requests() -> None:
    with Session() as session:
        session.get("https://example.test/hello")
        assert session.cookies["session"] == "abc123"

        response = session.get("https://example.test/echo")
        sent = _sent_request(response)
        assert _header_values(sent["headers"], "cookie") == ["session=abc123"]

        # A user-provided cookie wins over the jar.
        response = session.get(
            "https://example.test/echo", headers={"Cookie": "manual=1"}
        )
        assert _header_values(_sent_request(response)["headers"], "cookie") == [
            "manual=1"
        ]


def test_cookie_domain_and_path() -> None:
    with Session() as session:
        session.get("https://sub.example.test/hello")
        # host-only cookie for sub.example.test is not sent to another host
        response = session.get("https://other.test/echo")
        assert _header_values(_sent_request(response)["headers"], "cookie") == []


# ---------------------------------------------------------------------------
# streaming / status / lifecycle
# ---------------------------------------------------------------------------
def test_iter_content_streaming() -> None:
    with Session() as session:
        response = session.get("https://example.test/", stream=True)
        chunks = list(response.iter_content(chunk_size=4))

        assert chunks == [b"hola", b" mun", b"do"]
        assert b"".join(chunks) == b"hola mundo"


def test_iter_content_on_buffered_response() -> None:
    with Session() as session:
        response = session.get("https://example.test/")
        assert b"".join(response.iter_content(3)) == b"hola mundo"


def test_raise_for_status() -> None:
    with Session() as session:
        response = session.get("https://example.test/status/404")
        assert response.status_code == 404
        assert not response.ok
        with pytest.raises(HTTPError) as caught:
            response.raise_for_status()
        assert caught.value.response is response

        ok = session.get("https://example.test/")
        assert ok.raise_for_status() is None


def test_context_manager_and_close() -> None:
    session = Session()
    with session as current:
        assert current is session
        assert not session.closed
    assert session.closed

    with pytest.raises(DamnedError):
        session.get("https://example.test/")

    session.close()  # idempotent


def test_error_mapping() -> None:
    with Session() as session:
        with pytest.raises(DamnedTimeout) as timeout_error:
            session.get("https://example.test/mock-timeout")
        assert timeout_error.value.kind == "timeout"
        assert timeout_error.value.message == "mock request timed out"

        with pytest.raises(DamnedConnectError) as connect_error:
            session.get("https://example.test/mock-connect")
        assert connect_error.value.kind == "connect"

        with pytest.raises(DamnedRedirectError) as redirect_error:
            session.get("https://example.test/mock-redirect")
        assert redirect_error.value.kind == "too_many_redirects"

        with pytest.raises(DamnedError) as invalid_url_error:
            session.get("https://example.test/mock-invalid-url")
        assert invalid_url_error.value.kind == "invalid_url"

        # The session remains usable after an error.
        assert session.get("https://example.test/").text == "hola mundo"


def test_json_error_with_kind_tls() -> None:
    with Session() as session:
        with pytest.raises(DamnedTLSError) as caught:
            session.get("https://example.test/mock-tls")

    error = caught.value
    assert error.message == "mock handshake failure"
    assert error.kind == "tls"
    # The payload has no URL, so the request URL is used as fallback.
    assert error.url == "https://example.test/mock-tls"


def test_response_read_error_is_json_and_mapped() -> None:
    with Session() as session:
        response = session.get("https://example.test/mock-body-error", stream=True)
        with pytest.raises(DamnedError) as caught:
            list(response.iter_content(4))

    assert caught.value.kind == "read"
    assert caught.value.message == "mock body read failed"


def test_session_creation_failure_uses_tf_last_error() -> None:
    with pytest.raises(DamnedTLSError) as caught:
        Session(fail_session=True)

    error = caught.value
    assert error.message == "mock session creation failed"
    assert error.kind == "tls"


# ---------------------------------------------------------------------------
# async
# ---------------------------------------------------------------------------
def test_async_session() -> None:
    async def run() -> None:
        async with AsyncSession(impersonate="safari_26_3") as session:
            assert not session.closed
            response = await session.get(
                "https://example.test/echo", params={"q": "a b"}
            )
            sent = _sent_request(response)
            assert sent["url"] == "https://example.test/echo?q=a+b"
            assert response.status_code == 200

            # Cookies are shared with the underlying Session.
            assert session.cookies["session"] == "abc123"
            response = await session.post(
                "https://example.test/echo", json={"hello": "world"}
            )
            sent = _sent_request(response)
            assert _header_values(sent["headers"], "cookie") == ["session=abc123"]
            assert sent["method"] == "POST"

        assert session.closed

    asyncio.run(run())


def test_async_shortcuts_and_close() -> None:
    async def run() -> None:
        session = AsyncSession()
        for method in ("get", "head"):
            response = await getattr(session, method)("https://example.test/")
            assert response.status_code == 200
        await session.close()
        assert session.closed
        await session.close()

        with pytest.raises(DamnedError):
            await session.get("https://example.test/")

    asyncio.run(run())


# ---------------------------------------------------------------------------
# solver hook (F1.5): challenge -> solver -> one retry
# ---------------------------------------------------------------------------
def test_solver_retries_once_and_installs_cookies(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    calls: list = []

    def fake_once(self, method, url, headers=None, **kwargs):  # noqa: ANN001, ANN202
        calls.append(headers)
        if len(calls) == 1:
            return Response(
                403,
                [("cf-mitigated", "challenge")],
                b"<html>Just a moment...</html>",
                url,
                "HTTP/2.0",
            )
        return Response(200, [], b"real page", url, "HTTP/2.0")

    seen: list = []

    def solver(challenge):  # noqa: ANN001, ANN202
        seen.append(challenge.kind)
        return {"cookies": {"cf_clearance": "abc"}, "headers": {"x-solved": "1"}}

    session = Session(impersonate="chrome_133", solver=solver)
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    response = session.get("https://example.test/page")

    assert response.status_code == 200
    assert response.content == b"real page"
    assert seen == ["cloudflare"]
    assert len(calls) == 2
    # The solution headers ride along on the retry.
    assert ("x-solved", "1") in (calls[1] or [])
    # And the cookies landed in the jar for this site.
    assert "cf_clearance=abc" in session.cookies.header_for("https://example.test/page")


def test_solver_none_response_keeps_challenge(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    calls: list = []

    def fake_once(self, method, url, headers=None, **kwargs):  # noqa: ANN001, ANN202
        calls.append(url)
        return Response(
            403, [("cf-mitigated", "challenge")], b"Just a moment...", url, "HTTP/2.0"
        )

    session = Session(impersonate="chrome_133", solver=lambda challenge: None)
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    response = session.get("https://example.test/page")

    assert response.status_code == 403
    assert len(calls) == 1  # no blind retry


def test_no_solver_never_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    calls: list = []

    def fake_once(self, method, url, headers=None, **kwargs):  # noqa: ANN001, ANN202
        calls.append(url)
        return Response(
            403, [("cf-mitigated", "challenge")], b"Just a moment...", url, "HTTP/2.0"
        )

    session = Session(impersonate="chrome_133")
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    assert session.get("https://example.test/page").status_code == 403
    assert len(calls) == 1


def test_stream_skips_solver(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    calls: list = []

    def fake_once(self, method, url, headers=None, **kwargs):  # noqa: ANN001, ANN202
        calls.append(url)
        return Response(403, [], None, url, "HTTP/2.0")

    session = Session(impersonate="chrome_133", solver=lambda challenge: "a=1")
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    response = session.get("https://example.test/page", stream=True)

    assert response.status_code == 403
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# redirects in Python (for .history/.elapsed), auth, cookies, files, retries
# ---------------------------------------------------------------------------
def test_redirects_are_followed_with_history(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    hops: list = []

    def fake_once(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        hops.append((method, url))
        if url.endswith("/old"):
            return Response(
                302,
                [("location", "/new"), ("set-cookie", "hop=1; Path=/")],
                b"",
                url,
                "HTTP/1.1",
            )
        return Response(200, [], b"final", url, "HTTP/1.1")

    session = Session()
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    response = session.get("https://example.test/old")

    assert response.status_code == 200
    assert response.content == b"final"
    assert [hop.status_code for hop in response.history] == [302]
    assert response.history[0].headers["location"] == "/new"
    assert hops == [
        ("GET", "https://example.test/old"),
        ("GET", "https://example.test/new"),
    ]
    assert response.elapsed is not None


def test_post_302_becomes_get_without_body(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    seen: list = []

    def fake_once(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        seen.append((method, data))
        if len(seen) == 1:
            return Response(
                302, [("location", "https://example.test/next")], b"", url, "HTTP/1.1"
            )
        return Response(200, [], b"ok", url, "HTTP/1.1")

    session = Session()
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    response = session.post("https://example.test/start", data={"a": "1"})

    assert response.status_code == 200
    assert seen[1][0] == "GET"
    assert seen[1][1] == b""


def test_redirect_limit_is_enforced_in_python(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    def fake_once(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        return Response(302, [("location", "/again")], b"", url, "HTTP/1.1")

    session = Session()
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    with pytest.raises(DamnedRedirectError):
        session.get("https://example.test/loop", max_redirects=3)


def test_https_to_http_redirect_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    def fake_once(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        return Response(
            302, [("location", "http://example.test/plain")], b"", url, "HTTP/1.1"
        )

    session = Session()
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    with pytest.raises(DamnedRedirectError):
        session.get("https://example.test/secure")


def test_allow_redirects_false_returns_the_hop(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    def fake_once(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        return Response(
            301, [("location", "https://example.test/elsewhere")], b"", url, "HTTP/1.1"
        )

    session = Session()
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    response = session.get("https://example.test/here", allow_redirects=False)

    assert response.status_code == 301
    assert response.history == []


def _capture_upload(monkeypatch: pytest.MonkeyPatch, session: Session) -> list:
    chunks: list = []
    original = session._lib.upload_write

    def spy(handle, data):
        chunks.append(bytes(data))
        original(handle, data)

    monkeypatch.setattr(session._lib, "upload_write", spy)
    return chunks


def test_multipart_files_and_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    with Session() as session:
        chunks = _capture_upload(monkeypatch, session)
        response = session.post(
            "https://example.test/echo",
            data={"field": "value"},
            files={"upload": ("hello.txt", b"hola", "text/plain")},
        )
        sent = _sent_request(response)

        content_type = _header_values(sent["headers"], "content-type")[0]
        assert content_type.startswith("multipart/form-data; boundary=")
        boundary = content_type.split("boundary=", 1)[1]
        # Multipart is streamed through the upload pipe, never base64-encoded
        # into the request JSON.
        assert sent["body_b64"] == ""
        assert sent["body_upload"].isdigit()
        body = b"".join(chunks)
        assert sent["content_length"] == len(body)

        assert f"--{boundary}".encode() in body
        assert b'name="field"' in body and b"value" in body
        assert b'filename="hello.txt"' in body
        assert b"Content-Type: text/plain" in body
        assert body.rstrip().endswith(f"--{boundary}--".encode())


def test_multipart_guesses_content_type_and_reads_files(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "note.json"
    path.write_bytes(b'{"ok":true}')

    with Session() as session, open(path, "rb") as handle:
        chunks = _capture_upload(monkeypatch, session)
        response = session.post(
            "https://example.test/echo",
            files={"doc": handle},
        )
        sent = _sent_request(response)
        body = b"".join(chunks)

        assert sent["content_length"] == len(body)
        assert b'filename="note.json"' in body
        assert b"Content-Type: application/json" in body
        assert b'{"ok":true}' in body


def _spy_upload_release(
    monkeypatch: pytest.MonkeyPatch, session: Session
) -> list:
    released: list = []
    original = session._lib.upload_release

    def spy(handle):
        released.append(handle)
        original(handle)

    monkeypatch.setattr(session._lib, "upload_release", spy)
    return released


def test_upload_handle_is_owned_by_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a successful request the native response owns the upload pipe.

    The Python side must not release it in its ``finally``: the transport may
    still be draining the HTTP/1 write loop when the headers arrive, and a
    premature release races the producer (seen as a flaky 307 redirect).
    """

    with Session() as session:
        released = _spy_upload_release(monkeypatch, session)
        response = session.post(
            "https://example.test/echo",
            files={"upload": ("hello.txt", b"hola")},
        )
        sent = _sent_request(response)

        assert sent.get("body_upload")
        assert released == []

        response.close()
        # Native response_close owns the handle; the Python layer never frees
        # it a second time.
        assert released == []


def test_upload_handle_released_when_request_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with Session() as session:
        released = _spy_upload_release(monkeypatch, session)

        with pytest.raises(DamnedTimeout):
            session.post(
                "https://example.test/mock-timeout",
                files={"upload": ("hello.txt", b"hola")},
            )

        assert len(released) == 1


def test_basic_auth_and_per_request_cookies() -> None:
    with Session() as session:
        response = session.get(
            "https://example.test/echo",
            auth=("user", "pw"),
            cookies={"k": "v"},
        )
        sent = _sent_request(response)

        assert _header_values(sent["headers"], "authorization") == [
            "Basic dXNlcjpwdw=="
        ]
        assert _header_values(sent["headers"], "cookie") == ["k=v"]


def test_retries_connect_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    calls: list = []

    def fake_once(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        calls.append(url)
        if len(calls) < 3:
            raise DamnedConnectError("connection refused")
        return Response(200, [], b"ok", url, "HTTP/1.1")

    session = Session()
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    response = session.get("https://example.test/flaky", retries=2)

    assert response.status_code == 200
    assert len(calls) == 3

    calls.clear()
    with pytest.raises(DamnedConnectError):
        session.get("https://example.test/dead", retries=1)
    assert len(calls) == 2


def test_post_is_not_retried_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list = []

    def fake_once(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        calls.append(method)
        raise DamnedTimeout("timed out")

    session = Session()
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    with pytest.raises(DamnedTimeout):
        session.post("https://example.test/pay", data={"x": "1"}, retries=3)

    assert calls == ["POST"]


def test_retry_does_not_replay_non_seekable_upload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list = []

    def fake_once(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        calls.append(method)
        raise DamnedConnectError("connection refused")

    class Source:
        def __init__(self) -> None:
            self.pos = 0

        def read(self, size: int) -> bytes:
            if self.pos:
                return b""
            self.pos = 1
            return b"payload"

    session = Session()
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    with pytest.raises(DamnedConnectError):
        session.post(
            "https://example.test/upload",
            files={"file": ("once.bin", Source(), "application/octet-stream")},
            retries=2,
        )

    assert calls == ["POST"]


def test_solver_does_not_replay_non_seekable_upload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from damned.models import Response

    calls: list = []
    solved: list = []

    def fake_once(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        calls.append(method)
        return Response(
            403,
            [("cf-mitigated", "challenge")],
            b"<html>Just a moment...</html>",
            url,
            "HTTP/2.0",
        )

    class Source:
        def read(self, size: int) -> bytes:
            return b""

    def solver(challenge):  # noqa: ANN001, ANN202
        solved.append(challenge)
        return {"cookies": {"cf_clearance": "abc"}}

    session = Session(solver=solver)
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    response = session.post(
        "https://example.test/upload",
        files={"file": ("once.bin", Source(), "application/octet-stream")},
    )

    assert response.status_code == 403
    assert calls == ["POST"]
    assert solved == []


def test_cross_host_redirect_does_not_leak_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    seen: list = []

    def fake_once(self, method, url, *, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        seen.append((url, list(headers or [])))
        if url.startswith("https://a.test/"):
            return Response(
                302, [("location", "https://b.test/next")], b"", url, "HTTP/1.1"
            )
        return Response(200, [], b"ok", url, "HTTP/1.1")

    session = Session()
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))

    session.get(
        "https://a.test/start",
        headers={"authorization": "Bearer secret", "cookie": "hand=1", "x-keep": "1"},
    )

    assert len(seen) == 2
    second_headers = {name.lower(): value for name, value in seen[1][1]}
    assert "authorization" not in second_headers
    assert "cookie" not in second_headers
    assert second_headers.get("x-keep") == "1"


# ---------------------------------------------------------------------------
# per-hop redirect header coherence and per-request impersonation
# ---------------------------------------------------------------------------
def _capture_redirect(monkeypatch: pytest.MonkeyPatch, location: str, status: int = 302):
    from damned.models import Response

    seen: list = []

    def fake_once(self, method, url, *, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        seen.append((method, url, list(headers or []), data, dict(kwargs)))
        if len(seen) == 1:
            return Response(status, [("location", location)], b"", url, "HTTP/1.1")
        return Response(200, [], b"ok", url, "HTTP/1.1")

    session = Session(impersonate="chrome_133")
    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))
    return session, seen


def test_same_origin_redirect_sets_referer_and_fetch_site(monkeypatch: pytest.MonkeyPatch) -> None:
    session, seen = _capture_redirect(monkeypatch, "/next?x=1#frag")
    session.get(
        "https://example.test/dir/page?a=b#frag",
        headers={"authorization": "Bearer keep", "sec-fetch-user": "?1"},
    )

    assert len(seen) == 2
    method, url, pairs, _, kwargs = seen[1]
    headers = {name.lower(): value for name, value in pairs}
    assert method == "GET"
    assert url == "https://example.test/next?x=1#frag"
    assert headers["referer"] == "https://example.test/dir/page?a=b"
    assert headers["sec-fetch-site"] == "same-origin"
    assert "sec-fetch-user" not in headers
    assert "sec-fetch-user" in kwargs["omit_headers"]
    # Same-origin keeps credentials.
    assert headers["authorization"] == "Bearer keep"


def test_cross_origin_redirect_strips_credentials_and_origins_referer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session, seen = _capture_redirect(monkeypatch, "https://b.test/landing")
    session.get(
        "https://a.test/private/path?token=secret",
        headers={
            "authorization": "Bearer secret",
            "cookie": "hand=1",
            "origin": "https://a.test",
            "x-keep": "1",
        },
    )

    _, _, pairs, _, kwargs = seen[1]
    headers = {name.lower(): value for name, value in pairs}
    assert headers["referer"] == "https://a.test"
    assert headers["sec-fetch-site"] == "cross-site"
    assert "authorization" not in headers
    assert "cookie" not in headers
    assert "origin" not in headers
    assert headers["x-keep"] == "1"
    assert "sec-fetch-user" in kwargs["omit_headers"]


def test_same_site_redirect_uses_same_site(monkeypatch: pytest.MonkeyPatch) -> None:
    session, seen = _capture_redirect(monkeypatch, "https://app.example.test/next")
    session.get("https://www.example.test/start")

    _, _, pairs, _, _ = seen[1]
    headers = {name.lower(): value for name, value in pairs}
    assert headers["sec-fetch-site"] == "same-site"
    assert headers["referer"] == "https://www.example.test"


def test_307_preserves_method_body_and_sets_cross_origin_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session, seen = _capture_redirect(monkeypatch, "https://b.test/upload", status=307)
    session.post(
        "https://a.test/start",
        data=b"payload",
        headers={"content-type": "text/plain", "origin": "https://a.test"},
    )

    method, _, pairs, data, _ = seen[1]
    headers = {name.lower(): value for name, value in pairs}
    assert method == "POST"
    assert data == b"payload"
    assert headers["content-type"] == "text/plain"
    assert headers["origin"] == "https://b.test"
    assert headers["referer"] == "https://a.test"


def test_303_post_becomes_get_and_drops_body_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    session, seen = _capture_redirect(monkeypatch, "/done", status=303)
    session.post(
        "https://example.test/start",
        data=b"payload",
        headers={"content-type": "application/json", "content-length": "7"},
    )

    method, _, pairs, data, _ = seen[1]
    headers = {name.lower(): value for name, value in pairs}
    assert method == "GET"
    assert data == b""
    assert "content-type" not in headers
    assert "content-length" not in headers
    assert "origin" not in headers


def test_per_request_impersonate_uses_cached_alternate_handle(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list = []

    with Session(impersonate="chrome_133") as session:
        original_new = session._lib.session_new
        original_close = session._lib.session_close
        closed: list = []

        def tracking_new(config):
            created.append(config.get("profile"))
            return original_new(config)

        def tracking_close(handle):
            closed.append(handle)
            return original_close(handle)

        monkeypatch.setattr(session._lib, "session_new", tracking_new)
        monkeypatch.setattr(session._lib, "session_close", tracking_close)

        session.get("https://example.test/echo", impersonate="firefox_120")
        session.get("https://example.test/echo", impersonate="firefox_120")
        session.get("https://example.test/echo")

        # Alternate profiles are created once and cached; the session default
        # handle is used for requests without an override.
        assert created == ["firefox_120"]
        assert len(session._alt_handles) == 1

    assert len(closed) >= 2


def test_session_verify_path_sets_ca_cert(tmp_path) -> None:
    bundle = tmp_path / "ca.pem"
    bundle.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")

    with Session(impersonate="chrome_133", verify=str(bundle)) as session:
        assert session.verify is True
        assert session.ca_cert == str(bundle)
        assert session._base_config["ca_cert"] == str(bundle)

    with Session(impersonate="chrome_133", verify=False) as session:
        assert session.verify is False
        assert session.ca_cert is None
        assert session._base_config["ca_cert"] == ""


def test_session_cookies_init_and_persistence(tmp_path) -> None:
    path = tmp_path / "jar.txt"
    with Session(impersonate="chrome_133", cookies={"a": "1"}) as session:
        assert session.cookies.get_dict() == {"a": "1"}
        session.cookies.set("b", "2", domain="example.com", path="/")
        session.save_cookies(path)

    with Session(impersonate="chrome_133") as restored:
        assert restored.load_cookies(path) == 2
        assert restored.cookies.get("a") == "1"
        assert restored.cookies.get("b", domain="example.com") == "2"



# ---------------------------------------------------------------------------
# curl_cffi parity: proxies, content/referer, live session headers
# ---------------------------------------------------------------------------
def test_proxies_dict_and_rotation() -> None:
    session = Session(
        impersonate="chrome_133",
        proxies={"https": ["http://p1:8080", "http://p2:8080"], "http": "http://plain:8080"},
    )
    with session:
        first = _sent_request(session.get("https://example.com/echo"))
        second = _sent_request(session.get("https://example.com/echo"))
        third = _sent_request(session.get("http://example.com/echo"))
        assert [first["proxy"], second["proxy"], third["proxy"]] == [
            "http://p1:8080",
            "http://p2:8080",
            "http://plain:8080",
        ]

        # Per-request proxy wins over the session's proxies.
        fourth = _sent_request(
            session.get(
                "https://example.com/echo",
                proxy="socks5://user:pass@127.0.0.1:1080",
            )
        )
        assert fourth["proxy"] == "socks5://user:pass@127.0.0.1:1080"

        # Per-request proxies mapping wins as well.
        fifth = _sent_request(
            session.get("https://example.com/echo", proxies={"https": "http://req:9"})
        )
        assert fifth["proxy"] == "http://req:9"


def test_session_proxy_pool_rotates_once_per_request() -> None:
    with Session(impersonate="chrome_133", proxy=["http://p1:1", "http://p2:2"]) as session:
        first = _sent_request(session.get("https://example.com/echo"))
        second = _sent_request(session.get("https://example.com/echo"))
        assert first["proxy"] == "http://p1:1"
        assert second["proxy"] == "http://p2:2"


def test_live_session_headers_update_and_delete() -> None:
    with Session(impersonate="chrome_133", headers={"x-init": "1"}) as session:
        first = _sent_request(session.get("https://example.com/echo"))
        assert dict(first["headers"])["x-init"] == "1"

        session.headers.update({"X-Live": "2", "x-init": "changed"})
        second = _sent_request(session.get("https://example.com/echo"))
        headers = dict(second["headers"])
        assert headers["x-init"] == "changed"
        assert headers["X-Live"] == "2"

        del session.headers["x-init"]
        third = _sent_request(session.get("https://example.com/echo"))
        assert "x-init" not in dict(third["headers"])

        # Per-request headers still win over session headers, without
        # duplicating the header line.
        fourth = _sent_request(
            session.get("https://example.com/echo", headers={"X-Live": "req"})
        )
        values = _header_values(fourth["headers"], "x-live")
        assert values == ["req"]


def test_content_and_referer_shorthands() -> None:
    with Session(impersonate="chrome_133") as session:
        sent = _sent_request(
            session.post(
                "https://example.com/echo",
                content=b"raw-bytes",
                referer="https://example.com/source",
                headers={"content-type": "application/octet-stream"},
            )
        )
        assert base64.b64decode(sent["body_b64"]) == b"raw-bytes"
        assert dict(sent["headers"])["referer"] == "https://example.com/source"

        with pytest.raises(ValueError):
            session.post("https://example.com/echo", data=b"a", content=b"b")


def test_session_level_redirect_and_retry_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    from damned.models import Response

    def always_redirect(self, method, url, headers=None, data=None, **kwargs):  # noqa: ANN001, ANN202
        return Response(302, [("location", "/again")], b"", url, "HTTP/1.1")

    with Session(
        impersonate="chrome_133", max_redirects=1, retries=1, retry_delay=0
    ) as session:
        monkeypatch.setattr(session, "_request_once", always_redirect.__get__(session))
        assert session.max_redirects == 1
        assert session.retries == 1

        # Session max_redirects is used when the request does not pass one.
        with pytest.raises(DamnedRedirectError):
            session.get("https://example.com/start")

        # allow_redirects=False still returns the 3xx hop.
        response = session.get("https://example.com/start", allow_redirects=False)
        assert response.status_code == 302


def test_http3_version_aliases_reach_the_bridge() -> None:
    with Session(http_version="h3") as session:
        assert session.http_version == "3"
        response = session.get("https://example.test/echo")
        assert _sent_request(response)["http_version"] == "3"

        response = session.get("https://example.test/echo", http_version="http/3-only")
        assert _sent_request(response)["http_version"] == "3only"

    with Session(http_version="http/3.0") as session:
        assert session.http_version == "3"
