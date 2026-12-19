"""Unit tests that do not need the native library."""

from __future__ import annotations

import struct
import sys
import threading
import time
from pathlib import Path

import pytest

# Allow running the tests from the repository root, not just from python/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from damned._ffi import _decode_meta
from damned.exceptions import (
    HTTPError,
    DamnedCancelled,
    DamnedConnectError,
    DamnedError,
    DamnedProxyError,
    DamnedRedirectError,
    DamnedTimeout,
    DamnedTLSError,
    error_from_message,
    error_from_payload,
    parse_error,
)
from damned.models import CaseInsensitiveHeaders, Response
from damned.session import (
    CookieJar,
    Session,
    _apply_params,
    _CancelScope,
    _encode_body,
    _FileSegment,
    _headers_to_pairs,
    _normalize_http_version,
    _split_timeout,
    _StreamBody,
)
from damned.solver import (
    Challenge,
    Solution,
    as_solver,
    detect_challenge,
    normalize_solution,
)


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("timeout: deadline exceeded", DamnedTimeout),
        ("kind: timeout ...", DamnedTimeout),
        ("connect: connection refused", DamnedConnectError),
        ("tls: bad certificate", DamnedTLSError),
        ("proxy: tunnel failed", DamnedProxyError),
        ("too_many_redirects: 11 > 10", DamnedRedirectError),
        ("kind: too_many_redirects", DamnedRedirectError),
        ("invalid_url: no scheme", DamnedError),
        ("read: unexpected EOF", DamnedError),
        ("cancelled: caller aborted", DamnedCancelled),
        ("already connected", DamnedError),  # no word-boundary match
        ("", DamnedError),
    ],
)
def test_error_mapping(message: str, expected: type) -> None:
    error = error_from_message(message, url="https://example.test/")
    assert isinstance(error, expected)
    assert error.url == "https://example.test/"


def test_parse_json_error_payload() -> None:
    payload = parse_error(
        '{"kind":"tls","msg":"bad certificate","url":"https://example.test/"}'
    )
    assert payload.kind == "tls"
    assert payload.msg == "bad certificate"
    assert payload.url == "https://example.test/"

    error = error_from_payload(
        '{"kind":"proxy","msg":"tunnel refused","url":""}',
        url="https://fallback.test/",
    )
    assert isinstance(error, DamnedProxyError)
    assert error.message == "tunnel refused"
    assert error.kind == "proxy"
    assert error.url == "https://fallback.test/"


def test_parse_invalid_json_falls_back_to_plain_message() -> None:
    payload = parse_error("{not json")
    assert payload.kind == ""
    assert payload.msg == "{not json"
    assert payload.url == ""

    error = error_from_payload("{not json")
    assert isinstance(error, DamnedError)
    assert error.message == "{not json"

    # Legacy plain-text errors are still classified.
    legacy = error_from_payload("timeout: deadline exceeded")
    assert isinstance(legacy, DamnedTimeout)
    assert legacy.kind == "timeout"


def test_empty_error_payload_means_no_error() -> None:
    assert parse_error("") == ("", "", "")
    assert parse_error('{"kind":"","msg":""}') == ("", "", "")


def test_http_error_keeps_response() -> None:
    response = Response(404, [], b"nope", "https://example.test/x")
    with pytest.raises(HTTPError) as caught:
        response.raise_for_status()
    assert caught.value.response is response
    assert "404" in str(caught.value)


def test_headers_order_case_and_multi_value() -> None:
    headers = CaseInsensitiveHeaders(
        [("X-A", "1"), ("x-b", "2"), ("X-A", "3")]
    )
    assert headers.get_all("x-a") == ["1", "3"]
    assert headers["X-A"] == "1, 3"
    assert headers["X-B"] == "2"
    assert list(headers) == ["X-A", "x-b"]
    assert len(headers) == 2
    assert list(headers.items()) == [("X-A", "1"), ("x-b", "2"), ("X-A", "3")]
    assert headers.to_list() == [("X-A", "1"), ("x-b", "2"), ("X-A", "3")]
    assert headers.as_dict() == {"X-A": "1, 3", "x-b": "2"}


def test_headers_drop_none_values() -> None:
    headers = CaseInsensitiveHeaders({"a": None, "b": "2"})
    assert headers.to_list() == [("b", "2")]


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _meta_fields() -> list:
    return [
        "https://example.test/final",
        "HTTP/2.0",
        "TLS 1.3",
        "TLS_AES_128_GCM_SHA256",
        "h2",
        "example.test",
        "ja3hash",
        "chrome_155",
    ]


def _v2_meta(
    *,
    status: int = 200,
    headers=None,
    fields=None,
    resumed: int = 0,
    ech: int = 0,
    eof: bool = False,
    error: str = "",
) -> bytes:
    flags = 4 | (1 if eof else 0) | (2 if error else 0)
    out = bytearray([flags])
    out += struct.pack("<i", status)
    tokens = []
    for name, value in headers or []:
        tokens.extend((name.encode("latin-1"), value.encode("latin-1")))
    header_blob = b"\x00".join(tokens)
    out += _u32(len(header_blob)) + header_blob
    field_values = fields if fields is not None else _meta_fields()
    field_blob = b"\x00".join(value.encode("utf-8") for value in field_values)
    out += _u32(len(field_blob)) + field_blob
    out += bytes((resumed, ech))
    if error:
        encoded = error.encode("utf-8")
        out += _u32(len(encoded)) + encoded
    return bytes(out)


def _v1_meta(
    *,
    status: int = 200,
    headers=None,
    fields=None,
    resumed: int = 0,
    ech: int = 0,
    eof: bool = False,
    error: str = "",
) -> bytes:
    flags = (1 if eof else 0) | (2 if error else 0)
    out = bytearray([flags])
    out += struct.pack("<i", status)
    pairs = list(headers or [])
    out += _u32(len(pairs))
    for name, value in pairs:
        for raw in (name.encode("latin-1"), value.encode("latin-1")):
            out += _u32(len(raw)) + raw
    for value in fields if fields is not None else _meta_fields():
        raw = value.encode("utf-8")
        out += _u32(len(raw)) + raw
    out += bytes((resumed, ech))
    if error:
        raw = error.encode("utf-8")
        out += _u32(len(raw)) + raw
    return bytes(out)


def test_decode_meta_v2_blob_format() -> None:
    raw = _v2_meta(
        headers=[("x-a", "1"), ("set-cookie", "a=b")],
        resumed=1,
        ech=1,
        eof=True,
    )
    meta = _decode_meta(raw, 0, len(raw))

    assert meta["status"] == 200
    assert meta["headers"] == [("x-a", "1"), ("set-cookie", "a=b")]
    assert meta["url"] == "https://example.test/final"
    assert meta["proto"] == "HTTP/2.0"
    assert meta["conn"]["tls_version"] == "TLS 1.3"
    assert meta["conn"]["alpn"] == "h2"
    assert meta["conn"]["profile"] == "chrome_155"
    assert meta["conn"]["resumed"] is True
    assert meta["conn"]["ech"] is True
    assert meta["eof"] is True


def test_decode_meta_v1_length_prefixed_format() -> None:
    raw = _v1_meta(headers=[("x-a", "1")], eof=True)
    meta = _decode_meta(raw, 0, len(raw))

    assert meta["status"] == 200
    assert meta["headers"] == [("x-a", "1")]
    assert meta["url"] == "https://example.test/final"
    assert meta["proto"] == "HTTP/2.0"
    assert meta["conn"]["cipher_suite"] == "TLS_AES_128_GCM_SHA256"
    assert meta["conn"]["resumed"] is False
    assert meta["conn"]["ech"] is False
    assert meta["eof"] is True


def test_decode_meta_v2_error() -> None:
    raw = _v2_meta(error="boom")
    meta = _decode_meta(raw, 0, len(raw))

    assert meta["error"] == "boom"
    assert meta["eof"] is False


def test_response_text_uses_charset() -> None:
    response = Response(
        200,
        [("content-type", "text/plain; charset=latin-1")],
        "café".encode("latin-1"),
        "https://example.test/",
    )
    assert response.text == "café"
    assert response.encoding == "latin-1"

    unknown = Response(
        200,
        [("content-type", "text/plain; charset=not-a-codec")],
        b"hello",
    )
    assert unknown.encoding == "utf-8"
    assert unknown.text == "hello"


def test_params_and_bodies() -> None:
    assert (
        _apply_params("https://example.test/a?x=1", {"b": [2, 3]})
        == "https://example.test/a?x=1&b=2&b=3"
    )
    assert _apply_params("https://example.test/a", None) == "https://example.test/a"

    body, content_type = _encode_body({"a": "1"}, None)
    assert body == b"a=1"
    assert content_type == "application/x-www-form-urlencoded"

    body, content_type = _encode_body(None, {"a": "ñ"})
    assert body == '{"a": "ñ"}'.encode("utf-8")
    assert content_type == "application/json"

    body, content_type = _encode_body("texto", None)
    assert body == b"texto"
    assert content_type is None

    with pytest.raises(ValueError):
        _encode_body({"a": 1}, {"b": 2})


def test_header_pairs_keep_order_and_expand_lists() -> None:
    pairs = _headers_to_pairs({"B": "2", "a": ["1", "3"], "C": None})
    assert pairs == [("B", "2"), ("a", "1"), ("a", "3")]


def test_cookie_jar_domain_path_secure_and_expiry() -> None:
    jar = CookieJar()
    jar.set_from_set_cookie(
        "a=1; Domain=.example.com; Path=/",
        "https://sub.example.com/start",
    )
    assert jar.header_for("https://sub.example.com/page") == "a=1"
    assert jar.header_for("https://example.com/page") == "a=1"
    assert jar.header_for("https://other.test/") == ""

    jar.set_from_set_cookie("b=2; Path=/admin", "https://sub.example.com/admin")
    assert jar.header_for("https://sub.example.com/admin/x") == "b=2; a=1"
    assert jar.header_for("https://sub.example.com/public") == "a=1"

    jar.set_from_set_cookie("c=3; Secure", "https://sub.example.com/")
    assert "c=3" not in jar.header_for("http://sub.example.com/")
    assert "c=3" in jar.header_for("https://sub.example.com/")

    jar.set_from_set_cookie(
        "a=gone; Domain=.example.com; Path=/; Max-Age=0",
        "https://sub.example.com/",
    )
    assert "a=gone" not in jar.header_for("https://sub.example.com/")

    jar.set_from_set_cookie(
        "old=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        "https://sub.example.com/",
    )
    assert "old=1" not in jar


def test_cookie_jar_public_api() -> None:
    jar = CookieJar()
    jar["x"] = "1"
    jar.update({"y": "2"})
    assert jar.get("x") == "1"
    assert jar["y"] == "2"
    assert "x" in jar
    assert sorted(jar.keys()) == ["x", "y"]
    assert jar.as_dict() == {"x": "1", "y": "2"}
    jar.clear()
    assert len(jar) == 0


# challenge detection + solver hook
def _challenge_response(status=403, headers=(), body=b"<html>Just a moment...</html>"):
    return Response(
        status,
        list(headers),
        body,
        "https://target.test/page",
        "HTTP/2.0",
    )


def test_detect_challenge_cloudflare() -> None:
    challenge = detect_challenge(_challenge_response())
    assert isinstance(challenge, Challenge)
    assert challenge.kind == "cloudflare"
    assert challenge.url == "https://target.test/page"

    marked = detect_challenge(_challenge_response(200, [("cf-mitigated", "challenge")]))
    assert marked is not None and marked.kind == "cloudflare"


def test_detect_challenge_other_vendors() -> None:
    datadome = detect_challenge(
        _challenge_response(503, body=b"<script>window._pxCaptcha</script> datadome")
    )
    assert datadome is not None and datadome.kind in {"datadome", "perimeterx"}

    akamai = detect_challenge(
        _challenge_response(403, body=b"You don't have permission. Reference&#32;#18.abc")
    )
    assert akamai is not None and akamai.kind == "akamai"


def test_detect_challenge_ignores_real_pages() -> None:
    assert detect_challenge(_challenge_response(200, body=b"<html>Cloudflare docs</html>")) is None
    assert detect_challenge(_challenge_response(404, body=b"not found")) is None
    # A normal 200 page mentioning cloudflare is not a challenge.
    assert detect_challenge(_challenge_response(200, body=b"we use cloudflare")) is None


def test_normalize_solution_shapes() -> None:
    assert normalize_solution(None) is None
    assert normalize_solution("") is None

    explicit = normalize_solution(
        Solution(cookies={"cf_clearance": "a"}, headers={"x-y": "1"})
    )
    assert explicit is not None
    assert explicit.cookies == {"cf_clearance": "a"}
    assert explicit.headers == {"x-y": "1"}

    wrapped = normalize_solution({"cookies": {"k": "v"}, "headers": {}})
    assert wrapped is not None and wrapped.cookies == {"k": "v"}

    flat = normalize_solution({"cf_clearance": "abc"})
    assert flat is not None and flat.cookies == {"cf_clearance": "abc"}

    cookie_header = normalize_solution("cf_clearance=abc; __cf_bm=xyz")
    assert cookie_header is not None
    assert cookie_header.cookies == {"cf_clearance": "abc", "__cf_bm": "xyz"}

    with pytest.raises(TypeError):
        normalize_solution(42)


def test_as_solver_shapes() -> None:
    assert as_solver(None) is None

    class Obj:
        def solve(self, challenge):  # noqa: ANN001, ANN201
            return None

    obj = Obj()
    assert as_solver(obj) is obj

    wrapped = as_solver(lambda challenge: None)
    assert wrapped is not None and wrapped.solve(None) is None

    with pytest.raises(TypeError):
        as_solver("not a solver")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, "auto"),
        ("", "auto"),
        ("auto", "auto"),
        ("1", "1.1"),
        ("h1", "1.1"),
        ("2", "2"),
        ("http/2.0", "2"),
        ("3", "3"),
        ("3.0", "3"),
        ("H3", "3"),
        ("http/3", "3"),
        ("http/3.0", "3"),
        ("3only", "3only"),
        ("h3only", "3only"),
        ("http/3only", "3only"),
        ("http/3-only", "3only"),
    ],
)
def test_normalize_http_version(raw, expected) -> None:
    assert _normalize_http_version(raw) == expected


def test_split_timeout_accepts_number_and_connect_read_pair() -> None:
    assert _split_timeout(None, 10) == (None, 10)
    assert _split_timeout(3.0, 10) == (3.0, 10)
    assert _split_timeout((0.5, 2.5), 10) == (2.5, 0.5)
    with pytest.raises(ValueError):
        _split_timeout((1, 2, 3), 10)


def test_stream_body_blocks_non_seekable_replay() -> None:
    class Source:
        def __init__(self) -> None:
            self.reads = 0

        def read(self, size: int) -> bytes:
            self.reads += 1
            return b"x" if self.reads == 1 else b""

    body = _StreamBody(
        "text/plain", [_FileSegment(Source(), None, None)], None, False
    )
    body.start_attempt()
    with pytest.raises(DamnedError, match="non-seekable"):
        body.start_attempt()


def test_stream_body_replays_seekable_source_from_initial_offset() -> None:
    import io

    stream = io.BytesIO(b"prefix-data")
    stream.seek(7)
    body = _StreamBody(
        "text/plain", [_FileSegment(stream, 7, 4)], 4, True
    )
    body.start_attempt()
    assert b"".join(body.chunks()) == b"data"
    body.start_attempt()
    assert b"".join(body.chunks()) == b"data"


def test_cancel_scope_cancels_active_handles_once() -> None:
    class FakeLib:
        def __init__(self) -> None:
            self.calls: list = []

        def request_cancel(self, handle: int, cancel_id: str) -> None:
            self.calls.append((handle, cancel_id))

    lib = FakeLib()
    scope = _CancelScope()
    assert scope.register(lib, 42, "id-1") is True
    scope.cancel()
    assert lib.calls == [(42, "id-1")]
    assert scope.register(lib, 42, "id-2") is False
    scope.cancel()
    assert lib.calls == [(42, "id-1")]


def _bare_session(**overrides):
    """Session shell with only the proxy-tracking attributes set."""
    session = Session.__new__(Session)
    session._proxy_lock = threading.Lock()
    session._proxy_index = 0
    session.proxy_failover = True
    session.proxy_cooldown = 60.0
    session.proxy_fail_threshold = 2
    session._proxy_health = {}
    for key, value in overrides.items():
        setattr(session, key, value)
    return session


def test_proxy_failover_skips_cooled_down_proxy() -> None:
    session = _bare_session()
    proxies = ["http://a:1", "http://b:2"]

    # Round-robin before any failure.
    assert session._rotate_proxy(proxies) == "http://a:1"
    assert session._rotate_proxy(proxies) == "http://b:2"

    # One failure is below the threshold: still eligible.
    session._note_proxy_result("http://a:1", False)
    assert session._proxy_available("http://a:1", time.monotonic())

    # Second consecutive failure puts it in cooldown.
    session._note_proxy_result("http://a:1", False)
    assert not session._proxy_available("http://a:1", time.monotonic())

    picks = {session._rotate_proxy(proxies) for _ in range(6)}
    assert picks == {"http://b:2"}

    # Cooldown expiry makes it eligible again.
    session._proxy_health["http://a:1"]["until"] = time.monotonic() - 1
    picks = {session._rotate_proxy(proxies) for _ in range(6)}
    assert picks == set(proxies)


def test_proxy_failover_success_resets_failures() -> None:
    session = _bare_session(proxy_fail_threshold=3)
    session._note_proxy_result("http://a:1", False)
    session._note_proxy_result("http://a:1", False)
    session._note_proxy_result("http://a:1", True)
    assert session._proxy_health["http://a:1"]["fails"] == 0
    session._note_proxy_result("http://a:1", False)
    assert session._proxy_available("http://a:1", time.monotonic())


def test_proxy_failover_all_cooling_still_returns_proxy() -> None:
    session = _bare_session(proxy_cooldown=3600)
    for proxy in ("http://a:1", "http://b:2"):
        for _ in range(2):
            session._note_proxy_result(proxy, False)
    # Both in cooldown: rotation must not block or return empty.
    for _ in range(4):
        assert session._rotate_proxy(["http://a:1", "http://b:2"]) in {
            "http://a:1",
            "http://b:2",
        }


def test_proxy_failover_disabled_keeps_round_robin() -> None:
    session = _bare_session(proxy_failover=False)
    for _ in range(2):
        session._note_proxy_result("http://a:1", False)
    assert session._proxy_health == {}
    picks = [session._rotate_proxy(["http://a:1", "http://b:2"]) for _ in range(4)]
    assert picks == [
        "http://a:1",
        "http://b:2",
        "http://a:1",
        "http://b:2",
    ]


def test_proxy_health_snapshot() -> None:
    session = _bare_session()
    session._note_proxy_result("http://a:1", False)
    health = session.proxy_health()
    assert health["http://a:1"]["fails"] == 1
    assert health["http://a:1"]["cooldown_remaining"] == 0.0
