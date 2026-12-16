"""Synchronous :class:`Session` and the per-session cookie jar."""

from __future__ import annotations

import base64
import json as _json
import mimetypes
import os
import stat
import threading
import time
import uuid
from collections.abc import Mapping
from datetime import timedelta
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

from ._ffi import _Lib, get_lib
from .cookies import CookieJar, registrable_domain
from .diagnose import DEFAULT_DIAGNOSE_URL, Diagnosis, diagnose_payload
from .exceptions import (
    DamnedCancelled,
    DamnedConnectError,
    DamnedError,
    DamnedRedirectError,
    DamnedTimeout,
    error_from_payload,
)
from .models import Response
from .solver import Challenge, Solution, as_solver, detect_challenge, normalize_solution

__all__ = ["Session", "CookieJar"]

_HeaderPairs = List[Tuple[str, str]]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _headers_to_pairs(headers: Any) -> _HeaderPairs:
    """Normalize a dict / list of pairs to an ordered list of pairs.

    Python dicts keep insertion order, which is exactly what the fingerprint
    needs.  Never sort and never deduplicate.
    """

    if headers is None:
        return []
    if hasattr(headers, "to_list"):
        source = headers.to_list()
    elif isinstance(headers, Mapping):
        source = headers.items()
    else:
        source = headers
    pairs: _HeaderPairs = []
    for name, value in source:
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            for item in value:
                if item is not None:
                    pairs.append((str(name), str(item)))
        else:
            pairs.append((str(name), str(value)))
    return pairs


def _has_header(headers: Any, wanted: str) -> bool:
    wanted = wanted.lower()
    if hasattr(headers, "to_list"):
        headers = headers.to_list()
    if isinstance(headers, Mapping):
        return any(str(key).lower() == wanted for key in headers)
    for name, _ in headers or ():
        if str(name).lower() == wanted:
            return True
    return False


def _apply_params(url: str, params: Any) -> str:
    if not params:
        return url
    if isinstance(params, bytes):
        query = params.decode("utf-8", "replace")
    elif isinstance(params, str):
        query = params
    else:
        query = urlencode(params, doseq=True)
    if not query:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        # Let the native layer report invalid_url.
        return url
    combined = "&".join(part for part in (parts.query, query) if part)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, combined, parts.fragment))


_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


def _url_origin(url: str) -> str:
    """``scheme://host[:port]`` with default ports omitted; "" if invalid."""

    try:
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    if not scheme or not host:
        return ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port is not None and not default:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def _url_authority(url: str) -> str:
    """``host[:port]`` with default ports omitted (the HTTP Host authority)."""

    try:
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port is not None and not default:
        return f"{host}:{port}"
    return host


def _fetch_site(from_url: str, to_url: str) -> str:
    if _url_origin(from_url) and _url_origin(from_url) == _url_origin(to_url):
        return "same-origin"
    try:
        a, b = urlsplit(from_url), urlsplit(to_url)
    except ValueError:
        return "cross-site"
    if (
        (a.scheme or "").lower() == (b.scheme or "").lower()
        and a.hostname
        and b.hostname
        and registrable_domain(a.hostname) == registrable_domain(b.hostname)
    ):
        return "same-site"
    return "cross-site"


def _referer_for(current_url: str, next_url: str) -> str:
    """Referer a browser sends under the default strict-origin-when-cross-origin policy."""

    try:
        parts = urlsplit(current_url)
    except ValueError:
        return ""
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return ""
    if _url_origin(current_url) != _url_origin(next_url):
        return _url_origin(current_url)
    authority = _url_authority(current_url)
    return urlunsplit((scheme, authority, parts.path or "/", parts.query, ""))


def _set_header(pairs: _HeaderPairs, name: str, value: str) -> _HeaderPairs:
    low = name.lower()
    out: _HeaderPairs = []
    placed = False
    for key, val in pairs:
        if key.lower() == low:
            if not placed:
                out.append((name, value))
                placed = True
            continue
        out.append((key, val))
    if not placed:
        out.append((name, value))
    return out


def _drop_headers(pairs: _HeaderPairs, *names: str) -> _HeaderPairs:
    wanted = {name.lower() for name in names}
    return [(key, val) for key, val in pairs if key.lower() not in wanted]


def _profile_uses_fetch_headers(profile: str) -> bool:
    """Whether the profile's default headers include Sec-Fetch-* navigation fields."""

    key = str(profile or "").strip().lower().replace("-", "_")
    families = ("chrome", "firefox", "safari", "opera", "brave", "edge")
    if key in families or key in ("ios", "ipad", "default"):
        return True
    return key.startswith(families)


def _basic_auth(auth: Any) -> str:
    if isinstance(auth, (tuple, list)) and len(auth) == 2:
        user, password = str(auth[0]), str(auth[1])
    elif isinstance(auth, str):
        user, _, password = auth.partition(":")
    else:
        raise TypeError("auth must be a (user, password) tuple or 'user:password'")
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return "Basic " + token


def _cookie_pairs(cookies: Any) -> List[Tuple[str, str]]:
    if not cookies:
        return []
    if isinstance(cookies, CookieJar):
        return list(cookies.items())
    if isinstance(cookies, Mapping):
        return [(str(name), str(value)) for name, value in cookies.items()]
    return [(str(name), str(value)) for name, value in cookies]


def _cookie_header(pairs: List[Tuple[str, str]]) -> str:
    return "; ".join(f"{name}={value}" for name, value in pairs)


def _clean_disposition(value: str) -> str:
    return str(value).replace('"', "%22").replace("\r", "").replace("\n", "")


# ---------------------------------------------------------------------------
# streaming uploads
# ---------------------------------------------------------------------------
_UPLOAD_CHUNK = 64 * 1024


class _FileSegment:
    __slots__ = ("source", "start", "remaining")

    def __init__(self, source: Any, start: Optional[int], remaining: Optional[int]) -> None:
        # remaining is kept for inspection/tests; reads stop at EOF.
        self.source = source
        self.start = start
        self.remaining = remaining


class _StreamBody:
    """Multipart/raw body streamed in chunks through a native upload pipe.

    ``segments`` holds literal bytes and ``_FileSegment`` objects. File-like
    sources are never read into memory: the producer thread reads at most
    ``_UPLOAD_CHUNK`` bytes at a time and blocks when the transport is slow.
    """

    def __init__(
        self,
        content_type: str,
        segments: List[Any],
        content_length: Optional[int],
        replayable: bool,
    ) -> None:
        self.content_type = content_type
        self._segments = segments
        self.content_length = content_length
        self.replayable = replayable
        self._attempts = 0
        self._lock = threading.Lock()

    def start_attempt(self) -> None:
        with self._lock:
            if self._attempts > 0 and not self.replayable:
                raise DamnedError(
                    "cannot replay a non-seekable streaming upload (redirect/retry)"
                )
            self._attempts += 1

    def chunks(self) -> Iterator[bytes]:
        for segment in self._segments:
            if isinstance(segment, (bytes, bytearray, memoryview)):
                if segment:
                    yield bytes(segment)
                continue
            source = segment.source
            if segment.start is not None:
                source.seek(segment.start)
            while True:
                chunk = source.read(_UPLOAD_CHUNK)
                if not chunk:
                    break
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                yield bytes(chunk)


class _UploadRun:
    """One producer-thread attempt for a :class:`_StreamBody`."""

    def __init__(self, lib: Any, handle: int, body: _StreamBody) -> None:
        self._lib = lib
        self._handle = handle
        self._body = body
        self.error: Optional[BaseException] = None
        self._lock = threading.Lock()
        self._ended = False
        self._thread = threading.Thread(
            target=self._pump, name="damned-upload", daemon=True
        )
        self._thread.start()

    def _end(self, failed: bool = False, message: str = "") -> None:
        with self._lock:
            if self._ended:
                return
            self._ended = True
        try:
            if failed:
                self._lib.upload_fail(self._handle, message or "upload failed")
            else:
                self._lib.upload_close(self._handle)
        except Exception:
            pass

    def _pump(self) -> None:
        try:
            for chunk in self._body.chunks():
                view = memoryview(chunk)
                for offset in range(0, len(view), _UPLOAD_CHUNK):
                    self._lib.upload_write(
                        self._handle, bytes(view[offset : offset + _UPLOAD_CHUNK])
                    )
        except BaseException as exc:  # aborting the request closes the pipe
            self.error = exc
            self._end(True, str(exc))
        else:
            self._end(False)

    def abort(self) -> None:
        self._end(False)

    def finish(self, timeout: float = 5.0) -> None:
        self._thread.join(timeout)
        if self._thread.is_alive():
            # The transport stopped reading (early response/error): close the
            # writer to unblock the producer thread.
            self.abort()
            self._thread.join(1.0)

class _CancelScope:
    """Cancellation token shared by one user request and its native hops.

    A native request registers its session handle under a fresh ``cancel_id``.
    Cancelling the scope calls ``damned_request_cancel`` for every active hop, so
    an in-flight request (including a blocking body read) is aborted at once.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancelled = False
        self._active: Dict[str, Tuple[Any, int]] = {}

    @property
    def cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    def register(self, lib: Any, native_handle: int, cancel_id: str) -> bool:
        with self._lock:
            if self._cancelled:
                return False
            self._active[cancel_id] = (lib, native_handle)
            return True

    def unregister(self, cancel_id: str) -> None:
        with self._lock:
            self._active.pop(cancel_id, None)

    def cancel(self) -> None:
        with self._lock:
            if self._cancelled:
                return
            self._cancelled = True
            active = list(self._active.items())
        for cancel_id, (lib, native_handle) in active:
            try:
                lib.request_cancel(native_handle, cancel_id)
            except Exception:
                pass


def _body_replayable(body: Any) -> bool:
    if isinstance(body, _StreamBody):
        return body.replayable
    return True


def _split_timeout(
    value: Any, default_connect: Any
) -> Tuple[Any, Any]:
    """Return ``(read_timeout, connect_timeout)`` from a number or pair."""

    if isinstance(value, (tuple, list)):
        if len(value) != 2:
            raise ValueError("timeout tuple must be (connect, read)")
        return value[1], value[0]
    if value is None:
        return None, default_connect
    return value, default_connect


def _inspect_upload_source(source: Any) -> Tuple[Optional[int], Optional[int], bool]:
    """Return (start_offset, remaining_bytes, seekable) for a file-like source."""

    start: Optional[int] = None
    remaining: Optional[int] = None
    seekable = False
    try:
        if hasattr(source, "tell"):
            start = int(source.tell())
        if hasattr(source, "seek") and start is not None:
            seekable = True
        if hasattr(source, "getbuffer"):
            remaining = max(0, source.getbuffer().nbytes - (start or 0))
        elif hasattr(source, "fileno"):
            mode = getattr(source, "mode", "")
            if isinstance(mode, str) and "b" in mode:
                st = os.fstat(source.fileno())
                if stat.S_ISREG(st.st_mode):
                    remaining = max(0, st.st_size - (start or 0))
    except Exception:
        remaining = None
    return start, remaining, seekable


class _MultipartBuilder:
    def __init__(self, data: Any, files: Any) -> None:
        self.boundary = "----damned" + uuid.uuid4().hex
        self.content_type = f"multipart/form-data; boundary={self.boundary}"
        self.segments: List[Any] = []
        self.content_length: Optional[int] = 0
        self.replayable = True

        if data:
            fields = (
                [(str(k), str(v)) for k, v in data.items()]
                if isinstance(data, Mapping)
                else [(str(k), str(v)) for k, v in data]
            )
            for name, value in fields:
                self._add_bytes(
                    (
                        f"--{self.boundary}\r\n"
                        f'Content-Disposition: form-data; name="{_clean_disposition(name)}"'
                        "\r\n\r\n"
                    ).encode("utf-8")
                )
                self._add_bytes(value.encode("utf-8"))
                self._add_bytes(b"\r\n")

        source = list(files.items()) if isinstance(files, Mapping) else list(files)
        for name, spec in source:
            self._add_file(str(name), spec)

        self._add_bytes(f"--{self.boundary}--\r\n".encode("utf-8"))

    def _add_bytes(self, value: bytes) -> None:
        if not value:
            return
        if self.content_length is not None:
            self.content_length += len(value)
        self.segments.append(value)

    def _add_source(self, source: Any) -> None:
        if isinstance(source, str):
            source = source.encode("utf-8")
        if isinstance(source, (bytes, bytearray, memoryview)):
            self._add_bytes(bytes(source))
            return
        start, remaining, seekable = _inspect_upload_source(source)
        if not seekable:
            self.replayable = False
        self.segments.append(_FileSegment(source, start, remaining))
        if remaining is None:
            self.content_length = None
        elif self.content_length is not None:
            self.content_length += remaining

    def _add_file(self, field: str, spec: Any) -> None:
        filename: Optional[str] = None
        content_type: Optional[str] = None

        if hasattr(spec, "read"):
            source = spec
            filename = os.path.basename(getattr(spec, "name", "") or field)
        elif isinstance(spec, (tuple, list)):
            if len(spec) < 2:
                raise TypeError("file tuple must be (filename, data[, content_type])")
            filename = str(spec[0])
            raw = spec[1]
            if len(spec) > 2 and spec[2]:
                content_type = str(spec[2])
            if hasattr(raw, "read"):
                source = raw
            elif isinstance(raw, str):
                source = raw.encode("utf-8")
            else:
                source = bytes(raw)
        else:
            filename = field
            if isinstance(spec, str):
                source = spec.encode("utf-8")
            else:
                source = bytes(spec)

        filename = filename or field
        if not content_type:
            content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"

        self._add_bytes(
            (
                f"--{self.boundary}\r\n"
                f'Content-Disposition: form-data; name="{_clean_disposition(field)}"; '
                f'filename="{_clean_disposition(filename)}"\r\n'
                f"Content-Type: {content_type}\r\n\r\n"
            ).encode("utf-8")
        )
        self._add_source(source)
        self._add_bytes(b"\r\n")

    def build(self) -> _StreamBody:
        return _StreamBody(
            self.content_type,
            self.segments,
            self.content_length,
            self.replayable,
        )


def _prepare_multipart(data: Any, files: Any) -> _StreamBody:
    return _MultipartBuilder(data, files).build()


def _encode_body(data: Any, json_value: Any) -> Tuple[bytes, Optional[str]]:
    if json_value is not None:
        if data is not None:
            raise ValueError("pass either 'data' or 'json', not both")
        payload = _json.dumps(json_value, ensure_ascii=False).encode("utf-8")
        return payload, "application/json"

    if data is None:
        return b"", None
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data), None
    if isinstance(data, str):
        return data.encode("utf-8"), None
    if hasattr(data, "read"):
        payload = data.read()
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        return bytes(payload), None

    is_pairs = (
        isinstance(data, (list, tuple))
        and all(isinstance(item, (list, tuple)) and len(item) == 2 for item in data)
    )
    if isinstance(data, Mapping) or is_pairs:
        encoded = urlencode(data, doseq=True).encode("ascii")
        return encoded, "application/x-www-form-urlencoded"

    raise TypeError(
        "data must be a dict, a sequence of (name, value) pairs, bytes, str "
        "or a file-like object"
    )


def _to_ms(value: Any) -> int:
    if value is None:
        return 0
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise TypeError(f"timeout must be a number of seconds, got {value!r}") from exc
    if seconds < 0:
        raise ValueError("timeout cannot be negative")
    return int(round(seconds * 1000))


def _normalize_http_version(value: Any) -> str:
    if value is None:
        return "auto"
    text = str(value).strip().lower()
    if text in ("", "auto"):
        return "auto"
    if text in ("1", "1.1", "http/1.1", "http1", "h1"):
        return "1.1"
    if text in ("2", "2.0", "http/2", "http/2.0", "h2"):
        return "2"
    if text in ("3", "3.0", "http/3", "http/3.0", "h3"):
        return "3"
    if text in ("3only", "h3only", "http/3only", "http/3-only"):
        return "3only"
    return text


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _scheme_proxy(mapping: Any, url: str) -> Optional[Any]:
    """Pick the proxy for a URL scheme from a requests/curl_cffi style dict."""

    if not isinstance(mapping, Mapping):
        return None
    try:
        scheme = (urlsplit(url).scheme or "").lower()
    except ValueError:
        scheme = ""
    for key in (scheme, "all", "https" if scheme == "https" else "http"):
        if key and mapping.get(key):
            return mapping[key]
    return None


# ---------------------------------------------------------------------------
# session
# ---------------------------------------------------------------------------
class Session:
    """Synchronous HTTP session with browser impersonation."""

    def __init__(
        self,
        impersonate: str = "chrome_155",
        proxy: Optional[str] = None,
        timeout: Any = 30.0,
        verify: Any = True,
        headers: Any = None,
        http_version: str = "auto",
        default_headers: bool = True,
        solver: Any = None,
        **kwargs: Any,
    ) -> None:
        self.impersonate = impersonate or "chrome_155"
        self.proxy = proxy
        self.proxies = kwargs.pop("proxies", None)
        self._proxy_lock = threading.Lock()
        self._proxy_index = 0
        self.max_redirects = int(kwargs.pop("max_redirects", 10))
        self.retries = int(kwargs.pop("retries", 0) or 0)
        self.retry_delay = kwargs.pop("retry_delay", None)
        self.http_version = _normalize_http_version(http_version)
        # verify is a bool, or a path to a PEM CA bundle (like requests).
        self.ca_cert: Optional[str] = None
        if isinstance(verify, (str, bytes, os.PathLike)):
            self.ca_cert = os.fsdecode(os.fspath(verify))
            self.verify = True
        else:
            self.verify = bool(verify)
        self.default_headers = bool(default_headers)
        self._uses_fetch_headers = _profile_uses_fetch_headers(self.impersonate)
        self._default_pairs = _headers_to_pairs(headers)
        self.headers: Dict[str, Any] = {
            name: value for name, value in self._default_pairs
        }
        self.cookies = CookieJar()
        initial_cookies = kwargs.pop("cookies", None)
        if initial_cookies is not None:
            self.cookies.update(initial_cookies)
        self._solver = as_solver(solver)
        self._closed = False
        self._handle: Optional[int] = None
        self._alt_handles: Dict[str, int] = {}
        self._base_config: Dict[str, Any] = {}

        connect_timeout = kwargs.pop("connect_timeout", None)
        if isinstance(timeout, (tuple, list)):
            if len(timeout) != 2:
                raise ValueError("timeout tuple must be (connect, read)")
            connect_timeout = timeout[0]
            timeout = timeout[1]
        self.timeout = timeout
        self._connect_timeout = connect_timeout if connect_timeout is not None else timeout

        self._lib: _Lib = get_lib()

        # Session headers are merged per request in Python so mutating
        # ``session.headers`` (or deleting a key) takes effect immediately.
        config_proxy = proxy if isinstance(proxy, str) else ""
        config: Dict[str, Any] = {
            "profile": self.impersonate,
            "proxy": config_proxy,
            "timeout_ms": _to_ms(timeout),
            "connect_timeout_ms": _to_ms(self._connect_timeout),
            "verify": self.verify,
            "ca_cert": self.ca_cert or "",
            "default_headers": [],
            "header_order": _as_list(kwargs.pop("header_order", None)),
            "ja3": kwargs.pop("ja3", "") or "",
            "alpn": _as_list(kwargs.pop("alpn", None)),
            "http_version": self.http_version,
            "disable_http2": bool(
                kwargs.pop("disable_http2", self.http_version == "1.1")
            ),
            "disable_default_headers": not default_headers,
        }
        # Forward-compatible: unknown kwargs are sent to the bridge, which
        # ignores fields it does not know.
        config.update(kwargs)

        self._base_config = dict(config)
        self._handle = self._lib.session_new(config)

    # -- proxies ------------------------------------------------------
    def _rotate_proxy(self, value: Any) -> str:
        """Resolve one proxy from a string or a round-robin sequence."""

        if isinstance(value, (list, tuple)):
            choices = [str(item) for item in value if item]
            if not choices:
                return ""
            with self._proxy_lock:
                choice = choices[self._proxy_index % len(choices)]
                self._proxy_index += 1
            return choice
        return str(value or "")

    def _proxy_for_url(
        self,
        url: str,
        proxy: Optional[Any] = None,
        proxies: Any = None,
    ) -> str:
        if proxy is not None:
            return self._rotate_proxy(proxy)
        explicit = _scheme_proxy(proxies, url)
        if explicit is not None:
            return self._rotate_proxy(explicit)
        session_mapped = _scheme_proxy(self.proxies, url)
        if session_mapped is not None:
            return self._rotate_proxy(session_mapped)
        if proxies and not isinstance(proxies, Mapping):
            return self._rotate_proxy(proxies)
        if self.proxy is not None:
            return self._rotate_proxy(self.proxy)
        return ""

    # -- request ------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        headers: Any = None,
        params: Any = None,
        data: Any = None,
        json: Any = None,
        content: Any = None,
        timeout: Any = None,
        allow_redirects: bool = True,
        stream: bool = False,
        proxy: Optional[Any] = None,
        proxies: Any = None,
        auth: Any = None,
        cookies: Any = None,
        files: Any = None,
        retries: Optional[int] = None,
        retry_delay: Optional[float] = None,
        max_redirects: Optional[int] = None,
        referer: Optional[str] = None,
        impersonate: Optional[str] = None,
        cancel_event: Any = None,
        _cancel_scope: Optional[_CancelScope] = None,
        **kwargs: Any,
    ) -> Response:
        """Perform one request, following redirects and clearing challenges.

        Redirects are followed here (not in the native layer) so that
        ``response.history`` and ``response.elapsed`` are accurate and every hop
        updates the cookie jar.

        When the server answers with a Cloudflare/Akamai/... interstitial and a
        ``solver`` is configured, the solver gets the challenge, its cookies
        (and optional headers) are installed, and the request is retried
        **once**.  Without a solver, the challenge is returned untouched.
        """

        if self._closed or self._handle is None:
            raise DamnedError("session is closed")

        method = str(method).upper()
        target = _apply_params(str(url), params)

        if content is not None:
            if data is not None:
                raise ValueError("pass either 'data' or 'content', not both")
            if isinstance(content, (bytes, bytearray, memoryview)):
                data = bytes(content)
            else:
                data = str(content)

        pairs = _headers_to_pairs(headers)
        if files:
            body = _prepare_multipart(data, files)
            content_type = body.content_type
        else:
            body, content_type = _encode_body(data, json)
        if content_type and not _has_header(pairs, "content-type"):
            pairs.append(("content-type", content_type))
        if auth is not None and not _has_header(pairs, "authorization"):
            pairs.append(("authorization", _basic_auth(auth)))
        if referer is not None and not _has_header(pairs, "referer"):
            pairs.append(("referer", str(referer)))

        extra_cookies = _cookie_pairs(cookies)
        if max_redirects is None:
            max_redirects = self.max_redirects
        else:
            max_redirects = int(max_redirects)
        request_timeout, request_connect_timeout = _split_timeout(
            timeout, self._connect_timeout
        )
        if request_timeout is None:
            request_timeout = self.timeout
        if request_connect_timeout is None:
            request_connect_timeout = self._connect_timeout
        request_http_version = kwargs.pop("http_version", None)
        if retries is None:
            retries = self.retries
        retry_count = max(0, int(retries or 0))
        if retry_delay is None:
            retry_delay = self.retry_delay
        backoff = 0.0 if retry_delay is None else max(0.0, float(retry_delay))
        # Pick one proxy for the whole chain when the caller passed a pool.
        if proxy is not None and not isinstance(proxy, str):
            proxy = self._rotate_proxy(proxy)

        if cancel_event is not None and _cancel_scope is not None:
            raise ValueError("pass either cancel_event or _cancel_scope, not both")
        scope = _cancel_scope
        watcher: Optional[threading.Thread] = None
        watcher_stop: Optional[threading.Event] = None
        if cancel_event is not None:
            if not callable(getattr(cancel_event, "is_set", None)):
                raise TypeError("cancel_event must be a threading.Event-like object")
            scope = _CancelScope()
            if cancel_event.is_set():
                scope.cancel()
            else:
                watcher_stop = threading.Event()

                def _watch() -> None:
                    assert watcher_stop is not None and scope is not None
                    while not watcher_stop.is_set():
                        if cancel_event.wait(0.05):
                            scope.cancel()
                            return

                watcher = threading.Thread(
                    target=_watch, name="damned-cancel", daemon=True
                )
                watcher.start()

        try:
            idempotent = method in {"GET", "HEAD", "OPTIONS", "PUT", "DELETE"}
            attempt = 0
            while True:
                try:
                    response = self._send(
                        method,
                        target,
                        pairs,
                        body,
                        timeout=request_timeout,
                        connect_timeout=request_connect_timeout,
                        allow_redirects=allow_redirects,
                        stream=stream,
                        proxy=proxy,
                        proxies=proxies,
                        max_redirects=max_redirects,
                        http_version=request_http_version,
                        cookies_extra=extra_cookies,
                        impersonate=impersonate,
                        cancel_scope=scope,
                        **kwargs,
                    )
                    break
                except DamnedConnectError:
                    if attempt >= retry_count or not _body_replayable(body):
                        raise
                except DamnedTimeout:
                    # Retrying a non-idempotent request could duplicate it.
                    if (
                        not idempotent
                        or attempt >= retry_count
                        or not _body_replayable(body)
                    ):
                        raise
                attempt += 1
                if backoff:
                    time.sleep(backoff * attempt)

            if self._solver is None or stream:
                return response

            challenge = detect_challenge(response)
            if challenge is None or not _body_replayable(body):
                return response

            solution = normalize_solution(self._solver.solve(challenge))
            if solution is None:
                return response

            self._install_solution(solution, challenge)
            retry_pairs = list(pairs) + [
                (str(name), str(value)) for name, value in solution.headers.items()
            ]
            return self._send(
                method,
                target,
                retry_pairs,
                body,
                timeout=request_timeout,
                connect_timeout=request_connect_timeout,
                allow_redirects=allow_redirects,
                stream=False,
                proxy=proxy,
                proxies=proxies,
                max_redirects=max_redirects,
                http_version=request_http_version,
                cookies_extra=extra_cookies,
                impersonate=impersonate,
                cancel_scope=scope,
                **kwargs,
            )
        finally:
            if watcher is not None:
                assert watcher_stop is not None
                watcher_stop.set()
                watcher.join(1.0)

    def _send(
        self,
        method: str,
        url: str,
        headers: List[Tuple[str, str]],
        body: Any,
        *,
        timeout: Any,
        connect_timeout: Any = None,
        allow_redirects: bool,
        stream: bool,
        proxy: Optional[Any],
        proxies: Any = None,
        max_redirects: int = 10,
        http_version: Optional[str],
        cookies_extra: Optional[List[Tuple[str, str]]],
        impersonate: Optional[str] = None,
        cancel_scope: Optional[_CancelScope] = None,
        **kwargs: Any,
    ) -> Response:
        started = time.perf_counter()
        history: List[Response] = []
        current_method = method
        current_url = url
        current_body = body
        current_headers = list(headers)
        active_cookies = cookies_extra
        omit_headers: List[str] = []

        browser_headers = self.default_headers and self._uses_fetch_headers
        if any(name.lower().startswith("sec-fetch-") for name, _ in headers):
            browser_headers = True

        # A session-level proxy pool rotates once per request, keeping the
        # same exit IP across the redirect chain.
        fixed_proxy = proxy
        if fixed_proxy is None and proxies is None and self.proxies is None and self.proxy is not None:
            fixed_proxy = self._rotate_proxy(self.proxy)

        while True:
            if fixed_proxy is not None and not isinstance(fixed_proxy, str):
                base_proxy = self._rotate_proxy(fixed_proxy)
            else:
                base_proxy = fixed_proxy
            hop_proxy = self._proxy_for_url(current_url, base_proxy, proxies)
            response = self._request_once(
                current_method,
                current_url,
                headers=current_headers,
                data=current_body,
                timeout=timeout,
                connect_timeout=connect_timeout,
                proxy=hop_proxy,
                http_version=http_version,
                cookies_extra=active_cookies,
                impersonate=impersonate,
                omit_headers=omit_headers,
                cancel_scope=cancel_scope,
                stream=stream,
                **kwargs,
            )

            location = response.headers.get("location")
            if not (
                allow_redirects
                and response.status_code in _REDIRECT_CODES
                and location
            ):
                response.elapsed = timedelta(seconds=time.perf_counter() - started)
                response.history = history
                if not stream:
                    if response._handle is not None:
                        response._content = response._read_all()
                    elif response._content is None:
                        response._content = b""
                return response

            if len(history) >= max_redirects:
                response.close()
                raise DamnedRedirectError(
                    f"exceeded {max_redirects} redirects", url=current_url
                )

            # Keep the hop readable through `.history`, then follow it.
            if response._handle is not None:
                response._content = response._read_all()
            elif response._content is None:
                response._content = b""
            history.append(response)

            last_url = response.url or current_url
            next_url = urljoin(last_url, str(location))
            last_parts, next_parts = urlsplit(last_url), urlsplit(next_url)
            if last_parts.scheme == "https" and next_parts.scheme == "http":
                raise DamnedRedirectError(
                    "refusing https -> http redirect", url=next_url
                )

            old_origin = _url_origin(last_url)
            new_origin = _url_origin(next_url)
            cross_origin = old_origin != new_origin
            hop_omit: List[str] = []

            if cross_origin:
                # Never forward credentials or a hand-written Cookie header to
                # another origin; jar cookies are recomputed for the new host
                # and per-request cookies only belong to the original origin.
                current_headers = _drop_headers(
                    current_headers,
                    "authorization",
                    "proxy-authorization",
                    "cookie",
                    "host",
                )
                active_cookies = None
                for default_name in (
                    "authorization",
                    "proxy-authorization",
                    "cookie",
                    "host",
                ):
                    if _has_header(self.headers, default_name):
                        hop_omit.append(default_name)
            elif _url_authority(last_url) != _url_authority(next_url):
                current_headers = _drop_headers(current_headers, "host")

            status = response.status_code
            next_method = current_method
            if status == 303 or (
                status in (301, 302) and current_method not in ("GET", "HEAD")
            ):
                next_method = "HEAD" if current_method == "HEAD" else "GET"
                if next_method in ("GET", "HEAD"):
                    current_body = b""
                    current_headers = _drop_headers(
                        current_headers, "content-type", "content-length"
                    )

            if browser_headers:
                # A browser recomputes these on every hop: the previous default
                # "sec-fetch-site: none" or "sec-fetch-user: ?1" would be a
                # fingerprint mismatch.
                current_headers = _set_header(
                    current_headers,
                    "sec-fetch-site",
                    _fetch_site(last_url, next_url),
                )
                current_headers = _drop_headers(current_headers, "sec-fetch-user")
                hop_omit.append("sec-fetch-user")

                referer = _referer_for(last_url, next_url)
                if referer:
                    current_headers = _set_header(current_headers, "referer", referer)

                if next_method not in ("GET", "HEAD") and new_origin:
                    current_headers = _set_header(
                        current_headers, "origin", new_origin
                    )
                else:
                    current_headers = _drop_headers(current_headers, "origin")

            current_method = next_method
            current_url = next_url
            omit_headers = sorted(set(omit_headers) | set(hop_omit))

    def _install_solution(self, solution: Solution, challenge: Challenge) -> None:
        host = (urlsplit(challenge.url).hostname or "").lower()
        if not host:
            return
        # Cookies from a challenge are meant for the whole site: use the
        # registrable-ish suffix so the retry also matches on redirects.
        parts = host.split(".")
        domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
        for name, value in solution.cookies.items():
            # Leading dot = domain cookie, valid for the site and subdomains.
            self.cookies.set(name, value, domain="." + domain, path="/", host_only=False)

    def _request_once(
        self,
        method: str,
        url: str,
        *,
        headers: Any = None,
        data: Any = None,
        timeout: Any = None,
        connect_timeout: Any = None,
        proxy: Optional[str] = None,
        http_version: Optional[str] = None,
        cookies_extra: Optional[List[Tuple[str, str]]] = None,
        impersonate: Optional[str] = None,
        omit_headers: Optional[List[str]] = None,
        cancel_scope: Optional[_CancelScope] = None,
        stream: bool = False,
        **kwargs: Any,
    ) -> Response:
        if self._closed or self._handle is None:
            raise DamnedError("session is closed")

        pairs = _headers_to_pairs(headers)
        body = data if data is not None else b""
        stream_body = body if isinstance(body, _StreamBody) else None
        omit = [str(name).lower() for name in (omit_headers or ())]
        omit_set = set(omit)

        # Merge live session headers underneath the per-request headers.
        # Per-request values win; omitted session headers (e.g. credentials
        # after a cross-origin redirect) are not re-added.
        session_pairs = _headers_to_pairs(self.headers)
        request_names = {name.lower() for name, _ in pairs}
        merged = [
            (name, value)
            for name, value in session_pairs
            if name.lower() not in omit_set and name.lower() not in request_names
        ] + pairs

        if not _has_header(merged, "cookie"):
            jar_pairs = self.cookies.pairs_for(url)
            extra_pairs = list(cookies_extra or ())
            if jar_pairs or extra_pairs:
                # Per-request cookies override jar cookies with the same name.
                overridden = {name for name, _ in extra_pairs}
                cookie_pairs = [
                    (name, value)
                    for name, value in jar_pairs
                    if name not in overridden
                ] + extra_pairs
                merged.append(("cookie", _cookie_header(cookie_pairs)))

        payload: Dict[str, Any] = {
            "method": str(method).upper(),
            "url": url,
            "headers": [[name, value] for name, value in merged],
            "body_b64": (
                ""
                if stream_body is not None
                else (base64.b64encode(body).decode("ascii") if body else "")
            ),
            "timeout_ms": _to_ms(self.timeout if timeout is None else timeout),
            "connect_timeout_ms": _to_ms(
                self._connect_timeout
                if connect_timeout is None
                else connect_timeout
            ),
            # Redirects are followed in Python so `.history` is accurate.
            "allow_redirects": False,
            "max_redirects": 0,
            "proxy": proxy if proxy is not None else "",
            "http_version": _normalize_http_version(
                http_version or self.http_version
            ),
            # The bridge prefetches small bodies when stream is false, which
            # turns a small response into a single ABI crossing.
            "stream": bool(stream),
        }
        if omit:
            payload["omit_headers"] = omit
        # Forward-compatible: unknown per-request kwargs go to the bridge.
        payload.update(kwargs)

        native_handle = self._handle_for(impersonate)
        cancel_id: Optional[str] = None
        if cancel_scope is not None:
            if cancel_scope.cancelled:
                raise DamnedCancelled(
                    "request was cancelled", url=url, kind="cancelled"
                )
            cancel_id = uuid.uuid4().hex
            if not cancel_scope.register(self._lib, native_handle, cancel_id):
                cancel_id = None
                raise DamnedCancelled(
                    "request was cancelled", url=url, kind="cancelled"
                )
            payload["cancel_id"] = cancel_id

        run: Optional[_UploadRun] = None
        handle: Optional[int] = None
        upload_handle: Optional[int] = None
        upload_handed_off = False
        try:
            if stream_body is not None:
                stream_body.start_attempt()
                upload_handle = self._lib.upload_new()
                try:
                    run = _UploadRun(self._lib, upload_handle, stream_body)
                except BaseException:
                    try:
                        self._lib.upload_close(upload_handle)
                    except Exception:
                        pass
                    raise
                payload["body_upload"] = str(upload_handle)
                if stream_body.content_length is not None:
                    payload["content_length"] = int(stream_body.content_length)

            handle = self._lib.request(native_handle, payload)
            if upload_handle is not None:
                # The native response owns the upload handle from here on and
                # releases it when the response closes.
                upload_handed_off = True
            if run is not None:
                # Normally the upload finished before the response headers;
                # on an early response the native side already closed the
                # read end, which unblocks the producer.
                run.finish(1.0)

            meta, prefix = self._lib.response_meta(handle)
            error = meta.get("error")
            if error:
                raise error_from_payload(str(error))
            status = int(meta.get("status") or 0)
            raw_headers = meta.get("headers") or []
            final_url = meta.get("url") or url
            proto = meta.get("proto") or ""
            conn_info = meta.get("conn") or {}
            body_done = bool(meta.get("eof"))

            for name, value in raw_headers:
                if name.lower() == "set-cookie":
                    self.cookies.set_from_set_cookie(value, final_url)

            on_close = None
            if cancel_scope is not None and cancel_id is not None:
                scope_ref = cancel_scope
                cancel_ref = cancel_id
                on_close = lambda: scope_ref.unregister(cancel_ref)

            if body_done:
                # The whole body came with the metadata: the native handle can
                # go now, and no cancellation registration is left to release.
                self._lib.response_close(handle)
                handle = None
                response = Response(
                    status,
                    raw_headers,
                    prefix,
                    final_url,
                    proto,
                    conn_info,
                    _lib=self._lib,
                    _handle=None,
                    _on_close=None,
                )
                if on_close is not None:
                    on_close()
                return response

            response = Response(
                status,
                raw_headers,
                None,
                final_url,
                proto,
                conn_info,
                _lib=self._lib,
                _handle=handle,
                _on_close=on_close,
                _prefix=prefix,
            )
            handle = None  # ownership moved to Response
            return response
        except BaseException:
            if handle is not None:
                try:
                    self._lib.response_close(handle)
                except Exception:
                    pass
            if run is not None:
                run.abort()
                run.finish(1.0)
            if cancel_scope is not None and cancel_id is not None:
                cancel_scope.unregister(cancel_id)
            raise
        finally:
            if upload_handle is not None and not upload_handed_off:
                try:
                    self._lib.upload_release(upload_handle)
                except Exception:
                    pass

    # -- shortcuts ----------------------------------------------------
    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> Response:
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> Response:
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Response:
        return self.request("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Response:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> Response:
        return self.request("OPTIONS", url, **kwargs)

    # -- diagnostics --------------------------------------------------
    def diagnose(
        self,
        url: str = DEFAULT_DIAGNOSE_URL,
        *,
        profile: Optional[str] = None,
        timeout: Any = None,
        headers: Any = None,
        baseline: Optional[dict] = None,
    ) -> Diagnosis:
        """Measure this client's fingerprint and compare it with a baseline.

        Fetches ``url`` (default ``https://tls.peet.ws/api/all``) with the
        session's profile — or ``profile`` when given — normalizes the response
        and compares it field by field with the bundled baseline for that
        profile.  ``baseline`` can override the bundled JSON document.

        Returns a :class:`~damned.diagnose.Diagnosis` whose ``.ok`` is True
        when every critical field matches, whose ``__str__`` renders a table,
        and whose ``.to_dict()`` is JSON-serializable.
        """

        target_profile = profile or self.impersonate
        response = self.get(
            url,
            timeout=timeout,
            headers=headers,
            impersonate=profile,
        )
        if response.status_code != 200:
            raise DamnedError(
                f"diagnose: {url} answered HTTP {response.status_code}"
            )
        canonical = str(response.conn_info.get("profile") or "").strip()
        if canonical:
            target_profile = canonical
        try:
            payload = response.json()
        except Exception as exc:
            raise DamnedError(
                f"diagnose: {url} did not return a JSON fingerprint: {exc}"
            ) from exc
        return diagnose_payload(
            payload,
            profile=target_profile,
            url=str(response.url or url),
            baseline=baseline,
        )

    def _handle_for(self, profile: Optional[str]) -> int:
        """Native handle for ``profile`` (cached), or the session's own handle."""

        if not profile or str(profile).strip().lower() == self.impersonate.strip().lower():
            if self._handle is None:
                raise DamnedError("session is closed")
            return self._handle
        key = str(profile).strip().lower()
        cached = self._alt_handles.get(key)
        if cached is not None:
            return cached
        config = dict(self._base_config)
        config["profile"] = str(profile)
        handle = self._lib.session_new(config)
        self._alt_handles[key] = handle
        return handle

    def save_cookies(self, path: Any) -> None:
        """Persist the session's cookie jar as Netscape ``cookies.txt``."""

        self.cookies.save(path)

    def load_cookies(self, path: Any, *, replace: bool = False) -> int:
        """Load cookies from a Netscape ``cookies.txt``; return how many."""

        return self.cookies.load(path, replace=replace)

    # -- lifecycle ----------------------------------------------------
    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        handles = list(self._alt_handles.values())
        self._alt_handles.clear()
        handle, self._handle = self._handle, None
        if handle:
            handles.append(handle)
        for item in handles:
            if item:
                self._lib.session_close(item)

    @property
    def closed(self) -> bool:
        return self._closed

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if self._closed else "open"
        return (
            f"<Session impersonate={self.impersonate!r} proxy={self.proxy!r} "
            f"timeout={self.timeout!r} {state}>"
        )

    def __del__(self) -> None:  # pragma: no cover - best effort cleanup
        try:
            self.close()
        except Exception:
            pass
