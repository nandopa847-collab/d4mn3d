"""Synchronous :class:`Session` and the per-session cookie jar."""

from __future__ import annotations

import base64
import json as _json
import mimetypes
import os
import threading
import time
import uuid
from collections.abc import Mapping
from datetime import timedelta
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

from ._ffi import _Lib, get_lib
from .cookies import CookieJar
from .exceptions import TlsForgeConnectError, TlsForgeError, TlsForgeRedirectError, TlsForgeTimeout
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


def _file_entry(name: str, spec: Any) -> Tuple[str, str, bytes, str]:
    filename: Optional[str] = None
    content_type: Optional[str] = None

    if hasattr(spec, "read"):
        payload = spec.read()
        filename = os.path.basename(getattr(spec, "name", "") or name)
    elif isinstance(spec, (tuple, list)):
        if len(spec) < 2:
            raise TypeError("file tuple must be (filename, data[, content_type])")
        filename = str(spec[0])
        data = spec[1]
        if len(spec) > 2 and spec[2]:
            content_type = str(spec[2])
        if hasattr(data, "read"):
            data = data.read()
        payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    else:
        filename = name
        payload = spec.encode("utf-8") if isinstance(spec, str) else bytes(spec)

    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    filename = filename or name
    if not content_type:
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    return name, filename, bytes(payload), content_type


def _encode_multipart(data: Any, files: Any) -> Tuple[bytes, str]:
    boundary = "----tlsforge" + uuid.uuid4().hex
    out = bytearray()

    if data:
        fields = (
            [(str(k), str(v)) for k, v in data.items()]
            if isinstance(data, Mapping)
            else [(str(k), str(v)) for k, v in data]
        )
        for name, value in fields:
            out += (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{_clean_disposition(name)}"'
                "\r\n\r\n"
            ).encode("utf-8")
            out += value.encode("utf-8") + b"\r\n"

    source = list(files.items()) if isinstance(files, Mapping) else list(files)
    for name, spec in source:
        field, filename, payload, content_type = _file_entry(str(name), spec)
        out += (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{_clean_disposition(field)}"; '
            f'filename="{_clean_disposition(filename)}"\r\n'
            f"Content-Type: {content_type}\r\n\r\n"
        ).encode("utf-8")
        out += payload + b"\r\n"

    out += f"--{boundary}--\r\n".encode("utf-8")
    return bytes(out), f"multipart/form-data; boundary={boundary}"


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
    return text


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


# ---------------------------------------------------------------------------
# session
# ---------------------------------------------------------------------------
class Session:
    """Synchronous HTTP session with browser impersonation."""

    def __init__(
        self,
        impersonate: str = "chrome_133",
        proxy: Optional[str] = None,
        timeout: Any = 30.0,
        verify: bool = True,
        headers: Any = None,
        http_version: str = "auto",
        default_headers: bool = True,
        solver: Any = None,
        **kwargs: Any,
    ) -> None:
        self.impersonate = impersonate or "chrome_133"
        self.proxy = proxy
        self.http_version = _normalize_http_version(http_version)
        self.verify = bool(verify)
        self.default_headers = bool(default_headers)
        self._default_pairs = _headers_to_pairs(headers)
        self.headers: Dict[str, Any] = {
            name: value for name, value in self._default_pairs
        }
        self.cookies = CookieJar()
        self._solver = as_solver(solver)
        self._closed = False
        self._handle: Optional[int] = None

        connect_timeout = kwargs.pop("connect_timeout", None)
        if isinstance(timeout, (tuple, list)):
            if len(timeout) != 2:
                raise ValueError("timeout tuple must be (connect, read)")
            connect_timeout = timeout[0]
            timeout = timeout[1]
        self.timeout = timeout
        self._connect_timeout = connect_timeout if connect_timeout is not None else timeout

        self._lib: _Lib = get_lib()

        config: Dict[str, Any] = {
            "profile": self.impersonate,
            "proxy": proxy or "",
            "timeout_ms": _to_ms(timeout),
            "connect_timeout_ms": _to_ms(self._connect_timeout),
            "verify": self.verify,
            "default_headers": list(self._default_pairs),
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

        self._handle = self._lib.session_new(config)

    # -- request ------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        headers: Any = None,
        params: Any = None,
        data: Any = None,
        json: Any = None,
        timeout: Any = None,
        allow_redirects: bool = True,
        stream: bool = False,
        proxy: Optional[str] = None,
        auth: Any = None,
        cookies: Any = None,
        files: Any = None,
        retries: Optional[int] = None,
        retry_delay: Optional[float] = None,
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
            raise TlsForgeError("session is closed")

        method = str(method).upper()
        target = _apply_params(str(url), params)

        pairs = _headers_to_pairs(headers)
        if files:
            body, content_type = _encode_multipart(data, files)
        else:
            body, content_type = _encode_body(data, json)
        if content_type and not _has_header(pairs, "content-type"):
            pairs.append(("content-type", content_type))
        if auth is not None and not _has_header(pairs, "authorization"):
            pairs.append(("authorization", _basic_auth(auth)))

        extra_cookies = _cookie_pairs(cookies)
        max_redirects = int(kwargs.pop("max_redirects", 10))
        request_timeout = self.timeout if timeout is None else timeout
        request_http_version = kwargs.pop("http_version", None)
        retry_count = max(0, int(retries or 0))
        backoff = 0.0 if retry_delay is None else max(0.0, float(retry_delay))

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
                    allow_redirects=allow_redirects,
                    stream=stream,
                    proxy=proxy,
                    max_redirects=max_redirects,
                    http_version=request_http_version,
                    cookies_extra=extra_cookies,
                    **kwargs,
                )
                break
            except TlsForgeConnectError:
                if attempt >= retry_count:
                    raise
            except TlsForgeTimeout:
                # Retrying a non-idempotent request could duplicate it.
                if not idempotent or attempt >= retry_count:
                    raise
            attempt += 1
            if backoff:
                time.sleep(backoff * attempt)

        if self._solver is None or stream:
            return response

        challenge = detect_challenge(response)
        if challenge is None:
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
            allow_redirects=allow_redirects,
            stream=False,
            proxy=proxy,
            max_redirects=max_redirects,
            http_version=request_http_version,
            cookies_extra=extra_cookies,
            **kwargs,
        )

    def _send(
        self,
        method: str,
        url: str,
        headers: List[Tuple[str, str]],
        body: bytes,
        *,
        timeout: Any,
        allow_redirects: bool,
        stream: bool,
        proxy: Optional[str],
        max_redirects: int,
        http_version: Optional[str],
        cookies_extra: Optional[List[Tuple[str, str]]],
        **kwargs: Any,
    ) -> Response:
        started = time.perf_counter()
        history: List[Response] = []
        current_method = method
        current_url = url
        current_body = body
        current_headers = list(headers)

        while True:
            response = self._request_once(
                current_method,
                current_url,
                headers=current_headers,
                data=current_body,
                timeout=timeout,
                proxy=proxy,
                http_version=http_version,
                cookies_extra=cookies_extra,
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
                raise TlsForgeRedirectError(
                    f"exceeded {max_redirects} redirects", url=current_url
                )

            # Keep the hop readable through `.history`, then follow it.
            if response._handle is not None:
                response._content = response._read_all()
            elif response._content is None:
                response._content = b""
            history.append(response)

            next_url = urljoin(response.url or current_url, str(location))
            if (
                urlsplit(current_url).scheme == "https"
                and urlsplit(next_url).scheme == "http"
            ):
                raise TlsForgeRedirectError(
                    "refusing https -> http redirect", url=next_url
                )

            old_host = (urlsplit(current_url).hostname or "").lower()
            new_host = (urlsplit(next_url).hostname or "").lower()
            if old_host != new_host:
                # Never forward credentials or a hand-written Cookie header to
                # another origin; jar cookies are recomputed for the new host.
                current_headers = [
                    (name, value)
                    for name, value in current_headers
                    if name.lower()
                    not in ("authorization", "proxy-authorization", "cookie")
                ]

            status = response.status_code
            if status == 303 or (
                status in (301, 302) and current_method not in ("GET", "HEAD")
            ):
                current_method = "HEAD" if current_method == "HEAD" else "GET"
                current_body = b""
                current_headers = [
                    (name, value)
                    for name, value in current_headers
                    if name.lower() not in ("content-type", "content-length")
                ]
            current_url = next_url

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
        proxy: Optional[str] = None,
        http_version: Optional[str] = None,
        cookies_extra: Optional[List[Tuple[str, str]]] = None,
        **kwargs: Any,
    ) -> Response:
        if self._closed or self._handle is None:
            raise TlsForgeError("session is closed")

        pairs = _headers_to_pairs(headers)
        body = data or b""

        if not _has_header(pairs, "cookie") and not _has_header(
            self._default_pairs, "cookie"
        ):
            jar_pairs = self.cookies.pairs_for(url)
            extra_pairs = list(cookies_extra or ())
            if jar_pairs or extra_pairs:
                # Per-request cookies override jar cookies with the same name.
                overridden = {name for name, _ in extra_pairs}
                merged_pairs = [
                    (name, value)
                    for name, value in jar_pairs
                    if name not in overridden
                ] + extra_pairs
                pairs.append(("cookie", _cookie_header(merged_pairs)))

        payload: Dict[str, Any] = {
            "method": str(method).upper(),
            "url": url,
            "headers": [[name, value] for name, value in pairs],
            "body_b64": base64.b64encode(body).decode("ascii") if body else "",
            "timeout_ms": _to_ms(self.timeout if timeout is None else timeout),
            # Redirects are followed in Python so `.history` is accurate.
            "allow_redirects": False,
            "max_redirects": 0,
            "proxy": proxy if proxy is not None else (self.proxy or ""),
            "http_version": _normalize_http_version(
                http_version or self.http_version
            ),
            "stream": True,
        }
        # Forward-compatible: unknown per-request kwargs go to the bridge.
        payload.update(kwargs)

        handle = self._lib.request(self._handle, payload)
        try:
            status = self._lib.response_status(handle)
            raw_headers = self._lib.response_headers(handle)
            final_url = self._lib.response_url(handle) or url
            proto = self._lib.response_proto(handle)
            conn_info = self._lib.response_conn(handle)

            for name, value in raw_headers:
                if name.lower() == "set-cookie":
                    self.cookies.set_from_set_cookie(value, final_url)
        except BaseException:
            self._lib.response_close(handle)
            raise

        return Response(
            status,
            raw_headers,
            None,
            final_url,
            proto,
            conn_info,
            _lib=self._lib,
            _handle=handle,
        )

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

    # -- lifecycle ----------------------------------------------------
    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        handle, self._handle = self._handle, None
        if handle:
            self._lib.session_close(handle)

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
