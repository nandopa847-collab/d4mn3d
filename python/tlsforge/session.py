"""Synchronous :class:`Session` and the per-session cookie jar."""

from __future__ import annotations

import base64
import json as _json
import threading
import time
from collections.abc import Mapping
from datetime import timezone
from email.utils import parsedate_to_datetime
from http.cookies import CookieError, SimpleCookie
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlencode, urlsplit, urlunsplit

from ._ffi import _Lib, get_lib
from .exceptions import TlsForgeError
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


def _default_path(path: str) -> str:
    if not path or not path.startswith("/"):
        return "/"
    index = path.rfind("/")
    if index <= 0:
        return "/"
    return path[:index]


def _domain_matches(host: str, domain: str) -> bool:
    if not domain:
        return True
    host = host.lower()
    domain = domain.lower()
    return host == domain or host.endswith("." + domain)


def _path_matches(request_path: str, cookie_path: str) -> bool:
    if not request_path:
        request_path = "/"
    if request_path == cookie_path:
        return True
    if not request_path.startswith(cookie_path):
        return False
    if cookie_path.endswith("/"):
        return True
    return len(request_path) > len(cookie_path) and request_path[len(cookie_path)] == "/"


def _parse_expires(value: str) -> Optional[float]:
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        # Treat a naive Expires as UTC; this is what browsers do.
        return parsed.replace(tzinfo=timezone.utc).timestamp()
    return parsed.timestamp()


# ---------------------------------------------------------------------------
# cookies
# ---------------------------------------------------------------------------
class CookieJar:
    """Small RFC-6265-ish jar built on :class:`http.cookies.SimpleCookie`.

    It intentionally supports only the basics: host/domain matching, path
    matching, ``Secure``, ``Expires`` and ``Max-Age``.  No public-suffix list
    and no persistence.
    """

    def __init__(self) -> None:
        self._cookies: List[Dict[str, Any]] = []
        self._lock = threading.RLock()

    # -- ingestion ----------------------------------------------------
    def set_from_set_cookie(self, header_value: str, request_url: str) -> None:
        if not header_value:
            return
        try:
            parsed = SimpleCookie()
            parsed.load(header_value)
        except CookieError:
            return

        try:
            parts = urlsplit(request_url)
        except ValueError:
            return
        host = (parts.hostname or "").lower()

        for name, morsel in parsed.items():
            domain_attr = (morsel["domain"] or "").strip().lower()
            host_only = not domain_attr
            domain = domain_attr.lstrip(".") or host
            if not domain:
                continue
            if not host_only and host and not _domain_matches(host, domain):
                continue

            path = morsel["path"] or _default_path(parts.path)
            if not path.startswith("/"):
                path = "/" + path

            expires: Optional[float] = None
            max_age = morsel["max-age"]
            if max_age:
                try:
                    seconds = int(max_age)
                except ValueError:
                    seconds = None
                if seconds is not None:
                    expires = time.time() + seconds if seconds > 0 else 0.0
            if expires is None and morsel["expires"]:
                expires = _parse_expires(morsel["expires"])

            record = {
                "name": name,
                "value": morsel.value,
                "domain": domain,
                "path": path,
                "secure": bool(morsel["secure"]),
                "host_only": host_only,
                "expires": expires,
                "created": time.time(),
            }

            with self._lock:
                self._remove(name, domain, path)
                if expires is not None and expires <= time.time():
                    continue
                self._cookies.append(record)

    def _remove(self, name: str, domain: str, path: str) -> None:
        self._cookies = [
            cookie
            for cookie in self._cookies
            if not (
                cookie["name"] == name
                and cookie["domain"] == domain
                and cookie["path"] == path
            )
        ]

    # -- egress -------------------------------------------------------
    def header_for(self, url: str) -> str:
        try:
            parts = urlsplit(url)
        except ValueError:
            return ""
        host = (parts.hostname or "").lower()
        path = parts.path or "/"
        secure_request = parts.scheme in ("https", "wss")
        now = time.time()

        with self._lock:
            self._cookies = [
                cookie
                for cookie in self._cookies
                if cookie["expires"] is None or cookie["expires"] > now
            ]
            matches = [
                cookie
                for cookie in self._cookies
                if (cookie["host_only"] and cookie["domain"] == host)
                or (not cookie["host_only"] and _domain_matches(host, cookie["domain"]))
            ]
            matches = [
                cookie
                for cookie in matches
                if _path_matches(path, cookie["path"])
                and (not cookie["secure"] or secure_request)
            ]
            matches.sort(key=lambda c: (-len(c["path"]), c["created"]))
            return "; ".join(f"{c['name']}={c['value']}" for c in matches)

    # -- public dict-like API ----------------------------------------
    def set(self, name: str, value: Any, domain: str = "", path: str = "/") -> None:
        domain = (domain or "").lower().lstrip(".")
        with self._lock:
            self._remove(str(name), domain, path or "/")
            self._cookies.append(
                {
                    "name": str(name),
                    "value": str(value),
                    "domain": domain,
                    "path": path or "/",
                    "secure": False,
                    "host_only": False,
                    "expires": None,
                    "created": time.time(),
                }
            )

    def update(self, values: Mapping[str, Any]) -> None:
        for name, value in values.items():
            self.set(name, value)

    def clear(self) -> None:
        with self._lock:
            self._cookies.clear()

    def _first(self, name: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            for cookie in self._cookies:
                if cookie["name"] == name:
                    return cookie
        return None

    def get(self, name: str, default: Any = None) -> Any:
        cookie = self._first(name)
        return cookie["value"] if cookie is not None else default

    def __getitem__(self, name: str) -> str:
        cookie = self._first(name)
        if cookie is None:
            raise KeyError(name)
        return cookie["value"]

    def __setitem__(self, name: str, value: Any) -> None:
        self.set(name, value)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self._first(name) is not None

    def __iter__(self) -> Iterator[str]:
        with self._lock:
            seen = set()
            for cookie in self._cookies:
                if cookie["name"] not in seen:
                    seen.add(cookie["name"])
                    yield cookie["name"]

    def __len__(self) -> int:
        return len(list(iter(self)))

    def keys(self) -> List[str]:
        return list(self)

    def values(self) -> List[str]:
        return [self[name] for name in self]

    def items(self) -> List[Tuple[str, str]]:
        return [(name, self[name]) for name in self]

    def as_dict(self) -> Dict[str, str]:
        return dict(self.items())

    def __repr__(self) -> str:
        return f"CookieJar({self.as_dict()!r})"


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
        solver: Any = None,
        **kwargs: Any,
    ) -> None:
        self.impersonate = impersonate or "chrome_133"
        self.proxy = proxy
        self.http_version = _normalize_http_version(http_version)
        self.verify = bool(verify)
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
        **kwargs: Any,
    ) -> Response:
        """Perform one request, clearing a challenge via ``solver`` if set.

        When the server answers with a Cloudflare/Akamai/... interstitial and a
        solver is configured, the solver gets the challenge, its cookies (and
        optional headers) are installed, and the request is retried **once**.
        No solver, or a solver that returns nothing, means the challenge
        response is returned untouched.
        """

        response = self._request_once(
            method,
            url,
            headers=headers,
            params=params,
            data=data,
            json=json,
            timeout=timeout,
            allow_redirects=allow_redirects,
            stream=stream,
            proxy=proxy,
            **kwargs,
        )

        if self._solver is None or stream:
            return response

        challenge = detect_challenge(response)
        if challenge is None:
            return response

        solution = normalize_solution(self._solver.solve(challenge))
        if solution is None:
            return response

        self._install_solution(solution, challenge)
        retry_headers = _headers_to_pairs(headers)
        retry_headers.extend(solution.headers.items())
        return self._request_once(
            method,
            url,
            headers=retry_headers,
            params=params,
            data=data,
            json=json,
            timeout=timeout,
            allow_redirects=allow_redirects,
            stream=False,
            proxy=proxy,
            **kwargs,
        )

    def _install_solution(self, solution: Solution, challenge: Challenge) -> None:
        host = (urlsplit(challenge.url).hostname or "").lower()
        if not host:
            return
        # Cookies from a challenge are meant for the whole site: use the
        # registrable-ish suffix so the retry also matches on redirects.
        parts = host.split(".")
        domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
        for name, value in solution.cookies.items():
            self.cookies.set(name, value, domain=domain, path="/")

    def _request_once(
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
        **kwargs: Any,
    ) -> Response:
        if self._closed or self._handle is None:
            raise TlsForgeError("session is closed")

        method = str(method).upper()
        target = _apply_params(str(url), params)

        pairs = _headers_to_pairs(headers)
        body, content_type = _encode_body(data, json)
        if content_type and not _has_header(pairs, "content-type"):
            pairs.append(("content-type", content_type))

        if not _has_header(pairs, "cookie") and not _has_header(
            self._default_pairs, "cookie"
        ):
            cookie_header = self.cookies.header_for(target)
            if cookie_header:
                pairs.append(("cookie", cookie_header))

        timeout_value = self.timeout if timeout is None else timeout
        request_http_version = kwargs.pop("http_version", None)
        payload: Dict[str, Any] = {
            "method": method,
            "url": target,
            "headers": [[name, value] for name, value in pairs],
            "body_b64": base64.b64encode(body).decode("ascii") if body else "",
            "timeout_ms": _to_ms(timeout_value),
            "allow_redirects": bool(allow_redirects),
            "max_redirects": int(kwargs.pop("max_redirects", 10)),
            "proxy": proxy if proxy is not None else (self.proxy or ""),
            "http_version": _normalize_http_version(
                request_http_version or self.http_version
            ),
            "stream": bool(stream),
        }
        # Forward-compatible: unknown per-request kwargs go to the bridge.
        payload.update(kwargs)

        handle = self._lib.request(self._handle, payload)
        try:
            status = self._lib.response_status(handle)
            raw_headers = self._lib.response_headers(handle)
            final_url = self._lib.response_url(handle) or target
            proto = self._lib.response_proto(handle)
            conn_info = self._lib.response_conn(handle)

            for name, value in raw_headers:
                if name.lower() == "set-cookie":
                    self.cookies.set_from_set_cookie(value, final_url)
        except BaseException:
            self._lib.response_close(handle)
            raise

        if stream:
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

        try:
            chunks: List[bytes] = []
            while True:
                chunk = self._lib.response_read(handle, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            content = b"".join(chunks)
        finally:
            self._lib.response_close(handle)

        return Response(status, raw_headers, content, final_url, proto, conn_info)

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
