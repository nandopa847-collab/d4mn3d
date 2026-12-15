"""Exception hierarchy for :mod:`tlsforge`.

The native ABI reports errors as JSON
``{"kind": "...", "msg": "...", "url": "..."}`` (see ``CONTRACTS.md`` §2).
:func:`error_from_payload` maps ``kind`` onto the exception hierarchy below;
plain strings are still accepted and classified by their text so older builds
keep working.
"""

from __future__ import annotations

import json as _json
import re
from typing import NamedTuple, Optional

__all__ = [
    "TlsForgeError",
    "TlsForgeTimeout",
    "TlsForgeConnectError",
    "TlsForgeTLSError",
    "TlsForgeProxyError",
    "TlsForgeRedirectError",
    "HTTPError",
    "ErrorPayload",
    "parse_error",
    "error_from_payload",
    "error_from_message",
]


class TlsForgeError(Exception):
    """Base class for every error raised by tlsforge."""

    def __init__(
        self,
        message: str = "",
        *,
        url: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> None:
        self.message = message or ""
        self.url = url
        self.kind = kind
        super().__init__(self.message)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


class TlsForgeTimeout(TlsForgeError):
    """The request timed out."""


class TlsForgeConnectError(TlsForgeError):
    """Could not establish a connection (DNS, refused, reset, ...)."""


class TlsForgeTLSError(TlsForgeError):
    """TLS handshake / certificate failure."""


class TlsForgeProxyError(TlsForgeError):
    """The proxy could not be reached or rejected the tunnel."""


class TlsForgeRedirectError(TlsForgeError):
    """Too many redirects (or a forbidden redirect)."""


class HTTPError(TlsForgeError):
    """Raised by :meth:`tlsforge.Response.raise_for_status`."""

    def __init__(
        self,
        message: str = "",
        *,
        response=None,
        url: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> None:
        if url is None and response is not None:
            url = getattr(response, "url", None)
        super().__init__(message, url=url, kind=kind)
        self.response = response


_KNOWN_KINDS = (
    "too_many_redirects",
    "timeout",
    "connect",
    "tls",
    "proxy",
    "invalid_url",
    "read",
    "unknown",
)

_KIND_TO_EXC = {
    "timeout": TlsForgeTimeout,
    "connect": TlsForgeConnectError,
    "tls": TlsForgeTLSError,
    "proxy": TlsForgeProxyError,
    "too_many_redirects": TlsForgeRedirectError,
    "invalid_url": TlsForgeError,
    "read": TlsForgeError,
    "unknown": TlsForgeError,
}


def _kind_from_message(message: str) -> str:
    text = (message or "").strip()
    low = text.lower()

    # "kind: timeout ..."
    match = re.match(r"kind\s*:\s*([a-z_]+)", low)
    if match:
        candidate = match.group(1)
        if candidate in _KNOWN_KINDS:
            return candidate

    # "timeout: ..." / "connect: ..."
    match = re.match(r"([a-z_]+)\s*:", low)
    if match and match.group(1) in _KNOWN_KINDS:
        return match.group(1)

    # Keyword anywhere, with word boundaries so "already" is not "read".
    for kind in _KNOWN_KINDS:
        if re.search(r"\b" + re.escape(kind) + r"\b", low):
            return kind

    return "unknown"


class ErrorPayload(NamedTuple):
    """Decoded native error payload."""

    kind: str
    msg: str
    url: str


def parse_error(text: Optional[str]) -> ErrorPayload:
    """Parse an error string coming from the native ABI.

    The ABI returns JSON ``{"kind": "...", "msg": "...", "url": "..."}``.
    To stay tolerant, anything that is not a JSON object is treated as a plain
    message with an empty kind (legacy bridges, debugging strings, ...).
    An empty string means "no error".
    """

    if text is None:
        return ErrorPayload("", "", "")
    raw = str(text).strip()
    if not raw:
        return ErrorPayload("", "", "")

    try:
        parsed = _json.loads(raw)
    except (TypeError, ValueError):
        return ErrorPayload("", raw, "")

    if not isinstance(parsed, dict):
        return ErrorPayload("", raw, "")

    kind = parsed.get("kind") or ""
    msg = parsed.get("msg") or ""
    url = parsed.get("url") or ""
    return ErrorPayload(str(kind), str(msg), str(url))


_KIND_DEFAULTS = {
    "timeout": "timeout",
    "connect": "connect",
    "tls": "tls",
    "proxy": "proxy",
    "too_many_redirects": "too_many_redirects",
    "invalid_url": "invalid_url",
    "read": "read",
    "unknown": "unknown",
}


def error_from_payload(
    text: Optional[str], url: Optional[str] = None
) -> TlsForgeError:
    """Build the most specific exception for a native error payload.

    * ``msg`` becomes the user-facing message (``exc.message``).
    * ``url`` and ``kind`` are attached as attributes; *url* is used as a
      fallback when the payload does not carry one.
    """

    payload = parse_error(text)
    kind = payload.kind.strip().lower()
    message = payload.msg
    effective_url = payload.url or url

    if kind:
        resolved_kind = kind
    else:
        # Plain string (or an older bridge): classify by its text.
        resolved_kind = _kind_from_message(message)

    cls = _KIND_TO_EXC.get(resolved_kind, TlsForgeError)
    if not message:
        if resolved_kind and resolved_kind != "unknown":
            message = _KIND_DEFAULTS.get(resolved_kind, resolved_kind)
        else:
            message = "unknown: request failed without an error message"
    return cls(message, url=effective_url, kind=resolved_kind or None)


def error_from_message(message: str, url: Optional[str] = None) -> TlsForgeError:
    """Backwards-compatible alias for :func:`error_from_payload`."""

    return error_from_payload(message, url=url)


# Alias kept for readability at call sites.
from_message = error_from_payload
