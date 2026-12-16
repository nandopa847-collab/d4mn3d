"""Response and header containers."""

from __future__ import annotations

import codecs
import json as _json
import re
from collections.abc import Mapping
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from .cookies import parse_set_cookie
from .exceptions import HTTPError, DamnedError

__all__ = ["CaseInsensitiveHeaders", "Response"]

_HeaderInput = Union[
    Mapping[str, Any],
    Sequence[Tuple[str, Any]],
    "CaseInsensitiveHeaders",
    None,
]


class CaseInsensitiveHeaders:
    """Ordered, case-insensitive, multi-value HTTP headers.

    The original spelling and insertion order are preserved.  ``get_all``
    returns every value for a name; ``[]`` and ``get`` join them with ``", "``
    like a normal HTTP header line (except that ``set-cookie`` is still
    available verbatim through :attr:`Response.raw_headers`).
    """

    def __init__(self, headers: _HeaderInput = None) -> None:
        self._items: List[Tuple[str, str]] = []
        if headers is None:
            return
        if isinstance(headers, CaseInsensitiveHeaders):
            self._items = list(headers._items)
            return
        if isinstance(headers, Mapping):
            source = headers.items()
        else:
            source = headers
        for name, value in source:
            if value is None:
                continue
            self._items.append((str(name), str(value)))

    # -- lookup -------------------------------------------------------
    def get_all(self, name: str) -> List[str]:
        low = str(name).lower()
        return [value for key, value in self._items if key.lower() == low]

    def get(self, name: str, default: Any = None) -> Any:
        values = self.get_all(name)
        if not values:
            return default
        return ", ".join(values)

    def __getitem__(self, name: str) -> str:
        values = self.get_all(name)
        if not values:
            raise KeyError(name)
        return ", ".join(values)

    def __contains__(self, name: object) -> bool:
        if not isinstance(name, str):
            return False
        low = name.lower()
        return any(key.lower() == low for key, _ in self._items)

    # -- iteration ----------------------------------------------------
    def __iter__(self) -> Iterator[str]:
        seen = set()
        for name, _ in self._items:
            low = name.lower()
            if low not in seen:
                seen.add(low)
                yield name

    def __len__(self) -> int:
        return len({name.lower() for name, _ in self._items})

    def keys(self) -> List[str]:
        return list(self)

    def values(self) -> List[str]:
        return [value for _, value in self._items]

    def items(self) -> Iterator[Tuple[str, str]]:
        """Yield every pair, including repeated header names."""

        for pair in self._items:
            yield pair

    def to_list(self) -> List[Tuple[str, str]]:
        return list(self._items)

    def as_dict(self) -> Dict[str, str]:
        return {name: self[name] for name in self}

    # -- dunder -------------------------------------------------------
    def __eq__(self, other: object) -> bool:
        if isinstance(other, CaseInsensitiveHeaders):
            return self._items == other._items
        if isinstance(other, Mapping):
            return self.as_dict() == {str(k): str(v) for k, v in other.items()}
        return NotImplemented

    def __repr__(self) -> str:
        pairs = ", ".join(f"{k!r}: {v!r}" for k, v in self._items)
        return f"CaseInsensitiveHeaders({{{pairs}}})"


_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?([^;\"'\s]+)", re.IGNORECASE)


class Response:
    """HTTP response returned by :class:`Session`."""

    #: Body read size for ``.content``: bigger chunks mean fewer ABI crossings
    #: and fewer copies on large downloads (1 MiB measured ~50% faster than
    #: 64 KiB) without holding a large buffer per response.
    _READ_SIZE = 1 << 20

    def __init__(
        self,
        status_code: int,
        raw_headers: Optional[Sequence[Tuple[str, str]]] = None,
        content: Optional[bytes] = None,
        url: str = "",
        http_version: str = "",
        conn_info: Optional[Dict[str, Any]] = None,
        *,
        history: Optional[Sequence["Response"]] = None,
        elapsed: Any = None,
        _lib: Any = None,
        _handle: Optional[int] = None,
        _on_close: Any = None,
        _prefix: bytes = b"",
    ) -> None:
        self.status_code = int(status_code)
        self.raw_headers: List[Tuple[str, str]] = [
            (str(name), str(value)) for name, value in (raw_headers or [])
        ]
        self.headers = CaseInsensitiveHeaders(self.raw_headers)
        self.url = url or ""
        self.http_version = http_version or ""
        self.conn_info: Dict[str, Any] = dict(conn_info or {})
        #: Responses followed before reaching this one (oldest first).
        self.history: List["Response"] = list(history or [])
        #: Wall-clock time spent on the whole chain.
        self.elapsed = elapsed

        self._lib = _lib
        self._handle = _handle
        self._content: Optional[bytes] = content
        self._closed = _handle is None
        self._on_close = _on_close
        # Bytes already read by the native metadata call (small bodies): the
        # body reader continues after them instead of starting from zero.
        self._prefix: bytes = _prefix

    # -- body ---------------------------------------------------------
    @property
    def content(self) -> bytes:
        if self._content is None:
            self._content = self._read_all()
        return self._content

    def _read_all(self) -> bytes:
        if self._handle is None or self._lib is None:
            return b""
        chunks: List[bytes] = []
        try:
            while True:
                chunk = self._lib.response_read(self._handle, self._READ_SIZE)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            self.close()
        if self._prefix:
            chunks.insert(0, self._prefix)
            self._prefix = b""
        return b"".join(chunks)

    @property
    def encoding(self) -> str:
        content_type = self.headers.get("content-type", "") or ""
        match = _CHARSET_RE.search(content_type)
        candidate = match.group(1) if match else "utf-8"
        try:
            codecs.lookup(candidate)
        except LookupError:
            return "utf-8"
        return candidate

    @property
    def text(self) -> str:
        return self.content.decode(self.encoding, errors="replace")

    def json(self, **kwargs: Any) -> Any:
        return _json.loads(self.text, **kwargs)

    @property
    def cookies(self) -> Dict[str, str]:
        """Cookies set by this response, as ``name -> value``.

        Parsed with the same browser-grade parser the jar uses, so quoted
        values, ``=`` inside values and several ``Set-Cookie`` headers all work.
        """

        out: Dict[str, str] = {}
        for name, value in self.raw_headers:
            if name.lower() != "set-cookie":
                continue
            parsed = parse_set_cookie(value)
            if parsed is not None:
                out[parsed.name] = parsed.value
        return out

    def iter_lines(self, chunk_size: int = 8192) -> Iterator[bytes]:
        """Yield the body line by line (without the trailing newline)."""

        pending = b""
        for chunk in self.iter_content(chunk_size):
            pending += chunk
            while True:
                index = pending.find(b"\n")
                if index < 0:
                    break
                line, pending = pending[:index], pending[index + 1 :]
                yield line.rstrip(b"\r")
        if pending:
            yield pending.rstrip(b"\r")

    def iter_content(self, chunk_size: int = 8192) -> Iterator[bytes]:
        """Yield the body in chunks; closes the native reader at the end."""

        if chunk_size is None or int(chunk_size) <= 0:
            raise ValueError("chunk_size must be a positive integer")
        chunk_size = int(chunk_size)

        if self._content is not None:
            for offset in range(0, len(self._content), chunk_size):
                yield self._content[offset : offset + chunk_size]
            return

        if self._handle is None or self._lib is None:
            return

        try:
            if self._prefix:
                prefix, self._prefix = self._prefix, b""
                yield prefix
            while True:
                chunk = self._lib.response_read(self._handle, chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            self.close()

    def close(self) -> None:
        if self._handle is not None and self._lib is not None:
            handle, self._handle = self._handle, None
            self._lib.response_close(handle)
        self._closed = True
        callback, self._on_close = self._on_close, None
        if callback is not None:
            callback()

    # -- status -------------------------------------------------------
    @property
    def ok(self) -> bool:
        return self.status_code < 400

    def raise_for_status(self) -> None:
        if 400 <= self.status_code < 600:
            raise HTTPError(
                f"HTTP {self.status_code} for url: {self.url}",
                response=self,
            )

    # -- context ------------------------------------------------------
    def __enter__(self) -> "Response":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __bool__(self) -> bool:
        return self.ok

    def __repr__(self) -> str:
        return f"<Response [{self.status_code}]>"

    def __del__(self) -> None:  # pragma: no cover - best effort cleanup
        try:
            self.close()
        except Exception:
            pass
