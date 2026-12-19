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
    """Ordered, case-insensitive HTTP headers that preserve repeated values."""

    def __init__(self, headers: _HeaderInput = None) -> None:
        self._items: List[Tuple[str, str]] = []
        # Nombres ya en minúsculas, en paralelo a _items, para evitar lower()
        # repetidos en las búsquedas.
        self._lower: List[str] = []
        if headers is None:
            return
        if isinstance(headers, CaseInsensitiveHeaders):
            self._items = list(headers._items)
            self._lower = list(headers._lower)
            return
        if type(headers) is dict:
            source = headers.items()
        elif isinstance(headers, Mapping):
            source = headers.items()
        else:
            source = headers
        items = self._items
        lower = self._lower
        for name, value in source:
            if value is None:
                continue
            name = str(name)
            items.append((name, str(value)))
            lower.append(name.lower())

    @classmethod
    def _from_pairs(cls, pairs: List[Tuple[str, str]]) -> "CaseInsensitiveHeaders":
        """Build from (name, value) pairs already converted to str."""

        inst = cls.__new__(cls)
        inst._items = list(pairs)
        inst._lower = [name.lower() for name, _ in pairs]
        return inst

    # -- lookup -------------------------------------------------------
    def get_all(self, name: str) -> List[str]:
        low = str(name).lower()
        return [
            value
            for low_name, (_, value) in zip(self._lower, self._items)
            if low_name == low
        ]

    def get(self, name: str, default: Any = None) -> Any:
        low = str(name).lower()
        if low not in self._lower:
            return default
        found = [
            value
            for low_name, (_, value) in zip(self._lower, self._items)
            if low_name == low
        ]
        return found[0] if len(found) == 1 else ", ".join(found)

    def __getitem__(self, name: str) -> str:
        values = self.get_all(name)
        if not values:
            raise KeyError(name)
        return ", ".join(values)

    def __contains__(self, name: object) -> bool:
        if not isinstance(name, str):
            return False
        return name.lower() in self._lower

    # -- iteration ----------------------------------------------------
    def __iter__(self) -> Iterator[str]:
        seen = set()
        for name, _ in self._items:
            low = name.lower()
            if low not in seen:
                seen.add(low)
                yield name

    def __len__(self) -> int:
        return len(set(self._lower))

    def __bool__(self) -> bool:
        return bool(self._items)

    def keys(self) -> List[str]:
        return list(self)

    def values(self) -> List[str]:
        return [value for _, value in self._items]

    def items(self) -> Iterator[Tuple[str, str]]:
        """Yield every (name, value) pair, including repeated names."""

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

    # Chunk size used when reading the body from the native side.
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
        _owned: bool = False,
    ) -> None:
        self.status_code = int(status_code)
        if _owned:
            # session.py already hands over fresh str pairs and dicts.
            self.raw_headers: List[Tuple[str, str]] = raw_headers or []
            self.headers = CaseInsensitiveHeaders._from_pairs(self.raw_headers)
            self.conn_info: Dict[str, Any] = conn_info or {}
            self.history: List["Response"] = list(history) if history else []
        else:
            self.raw_headers = [
                (str(name), str(value)) for name, value in (raw_headers or [])
            ]
            self.headers = CaseInsensitiveHeaders._from_pairs(self.raw_headers)
            self.conn_info = dict(conn_info or {})
            self.history = list(history or [])
        self.url = url or ""
        self.http_version = http_version or ""
        #: Time spent on the whole request chain, in seconds.
        self.elapsed = elapsed

        self._lib = _lib
        self._handle = _handle
        self._content: Optional[bytes] = content
        self._closed = _handle is None
        self._on_close = _on_close
        # Bytes already returned inline by the metadata call.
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
        """Cookies set by this response as a name -> value dict."""

        out: Dict[str, str] = {}
        for name, value in self.raw_headers:
            if name.lower() != "set-cookie":
                continue
            parsed = parse_set_cookie(value)
            if parsed is not None:
                out[parsed.name] = parsed.value
        return out

    def iter_lines(self, chunk_size: int = 8192) -> Iterator[bytes]:
        """Yield body lines without trailing newlines."""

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
        """Yield the body in chunks and close the native reader at the end."""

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
