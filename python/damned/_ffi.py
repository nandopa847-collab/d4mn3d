"""ctypes bindings for the native ``libdamned`` ABI.

Only the functions declared in ``CONTRACTS.md`` §2 are used.  Functions
returning ``char*`` are declared as ``c_void_p`` so the pointer can be handed
back to ``damned_free_string`` (declaring ``c_char_p`` would make ctypes copy the
bytes and lose the pointer, leaking the string).  ``damned_last_error`` is the one
exception, as requested by the contract update: it is read directly as
``c_char_p``.
"""

from __future__ import annotations

import ctypes
import json as _json
import os
import struct
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .exceptions import DamnedError, error_from_payload, parse_error

__all__ = ["load_library", "get_lib", "LibError", "_Lib", "library_path"]

def _library_basename() -> str:
    """Nombre del artefacto nativo en la plataforma actual.

    El puente se compila como c-shared, así que Go produce un .so en Linux, un
    .dylib en macOS y un .dll en Windows.
    """

    if sys.platform == "darwin":
        return "libdamned.dylib"
    if os.name == "nt":
        return "damned.dll"
    return "libdamned.so"


_LIB_BASENAME = _library_basename()
_LIB_ENV = "DAMNED_LIB"

_lib_singleton: Optional["_Lib"] = None

_U64 = struct.Struct("<Q")
_U32 = struct.Struct("<I")
_I32 = struct.Struct("<i")
_UTF8 = "utf-8"
_LATIN1 = "latin-1"


def _decode_meta(buf: bytes, start: int, end: int) -> Dict[str, Any]:
    """Parse the binary response metadata written by damned_response_meta.

    Header names and values travel as raw bytes (HTTP/1 header fields are
    latin-1); the strings the engine generated itself (URL, protocol, TLS info)
    are UTF-8.
    """

    if end > len(buf) or end - start < 5:
        raise DamnedError("damned_response_meta returned invalid metadata")
    unpack_u32 = _U32.unpack_from
    flags = buf[start]
    status = _I32.unpack_from(buf, start + 1)[0]
    offset = start + 5
    count = unpack_u32(buf, offset)[0]
    offset += 4
    headers: List[Tuple[str, str]] = []
    append = headers.append
    for _ in range(count):
        size = unpack_u32(buf, offset)[0]
        offset += 4
        name = buf[offset : offset + size].decode(_LATIN1)
        offset += size
        size = unpack_u32(buf, offset)[0]
        offset += 4
        value = buf[offset : offset + size].decode(_LATIN1)
        offset += size
        append((name, value))

    def take() -> str:
        nonlocal offset
        size = unpack_u32(buf, offset)[0]
        offset += 4
        text = buf[offset : offset + size].decode(_UTF8)
        offset += size
        return text

    url = take()
    proto = take()
    conn = {
        "tls_version": take(),
        "cipher_suite": take(),
        "alpn": take(),
        "server_name": take(),
        "ja3": take(),
        "profile": take(),
    }
    meta: Dict[str, Any] = {
        "status": status,
        "headers": headers,
        "url": url,
        "proto": proto,
        "conn": conn,
        "eof": bool(flags & 1),
    }
    if flags & 2:
        meta["error"] = take()
    return meta
_lib_path: Optional[str] = None


class LibError(DamnedError):
    """The native library could not be loaded."""


def _repo_root() -> Path:
    # <repo>/python/damned/_ffi.py -> <repo>
    return Path(__file__).resolve().parents[2]


def _expand(path: Union[os.PathLike[str], str]) -> Path:
    p = Path(path).expanduser()
    if p.is_dir():
        p = p / _LIB_BASENAME
    return p


def _candidate_paths() -> List[Path]:
    candidates: List[Path] = []

    env_value = os.environ.get(_LIB_ENV)
    if env_value:
        candidates.append(_expand(env_value))

    candidates.append(_repo_root() / "dist" / _LIB_BASENAME)
    candidates.append(Path(__file__).resolve().parent / "_lib" / _LIB_BASENAME)

    # The dynamic loader's own search paths, whichever name the platform uses.
    for variable in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "PATH"):
        for directory in os.environ.get(variable, "").split(os.pathsep):
            if directory:
                candidates.append(Path(directory) / _LIB_BASENAME)

    unique: List[Path] = []
    seen = set()
    for path in candidates:
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique


def _load_error_message(tried: Sequence[str], errors: Sequence[str]) -> str:
    root = _repo_root()
    lines = [
        f"Could not load the damned native library ({_LIB_BASENAME}).",
        "Searched:",
    ]
    for path in tried:
        lines.append(f"  - {path}")
    if errors:
        lines.append("Loader errors:")
        for err in errors:
            lines.append(f"  - {err}")
    lines += [
        "",
        "Build it with:",
        f"  cd {root} && python scripts/build.py",
        "",
        "or manually:",
        f"  cd {root} && go build -buildmode=c-shared -o dist/{_LIB_BASENAME} ./bridge",
        "",
        "If the library lives elsewhere, point DAMNED_LIB at it:",
        f"  export DAMNED_LIB=/absolute/path/to/{_LIB_BASENAME}",
    ]
    return "\n".join(lines)


def _configure(lib: ctypes.CDLL) -> None:
    required = (
        "damned_version",
        "damned_last_error",
        "damned_session_new",
        "damned_session_free",
        "damned_session_error",
        "damned_session_id",
        "damned_request",
        "damned_request_cancel",
        "damned_upload_new",
        "damned_upload_write",
        "damned_upload_close",
        "damned_upload_fail",
        "damned_upload_release",
        "damned_response_status",
        "damned_response_headers",
        "damned_response_url",
        "damned_response_proto",
        "damned_response_conn",
        "damned_response_meta",
        "damned_response_read",
        "damned_response_error",
        "damned_response_close",
        "damned_free_string",
    )
    missing = [name for name in required if not hasattr(lib, name)]
    if missing:
        raise LibError(
            f"{_LIB_BASENAME} is missing required symbols: "
            + ", ".join(missing)
            + ". Rebuild the bridge with python scripts/build.py."
        )

    void_p = ctypes.c_void_p
    char_p = ctypes.c_char_p
    longlong = ctypes.c_longlong

    signatures = {
        "damned_version": ([], void_p),
        "damned_last_error": ([], void_p),
        "damned_session_new": ([char_p], void_p),
        "damned_session_free": ([void_p], None),
        "damned_session_error": ([void_p], void_p),
        "damned_session_id": ([void_p], void_p),
        "damned_request": ([void_p, char_p], void_p),
        "damned_request_cancel": ([void_p, char_p], None),
        "damned_upload_new": ([], void_p),
        "damned_upload_write": ([void_p, char_p, longlong], longlong),
        "damned_upload_close": ([void_p], None),
        "damned_upload_fail": ([void_p, char_p], None),
        "damned_upload_release": ([void_p], None),
        "damned_response_status": ([void_p], ctypes.c_int),
        "damned_response_headers": ([void_p], void_p),
        "damned_response_url": ([void_p], void_p),
        "damned_response_proto": ([void_p], void_p),
        "damned_response_conn": ([void_p], void_p),
        "damned_response_meta": ([void_p, ctypes.POINTER(longlong)], void_p),
        "damned_response_read": ([void_p, void_p, longlong], longlong),
        "damned_response_error": ([void_p], void_p),
        "damned_response_close": ([void_p], None),
        "damned_free_string": ([void_p], None),
    }
    for name, (argtypes, restype) in signatures.items():
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = restype


def load_library(path: Optional[Union[os.PathLike[str], str]] = None) -> ctypes.CDLL:
    """Load and configure the native engine.

    Search order: explicit *path*, ``$DAMNED_LIB``, ``<repo>/dist``,
    ``damned/_lib``, then every directory in the platform's loader path
    (``$LD_LIBRARY_PATH``/``$DYLD_LIBRARY_PATH``/``$PATH``).

    The file is ``libdamned.so`` on Linux, ``libdamned.dylib`` on macOS and
    ``damned.dll`` on Windows.
    """

    global _lib_path

    if path is not None:
        candidates = [_expand(path)]
    else:
        candidates = _candidate_paths()

    tried: List[str] = []
    errors: List[str] = []
    for candidate in candidates:
        tried.append(str(candidate))
        if not candidate.is_file():
            continue
        try:
            # Windows resolves a DLL's own dependencies next to it, but only
            # for directories registered with the process.
            if os.name == "nt" and hasattr(os, "add_dll_directory"):
                try:
                    os.add_dll_directory(str(candidate.parent))
                except OSError:  # pragma: no cover - directory already gone
                    pass
            # RTLD_GLOBAL lets a future second native library share symbols;
            # Windows has no such flag and ignores the mode.
            mode = getattr(ctypes, "RTLD_GLOBAL", 0)
            try:
                lib = ctypes.CDLL(str(candidate), mode=mode)
            except TypeError:  # pragma: no cover - non-POSIX ctypes
                lib = ctypes.CDLL(str(candidate))
        except OSError as exc:
            errors.append(f"{candidate}: {exc}")
            continue

        try:
            _configure(lib)
        except LibError as exc:
            errors.append(f"{candidate}: {exc}")
            continue

        _lib_path = str(candidate)
        return lib

    raise LibError(_load_error_message(tried, errors))


# One read buffer per thread: allocating (and zeroing) 64 KiB for every
# response_read is surprisingly expensive on slow CPUs, and the bytes are
# copied out anyway.  A thread-local keeps concurrent sessions independent.
_read_buffers = threading.local()


def _read_buffer(size: int) -> ctypes.Array:
    buffer = getattr(_read_buffers, "buffer", None)
    if buffer is None or ctypes.sizeof(buffer) < size:
        buffer = ctypes.create_string_buffer(max(size, 65536))
        _read_buffers.buffer = buffer
    return buffer


def _cstr(lib: ctypes.CDLL, pointer: Optional[int]) -> str:
    """Copy a ``char*`` returned by the ABI and free it."""
    if not pointer:
        return ""
    try:
        raw = ctypes.cast(pointer, ctypes.c_char_p).value or b""
    finally:
        lib.damned_free_string(pointer)
    return raw.decode("utf-8", "replace")


def _has_error(text: str) -> bool:
    """True when a native error string actually carries kind or message."""

    payload = parse_error(text)
    return bool(payload.kind.strip() or payload.msg.strip())


class _Lib:
    """High-level wrapper around the raw ctypes functions."""

    def __init__(self, path: Optional[Union[os.PathLike[str], str]] = None) -> None:
        self.cdll = load_library(path)
        self.path = _lib_path

    # -- misc ---------------------------------------------------------
    def version(self) -> str:
        return _cstr(self.cdll, self.cdll.damned_version())

    def last_error(self) -> str:
        """Return ``damned_last_error()`` (JSON string, "" when there is none)."""

        return _cstr(self.cdll, self.cdll.damned_last_error())

    # -- sessions -----------------------------------------------------
    def session_new(self, config: Dict[str, Any]) -> int:
        raw = _json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        handle = self.cdll.damned_session_new(raw)
        if not handle:
            # Without a session handle the error is only available globally.
            message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"damned_session_new returned NULL and '
                    'damned_last_error() was empty","url":""}'
                )
            raise error_from_payload(message)
        return handle

    def session_close(self, handle: int) -> None:
        if handle:
            self.cdll.damned_session_free(handle)

    def session_error(self, handle: int) -> str:
        if not handle:
            return ""
        return _cstr(self.cdll, self.cdll.damned_session_error(handle))

    def session_id(self, handle: int) -> str:
        if not handle:
            return ""
        return _cstr(self.cdll, self.cdll.damned_session_id(handle))

    # -- requests -----------------------------------------------------
    def request(self, handle: int, payload: Dict[str, Any]) -> int:
        raw = _json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        response = self.cdll.damned_request(handle, raw)
        if not response:
            message = self.session_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message, url=payload.get("url"))
        return response

    def request_cancel(self, handle: int, cancel_id: str) -> None:
        if not handle or not cancel_id:
            return
        try:
            self.cdll.damned_request_cancel(handle, cancel_id.encode("utf-8"))
        except Exception:
            pass

    # -- streaming upload --------------------------------------------
    def upload_new(self) -> int:
        handle = self.cdll.damned_upload_new()
        if not handle:
            message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"damned_upload_new returned NULL",'
                    '"url":""}'
                )
            raise error_from_payload(message)
        return int(handle)

    def upload_write(self, handle: int, chunk: bytes) -> None:
        if not chunk:
            return
        written = int(self.cdll.damned_upload_write(handle, chunk, len(chunk)))
        if written != len(chunk):
            message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"upload was aborted",'
                    '"url":""}'
                )
            raise error_from_payload(message)

    def upload_close(self, handle: int) -> None:
        if handle:
            self.cdll.damned_upload_close(handle)

    def upload_fail(self, handle: int, message: str) -> None:
        if handle:
            self.cdll.damned_upload_fail(handle, str(message or "upload aborted").encode("utf-8"))

    def upload_release(self, handle: int) -> None:
        if handle:
            self.cdll.damned_upload_release(handle)

    # -- responses ----------------------------------------------------
    def response_status(self, handle: int) -> int:
        return int(self.cdll.damned_response_status(handle))

    def response_headers(self, handle: int) -> List[Tuple[str, str]]:
        raw = _cstr(self.cdll, self.cdll.damned_response_headers(handle))
        if not raw:
            return []
        try:
            parsed = _json.loads(raw)
        except ValueError as exc:
            raise DamnedError(f"invalid response headers JSON from libdamned: {exc}") from exc
        pairs: List[Tuple[str, str]] = []
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    pairs.append((str(item[0]), str(item[1])))
        return pairs

    def response_url(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.damned_response_url(handle))

    def response_proto(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.damned_response_proto(handle))

    def response_conn(self, handle: int) -> Dict[str, Any]:
        raw = _cstr(self.cdll, self.cdll.damned_response_conn(handle))
        if not raw:
            return {}
        try:
            parsed = _json.loads(raw)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def response_meta(self, handle: int) -> Tuple[Dict[str, Any], bytes]:
        """Return metadata and, when it fit, the whole body in one call.

        The native side packs ``[u64 meta_len][meta][body]`` into a single
        allocation, so a small response needs one ctypes crossing instead of
        five metadata calls plus a read.  ``meta`` is a compact binary blob (see
        ``responseMeta`` in ``bridge/response.go``); parsing it costs a fraction
        of a JSON decode.
        """

        total = ctypes.c_longlong(0)
        pointer = self.cdll.damned_response_meta(handle, ctypes.byref(total))
        if not pointer:
            message = self.last_error()
            if _has_error(message):
                raise error_from_payload(message)
            raise DamnedError("damned_response_meta returned no data")
        try:
            raw = ctypes.string_at(pointer, int(total.value))
        finally:
            self.cdll.damned_free_string(pointer)
        if len(raw) < 8:
            raise DamnedError("damned_response_meta returned a short buffer")
        meta_len = _U64.unpack_from(raw, 0)[0]
        meta = _decode_meta(raw, 8, 8 + meta_len)
        return meta, raw[8 + meta_len :]

    def response_read(self, handle: int, size: int) -> bytes:
        if size <= 0:
            raise ValueError("size must be greater than zero")
        buffer = _read_buffer(size)
        read = self.cdll.damned_response_read(
            handle, ctypes.cast(buffer, ctypes.c_void_p), size
        )
        if read < 0:
            message = self.response_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message)
        if read == 0:
            return b""
        # Copy only the bytes actually read; buffer.raw would copy the whole
        # 64 KiB window for a 15-byte body.
        return ctypes.string_at(buffer, read)

    def response_error(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.damned_response_error(handle))

    def response_close(self, handle: int) -> None:
        if handle:
            self.cdll.damned_response_close(handle)


def get_lib() -> _Lib:
    """Return the process-wide :class:`_Lib` singleton (lazy load)."""

    global _lib_singleton
    if _lib_singleton is None:
        _lib_singleton = _Lib()
    return _lib_singleton


def library_path() -> Optional[str]:
    """Path of the loaded library, or ``None`` if it has not been loaded."""

    return _lib_path
