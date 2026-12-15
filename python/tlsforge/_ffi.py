"""ctypes bindings for the native ``libtlsforge`` ABI.

Only the 16 functions declared in ``CONTRACTS.md`` §2 are used.  Functions
returning ``char*`` are declared as ``c_void_p`` so the pointer can be handed
back to ``tf_free_string`` (declaring ``c_char_p`` would make ctypes copy the
bytes and lose the pointer, leaking the string).  ``tf_last_error`` is the one
exception, as requested by the contract update: it is read directly as
``c_char_p``.
"""

from __future__ import annotations

import ctypes
import json as _json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .exceptions import TlsForgeError, error_from_payload, parse_error

__all__ = ["load_library", "get_lib", "LibError", "_Lib", "library_path"]

_LIB_BASENAME = "libtlsforge.so"
_LIB_ENV = "TLSFORGE_LIB"

_lib_singleton: Optional["_Lib"] = None
_lib_path: Optional[str] = None


class LibError(TlsForgeError):
    """The native library could not be loaded."""


def _repo_root() -> Path:
    # <repo>/python/tlsforge/_ffi.py -> <repo>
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

    for directory in os.environ.get("LD_LIBRARY_PATH", "").split(os.pathsep):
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
        "Could not load the tlsforge native library (libtlsforge.so).",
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
        f"  cd {root} && ./scripts/build.sh",
        "",
        "or manually:",
        f"  cd {root} && go build -buildmode=c-shared -o dist/libtlsforge.so ./bridge",
        "",
        "If the library lives elsewhere, point TLSFORGE_LIB at it:",
        "  export TLSFORGE_LIB=/absolute/path/to/libtlsforge.so",
    ]
    return "\n".join(lines)


def _configure(lib: ctypes.CDLL) -> None:
    required = (
        "tf_version",
        "tf_last_error",
        "tf_session_new",
        "tf_session_free",
        "tf_session_error",
        "tf_session_id",
        "tf_request",
        "tf_response_status",
        "tf_response_headers",
        "tf_response_url",
        "tf_response_proto",
        "tf_response_conn",
        "tf_response_read",
        "tf_response_error",
        "tf_response_close",
        "tf_free_string",
    )
    missing = [name for name in required if not hasattr(lib, name)]
    if missing:
        raise LibError(
            "libtlsforge.so is missing required symbols: "
            + ", ".join(missing)
            + ". Rebuild the bridge with ./scripts/build.sh."
        )

    void_p = ctypes.c_void_p
    char_p = ctypes.c_char_p
    longlong = ctypes.c_longlong

    signatures = {
        "tf_version": ([], void_p),
        "tf_last_error": ([], void_p),
        "tf_session_new": ([char_p], void_p),
        "tf_session_free": ([void_p], None),
        "tf_session_error": ([void_p], void_p),
        "tf_session_id": ([void_p], void_p),
        "tf_request": ([void_p, char_p], void_p),
        "tf_response_status": ([void_p], ctypes.c_int),
        "tf_response_headers": ([void_p], void_p),
        "tf_response_url": ([void_p], void_p),
        "tf_response_proto": ([void_p], void_p),
        "tf_response_conn": ([void_p], void_p),
        "tf_response_read": ([void_p, void_p, longlong], longlong),
        "tf_response_error": ([void_p], void_p),
        "tf_response_close": ([void_p], None),
        "tf_free_string": ([void_p], None),
    }
    for name, (argtypes, restype) in signatures.items():
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = restype


def load_library(path: Optional[Union[os.PathLike[str], str]] = None) -> ctypes.CDLL:
    """Load and configure ``libtlsforge.so``.

    Search order: explicit *path*, ``$TLSFORGE_LIB``, ``<repo>/dist``,
    ``tlsforge/_lib``, then every directory in ``$LD_LIBRARY_PATH``.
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
            # RTLD_GLOBAL lets a future second native library share symbols.
            try:
                lib = ctypes.CDLL(str(candidate), mode=ctypes.RTLD_GLOBAL)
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


def _cstr(lib: ctypes.CDLL, pointer: Optional[int]) -> str:
    """Copy a ``char*`` returned by the ABI and free it."""

    if not pointer:
        return ""
    try:
        raw = ctypes.cast(pointer, ctypes.c_char_p).value or b""
    finally:
        lib.tf_free_string(pointer)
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
        return _cstr(self.cdll, self.cdll.tf_version())

    def last_error(self) -> str:
        """Return ``tf_last_error()`` (JSON string, "" when there is none)."""

        return _cstr(self.cdll, self.cdll.tf_last_error())

    # -- sessions -----------------------------------------------------
    def session_new(self, config: Dict[str, Any]) -> int:
        raw = _json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        handle = self.cdll.tf_session_new(raw)
        if not handle:
            # Without a session handle the error is only available globally.
            message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"tf_session_new returned NULL and '
                    'tf_last_error() was empty","url":""}'
                )
            raise error_from_payload(message)
        return handle

    def session_close(self, handle: int) -> None:
        if handle:
            self.cdll.tf_session_free(handle)

    def session_error(self, handle: int) -> str:
        if not handle:
            return ""
        return _cstr(self.cdll, self.cdll.tf_session_error(handle))

    def session_id(self, handle: int) -> str:
        if not handle:
            return ""
        return _cstr(self.cdll, self.cdll.tf_session_id(handle))

    # -- requests -----------------------------------------------------
    def request(self, handle: int, payload: Dict[str, Any]) -> int:
        raw = _json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        response = self.cdll.tf_request(handle, raw)
        if not response:
            message = self.session_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message, url=payload.get("url"))
        return response

    # -- responses ----------------------------------------------------
    def response_status(self, handle: int) -> int:
        return int(self.cdll.tf_response_status(handle))

    def response_headers(self, handle: int) -> List[Tuple[str, str]]:
        raw = _cstr(self.cdll, self.cdll.tf_response_headers(handle))
        if not raw:
            return []
        try:
            parsed = _json.loads(raw)
        except ValueError as exc:
            raise TlsForgeError(f"invalid response headers JSON from libtlsforge: {exc}") from exc
        pairs: List[Tuple[str, str]] = []
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    pairs.append((str(item[0]), str(item[1])))
        return pairs

    def response_url(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.tf_response_url(handle))

    def response_proto(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.tf_response_proto(handle))

    def response_conn(self, handle: int) -> Dict[str, Any]:
        raw = _cstr(self.cdll, self.cdll.tf_response_conn(handle))
        if not raw:
            return {}
        try:
            parsed = _json.loads(raw)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def response_read(self, handle: int, size: int) -> bytes:
        if size <= 0:
            raise ValueError("size must be greater than zero")
        buffer = ctypes.create_string_buffer(size)
        read = self.cdll.tf_response_read(
            handle, ctypes.cast(buffer, ctypes.c_void_p), size
        )
        if read < 0:
            message = self.response_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message)
        if read == 0:
            return b""
        return buffer.raw[:read]

    def response_error(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.tf_response_error(handle))

    def response_close(self, handle: int) -> None:
        if handle:
            self.cdll.tf_response_close(handle)


def get_lib() -> _Lib:
    """Return the process-wide :class:`_Lib` singleton (lazy load)."""

    global _lib_singleton
    if _lib_singleton is None:
        _lib_singleton = _Lib()
    return _lib_singleton


def library_path() -> Optional[str]:
    """Path of the loaded library, or ``None`` if it has not been loaded."""

    return _lib_path
