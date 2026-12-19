"""ctypes bindings for the native libdamned ABI.

Functions returning allocated strings use c_void_p so the pointer can be
passed back to damned_free_string().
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
    """Native library filename for this platform."""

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

# Escapado JSON de cadenas (ensure_ascii=False) sin construir un encoder.
_encode_str = _json.encoder.encode_basestring

# Plantilla del payload habitual de damned_request. Si aparece una clave o un
# tipo distinto (extras, floats, dicts) se cae a json.dumps.
_REQUEST_TEMPLATE = (
    '{"method":%s,"url":%s,"headers":%s,"body_b64":%s,"timeout_ms":%d,'
    '"connect_timeout_ms":%d,"allow_redirects":%s,"max_redirects":%d,'
    '"proxy":%s,"http_version":%s,"stream":%s}'
)
_REQUEST_KEY_COUNT = 11
_CONN_KEYS = ("tls_version", "cipher_suite", "alpn", "server_name", "ja3", "profile")


def _encode_fields(
    method: Any,
    url: Any,
    headers: Any,
    body_b64: Any,
    timeout_ms: Any,
    connect_ms: Any,
    allow_redirects: Any,
    max_redirects: Any,
    proxy: Any,
    http_version: Any,
    stream: Any,
) -> bytes:
    """Encode the plain request shape without going through a dict lookup."""

    if headers:
        if type(headers) is not list and type(headers) is not tuple:
            raise TypeError
        parts: List[str] = []
        append = parts.append
        for item in headers:
            kind = type(item)
            if kind is not list and kind is not tuple:
                raise TypeError
            append("[" + _encode_str(item[0]) + "," + _encode_str(item[1]) + "]")
        headers_json = "[" + ",".join(parts) + "]"
    else:
        headers_json = "[]"
    if (
        type(timeout_ms) is not int
        or type(connect_ms) is not int
        or type(max_redirects) is not int
        or type(allow_redirects) is not bool
        or type(stream) is not bool
    ):
        raise TypeError
    return (
        _REQUEST_TEMPLATE
        % (
            _encode_str(method),
            _encode_str(url),
            headers_json,
            _encode_str(body_b64),
            timeout_ms,
            connect_ms,
            "true" if allow_redirects else "false",
            max_redirects,
            _encode_str(proxy),
            _encode_str(http_version),
            "true" if stream else "false",
        )
    ).encode(_UTF8)


def _encode_request(payload: Dict[str, Any]) -> bytes:
    """Serialize a request payload to UTF-8 JSON.

    The plain shape (the one used by every normal request) avoids building an
    encoder; anything else falls back to json.dumps so semantics are unchanged.
    """

    if len(payload) == _REQUEST_KEY_COUNT:
        try:
            return _encode_fields(
                payload["method"],
                payload["url"],
                payload["headers"],
                payload["body_b64"],
                payload["timeout_ms"],
                payload["connect_timeout_ms"],
                payload["allow_redirects"],
                payload["max_redirects"],
                payload["proxy"],
                payload["http_version"],
                payload["stream"],
            )
        except (KeyError, TypeError, IndexError):
            pass
    return _json.dumps(
        payload, ensure_ascii=False, separators=(",", ":")
    ).encode(_UTF8)


def _decode_meta(buf: bytes, start: int, end: int) -> Dict[str, Any]:
    """Decode the binary metadata from damned_response_meta()."""

    if end > len(buf) or end - start < 5:
        raise DamnedError("damned_response_meta returned invalid metadata")
    unpack_u32 = _U32.unpack_from
    flags = buf[start]
    status = _I32.unpack_from(buf, start + 1)[0]
    offset = start + 5
    conn: Dict[str, Any]
    if flags & 4:
        # Formato v2: cabeceras y campos fijos como bloques separados por NUL.
        size = unpack_u32(buf, offset)[0]
        offset += 4
        if size:
            parts = buf[offset : offset + size].decode(_LATIN1).split("\x00")
            offset += size
            headers = list(zip(parts[0::2], parts[1::2]))
        else:
            headers = []
        size = unpack_u32(buf, offset)[0]
        offset += 4
        if size:
            fields = buf[offset : offset + size].decode(_UTF8).split("\x00")
            offset += size
        else:
            fields = [""] * 8
        if len(fields) < 8:
            fields += [""] * (8 - len(fields))
        url = fields[0]
        proto = fields[1]
        conn = dict(zip(_CONN_KEYS, fields[2:8]))
        conn["resumed"] = bool(buf[offset])
        conn["ech"] = bool(buf[offset + 1])
        offset += 2
    else:
        count = unpack_u32(buf, offset)[0]
        offset += 4
        headers = []
        append = headers.append
        for _ in range(count):
            size = unpack_u32(buf, offset)[0]
            offset += 4
            if size:
                name = buf[offset : offset + size].decode(_LATIN1)
                offset += size
            else:
                name = ""
            size = unpack_u32(buf, offset)[0]
            offset += 4
            if size:
                value = buf[offset : offset + size].decode(_LATIN1)
                offset += size
            else:
                value = ""
            append((name, value))
        size = unpack_u32(buf, offset)[0]
        offset += 4
        url = buf[offset : offset + size].decode(_UTF8) if size else ""
        offset += size
        size = unpack_u32(buf, offset)[0]
        offset += 4
        proto = buf[offset : offset + size].decode(_UTF8) if size else ""
        offset += size
        conn = {}
        for key in _CONN_KEYS:
            size = unpack_u32(buf, offset)[0]
            offset += 4
            conn[key] = buf[offset : offset + size].decode(_UTF8) if size else ""
            offset += size
        conn["resumed"] = bool(buf[offset])
        conn["ech"] = bool(buf[offset + 1])
        offset += 2
    meta: Dict[str, Any] = {
        "status": status,
        "headers": headers,
        "url": url,
        "proto": proto,
        "conn": conn,
        "eof": bool(flags & 1),
    }
    if flags & 2:
        size = unpack_u32(buf, offset)[0]
        offset += 4
        meta["error"] = buf[offset : offset + size].decode(_UTF8) if size else ""
    return meta
_lib_path: Optional[str] = None


class LibError(DamnedError):
    """Native library could not be loaded."""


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
        "damned_ws_open",
        "damned_ws_info",
        "damned_ws_error",
        "damned_ws_send",
        "damned_ws_recv",
        "damned_ws_close",
        "damned_ws_free",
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
        "damned_ws_open": ([void_p, char_p], void_p),
        "damned_ws_info": ([void_p], void_p),
        "damned_ws_error": ([void_p], void_p),
        "damned_ws_send": (
            [void_p, ctypes.c_int, char_p, longlong, longlong],
            longlong,
        ),
        "damned_ws_recv": (
            [void_p, longlong, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(longlong)],
            void_p,
        ),
        "damned_ws_close": ([void_p, ctypes.c_int, char_p], None),
        "damned_ws_free": ([void_p], None),
        "damned_free_string": ([void_p], None),
    }
    for name, (argtypes, restype) in signatures.items():
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = restype

    # Optional fused request+meta export (newer bridges only).
    if hasattr(lib, "damned_request_meta"):
        fn = lib.damned_request_meta
        fn.argtypes = [void_p, char_p, ctypes.POINTER(longlong)]
        fn.restype = void_p


def load_library(path: Optional[Union[os.PathLike[str], str]] = None) -> ctypes.CDLL:
    """Load the native library and bind its symbols."""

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
            if os.name == "nt" and hasattr(os, "add_dll_directory"):
                try:
                    os.add_dll_directory(str(candidate.parent))
                except OSError:  # pragma: no cover - directory already gone
                    pass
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


# Thread-local read buffer.
_read_buffers = threading.local()

# Thread-local c_longlong + byref para damned_response_meta.
_meta_totals = threading.local()


def _read_buffer(size: int) -> ctypes.Array:
    buffer = getattr(_read_buffers, "buffer", None)
    if buffer is None or ctypes.sizeof(buffer) < size:
        buffer = ctypes.create_string_buffer(max(size, 65536))
        _read_buffers.buffer = buffer
    return buffer


def _cstr(lib: ctypes.CDLL, pointer: Optional[int]) -> str:
    """Decode an allocated C string and free it."""
    if not pointer:
        return ""
    try:
        raw = ctypes.cast(pointer, ctypes.c_char_p).value or b""
    finally:
        lib.damned_free_string(pointer)
    return raw.decode("utf-8", "replace")


def _has_error(text: str) -> bool:


    payload = parse_error(text)
    return bool(payload.kind.strip() or payload.msg.strip())


def _load_fast(lib_path: Optional[str]) -> Any:
    """Load the optional compiled fast path (_damnedfast) when present."""

    try:
        import importlib.util

        name = "_damnedfast.pyd" if sys.platform == "win32" else "_damnedfast.so"
        path = Path(__file__).resolve().parent / "_lib" / name
        if not path.is_file() or not lib_path:
            return None
        spec = importlib.util.spec_from_file_location("_damnedfast", str(path))
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.init(str(lib_path))
        return module if module.ready() else None
    except Exception:
        return None


class _Lib:
    """Wrapper around the loaded ctypes functions."""

    def __init__(self, path: Optional[Union[os.PathLike[str], str]] = None) -> None:
        self.cdll = load_library(path)
        self.path = _lib_path
        # Resolve the hot symbols once instead of paying CDLL.__getattr__ each call.
        self._fn_request = self.cdll.damned_request
        self._fn_request_meta = getattr(self.cdll, "damned_request_meta", None)
        self._fn_response_meta = self.cdll.damned_response_meta
        self._fn_fast = _load_fast(self.path)
        self._fn_response_read = self.cdll.damned_response_read
        self._fn_response_close = self.cdll.damned_response_close
        self._fn_free_string = self.cdll.damned_free_string
        self._string_at = ctypes.string_at

    # -- misc ---------------------------------------------------------
    def version(self) -> str:
        return _cstr(self.cdll, self.cdll.damned_version())

    def last_error(self) -> str:
        """Return damned_last_error() (JSON string, "" when none)."""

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
    def request_raw(self, handle: int, raw: bytes, url: Any = "") -> int:
        """Send an already encoded request payload."""

        response = self._fn_request(handle, raw)
        if not response:
            message = self.session_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message, url=url or None)
        return response

    def request_meta(
        self, handle: int, raw: bytes, url: Any = ""
    ) -> Tuple[Dict[str, Any], int, bytes]:
        """Blocking request returning (meta, response_handle, inline_body).

        Falls back to request_raw + response_meta when the loaded library
        predates the fused export.
        """

        fast = self._fn_fast
        fn = self._fn_request_meta
        if fast is not None:
            result = fast.request_meta(handle, raw)
            if isinstance(result, str):
                raise error_from_payload(result, url=url or None)
            if result is None:
                message = self.session_error(handle)
                if not _has_error(message):
                    message = self.last_error()
                raise error_from_payload(message, url=url or None)
            return result
        if fn is None:
            response = self.request_raw(handle, raw, url)
            meta, prefix = self.response_meta(response)
            return meta, response, prefix

        total = ctypes.c_longlong(0)
        pointer = fn(handle, raw, ctypes.byref(total))
        if not pointer:
            message = self.session_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message, url=url or None)
        try:
            raw_bytes = self._string_at(pointer, int(total.value))
        finally:
            self._fn_free_string(pointer)
        if len(raw_bytes) < 16:
            raise DamnedError("damned_request_meta returned a short buffer")
        meta_len = _U64.unpack_from(raw_bytes, 0)[0]
        if 16 + meta_len > len(raw_bytes):
            raise DamnedError("damned_request_meta returned a truncated buffer")
        response_handle = _U64.unpack_from(raw_bytes, 8 + meta_len)[0]
        meta = _decode_meta(raw_bytes, 8, 8 + meta_len)
        return meta, int(response_handle), raw_bytes[16 + meta_len :]

    def request(self, handle: int, payload: Dict[str, Any]) -> int:
        return self.request_raw(handle, _encode_request(payload), payload.get("url"))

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
        """Return metadata and any inline body in one native call.

        The payload is [u64 meta_len][meta][body].
        """

        total = getattr(_meta_totals, "value", None)
        if total is None:
            total = ctypes.c_longlong(0)
            _meta_totals.value = total
            _meta_totals.ref = ctypes.byref(total)
        pointer = self._fn_response_meta(handle, _meta_totals.ref)
        if not pointer:
            message = self.last_error()
            if _has_error(message):
                raise error_from_payload(message)
            raise DamnedError("damned_response_meta returned no data")
        try:
            raw = self._string_at(pointer, int(total.value))
        finally:
            self._fn_free_string(pointer)
        if len(raw) < 8:
            raise DamnedError("damned_response_meta returned a short buffer")
        meta_len = _U64.unpack_from(raw, 0)[0]
        meta = _decode_meta(raw, 8, 8 + meta_len)
        return meta, raw[8 + meta_len :]

    def response_read(self, handle: int, size: int) -> bytes:
        if size <= 0:
            raise ValueError("size must be greater than zero")
        buffer = _read_buffer(size)
        read = self._fn_response_read(
            handle, ctypes.cast(buffer, ctypes.c_void_p), size
        )
        if read < 0:
            message = self.response_error(handle)
            if not _has_error(message):
                message = self.last_error()
            raise error_from_payload(message)
        if read == 0:
            return b""
        return ctypes.string_at(buffer, read)

    def response_error(self, handle: int) -> str:
        return _cstr(self.cdll, self.cdll.damned_response_error(handle))

    def response_close(self, handle: int) -> None:
        if handle:
            self._fn_response_close(handle)

    # -- websockets ---------------------------------------------------
    def ws_open(self, session_handle: int, config: Dict[str, Any]) -> int:
        raw = _json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        handle = self.cdll.damned_ws_open(session_handle, raw)
        if not handle:
            message = self.session_error(session_handle)
            if not _has_error(message):
                message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"damned_ws_open returned NULL",'
                    '"url":""}'
                )
            raise error_from_payload(message, url=config.get("url"))
        return int(handle)

    def ws_info(self, handle: int) -> Dict[str, Any]:
        raw = _cstr(self.cdll, self.cdll.damned_ws_info(handle))
        if not raw:
            return {}
        try:
            parsed = _json.loads(raw)
        except ValueError as exc:
            raise DamnedError(f"invalid websocket info JSON from libdamned: {exc}") from exc
        return parsed if isinstance(parsed, dict) else {}

    def ws_error(self, handle: int) -> str:
        if not handle:
            return ""
        return _cstr(self.cdll, self.cdll.damned_ws_error(handle))

    def ws_send(self, handle: int, opcode: int, data: bytes, timeout_ms: int) -> None:
        written = int(
            self.cdll.damned_ws_send(
                handle, int(opcode), data, len(data), int(timeout_ms)
            )
        )
        if written < 0:
            message = self.ws_error(handle)
            if not _has_error(message):
                message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"websocket send failed",'
                    '"url":""}'
                )
            raise error_from_payload(message)

    def ws_recv(self, handle: int, timeout_ms: int) -> Tuple[int, bytes]:
        opcode = ctypes.c_int(0)
        length = ctypes.c_longlong(0)
        pointer = self.cdll.damned_ws_recv(
            handle,
            int(timeout_ms),
            ctypes.byref(opcode),
            ctypes.byref(length),
        )
        if not pointer:
            message = self.ws_error(handle)
            if not _has_error(message):
                message = self.last_error()
            if not _has_error(message):
                message = (
                    '{"kind":"unknown","msg":"websocket receive failed",'
                    '"url":""}'
                )
            raise error_from_payload(message)
        try:
            size = int(length.value)
            data = ctypes.string_at(pointer, size) if size > 0 else b""
        finally:
            self.cdll.damned_free_string(pointer)
        return int(opcode.value), data

    def ws_close(self, handle: int, code: int, reason: Union[str, bytes] = b"") -> None:
        if not handle:
            return
        payload = reason.encode("utf-8") if isinstance(reason, str) else bytes(reason)
        self.cdll.damned_ws_close(handle, int(code), payload)

    def ws_free(self, handle: int) -> None:
        if handle:
            self.cdll.damned_ws_free(handle)


def get_lib() -> _Lib:
    """Return the process-wide _Lib instance."""

    global _lib_singleton
    if _lib_singleton is None:
        _lib_singleton = _Lib()
    return _lib_singleton


def library_path() -> Optional[str]:
    """Path of the loaded library, or None."""

    return _lib_path
