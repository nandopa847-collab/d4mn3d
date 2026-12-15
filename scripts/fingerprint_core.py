"""Núcleo compartido de verificación de fingerprints contra tls.peet.ws.

Sin dependencias externas (solo stdlib). La normalización, comparación e
impresión viven en ``tlsforge.diagnose`` (paquete Python) para que
``Session.diagnose()`` y los scripts usen exactamente el mismo código; este
módulo solo añade el acceso al paquete, la petición a peet.ws y utilidades de
JSON.

Lo usan:

  * ``scripts/fingerprint_report.py``  (genera y compara baselines)
  * ``scripts/cloudflare_check.py``    (prueba endpoints con challenge)
  * ``tests/test_fingerprint.py``      (pytest, marcado ``network``)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Permite usar el repo sin instalar: añade <repo>/python a sys.path antes de
# importar el paquete.
_PKG_DIR = REPO_ROOT / "python"
if (_PKG_DIR / "tlsforge").is_dir() and str(_PKG_DIR) not in sys.path:
    sys.path.insert(0, str(_PKG_DIR))

from tlsforge.diagnose import (  # noqa: E402
    BASELINES_DIR,
    COMPARE_FIELDS,
    DEFAULT_DIAGNOSE_URL,
    JA4_ALPN,
    PSEUDO_BY_LETTER,
    SETTINGS_IDS,
    TLS_VERSION_NAMES,
    compare_fingerprints,
    first_difference,
    format_value,
    get_path,
    normalize_peet,
    print_comparison,
    print_key_values,
    render_table,
    summarize,
    utc_now,
)

PEET_ALL_URL = DEFAULT_DIAGNOSE_URL


def _ensure_repo_python_path() -> None:
    """Permite usar el repo sin instalar: añade ``<repo>/python`` a sys.path."""
    pkg_dir = REPO_ROOT / "python"
    if (pkg_dir / "tlsforge").is_dir() and str(pkg_dir) not in sys.path:
        sys.path.insert(0, str(pkg_dir))


class TlsforgeUnavailable(RuntimeError):
    """El paquete ``tlsforge`` (o su ``libtlsforge.so``) no se puede importar."""


# ---------------------------------------------------------------------------
# Import del paquete tlsforge
# ---------------------------------------------------------------------------

def _ensure_repo_python_path() -> None:
    """Permite usar el repo sin instalar: añade ``<repo>/python`` a sys.path."""
    pkg_dir = REPO_ROOT / "python"
    if (pkg_dir / "tlsforge").is_dir() and str(pkg_dir) not in sys.path:
        sys.path.insert(0, str(pkg_dir))


def import_tlsforge(required: bool = True):
    """Devuelve el módulo ``tlsforge`` o lanza ``TlsforgeUnavailable``.

    No imprime nada: el mensaje con instrucciones lo da cada CLI, así los tests
    pueden saltar limpiamente con ``pytest.importorskip``.
    """
    _ensure_repo_python_path()
    try:
        import tlsforge  # noqa: WPS433 (import perezoso a propósito)
    except Exception as exc:  # ImportError o error al cargar el .so
        if required:
            raise TlsforgeUnavailable(str(exc)) from exc
        return None
    return tlsforge


def tlsforge_hint() -> str:
    """Texto de ayuda común cuando falta el paquete o la librería."""
    return (
        "tlsforge no está listo para usarse (falta el paquete o la libreria nativa).\n"
        "  1) compila la libreria:  ./scripts/build.sh\n"
        "     (o a mano: go build -buildmode=c-shared -o dist/libtlsforge.so ./bridge)\n"
        "  2) instala el paquete:   cd python && pip install -e .\n"
        "     o sin instalar:       export PYTHONPATH=\"$PWD/python\"\n"
        "  3) si el .so esta en otro sitio: export TLSFORGE_LIB=/ruta/libtlsforge.so\n"
        "  Ver README.md."
    )


def looks_like_missing_library(message: str) -> bool:
    low = (message or "").lower()
    return any(
        needle in low
        for needle in (
            "native library",
            "libtlsforge",
            "shared library",
            "cannot open shared object",
            "no such file or directory",
        )
    )

# ---------------------------------------------------------------------------
# HTTP: obtener la respuesta de peet.ws con tlsforge
# ---------------------------------------------------------------------------

def _response_json(response):
    method = getattr(response, "json", None)
    if callable(method):
        try:
            return method()
        except Exception:
            pass
    text = getattr(response, "text", None)
    if isinstance(text, str):
        return json.loads(text)
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        return json.loads(bytes(content).decode("utf-8", "replace"))
    raise ValueError("la respuesta no expone .json()/.text/.content")


def response_text(response, limit: int | None = None) -> str:
    text = getattr(response, "text", None)
    if not isinstance(text, str):
        content = getattr(response, "content", b"")
        if isinstance(content, (bytes, bytearray)):
            text = bytes(content).decode("utf-8", "replace")
        else:
            text = str(text or "")
    return text[:limit] if limit else text


def fetch_peet(profile: str, url: str = PEET_ALL_URL, timeout: float = 30.0):
    """Pide ``url`` con el perfil dado y devuelve ``(status_code, payload)``.

    Lanza ``TlsforgeUnavailable`` si el paquete no está; cualquier error de red
    se propaga tal cual para que el llamador decida.
    """
    tlsforge = import_tlsforge()
    session = None
    try:
        try:
            session = tlsforge.Session(impersonate=profile, timeout=timeout)
        except TypeError:
            # Firmas antiguas sin timeout.
            session = tlsforge.Session(impersonate=profile)
        response = session.get(url)
        status = getattr(response, "status_code", None)
        return status, _response_json(response)
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass


def load_json(path) -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def dump_json(data: dict, path) -> None:
    target = Path(path)
    if target.parent and str(target.parent) not in ("", "."):
        target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
