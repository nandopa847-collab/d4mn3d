"""Fingerprint diagnostics against a peet.ws-compatible endpoint.

``Session.diagnose()`` fetches a fingerprint echo (by default
``https://tls.peet.ws/api/all``), normalizes it and compares it field by field
with the baseline shipped for the session's profile.  Only the Python standard
library is used, and the module is importable without the native library.

The normalization/comparison helpers here are also re-exported by
``scripts/fingerprint_core.py`` so the CLI scripts and the package share one
implementation.
"""

from __future__ import annotations

import io
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

BASELINES_DIR = Path(__file__).resolve().parent / "_data" / "baselines"
DEFAULT_DIAGNOSE_URL = "https://tls.peet.ws/api/all"

PEET_ALL_URL = "https://tls.peet.ws/api/all"

# tls_version_negotiated / tls_version_record son números de versión TLS en
# decimal (769=TLS1.0 ... 772=TLS1.3).
TLS_VERSION_NAMES = {
    769: "TLS 1.0",
    770: "TLS 1.1",
    771: "TLS 1.2",
    772: "TLS 1.3",
}

# Prefijo de dos letras que JA4 usa para el ALPN negociado.
JA4_ALPN = {"h2": ["h2"], "h1": ["http/1.1"], "h3": ["h3"]}

# HTTP/2 SETTINGS: nombre -> id, solo para reconstruir ids cuando la respuesta
# no trae ``akamai_fingerprint`` (fallback).
SETTINGS_IDS = {
    "HEADER_TABLE_SIZE": 1,
    "ENABLE_PUSH": 2,
    "MAX_CONCURRENT_STREAMS": 3,
    "INITIAL_WINDOW_SIZE": 4,
    "MAX_FRAME_SIZE": 5,
    "MAX_HEADER_LIST_SIZE": 6,
}

PSEUDO_BY_LETTER = {
    "m": ":method",
    "s": ":scheme",
    "a": ":authority",
    "p": ":path",
}

# Campos que se comparan y su nivel de exigencia.
#   critical -> un DIFF debe fallar el test / devolver exit != 0
#   info     -> se imprime el DIFF pero no rompe (depende de cabeceras de la
#               petición o de detalles del servidor)
COMPARE_FIELDS = [
    # peetprint hashes the whole ClientHello ignoring extension order and
    # GREASE, so it is stable for Chromium (which permutes extensions on every
    # connection) and still catches a profile that drifts, e.g. a different
    # trust-anchor list.
    ("tls.peetprint_hash", "peetprint", "critical"),
    ("tls.ja4", "ja4", "critical"),
    ("tls.tls_version", "tls_version", "critical"),
    ("tls.alpn", "alpn", "critical"),
    # JA3 includes the extension order: informational for Chromium, whose
    # JA3 changes legitimately on every connection.
    ("tls.ja3_hash", "ja3_hash", "info"),
    ("tls.ciphers", "cipher_suites", "info"),
    ("http2.akamai_fingerprint", "akamai", "info"),
    ("http2.settings_ids", "settings", "critical"),
    ("http2.window_update", "window_update", "critical"),
    ("http2.priority", "priority", "critical"),
    ("http2.pseudo_order", "pseudo_order", "critical"),
    ("http2.header_order", "header_order", "info"),
]

def _as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _extension_name(ext) -> str | None:
    if isinstance(ext, dict):
        name = ext.get("name")
        return str(name) if name else None
    return str(ext) if ext is not None else None


def _extension_id(name: str | None):
    """``"supported_groups (10)"`` -> 10; ``"server_name (0)"`` -> 0."""
    if not name:
        return None
    match = re.search(r"\((\d+)\)\s*$", name)
    return int(match.group(1)) if match else None


def _header_name(item: str) -> str:
    """``":method: GET"`` -> ``":method"``; ``"accept: */*"`` -> ``"accept"``."""
    item = str(item)
    if item.startswith(":"):
        return ":" + item[1:].split(":", 1)[0].strip().lower()
    return item.split(":", 1)[0].strip().lower()


def _tls_version(tls: dict) -> str | None:
    negotiated = _as_int(tls.get("tls_version_negotiated"))
    if negotiated is not None:
        return TLS_VERSION_NAMES.get(negotiated, "0x%04x" % negotiated)
    raw = tls.get("tls_version_negotiated")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    record = _as_int(tls.get("tls_version_record"))
    if record is not None:
        return TLS_VERSION_NAMES.get(record, "0x%04x" % record)
    return None


def _alpn(payload: dict, tls: dict) -> list[str] | None:
    # 1) La extensión ALPN, si peet incluye su contenido.
    for ext in tls.get("extensions") or []:
        name = _extension_name(ext) or ""
        if "application_layer_protocol_negotiation" not in name:
            continue
        if not isinstance(ext, dict):
            continue
        for key in ("alpn_protocols", "protocols", "alpn"):
            value = ext.get(key)
            if isinstance(value, list) and value:
                return [str(item) for item in value]
            if isinstance(value, str) and value.strip():
                return [part for part in re.split(r"[,\s]+", value.strip()) if part]
        data = ext.get("data")
        if isinstance(data, str) and data.strip():
            # Formato hex "026832" -> 02 (longitud) 6832 ("h2").
            try:
                raw = bytes.fromhex(data.strip())
            except ValueError:
                raw = b""
            if raw:
                protocols, pos = [], 0
                while pos < len(raw):
                    size = raw[pos]
                    pos += 1
                    protocols.append(raw[pos:pos + size].decode("latin-1"))
                    pos += size
                protocols = [item for item in protocols if item]
                if protocols:
                    return protocols

    # 2) El ALPN va codificado en el prefijo de JA4: "t13d3013h2_...".
    ja4 = (tls.get("ja4") or "").strip()
    match = re.match(r"^t\d{2}[di]\d{2}\d{2}([a-z0-9]{2})", ja4)
    if match:
        token = match.group(1)
        if token in JA4_ALPN:
            return list(JA4_ALPN[token])
        if token == "00":
            return []
        return [token]

    # 3) Último recurso: la versión HTTP que reporta peet.
    http_version = (payload.get("http_version") or "").lower()
    if http_version in ("h2", "http/2", "http/2.0"):
        return ["h2"]
    if http_version in ("h3", "http/3", "http/3.0"):
        return ["h3"]
    if http_version.startswith("http/1"):
        return ["http/1.1"]
    return None


def _parse_akamai_settings(part: str) -> list[list[int]]:
    settings: list[list[int]] = []
    for item in part.split(";"):
        item = item.strip()
        if ":" not in item:
            continue
        key, value = item.split(":", 1)
        setting_id, setting_value = _as_int(key), _as_int(value)
        if setting_id is not None and setting_value is not None:
            settings.append([setting_id, setting_value])
    return settings


def _settings_ids_from_names(names: list[str]) -> list[list[int]]:
    settings: list[list[int]] = []
    for name in names:
        match = re.match(r"^\s*([A-Z_]+)\s*=\s*(-?\d+)", str(name))
        if not match:
            continue
        setting_id = SETTINGS_IDS.get(match.group(1))
        if setting_id is None:
            continue
        settings.append([setting_id, int(match.group(2))])
    return settings


def _normalize_priority(frame: dict) -> dict:
    priority = frame.get("priority")
    if not isinstance(priority, dict):
        priority = frame.get("priority_data")
    result = {"stream_id": _as_int(frame.get("stream_id"))}
    if isinstance(priority, dict):
        result["exclusive"] = bool(priority.get("exclusive"))
        result["depends_on"] = _as_int(
            priority.get("depends_on")
            if priority.get("depends_on") is not None
            else priority.get("stream_dep", priority.get("stream_dependency"))
        )
        result["weight"] = _as_int(priority.get("weight"))
    else:
        result["raw"] = {k: v for k, v in frame.items() if k != "frame_type"}
    return result


def _http2(payload: dict) -> dict | None:
    http2 = payload.get("http2")
    if not isinstance(http2, dict) or not http2:
        return None

    akamai = str(http2.get("akamai_fingerprint") or "").strip()
    parts = akamai.split("|") if akamai else []

    settings_ids = _parse_akamai_settings(parts[0]) if parts else []
    window_update = _as_int(parts[1]) if len(parts) > 1 else None
    priority = None
    if len(parts) > 2:
        raw_priority = parts[2].strip()
        if raw_priority and raw_priority != "0":
            priority = raw_priority
    pseudo_letters = parts[3].strip() if len(parts) > 3 else ""

    frame_order: list[str] = []
    settings: list[str] = []
    window_updates: list[int] = []
    priorities: list[dict] = []
    pseudo_order: list[str] | None = None
    header_order: list[str] | None = None
    headers_full: list[str] | None = None

    for frame in http2.get("sent_frames") or []:
        if not isinstance(frame, dict):
            continue
        frame_type = str(frame.get("frame_type") or "").upper()
        frame_order.append(frame_type)
        if frame_type == "SETTINGS":
            for setting in frame.get("settings") or []:
                settings.append(str(setting))
        elif frame_type == "WINDOW_UPDATE":
            increment = _as_int(frame.get("increment"))
            if increment is not None:
                window_updates.append(increment)
        elif frame_type == "PRIORITY":
            priorities.append(_normalize_priority(frame))
        elif frame_type == "HEADERS" and header_order is None:
            headers_full = [str(item) for item in (frame.get("headers") or [])]
            names = [_header_name(item) for item in headers_full]
            pseudo_order = [name for name in names if name.startswith(":")]
            header_order = [name for name in names if not name.startswith(":")]

    if not settings_ids and settings:
        settings_ids = _settings_ids_from_names(settings)
    if window_update is None and window_updates:
        window_update = window_updates[0]
    if priority is None and priorities:
        priority = priorities
    if not pseudo_order and pseudo_letters:
        pseudo_order = [
            PSEUDO_BY_LETTER[letter]
            for letter in pseudo_letters.replace(",", "")
            if letter in PSEUDO_BY_LETTER
        ]

    return {
        "akamai_fingerprint": akamai or None,
        "akamai_fingerprint_hash": http2.get("akamai_fingerprint_hash"),
        "frame_order": frame_order,
        "settings": settings,
        "settings_ids": settings_ids,
        "window_update": window_update,
        "window_updates": window_updates,
        "priority": priority,
        "pseudo_order": pseudo_order,
        "header_order": header_order,
        "headers": headers_full,
    }


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_peet(
    payload: dict,
    profile: str | None = None,
    url: str | None = None,
    generated_at: str | None = None,
) -> dict:
    """Convierte la respuesta cruda de peet.ws en un JSON estable y comparable."""
    if not isinstance(payload, dict):
        raise ValueError("la respuesta de peet.ws no es un objeto JSON")

    tls = payload.get("tls")
    if not isinstance(tls, dict):
        raise ValueError("la respuesta no tiene el bloque 'tls'")

    extension_names = [_extension_name(ext) for ext in tls.get("extensions") or []]

    return {
        "schema": 1,
        "profile": profile,
        "source": url or PEET_ALL_URL,
        "generated_at": generated_at or utc_now(),
        "http_version": payload.get("http_version"),
        "user_agent": payload.get("user_agent"),
        "tls": {
            "ja3": tls.get("ja3"),
            "ja3_hash": tls.get("ja3_hash"),
            "ja4": tls.get("ja4"),
            "ja4_r": tls.get("ja4_r"),
            "peetprint_hash": tls.get("peetprint_hash"),
            "tls_version": _tls_version(tls),
            "tls_version_record": tls.get("tls_version_record"),
            "tls_version_negotiated": tls.get("tls_version_negotiated"),
            "alpn": _alpn(payload, tls),
            "ciphers": [str(cipher) for cipher in (tls.get("ciphers") or [])],
            "extensions": [name for name in extension_names if name],
            "extension_ids": [
                _extension_id(name) for name in extension_names if name
            ],
        },
        "http2": _http2(payload),
    }

def get_path(data, path: str):
    current = data
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _canonical(value):
    """Normaliza para comparar: strings sin espacios y casefold; listas ídem."""
    if isinstance(value, str):
        return value.strip().casefold()
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in sorted(value.items())}
    return value


def _equal(left, right) -> bool:
    return _canonical(left) == _canonical(right)


_GREASE_CIPHER_RE = re.compile(r"^TLS_GREASE\b.*$", re.IGNORECASE)


def _normalize_grease_ciphers(value):
    """GREASE cipher names carry a random hex value; compare them by label."""

    if isinstance(value, list):
        return [
            "TLS_GREASE" if _GREASE_CIPHER_RE.match(str(item)) else item
            for item in value
        ]
    if isinstance(value, str):
        return "TLS_GREASE" if _GREASE_CIPHER_RE.match(value) else value
    return value


def compare_fingerprints(new: dict, baseline: dict, fields=None) -> list[dict]:
    """Devuelve una fila por campo con estado OK / DIFF / SKIP / MISSING."""
    rows = []
    for path, label, level in (fields or COMPARE_FIELDS):
        expected = get_path(baseline, path)
        actual = get_path(new, path)
        if path == "tls.ciphers":
            expected = _normalize_grease_ciphers(expected)
            actual = _normalize_grease_ciphers(actual)
        if expected is None and actual is None:
            status = "SKIP"
        elif expected is None or actual is None:
            status = "MISSING"
        elif _equal(expected, actual):
            status = "OK"
        else:
            status = "DIFF"
        rows.append(
            {
                "path": path,
                "label": label,
                "level": level,
                "status": status,
                "expected": expected,
                "actual": actual,
            }
        )
    return rows


def summarize(rows: list[dict]) -> dict:
    summary = {"OK": 0, "DIFF": 0, "SKIP": 0, "MISSING": 0}
    for row in rows:
        summary[row["status"]] = summary.get(row["status"], 0) + 1
    return summary


def first_difference(expected, actual):
    """Para listas: (índice, valor_baseline, valor_actual) del primer cambio."""
    if isinstance(expected, list) and isinstance(actual, list):
        for index, (left, right) in enumerate(zip(expected, actual)):
            if not _equal(left, right):
                return index, left, right
        if len(expected) != len(actual):
            index = min(len(expected), len(actual))
            left = expected[index] if index < len(expected) else "<falta>"
            right = actual[index] if index < len(actual) else "<falta>"
            return index, left, right
        return None
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(set(expected) | set(actual)):
            left, right = expected.get(key), actual.get(key)
            if not _equal(left, right):
                return key, left, right
        return None
    return None

def format_value(value, maxlen: int = 58) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        text = value
    elif isinstance(value, (list, dict)):
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    else:
        text = repr(value)
    if len(text) > maxlen:
        text = text[: maxlen - 1] + "…"
    return text


def render_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))

    def line(char: str = "-") -> str:
        return "+".join(char * (width + 2) for width in widths)

    output = [line("-")]
    output.append(
        "|".join(" %s " % str(cell).ljust(widths[i]) for i, cell in enumerate(headers))
    )
    output.append(line("="))
    for row in rows:
        output.append(
            "|".join(" %s " % str(cell).ljust(widths[i]) for i, cell in enumerate(row))
        )
    output.append(line("-"))
    return "\n".join(output)


def print_comparison(rows: list[dict], out=None) -> None:
    out = out or sys.stdout
    table_rows = [
        [
            row["label"],
            row["status"],
            format_value(row["expected"]),
            format_value(row["actual"]),
        ]
        for row in rows
    ]
    print(render_table(["campo", "estado", "baseline", "actual"], table_rows), file=out)

    details = []
    for row in rows:
        if row["status"] != "DIFF":
            continue
        difference = first_difference(row["expected"], row["actual"])
        if difference:
            index, expected, actual = difference
            details.append(
                "  %-12s %s: indice %s -> baseline=%r actual=%r"
                % (row["label"], row["path"], index, expected, actual)
            )
        if isinstance(row["expected"], list) and isinstance(row["actual"], list):
            if len(row["expected"]) != len(row["actual"]):
                details.append(
                    "  %-12s longitudes: baseline=%d actual=%d"
                    % (row["label"], len(row["expected"]), len(row["actual"]))
                )
    if details:
        print("\ndetalles de los DIFF:", file=out)
        for detail in details:
            print(detail, file=out)

    notes = [row for row in rows if row.get("note")]
    if notes:
        print("\nnotas:", file=out)
        for row in notes:
            print("  %-12s %s" % (row["label"], row["note"]), file=out)

    summary = summarize(rows)
    print(
        "\nresumen: OK=%d DIFF=%d SKIP=%d MISSING=%d"
        % (
            summary.get("OK", 0),
            summary.get("DIFF", 0),
            summary.get("SKIP", 0),
            summary.get("MISSING", 0),
        ),
        file=out,
    )


def print_key_values(normalized: dict, out=None) -> None:
    out = out or sys.stdout
    tls = normalized.get("tls") or {}
    http2 = normalized.get("http2") or {}
    rows = [
        ["perfil", str(normalized.get("profile") or "-")],
        ["url", str(normalized.get("source") or "-")],
        ["http_version", str(normalized.get("http_version") or "-")],
        ["ja3_hash", str(tls.get("ja3_hash") or "-")],
        ["ja4", str(tls.get("ja4") or "-")],
        ["tls_version", str(tls.get("tls_version") or "-")],
        ["alpn", format_value(tls.get("alpn"), 40)],
        ["cipher_suites", "%d cifrados" % len(tls.get("ciphers") or [])],
        ["akamai", format_value(http2.get("akamai_fingerprint"), 52)],
        ["settings", format_value(http2.get("settings_ids"), 52)],
        ["window_update", format_value(http2.get("window_update"))],
        ["priority", format_value(http2.get("priority"), 40)],
        ["pseudo_order", format_value(http2.get("pseudo_order"), 52)],
        ["header_order", format_value(http2.get("header_order"), 52)],
    ]
    print(render_table(["campo", "valor"], rows), file=out)


# ---------------------------------------------------------------------------
# Baselines and Diagnosis
# ---------------------------------------------------------------------------

def available_baselines() -> List[str]:
    """Profile names that ship with a bundled baseline."""

    if not BASELINES_DIR.is_dir():
        return []
    return sorted(path.stem for path in BASELINES_DIR.glob("*.json"))


def load_baseline(profile: str) -> Optional[dict]:
    """Load the bundled baseline for ``profile`` (or None if there is none)."""

    key = str(profile or "").strip().lower().replace("-", "_")
    if not key or "/" in key or key.startswith("."):
        return None
    path = BASELINES_DIR / f"{key}.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


@dataclass
class Diagnosis:
    """Result of :meth:`damned.Session.diagnose`.

    Attributes:
        profile: profile that was measured.
        url: endpoint that produced the fingerprint.
        baseline_profile: profile whose baseline was compared, or None.
        fingerprint: normalized fingerprint (see :func:`normalize_peet`).
        rows: one dict per compared field (path, label, level, status,
            expected, actual).
    """

    profile: str
    url: str
    baseline_profile: Optional[str] = None
    fingerprint: Dict[str, Any] = field(default_factory=dict)
    rows: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def summary(self) -> Dict[str, int]:
        return summarize(self.rows)

    @property
    def differences(self) -> List[Dict[str, Any]]:
        return [row for row in self.rows if row["status"] in ("DIFF", "MISSING")]

    @property
    def critical_differences(self) -> List[Dict[str, Any]]:
        return [
            row
            for row in self.rows
            if row["level"] == "critical" and row["status"] in ("DIFF", "MISSING")
        ]

    @property
    def ok(self) -> bool:
        """True when a baseline exists and every critical field matches."""

        return self.baseline_profile is not None and not self.critical_differences

    @property
    def verdict(self) -> str:
        if self.baseline_profile is None:
            return (
                f"sin baseline para {self.profile!r}: se muestra el fingerprint "
                f"medido (baselines disponibles: {len(available_baselines())})"
            )
        if self.ok:
            summary = self.summary
            return (
                f"OK: {self.profile} coincide con el baseline en todos los "
                f"campos críticos ({summary.get('OK', 0)} OK, "
                f"{summary.get('DIFF', 0)} DIFF)"
            )
        labels = ", ".join(row["label"] for row in self.critical_differences)
        return f"DIFF: {self.profile} difiere del baseline en: {labels}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "profile": self.profile,
            "url": self.url,
            "baseline_profile": self.baseline_profile,
            "ok": self.ok,
            "verdict": self.verdict,
            "summary": self.summary,
            "rows": [dict(row) for row in self.rows],
            "fingerprint": self.fingerprint,
        }

    def __str__(self) -> str:
        out = io.StringIO()
        if self.rows:
            print_comparison(self.rows, out=out)
        else:
            print_key_values(self.fingerprint, out=out)
        if self.verdict:
            print("\n" + self.verdict, file=out)
        return out.getvalue().rstrip()


_CHROMIUM_FAMILIES = ("chrome", "brave", "opera", "edge")


def is_chromium_profile(profile: str) -> bool:
    """Chromium (Chrome/Edge/Opera/Brave 106+) permutes TLS extensions."""

    key = str(profile or "").strip().lower().replace("-", "_")
    family = key.split("_", 1)[0]
    return family in _CHROMIUM_FAMILIES


def _apply_profile_rules(rows: List[Dict[str, Any]], profile: str) -> None:
    """Downgrade fields that legitimately vary for this profile's family."""

    if not is_chromium_profile(profile):
        return
    for row in rows:
        if row["path"] != "tls.ja3_hash":
            continue
        # Real Chrome shuffles TLS extensions per connection: JA3 changes every
        # time while JA4 (sorted extensions) stays stable.  Not a mismatch.
        row["level"] = "info"
        row["status"] = "SKIP"
        row["note"] = (
            "Chromium permuta las extensiones TLS por conexión: JA3 varía, "
            "JA4 estable"
        )


def diagnose_payload(
    payload: dict,
    profile: str = "chrome_155",
    url: str = DEFAULT_DIAGNOSE_URL,
    baseline: Optional[dict] = None,
) -> Diagnosis:
    """Normalize ``payload`` and compare it with the baseline for ``profile``."""

    normalized = normalize_peet(payload, profile=profile, url=url)
    baseline_profile: Optional[str] = None
    rows: List[Dict[str, Any]] = []
    if baseline is not None:
        baseline_profile = str(baseline.get("profile") or profile)
        rows = compare_fingerprints(normalized, baseline)
    else:
        bundled = load_baseline(profile)
        if bundled is not None:
            baseline_profile = str(bundled.get("profile") or profile)
            rows = compare_fingerprints(normalized, bundled)
    _apply_profile_rules(rows, profile)
    return Diagnosis(
        profile=profile,
        url=url,
        baseline_profile=baseline_profile,
        fingerprint=normalized,
        rows=rows,
    )


__all__ = [
    "BASELINES_DIR",
    "DEFAULT_DIAGNOSE_URL",
    "Diagnosis",
    "available_baselines",
    "load_baseline",
    "diagnose_payload",
    "normalize_peet",
    "compare_fingerprints",
    "summarize",
    "first_difference",
    "format_value",
    "render_table",
    "print_comparison",
    "print_key_values",
    "get_path",
]
