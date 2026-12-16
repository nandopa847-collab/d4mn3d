#!/usr/bin/env python3
"""Fingerprint benchmark: how close is each client to the real browser?

Every client fetches ``https://tls.peet.ws/api/all`` and the response is
normalized and compared, field by field, against the baseline of the *real
browser* shipped in ``python/damned/_data/baselines`` (captured from real
Chrome/Firefox/Safari).  The comparison uses the same code as
``Session.diagnose()``, so ``damned`` cannot grade itself with a private rule
set.

Only targets with a baseline are included; a client that lacks that exact
version is mapped to its closest one and the mapping is printed in the row.

Examples::

    python benchmarks/fingerprint.py
    python benchmarks/fingerprint.py --json benchmarks/results/fp.json
    python benchmarks/fingerprint.py --no-cloudflare --save-raw /tmp/peet

The ``https://nowsecure.nl`` check is the practical counterpart: a fingerprint
that matches but gets a Cloudflare challenge is useless.  It runs by default
and can be disabled with ``--no-cloudflare``.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "python"))
sys.path.insert(0, str(REPO_ROOT / "benchmarks"))

from perf import (  # noqa: E402
    CurlCffiAdapter,
    DamnedAdapter,
    PrimpAdapter,
    _damned_lib_default,
)

PEET_URL = "https://tls.peet.ws/api/all"
CLOUDFLARE_URL = "https://nowsecure.nl/"
BASELINES = REPO_ROOT / "python" / "damned" / "_data" / "baselines"

# peetprint normaliza el orden de extensiones (Chrome lo permuta en cada
# conexión), así que es el campo estable para decidir paridad TLS.
FIELDS = [
    ("tls.peetprint_hash", "peetprint", "critical"),
    ("tls.ja4", "ja4", "critical"),
    ("tls.ja3_hash", "ja3_hash", "info"),
    ("tls.tls_version", "tls_version", "critical"),
    ("tls.alpn", "alpn", "critical"),
    ("http2.settings_ids", "settings", "critical"),
    ("http2.window_update", "window_update", "critical"),
    ("http2.priority", "priority", "critical"),
    ("http2.pseudo_order", "pseudo_order", "critical"),
    ("http2.akamai_fingerprint", "akamai", "info"),
    ("http2.header_order", "header_order", "info"),
]

# (clase de adaptador, perfil de baseline).  El adaptador traduce el perfil a
# su propio nombre nativo (curl_cffi chrome152, primp chrome_155, ...).
CASES: list[tuple[type, str]] = [
    (DamnedAdapter, "chrome_155"),
    (DamnedAdapter, "chrome_152"),
    (DamnedAdapter, "firefox_155"),
    (DamnedAdapter, "safari_27_2"),
    (CurlCffiAdapter, "chrome_152"),
    (CurlCffiAdapter, "firefox_155"),
    (CurlCffiAdapter, "safari_27_0"),
    (PrimpAdapter, "chrome_155"),
    (PrimpAdapter, "chrome_152"),
    (PrimpAdapter, "firefox_153"),
    (PrimpAdapter, "safari_26_0"),
]

CHROMIUM = ("chrome", "edge", "opera", "brave")


def _load_baseline(profile: str) -> dict:
    path = BASELINES / (profile + ".json")
    return json.loads(path.read_text())


def _chromium(profile: str) -> bool:
    return profile.startswith(CHROMIUM)


def _render_value(value, limit: int = 64) -> str:
    if value is None:
        return "-"
    if isinstance(value, (list, dict)):
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    else:
        text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _diff_detail(path: str, expected, actual) -> str:
    if isinstance(expected, list) and isinstance(actual, list):
        for index, (left, right) in enumerate(zip(expected, actual)):
            if left != right:
                return "%s[%d]: %s != %s" % (
                    path,
                    index,
                    _render_value(left),
                    _render_value(right),
                )
        if len(expected) != len(actual):
            extra = expected[len(actual) :] or actual[len(expected) :]
            return "%s: longitud %d != %d (%s)" % (
                path,
                len(expected),
                len(actual),
                _render_value(extra),
            )
    return "%s: %s != %s" % (path, _render_value(expected), _render_value(actual))


def measure_case(adapter_cls, profile: str, raw_dir: Path | None) -> dict:
    from damned.diagnose import compare_fingerprints, normalize_peet

    client = adapter_cls(profile)
    client.start()
    try:
        payload = client.fetch_json(PEET_URL)
    finally:
        client.stop()

    if raw_dir is not None:
        raw_dir.mkdir(parents=True, exist_ok=True)
        name = "%s-%s.json" % (client.name, profile)
        (raw_dir / name).write_text(json.dumps(payload, indent=1, ensure_ascii=False))

    normalized = normalize_peet(payload, profile=profile, url=PEET_URL)
    baseline = _load_baseline(profile)
    rows = compare_fingerprints(normalized, baseline, fields=FIELDS)

    critical_ok = sum(1 for row in rows if row["level"] == "critical" and row["status"] == "OK")
    critical_total = sum(1 for row in rows if row["level"] == "critical")
    diffs = []
    for row in rows:
        if row["status"] in ("OK", "SKIP"):
            continue
        # Chrome permuta sus extensiones en cada conexión: un ja3_hash distinto
        # no es un fallo si el peetprint (estable) coincide.
        if row["path"] == "tls.ja3_hash" and _chromium(profile) and row["status"] == "DIFF":
            row["status"] = "PERM"
            row["detail"] = "orden de extensiones permutado (estable en peetprint)"
        diffs.append(
            {
                "path": row["path"],
                "status": row["status"],
                "detail": _diff_detail(row["path"], row["expected"], row["actual"]),
            }
        )

    return {
        "client": client.name,
        "native": getattr(client, "native", profile),
        "profile": profile,
        "version": client.version,
        "rows": {row["path"]: row["status"] for row in rows},
        "critical_ok": critical_ok,
        "critical_total": critical_total,
        "ja3": normalized["tls"].get("ja3_hash"),
        "ja4": normalized["tls"].get("ja4"),
        "peetprint": normalized["tls"].get("peetprint_hash"),
        "akamai": normalized["http2"].get("akamai_fingerprint"),
        "diffs": diffs,
        "http_version": normalized.get("http_version"),
    }


def measure_cloudflare(adapter_cls, profile: str) -> dict:
    client = adapter_cls(profile)
    client.start()
    try:
        started = time.perf_counter()
        status, body = client.fetch_text(CLOUDFLARE_URL)
        elapsed = (time.perf_counter() - started) * 1000
    finally:
        client.stop()

    lowered = (body or "")[:200000].lower()
    if "just a moment" in lowered or "cf-chl" in lowered or "challenge-platform" in lowered:
        verdict = "CHALLENGE"
    elif status == 200:
        verdict = "PASSED"
    elif status == 403:
        verdict = "BLOCKED"
    else:
        verdict = "HTTP %d" % status
    return {"status": status, "verdict": verdict, "ms": round(elapsed, 0)}


def render(cases: list[dict], cloudflare: dict | None) -> str:
    lines = [
        "## Paridad de fingerprint con el navegador real",
        "",
        "Baselines: capturas reales en `python/damned/_data/baselines`. "
        "`peetprint` es estable ante la permutación de extensiones de Chromium.",
        "",
        "| cliente | perfil | nativo | críticos | ja4 | peetprint | akamai |",
        "|---|---|---|---|---|---|---|",
    ]
    for case in cases:
        lines.append(
            "| %s | `%s` | `%s` | %d/%d | %s | %s | %s |"
            % (
                case["client"],
                case["profile"],
                case["native"],
                case["critical_ok"],
                case["critical_total"],
                "OK" if case["rows"].get("tls.ja4") == "OK" else case["rows"].get("tls.ja4", "-"),
                "OK" if case["rows"].get("tls.peetprint_hash") == "OK" else case["rows"].get("tls.peetprint_hash", "-"),
                "OK" if case["rows"].get("http2.akamai_fingerprint") == "OK" else case["rows"].get("http2.akamai_fingerprint", "-"),
            )
        )

    lines += ["", "Detalle por campo (OK / DIFF / PERM / MISSING):", ""]
    labels = [label for _, label, _ in FIELDS]
    lines.append("| cliente | perfil | " + " | ".join(labels) + " |")
    lines.append("|---|" + "---|" * (len(labels) + 1))
    for case in cases:
        cells = [case["rows"].get(path, "-") for path, _, _ in FIELDS]
        lines.append(
            "| %s | `%s` | %s |"
            % (case["client"], case["profile"], " | ".join(cells))
        )

    mismatches = [case for case in cases if case["diffs"]]
    if mismatches:
        lines += ["", "Diferencias concretas:", ""]
        for case in mismatches:
            lines.append("- **%s / %s**: %s" % (case["client"], case["profile"], "; ".join(
                "%s (%s)" % (diff["detail"], diff["status"]) for diff in case["diffs"]
            )))

    if cloudflare is not None:
        lines += [
            "",
            "## Challenge real (`https://nowsecure.nl`)",
            "",
            "| cliente | perfil | HTTP | veredicto | ms |",
            "|---|---|---|---|---|",
        ]
        for key, value in cloudflare.items():
            case = next(item for item in cases if "%s/%s" % (item["client"], item["profile"]) == key)
            lines.append(
                "| %s | `%s` | %d | %s | %.0f |"
                % (case["client"], case["profile"], value["status"], value["verdict"], value["ms"])
            )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", default="", help="guardar los resultados en JSON")
    parser.add_argument("--save-raw", default="", help="guardar las respuestas crudas de peet.ws")
    parser.add_argument("--no-cloudflare", action="store_true", help="no probar nowsecure.nl")
    parser.add_argument("--cases", default="", help="filtra por cliente, p. ej. damned,curl_cffi")
    args = parser.parse_args()

    _damned_lib_default()
    only = {name.strip() for name in args.cases.split(",") if name.strip()}
    raw_dir = Path(args.save_raw) if args.save_raw else None

    cases: list[dict] = []
    for adapter_cls, profile in CASES:
        if only and adapter_cls.name not in only:
            continue
        if not (BASELINES / (profile + ".json")).exists():
            print("aviso: sin baseline para %s" % profile, file=sys.stderr)
            continue
        try:
            case = measure_case(adapter_cls, profile, raw_dir)
        except Exception as exc:  # red, rate limit o cliente sin soporte
            print("aviso: %s/%s falló (%s)" % (adapter_cls.name, profile, exc), file=sys.stderr)
            continue
        cases.append(case)
        print(
            "%s/%s: %d/%d críticos"
            % (case["client"], profile, case["critical_ok"], case["critical_total"]),
            file=sys.stderr,
        )
        time.sleep(0.4)  # no abusar de peet.ws

    if not cases:
        print("no se midió ningún caso", file=sys.stderr)
        return 2

    cloudflare: dict[str, dict] | None = None
    if not args.no_cloudflare:
        cloudflare = {}
        for case in cases:
            key = "%s/%s" % (case["client"], case["profile"])
            adapter_cls = next(
                cls for cls, profile in CASES if profile == case["profile"] and cls.name == case["client"]
            )
            try:
                cloudflare[key] = measure_cloudflare(adapter_cls, case["profile"])
            except Exception as exc:
                cloudflare[key] = {"status": 0, "verdict": "ERROR %s" % str(exc)[:40], "ms": 0.0}
            time.sleep(0.4)

    print(render(cases, cloudflare))
    if args.json:
        path = Path(args.json)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"cases": cases, "cloudflare": cloudflare}, indent=2, ensure_ascii=False) + "\n")
        print("\nJSON: %s" % path, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
