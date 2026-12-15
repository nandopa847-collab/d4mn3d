#!/usr/bin/env python3
"""Comprueba si los perfiles de tlsforge pasan challenges de Cloudflare.

Prueba una lista de endpoints públicos con cada perfil y resume, por
perfil/endpoint: status HTTP, tiempo, veredicto heurístico (PASSED / CHALLENGE /
BLOCKED / REDIRECT / HTTP n / ERROR) y una nota con el marcador detectado.

Ejemplos:

    python scripts/cloudflare_check.py
    python scripts/cloudflare_check.py --profiles chrome_133,firefox_148
    python scripts/cloudflare_check.py --timeout 10 --json /tmp/cf.json

Sin dependencias externas. Si falta ``tlsforge`` sale con código 2 y un mensaje
claro (sin traceback).

Nota: ``https://nowsecure.nl`` es el endpoint de referencia (200 sin "Just a
moment" = challenge pasado). Los demos (nopecha, scrapingcourse) muestran el
widget a propósito: ahí ``CHALLENGE`` es lo normal, no un fallo.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fingerprint_core as core  # noqa: E402

DEFAULT_ENDPOINTS = [
    {
        "name": "nowsecure.nl",
        "url": "https://nowsecure.nl/",
        "kind": "challenge",
    },
    {
        "name": "nopecha-demo",
        "url": "https://nopecha.com/demo/cloudflare",
        "kind": "demo",
    },
    {
        "name": "scrapingcourse",
        "url": "https://www.scrapingcourse.com/cloudflare-challenge",
        "kind": "demo",
    },
    {
        "name": "peet/tls",
        "url": "https://tls.peet.ws/api/tls",
        "kind": "tls",
    },
    {
        "name": "cf/trace",
        "url": "https://www.cloudflare.com/cdn-cgi/trace",
        "kind": "control",
    },
]

PROFILES = [
    "chrome_133",
    "chrome_131",
    "chrome_120",
    "chrome_115_pq",
    "firefox_148",
    "firefox_120",
    "safari_26_3",
    "safari_16_0",
    "ios_16_0",
    "edge_106",
    "opera_91",
    "okhttp_android_11",
]

# Marcadores de interstitial / JS challenge de Cloudflare (minúsculas).
CHALLENGE_MARKERS = [
    "just a moment",
    "checking your browser",
    "enable javascript and cookies to continue",
    "cf-browser-verification",
    "cf_chl_opt",
    "cf-chl-",
    "challenge-platform",
    "cf-challenge",
    "turnstile",
    "hcaptcha",
    "verify you are human",
]

# Marcadores de bloqueo activo (WAF, 1020, rate limit).
BLOCK_MARKERS = [
    "sorry, you have been blocked",
    "access denied",
    "error 1020",
    "you are being rate limited",
    "attention required",
]

VERDICT_ORDER = ["PASSED", "CHALLENGE", "BLOCKED", "REDIRECT", "OTHER", "ERROR"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudflare_check.py",
        description=(
            "Prueba endpoints con challenge de Cloudflare usando los perfiles "
            "de tlsforge y resume el resultado."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "ejemplo:\n"
            "  python scripts/cloudflare_check.py --profiles chrome_133 --timeout 10\n"
        ),
    )
    parser.add_argument(
        "--profiles",
        default=",".join(PROFILES),
        help="lista separada por comas (def: todos los de la v1)",
    )
    parser.add_argument(
        "--urls",
        help=(
            "sustituye los endpoints por una lista coma-separada de URLs "
            "(o nombre=url)"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="timeout por petición en segundos (def: %(default)s)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.5,
        help="pausa entre peticiones del mismo perfil (def: %(default)s s)",
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=300_000,
        help="máximo de caracteres del body a inspeccionar (def: %(default)s)",
    )
    parser.add_argument(
        "--json",
        metavar="PATH",
        help="guarda los resultados en JSON",
    )
    return parser


def _parse_endpoints(raw: str | None) -> list[dict]:
    if not raw:
        return list(DEFAULT_ENDPOINTS)
    endpoints = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" in item and not item.lower().startswith(("http://", "https://")):
            name, url = item.split("=", 1)
        else:
            name, url = item, item
        endpoints.append({"name": name.strip(), "url": url.strip(), "kind": "challenge"})
    return endpoints


def _short_error(exc: BaseException, limit: int = 160) -> str:
    """Una línea compacta para la tabla (las excepciones pueden ser multilínea)."""
    text = " ".join(str(exc).split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return "%s: %s" % (type(exc).__name__, text)


def _new_session(tlsforge, profile: str, timeout: float):
    try:
        return tlsforge.Session(impersonate=profile, timeout=timeout)
    except TypeError:
        # Firmas antiguas: sin timeout.
        return tlsforge.Session(impersonate=profile)


def classify(status, text: str, kind: str) -> tuple[str, str]:
    """Heurística de veredicto a partir de status + contenido."""
    low = (text or "").lower()
    markers = [marker for marker in CHALLENGE_MARKERS if marker in low]
    blocked = [marker for marker in BLOCK_MARKERS if marker in low]

    if status is None:
        return "ERROR", "la respuesta no trae status_code"

    try:
        code = int(status)
    except (TypeError, ValueError):
        return "ERROR", "status_code no numérico: %r" % (status,)

    if code >= 400:
        if blocked:
            return "BLOCKED", "marcador: %s" % blocked[0]
        if markers:
            return "BLOCKED", "challenge servido con HTTP %d (%s)" % (code, markers[0])
        return "OTHER", "HTTP %d sin marcadores conocidos" % code

    if 300 <= code < 400:
        return "REDIRECT", "HTTP %d" % code

    if code == 200:
        if kind == "tls":
            if "ja3" in low:
                return "PASSED", "HTTP 200 con ja3 (endpoint TLS)"
            return "OTHER", "HTTP 200 sin bloque ja3"
        if kind == "control":
            return "PASSED", "HTTP 200 (control sin challenge)"
        if markers:
            return "CHALLENGE", "marcador: %s" % markers[0]
        return "PASSED", "HTTP 200 sin marcadores de challenge"

    return "OTHER", "HTTP %d" % code


def run_profile(
    tlsforge,
    profile: str,
    endpoints: list[dict],
    timeout: float,
    delay: float,
    max_chars: int,
) -> list[dict]:
    # Si esto falla (perfil inexistente, .so ausente) lo maneja main(): un
    # unico aviso claro en vez de una fila ERROR por endpoint.
    session = _new_session(tlsforge, profile, timeout)

    results = []
    try:
        for index, endpoint in enumerate(endpoints):
            target = time.perf_counter()
            try:
                response = session.get(endpoint["url"])
                elapsed_ms = (time.perf_counter() - target) * 1000.0
                status = getattr(response, "status_code", None)
                text = core.response_text(response, limit=max_chars)
                verdict, note = classify(status, text, endpoint.get("kind", "challenge"))
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - target) * 1000.0
                status = None
                verdict = "ERROR"
                note = _short_error(exc)
            results.append(
                {
                    "profile": profile,
                    "endpoint": endpoint["name"],
                    "url": endpoint["url"],
                    "status": status,
                    "ms": round(elapsed_ms, 1),
                    "verdict": verdict,
                    "note": note,
                }
            )
            if delay and index < len(endpoints) - 1:
                time.sleep(delay)
    finally:
        try:
            session.close()
        except Exception:
            pass
    return results


def _render(results: list[dict]) -> None:
    rows = [
        [
            result["profile"],
            result["endpoint"],
            "-" if result["status"] is None else str(result["status"]),
            "%.0f" % result["ms"],
            result["verdict"],
            core.format_value(result["note"], 64),
        ]
        for result in results
    ]
    print(core.render_table(["perfil", "endpoint", "status", "ms", "veredicto", "nota"], rows))


def _summary(results: list[dict]) -> dict:
    counts = {verdict: 0 for verdict in VERDICT_ORDER}
    for result in results:
        counts[result["verdict"]] = counts.get(result["verdict"], 0) + 1
    return counts


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    profiles = [item.strip() for item in args.profiles.split(",") if item.strip()]
    if not profiles:
        print("error: --profiles vacío", file=sys.stderr)
        return 2
    endpoints = _parse_endpoints(args.urls)
    if not endpoints:
        print("error: no hay endpoints que probar", file=sys.stderr)
        return 2

    try:
        tlsforge = core.import_tlsforge()
    except core.TlsforgeUnavailable as exc:
        print("error: %s" % exc, file=sys.stderr)
        print(core.tlsforge_hint(), file=sys.stderr)
        return 2

    print(
        "endpoints: %s" % ", ".join("%s(%s)" % (e["name"], e["kind"]) for e in endpoints),
        flush=True,
    )
    print("perfiles : %s" % ", ".join(profiles), flush=True)
    print("timeout  : %.1fs por peticion\n" % args.timeout, flush=True)

    all_results = []
    failures = 0
    setup_errors = []
    try:
        for profile in profiles:
            print("probando %s ..." % profile, file=sys.stderr, flush=True)
            try:
                results = run_profile(
                    tlsforge,
                    profile,
                    endpoints,
                    args.timeout,
                    args.delay,
                    args.max_chars,
                )
            except core.TlsforgeUnavailable:
                raise
            except Exception as exc:
                message = _short_error(exc, limit=200)
                print(
                    "  perfil %s: no se pudo crear la sesion (%s)"
                    % (profile, message),
                    file=sys.stderr,
                )
                setup_errors.append(message)
                continue
            all_results.extend(results)
            for result in results:
                if result["verdict"] == "ERROR":
                    failures += 1
    except core.TlsforgeUnavailable as exc:
        print("\nerror: %s" % exc, file=sys.stderr)
        print(core.tlsforge_hint(), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ninterrumpido", file=sys.stderr)
        return 130

    if not all_results:
        print(
            "\nno se pudo ejecutar ningun perfil; revisa la configuracion de tlsforge.",
            file=sys.stderr,
        )
        if any(core.looks_like_missing_library(msg) for msg in setup_errors):
            print(core.tlsforge_hint(), file=sys.stderr)
        return 2

    print()
    _render(all_results)
    counts = _summary(all_results)
    print(
        "\nresumen: "
        + " ".join("%s=%d" % (key, counts.get(key, 0)) for key in VERDICT_ORDER)
    )
    if failures:
        print("(%d peticiones con error)" % failures)
    if setup_errors:
        print("(%d perfil(es) no ejecutado(s) por error de configuracion)" % len(setup_errors))

    if args.json:
        payload = {
            "generated_at": core.utc_now(),
            "endpoints": endpoints,
            "results": all_results,
            "summary": counts,
        }
        try:
            core.dump_json(payload, args.json)
        except OSError as exc:
            print("error: no se pudo escribir %s: %s" % (args.json, exc), file=sys.stderr)
            return 2
        print("resultados guardados en %s" % args.json)

    # 0 si se ejecuto al menos un perfil (aunque haya challenges, que es normal).
    return 0


if __name__ == "__main__":
    sys.exit(main())
