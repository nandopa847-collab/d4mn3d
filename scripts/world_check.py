#!/usr/bin/env python3
"""Honest real-world reachability and protocol checks for damned.

Runs independent checks against public endpoints and reports PASS/FAIL/SKIP
with measured values. Exit 0 if no FAIL, 1 if any check fails, 2 if damned is
unavailable. Use --json to save the full result set.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))

PROFILES = [
    "chrome_155",
    "firefox_144",
    "firefox_147",
    "firefox_148",
    "firefox_153",
    "firefox_154",
    "firefox_155",
    "safari_26_0",
    "safari_26_0_1",
    "safari_27_0",
    "safari_27_2",
    "safari_ios_27_0",
]
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
H3_URL = "https://cloudflare-quic.com/"
DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes=%d"
WS_URL = "wss://ws.postman-echo.com/raw"


def _short(exc: BaseException, limit: int = 160) -> str:
    text = " ".join(str(exc).split())
    return "%s: %s" % (type(exc).__name__, text if len(text) <= limit else text[: limit - 1] + "…")


def _result(check: str, subject: str, status: str, ms: float, detail: str) -> dict:
    return {
        "check": check,
        "subject": subject,
        "status": status,
        "ms": round(ms, 2),
        "detail": detail,
    }


def _timed(fn) -> tuple[object, float]:
    started = time.perf_counter()
    value = fn()
    return value, (time.perf_counter() - started) * 1000.0


def check_trace(damned, profile: str, timeout: float) -> dict:
    started = time.perf_counter()
    try:
        def run():
            with damned.Session(impersonate=profile, timeout=timeout) as session:
                return session.get(TRACE_URL)

        response, elapsed = _timed(run)
        text = response.text
        ok = (
            response.status_code == 200
            and "h=www.cloudflare.com" in text
            and "\nip=" in "\n" + text
        )
        detail = "%s %s alpn=%s" % (
            response.status_code,
            response.http_version,
            response.conn_info.get("alpn") or "-",
        )
        status = "PASS" if ok else "FAIL"
        if not ok:
            detail += " (respuesta inesperada)"
        return _result("https_trace", profile, status, elapsed, detail)
    except Exception as exc:
        return _result("https_trace", profile, "FAIL", (time.perf_counter() - started) * 1000, _short(exc))


def check_websocket(damned, profile: str, url: str, timeout: float, proxy: str = "") -> dict:
    started = time.perf_counter()
    try:
        def run():
            kwargs = {"impersonate": profile, "timeout": timeout}
            if proxy:
                kwargs["proxy"] = proxy
            with damned.Session(**kwargs) as session:
                ws = session.websocket(url)
                try:
                    payload = "world-%s-%d" % (profile, int(time.time() * 1000))
                    ws.send(payload)
                    echo = ws.recv(timeout=timeout)
                    return ws, payload, echo
                finally:
                    ws.close()

        (ws, payload, echo), elapsed = _timed(run)
        ok = echo == payload
        detail = "HTTP %s alpn=%s eco=%s%s" % (
            ws.status_code,
            ws.conn_info.get("alpn") or "-",
            "ok" if ok else "BAD",
            " proxy" if proxy else "",
        )
        return _result("websocket_echo", profile, "PASS" if ok else "FAIL", elapsed, detail)
    except Exception as exc:
        return _result("websocket_echo", profile, "FAIL", (time.perf_counter() - started) * 1000, _short(exc))


def check_trace_proxy(damned, profile: str, timeout: float, proxy: str) -> dict:
    started = time.perf_counter()
    try:
        def run():
            with damned.Session(impersonate=profile, timeout=timeout, proxy=proxy) as session:
                return session.get(TRACE_URL)

        response, elapsed = _timed(run)
        ok = response.status_code == 200 and "h=www.cloudflare.com" in response.text
        detail = "%s %s via proxy" % (response.status_code, response.http_version)
        return _result("https_trace_proxy", profile, "PASS" if ok else "FAIL", elapsed, detail)
    except Exception as exc:
        return _result("https_trace_proxy", profile, "FAIL", (time.perf_counter() - started) * 1000, _short(exc))


def check_http3(damned, profile: str, timeout: float) -> dict:
    started = time.perf_counter()
    try:
        def run():
            with damned.Session(
                impersonate=profile, timeout=timeout, http_version="3only"
            ) as session:
                return session.get(H3_URL)

        response, elapsed = _timed(run)
        ok = (
            response.status_code == 200
            and response.http_version == "HTTP/3.0"
            and response.conn_info.get("alpn") == "h3"
        )
        detail = "%s %s alpn=%s" % (
            response.status_code,
            response.http_version,
            response.conn_info.get("alpn") or "-",
        )
        return _result("http3_direct", profile, "PASS" if ok else "FAIL", elapsed, detail)
    except Exception as exc:
        return _result("http3_direct", profile, "FAIL", (time.perf_counter() - started) * 1000, _short(exc))


def check_download(damned, profile: str, timeout: float, size: int) -> dict:
    started = time.perf_counter()
    try:
        def run():
            with damned.Session(impersonate=profile, timeout=max(timeout, 30.0)) as session:
                return session.get(DOWNLOAD_URL % size)

        response, elapsed = _timed(run)
        ok = response.status_code == 200 and len(response.content) == size
        mib = len(response.content) / (1024 * 1024)
        speed = mib / (elapsed / 1000.0) if elapsed > 0 else 0.0
        detail = "%s %d bytes %.2f MiB/s %s" % (
            response.status_code,
            len(response.content),
            speed,
            response.http_version,
        )
        return _result("download", profile, "PASS" if ok else "FAIL", elapsed, detail)
    except Exception as exc:
        return _result("download", profile, "FAIL", (time.perf_counter() - started) * 1000, _short(exc))


def _render(results: list[dict]) -> None:
    headers = ["check", "sujeto", "estado", "ms", "detalle"]
    rows = [
        [r["check"], r["subject"], r["status"], "%.0f" % r["ms"], r["detail"]]
        for r in results
    ]
    widths = [len(h) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    print("  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)))
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Real-world checks for damned.")
    parser.add_argument("--profiles", default=",".join(PROFILES), help="perfiles separados por coma")
    parser.add_argument("--ws-profiles", default="chrome_155,firefox_148,safari_27_0", help="perfiles para el eco WebSocket")
    parser.add_argument("--ws-url", default=WS_URL, help="URL de eco WebSocket público (def: %(default)s)")
    parser.add_argument("--timeout", type=float, default=20.0, help="timeout por operación (def: 20)")
    parser.add_argument("--download-bytes", type=int, default=1024 * 1024, help="bytes a descargar (def: 1 MiB)")
    parser.add_argument("--proxy", default="", help="prueba también este proxy (http/https/socks5)")
    parser.add_argument("--skip-http3", action="store_true", help="no probar HTTP/3")
    parser.add_argument("--skip-ws", action="store_true", help="no probar WebSocket público")
    parser.add_argument("--skip-download", action="store_true", help="no probar descarga")
    parser.add_argument("--json", metavar="PATH", help="guardar resultados en JSON")
    args = parser.parse_args(argv)

    try:
        import damned
    except Exception as exc:
        print("error: no se pudo importar damned: %s" % exc, file=sys.stderr)
        print("compila la librería con: ./scripts/build.sh", file=sys.stderr)
        return 2

    profiles = [item.strip() for item in args.profiles.split(",") if item.strip()]
    ws_profiles = [item.strip() for item in args.ws_profiles.split(",") if item.strip()]
    results: list[dict] = []

    for profile in profiles:
        results.append(check_trace(damned, profile, args.timeout))

    if not args.skip_ws:
        for profile in ws_profiles:
            results.append(check_websocket(damned, profile, args.ws_url, args.timeout))

    if not args.skip_http3:
        results.append(check_http3(damned, "chrome_155", args.timeout))

    if not args.skip_download:
        results.append(check_download(damned, "chrome_155", args.timeout, args.download_bytes))

    if args.proxy:
        results.append(check_trace_proxy(damned, "chrome_155", args.timeout, args.proxy))
        if not args.skip_ws:
            results.append(check_websocket(damned, "chrome_155", args.ws_url, args.timeout, args.proxy))
    else:
        results.append(_result("proxy", "-", "SKIP", 0.0, "sin --proxy"))

    print("damned %s · Python %s · %s" % (
        getattr(damned, "__version__", "?"),
        platform.python_version(),
        platform.platform(),
    ))
    print()
    _render(results)

    counts = {name: sum(1 for r in results if r["status"] == name) for name in ("PASS", "FAIL", "SKIP")}
    print("\nresumen: PASS=%d FAIL=%d SKIP=%d" % (counts["PASS"], counts["FAIL"], counts["SKIP"]))

    if args.json:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "meta": {
                "damned": getattr(damned, "__version__", "?"),
                "python": platform.python_version(),
                "platform": platform.platform(),
            },
            "config": vars(args),
            "results": results,
            "summary": counts,
        }
        Path(args.json).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        print("resultados guardados en %s" % args.json)
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
