#!/usr/bin/env python3
"""Local loopback stress runner for damned (no external network).

Runs concurrent HTTP, async HTTP, large body and WebSocket scenarios against
the local test servers and prints measured latencies/errors. Exit 1 on errors.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import statistics
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "tests" / "servers"))

import echo_server  # noqa: E402
import ws_server  # noqa: E402


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * q))))
    return ordered[index]


def _row(name: str, ops: int, errors: int, latencies_ms: list[float], elapsed: float, note: str) -> dict:
    return {
        "scenario": name,
        "ops": ops,
        "errors": errors,
        "elapsed_s": round(elapsed, 3),
        "ops_per_s": round(ops / elapsed, 1) if elapsed > 0 else 0.0,
        "p50_ms": round(statistics.median(latencies_ms), 2) if latencies_ms else 0.0,
        "p95_ms": round(_pct(latencies_ms, 0.95), 2),
        "note": note,
    }


def _start(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def _stop(server, thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _http_thread_worker(args: tuple[str, int, float]) -> tuple[list[float], int]:
    base, count, timeout = args
    from damned import Session

    latencies: list[float] = []
    errors = 0
    with Session(impersonate="chrome_155", timeout=timeout) as session:
        for index in range(count):
            started = time.perf_counter()
            try:
                response = session.get(base + "/echo?i=%d" % index)
                if response.status_code != 200 or response.json()["query"] != "i=%d" % index:
                    errors += 1
            except Exception:
                errors += 1
            latencies.append((time.perf_counter() - started) * 1000.0)
    return latencies, errors


def scenario_http_threads(base: str, workers: int, requests: int, timeout: float) -> dict:
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_http_thread_worker, [(base, requests, timeout)] * workers))
    elapsed = time.perf_counter() - started
    latencies = [item for latencies, _ in results for item in latencies]
    errors = sum(err for _, err in results)
    return _row("http_threads", workers * requests, errors, latencies, elapsed, "%d sesiones x %d" % (workers, requests))


def scenario_http_async(base: str, requests: int, concurrency: int, timeout: float) -> dict:
    from damned import AsyncSession

    async def run() -> tuple[list[float], int]:
        semaphore = asyncio.Semaphore(concurrency)
        latencies: list[float] = []
        errors = 0

        async with AsyncSession(impersonate="chrome_155", timeout=timeout) as session:
            async def one(index: int) -> None:
                nonlocal errors
                async with semaphore:
                    mark = time.perf_counter()
                    try:
                        response = await session.get(base + "/echo?n=%d" % index)
                        if response.status_code != 200 or response.json()["query"] != "n=%d" % index:
                            errors += 1
                    except Exception:
                        errors += 1
                    latencies.append((time.perf_counter() - mark) * 1000.0)

            await asyncio.gather(*(one(index) for index in range(requests)))
        return latencies, errors

    started = time.perf_counter()
    latencies, errors = asyncio.run(run())
    elapsed = time.perf_counter() - started
    return _row("http_async", requests, errors, latencies, elapsed, "concurrencia %d" % concurrency)


def scenario_large_body(base: str, size: int, timeout: float) -> dict:
    from damned import Session

    payload = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
    started = time.perf_counter()
    errors = 0
    try:
        with Session(impersonate="firefox_148", timeout=timeout) as session:
            response = session.post(base + "/echo", data=payload)
            if response.status_code != 200 or response.json()["body_len"] != size:
                errors += 1
    except Exception:
        errors += 1
    elapsed = time.perf_counter() - started
    latency = elapsed * 1000.0
    mbps = (size / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
    return _row("large_body", 1, errors, [latency], elapsed, "%d bytes ida y vuelta, %.1f MiB/s" % (size, mbps))


def _ws_worker(args: tuple[str, int, int, float]) -> tuple[list[float], int]:
    base, worker, messages, timeout = args
    from damned import Session

    latencies: list[float] = []
    errors = 0
    with Session(impersonate="chrome_155", timeout=timeout) as session:
        with session.websocket(base + "/echo") as ws:
            for index in range(messages):
                started = time.perf_counter()
                try:
                    if index % 10 == 9:
                        payload = bytes([index % 256]) * 65536
                        ws.send_bytes(payload)
                        got = ws.recv()
                    else:
                        payload = "w%d-%d" % (worker, index)
                        ws.send(payload)
                        got = ws.recv()
                    if got != payload:
                        errors += 1
                except Exception:
                    errors += 1
                latencies.append((time.perf_counter() - started) * 1000.0)
    return latencies, errors


def scenario_ws_threads(base: str, workers: int, messages: int, timeout: float) -> dict:
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_ws_worker, [(base, w, messages, timeout) for w in range(workers)]))
    elapsed = time.perf_counter() - started
    latencies = [item for latencies, _ in results for item in latencies]
    errors = sum(err for _, err in results)
    return _row("ws_threads", workers * messages, errors, latencies, elapsed, "%d sockets x %d msg" % (workers, messages))


def scenario_ws_cycles(base: str, cycles: int, timeout: float) -> dict:
    from damned import Session

    latencies: list[float] = []
    errors = 0
    started = time.perf_counter()
    with Session(impersonate="safari_27_0", timeout=timeout) as session:
        for index in range(cycles):
            mark = time.perf_counter()
            try:
                ws = session.websocket(base + "/echo")
                ws.send("cycle-%d" % index)
                if ws.recv() != "cycle-%d" % index:
                    errors += 1
                ws.close()
            except Exception:
                errors += 1
            latencies.append((time.perf_counter() - mark) * 1000.0)
    elapsed = time.perf_counter() - started
    return _row("ws_cycles", cycles, errors, latencies, elapsed, "abrir/eco/cerrar")


def _render(results: list[dict]) -> None:
    headers = ["escenario", "ops", "errores", "p50 ms", "p95 ms", "ops/s", "nota"]
    rows = [
        [
            r["scenario"],
            str(r["ops"]),
            str(r["errors"]),
            "%.2f" % r["p50_ms"],
            "%.2f" % r["p95_ms"],
            "%.1f" % r["ops_per_s"],
            r["note"],
        ]
        for r in results
    ]
    widths = [len(h) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line)
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Local loopback stress runner for damned.")
    parser.add_argument("--workers", type=int, default=8, help="hilos HTTP (def: 8)")
    parser.add_argument("--requests", type=int, default=50, help="peticiones por hilo (def: 50)")
    parser.add_argument("--concurrency", type=int, default=16, help="concurrencia async (def: 16)")
    parser.add_argument("--body-bytes", type=int, default=1024 * 1024, help="tamaño del cuerpo grande (def: 1 MiB)")
    parser.add_argument("--ws-workers", type=int, default=6, help="hilos WebSocket (def: 6)")
    parser.add_argument("--ws-messages", type=int, default=20, help="mensajes por WebSocket (def: 20)")
    parser.add_argument("--ws-cycles", type=int, default=25, help="ciclos abrir/cerrar WebSocket (def: 25)")
    parser.add_argument("--timeout", type=float, default=30.0, help="timeout por operación (def: 30)")
    parser.add_argument("--json", metavar="PATH", help="guardar resultados en JSON")
    args = parser.parse_args(argv)

    try:
        import damned
    except Exception as exc:
        print("error: no se pudo importar damned: %s" % exc, file=sys.stderr)
        return 2

    echo = echo_server.make_server("127.0.0.1", 0)
    ws = ws_server.make_ws_server()
    echo_thread = _start(echo)
    ws_thread = _start(ws)
    base = "http://%s:%s" % echo.server_address[:2]
    ws_base = ws_server.ws_url(ws)
    results: list[dict] = []
    try:
        results.append(scenario_http_threads(base, args.workers, args.requests, args.timeout))
        results.append(scenario_http_async(base, args.workers * args.requests, args.concurrency, args.timeout))
        results.append(scenario_large_body(base, args.body_bytes, args.timeout))
        results.append(scenario_ws_threads(ws_base, args.ws_workers, args.ws_messages, args.timeout))
        results.append(scenario_ws_cycles(ws_base, args.ws_cycles, args.timeout))
    finally:
        _stop(ws, ws_thread)
        _stop(echo, echo_thread)

    print("damned %s · Python %s · %s" % (
        getattr(damned, "__version__", "?"),
        platform.python_version(),
        platform.platform(),
    ))
    print()
    _render(results)

    errors = sum(row["errors"] for row in results)
    if args.json:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "meta": {
                "damned": getattr(damned, "__version__", "?"),
                "python": platform.python_version(),
                "platform": platform.platform(),
                "processor": platform.processor(),
            },
            "config": vars(args),
            "results": results,
            "errors": errors,
        }
        Path(args.json).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        print("\nresultados guardados en %s" % args.json)
    print("\nerrores totales: %d" % errors)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
