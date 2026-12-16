"""Reproducible local stress checks (loopback only, no external network)."""

from __future__ import annotations

import asyncio
import gc
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import echo_server
import ws_server

LIB = os.environ.get("DAMNED_LIB", "")
pytestmark = pytest.mark.skipif(
    not LIB or not Path(LIB).is_file(),
    reason="libdamned.so no compilada (exporta DAMNED_LIB)",
)

from damned import AsyncSession, Session, WebSocketClosed  # noqa: E402

SCALE = max(1, int(os.environ.get("DAMNED_STRESS_SCALE", "1") or "1"))


@pytest.fixture(scope="module")
def echo_base():
    server = echo_server.make_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield "http://%s:%s" % (host, port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture(scope="module")
def ws_base():
    server = ws_server.make_ws_server()
    thread = ws_server.start_ws_server(server)
    try:
        yield ws_server.ws_url(server)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _fd_count() -> int:
    path = Path("/proc/self/fd")
    if not path.is_dir():
        return 0
    return len(list(path.iterdir()))


def _worker(args) -> tuple[int, int]:
    base, count = args
    failures = 0
    with Session(impersonate="chrome_155", timeout=10) as session:
        for index in range(count):
            response = session.get(base + "/echo?i=%d" % index)
            if response.status_code != 200 or response.json()["query"] != "i=%d" % index:
                failures += 1
    return count, failures


def test_http_parallel_sessions(echo_base) -> None:
    workers = 8
    per_worker = 15 * SCALE
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_worker, [(echo_base, per_worker)] * workers))
    elapsed = time.perf_counter() - started
    assert sum(total for total, _ in results) == workers * per_worker
    assert sum(failures for _, failures in results) == 0
    print("parallel http: %d req in %.2fs" % (workers * per_worker, elapsed))


def test_http_async_concurrency(echo_base) -> None:
    async def run() -> int:
        async with AsyncSession(impersonate="chrome_155", timeout=10) as session:
            responses = await asyncio.gather(
                *(session.get(echo_base + "/echo?n=%d" % n) for n in range(30 * SCALE))
            )
        return sum(
            1
            for n, response in enumerate(responses)
            if response.status_code == 200 and response.json()["query"] == "n=%d" % n
        )

    assert asyncio.run(run()) == 30 * SCALE


def test_large_bodies_and_mixed_methods(echo_base) -> None:
    payload = bytes(range(256)) * (2 * 1024 * 1024 // 256)
    methods = ("post", "put", "patch")
    with Session(impersonate="firefox_148", timeout=20) as session:
        for index, method in enumerate(methods):
            body = payload[: (512 * 1024) * (index + 1)]
            started = time.perf_counter()
            response = getattr(session, method)(
                echo_base + "/echo?m=%d" % index, data=body
            )
            elapsed = time.perf_counter() - started
            assert response.status_code == 200
            result = response.json()
            assert result["method"] == method.upper()
            assert result["body_len"] == len(body)
            print("%s %d bytes: %.2fs" % (method, len(body), elapsed))
        response = session.get(echo_base + "/echo")
        assert response.status_code == 200


def test_websocket_parallel_and_large_messages(ws_base) -> None:
    def worker(index: int) -> int:
        failures = 0
        with Session(impersonate="chrome_155", timeout=15) as session:
            with session.websocket(ws_base + "/echo") as ws:
                for round_index in range(10 * SCALE):
                    if round_index % 3 == 0:
                        payload = "x" * (64 * 1024) + str(index)
                        ws.send(payload)
                        if ws.recv() != payload:
                            failures += 1
                    elif round_index % 3 == 1:
                        payload = bytes([round_index % 256]) * 32768
                        ws.send_bytes(payload)
                        if ws.recv() != payload:
                            failures += 1
                    else:
                        payload = "msg-%d-%d" % (index, round_index)
                        ws.send(payload)
                        if ws.recv() != payload:
                            failures += 1
        return failures

    with ThreadPoolExecutor(max_workers=6) as pool:
        assert list(pool.map(worker, range(6))) == [0] * 6


def test_websocket_open_close_cycles_and_async_parallel(ws_base) -> None:
    async def run() -> int:
        async with AsyncSession(impersonate="safari_27_0", timeout=15) as session:
            async def one(index: int) -> int:
                failures = 0
                async with await session.websocket(ws_base + "/echo") as ws:
                    for n in range(5 * SCALE):
                        message = "a-%d-%d" % (index, n)
                        await ws.send(message)
                        if await ws.recv() != message:
                            failures += 1
                return failures

            return sum(await asyncio.gather(*(one(i) for i in range(4))))

    assert asyncio.run(run()) == 0

    with Session(impersonate="chrome_155", timeout=10) as session:
        for _ in range(25 * SCALE):
            ws = session.websocket(ws_base + "/echo")
            ws.send("cycle")
            assert ws.recv() == "cycle"
            ws.close()
            with pytest.raises(WebSocketClosed):
                ws.recv()


def test_handle_and_fd_cleanup(echo_base, ws_base) -> None:
    def warmup() -> None:
        with Session(timeout=10) as session:
            session.get(echo_base + "/echo")
            ws = session.websocket(ws_base + "/echo")
            ws.send("warm")
            ws.recv()

    warmup()
    gc.collect()
    before = _fd_count()
    for index in range(30 * SCALE):
        with Session(impersonate="chrome_155", timeout=10) as session:
            assert session.get(echo_base + "/echo?i=%d" % index).status_code == 200
            ws = session.websocket(ws_base + "/echo")
            ws.send("fd-%d" % index)
            assert ws.recv() == "fd-%d" % index
            ws.close()
    gc.collect()
    time.sleep(0.1)
    after = _fd_count()
    if before:
        assert after <= before + 8, "file descriptors grew: %d -> %d" % (before, after)


def test_recovers_after_failed_requests(ws_base, echo_base) -> None:
    with Session(timeout=5) as session:
        for _ in range(10):
            with pytest.raises(Exception):
                session.websocket(ws_base + "/reject")
        response = session.get(echo_base + "/echo")
        assert response.status_code == 200
        ws = session.websocket(ws_base + "/echo")
        ws.send("ok")
        assert ws.recv() == "ok"
        ws.close()
