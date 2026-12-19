#!/usr/bin/env python3
"""Local performance benchmark against benchmarks/server.

    python benchmarks/perf.py [--clients damned,curl_cffi] [--quick]
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER_BIN = (
    REPO_ROOT
    / "benchmarks"
    / ".bin"
    / ("benchserver.exe" if os.name == "nt" else "benchserver")
)
PROFILE = "chrome_155"

# Origin server


def build_server(force: bool = False) -> Path:
    SERVER_BIN.parent.mkdir(parents=True, exist_ok=True)
    source = REPO_ROOT / "benchmarks" / "server" / "main.go"
    stale = not SERVER_BIN.exists() or (
        source.exists() and source.stat().st_mtime > SERVER_BIN.stat().st_mtime
    )
    if not force and not stale:
        return SERVER_BIN
    cmd = ["go", "build", "-o", str(SERVER_BIN), "./server"]
    proc = subprocess.run(cmd, cwd=REPO_ROOT / "benchmarks", capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit("go build del servidor falló:\n" + proc.stderr)
    return SERVER_BIN


class Origin:
    def __init__(self, binary: Path) -> None:
        self.proc = subprocess.Popen(
            [str(binary)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stdout.readline()
        if not line:
            raise SystemExit("el servidor de benchmark no arrancó")
        info = json.loads(line)
        self.http = info["http"]
        self.https = info["https"]
        self.h3 = info.get("h3", "")

    def close(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


# Client adapters


class Adapter:
    name = "?"
    version = "?"
    target = PROFILE
    proto_note = ""
    supports_h3 = False
    use_h3 = False
    last_proto: object = None

    def start(self) -> None:  # pragma: no cover - cada cliente lo implementa
        raise NotImplementedError

    def get(self, url: str) -> int:  # pragma: no cover
        raise NotImplementedError

    def stop(self) -> None:
        pass

    def fetch_json(self, url: str) -> dict:  # pragma: no cover
        raise NotImplementedError

    def fetch_text(self, url: str) -> tuple[int, str]:  # pragma: no cover
        raise NotImplementedError


def _native_library_name() -> str:
    if sys.platform == "darwin":
        return "libdamned.dylib"
    if os.name == "nt":
        return "damned.dll"
    return "libdamned.so"


def _damned_lib_default() -> None:
    """Use the repo library when DAMNED_LIB is not set."""
    if not os.environ.get("DAMNED_LIB"):
        lib = REPO_ROOT / "dist" / _native_library_name()
        if lib.exists():
            os.environ["DAMNED_LIB"] = str(lib)


class DamnedAdapter(Adapter):
    name = "damned"
    supports_h3 = True

    def __init__(self, target: str = PROFILE) -> None:
        _damned_lib_default()
        if str(REPO_ROOT / "python") not in sys.path:
            sys.path.insert(0, str(REPO_ROOT / "python"))
        import damned

        self.version = getattr(damned, "__version__", "?")
        self.target = target
        self._Session = damned.Session

    def start(self) -> None:
        self.s = self._Session(
            impersonate=self.target,
            http_version="3only" if self.use_h3 else "auto",
            timeout=30,
            verify=False,
        )

    def get(self, url: str) -> int:
        response = self.s.get(url)
        response.content  # consumir el cuerpo como los demás clientes
        self.last_proto = response.http_version
        return response.status_code

    def stop(self) -> None:
        self.s.close()

    def fetch_json(self, url: str) -> dict:
        return self.s.get(url).json()

    def fetch_text(self, url: str) -> tuple[int, str]:
        response = self.s.get(url)
        return response.status_code, response.text


class CurlCffiAdapter(Adapter):
    name = "curl_cffi"
    supports_h3 = True
    _TARGETS = {
        "chrome_155": "chrome152",
        "firefox_155": "firefox155",
        "safari_27_2": "safari270",
    }

    def __init__(self, target: str = PROFILE) -> None:
        from curl_cffi import requests as requests

        import curl_cffi

        self._requests = requests
        self.version = curl_cffi.__version__
        self.target = target
        self.native = self._TARGETS.get(target, "chrome152")

    def start(self) -> None:
        kwargs: dict = {"impersonate": self.native, "verify": False, "timeout": 30}
        if self.use_h3:
            kwargs["http_version"] = "v3only"
        self.s = self._requests.Session(**kwargs)

    def get(self, url: str) -> int:
        response = self.s.get(url)
        response.content
        self.last_proto = response.http_version
        return response.status_code

    def stop(self) -> None:
        self.s.close()

    def fetch_json(self, url: str) -> dict:
        return self.s.get(url).json()

    def fetch_text(self, url: str) -> tuple[int, str]:
        response = self.s.get(url)
        return response.status_code, response.text


class PrimpAdapter(Adapter):
    name = "primp"
    _TARGETS = {
        "chrome_155": "chrome_155",
        "firefox_155": "firefox_153",
        "safari_27_2": "safari_26",
    }

    def __init__(self, target: str = PROFILE) -> None:
        import primp

        self._primp = primp
        self.version = primp.__version__
        self.target = target
        self.native = self._TARGETS.get(target, target)

    def start(self) -> None:
        self.c = self._primp.Client(impersonate=self.native, verify=False, timeout=30)

    def get(self, url: str) -> int:
        response = self.c.get(url)
        response.content
        return response.status_code

    def stop(self) -> None:
        pass

    def fetch_json(self, url: str) -> dict:
        return self.c.get(url).json()

    def fetch_text(self, url: str) -> tuple[int, str]:
        response = self.c.get(url)
        return response.status_code, response.text


class RequestsAdapter(Adapter):
    name = "requests"
    proto_note = "HTTP/1.1"

    def __init__(self, target: str = PROFILE) -> None:
        import requests

        self._requests = requests
        self.version = requests.__version__
        self.target = target

    def start(self) -> None:
        self.s = self._requests.Session()

    def get(self, url: str) -> int:
        response = self.s.get(url, verify=False)
        response.content
        return response.status_code

    def stop(self) -> None:
        self.s.close()

    def fetch_json(self, url: str) -> dict:
        return self.s.get(url, verify=False).json()

    def fetch_text(self, url: str) -> tuple[int, str]:
        response = self.s.get(url, verify=False)
        return response.status_code, response.text


ADAPTERS: dict[str, type[Adapter]] = {
    "damned": DamnedAdapter,
    "curl_cffi": CurlCffiAdapter,
    "primp": PrimpAdapter,
    "requests": RequestsAdapter,
}


# Scenarios


@dataclass
class Scenario:
    id: str
    description: str
    path: str
    n: int
    tls: bool = False
    fresh: bool = False
    threads: int = 0
    body: int = 0
    h3: bool = False


SCENARIOS: list[Scenario] = [
    Scenario("http_small_keepalive", "HTTP/1.1, 15 B, keep-alive", "/small", 400),
    Scenario("http_small_fresh", "HTTP/1.1, 15 B, cliente nuevo por petición", "/small", 100, fresh=True),
    Scenario("https_small_keepalive", "HTTPS, 15 B, keep-alive", "/small", 250, tls=True),
    Scenario("https_small_fresh", "HTTPS, 15 B, cliente y TLS nuevos por petición", "/small", 50, tls=True, fresh=True),
    Scenario("http_bytes_1m", "HTTP/1.1, 1 MiB, keep-alive", "/bytes/1048576", 24, body=1 << 20),
    Scenario("http_concurrent8", "HTTP/1.1, 15 B, 8 hebras", "/small", 80, threads=8),
    Scenario("h3_small_keepalive", "HTTP/3, 15 B, keep-alive", "/small", 250, tls=True, h3=True),
    Scenario("h3_small_fresh", "HTTP/3, 15 B, cliente y QUIC nuevos por petición", "/small", 25, tls=True, fresh=True, h3=True),
    Scenario("h3_bytes_1m", "HTTP/3, 1 MiB, keep-alive", "/bytes/1048576", 24, tls=True, h3=True, body=1 << 20),
]


def _stats(origin: Origin, reset: bool = False) -> dict:
    """Read origin counters (requests and accepted connections)."""
    suffix = "?reset=1" if reset else ""
    with urllib.request.urlopen(origin.http + "/stats" + suffix, timeout=5) as resp:
        return json.loads(resp.read())


def _conn_reuse(origin: Origin, before: dict, requests: int) -> float:
    """New connections per request, excluding the /stats call itself."""
    after = _stats(origin)
    connections = max(0, after["connections"] - before.get("connections", 0) - 1)
    served = max(1, after["requests"] - before.get("requests", 0) - 1)
    return connections / max(1, min(requests, served))


def _open(adapter_cls: type[Adapter], h3: bool = False) -> Adapter:
    client = adapter_cls()
    client.use_h3 = h3
    client.start()
    return client


def _is_h3_proto(proto: object) -> bool:
    if isinstance(proto, int):
        # CURL_HTTP_VERSION_3 / 3ONLY en libcurl.
        return proto >= 30
    text = str(proto or "").strip().lower()
    return text in ("h3", "http/3", "http/3.0", "30", "31")


def _probe_h3(adapter_cls: type[Adapter], origin: Origin) -> bool:
    """Comprueba que el cliente negocia HTTP/3 real contra el origen."""
    if not adapter_cls.supports_h3:
        print(
            "aviso: %s no soporta HTTP/3; se omite en los escenarios h3"
            % adapter_cls.name,
            file=sys.stderr,
        )
        return False
    if not origin.h3:
        print(
            "aviso: el origen no expone HTTP/3; se omiten los escenarios h3",
            file=sys.stderr,
        )
        return False
    client = None
    try:
        client = _open(adapter_cls, h3=True)
        status = client.get(origin.h3 + "/small")
        if status != 200 or not _is_h3_proto(client.last_proto):
            raise RuntimeError(
                "respuesta %d con protocolo %r" % (status, client.last_proto)
            )
        return True
    except Exception as exc:  # noqa: BLE001 - se reporta y se omite
        print(
            "aviso: %s no completa HTTP/3 contra el origen (%s); se omite en escenarios h3"
            % (adapter_cls.name, exc),
            file=sys.stderr,
        )
        return False
    finally:
        if client is not None:
            try:
                client.stop()
            except Exception:  # noqa: BLE001
                pass


def run_scenario(adapter_cls: type[Adapter], scenario: Scenario, origin: Origin) -> dict:
    if scenario.threads:
        return _run_threads(adapter_cls, scenario, origin)

    if scenario.h3:
        base = origin.h3
    elif scenario.tls:
        base = origin.https
    else:
        base = origin.http
    url = base + scenario.path
    client = _open(adapter_cls, h3=scenario.h3)
    try:
        for _ in range(3 if scenario.fresh else 10):  # warmup
            client.get(url)
        if scenario.fresh:
            stats_before = {}
        else:
            stats_before = _stats(origin, reset=True)
        latencies: list[float] = []
        for _ in range(scenario.n):
            if scenario.fresh:
                client.stop()
                client = _open(adapter_cls, h3=scenario.h3)
            started = time.perf_counter_ns()
            status = client.get(url)
            latencies.append((time.perf_counter_ns() - started) / 1e6)
            if status != 200:
                raise RuntimeError("%s devolvió %d" % (client.name, status))
    finally:
        client.stop()

    total_ms = sum(latencies)
    ordered = sorted(latencies)
    result = {
        "rate": len(latencies) / (total_ms / 1000.0),
        "p50_ms": ordered[len(ordered) // 2],
        "p95_ms": ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))],
        "requests": len(latencies),
        "total_s": total_ms / 1000.0,
    }
    if scenario.body:
        result["mb_per_s"] = (scenario.body * len(latencies)) / (1024 * 1024) / (
            total_ms / 1000.0
        )
    if not scenario.fresh:
        result["conns_per_req"] = _conn_reuse(origin, stats_before, len(latencies))
    return result


def _run_threads(adapter_cls: type[Adapter], scenario: Scenario, origin: Origin) -> dict:
    url = origin.http + scenario.path
    errors: list[BaseException] = []
    barrier = threading.Barrier(scenario.threads + 1)
    start_event = threading.Event()
    latencies: list[float] = []
    lock = threading.Lock()

    def worker() -> None:
        client = _open(adapter_cls)
        try:
            for _ in range(5):
                client.get(url)
            barrier.wait(timeout=30)
            start_event.wait(timeout=30)
            local: list[float] = []
            for _ in range(scenario.n):
                started = time.perf_counter_ns()
                status = client.get(url)
                local.append((time.perf_counter_ns() - started) / 1e6)
                if status != 200:
                    raise RuntimeError("%s devolvió %d" % (client.name, status))
            with lock:
                latencies.extend(local)
        except BaseException as exc:  # noqa: BLE001 - se re-lanza en el hilo principal
            errors.append(exc)
        finally:
            client.stop()

    threads = [
        threading.Thread(target=worker, daemon=True) for _ in range(scenario.threads)
    ]
    for thread in threads:
        thread.start()
    barrier.wait(timeout=30)
    stats_before = _stats(origin, reset=True)
    started = time.perf_counter()
    start_event.set()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter() - started
    if errors:
        raise errors[0]

    ordered = sorted(latencies)
    return {
        "rate": len(latencies) / elapsed,
        "p50_ms": ordered[len(ordered) // 2],
        "p95_ms": ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))],
        "requests": len(latencies),
        "total_s": elapsed,
        "conns_per_req": _conn_reuse(origin, stats_before, len(latencies)),
    }


def measure_cold_start(adapter_cls: type[Adapter], origin: Origin, runs: int = 5) -> float:
    times: list[float] = []
    for _ in range(runs):
        started = time.perf_counter_ns()
        client = _open(adapter_cls)
        try:
            client.get(origin.https + "/small")
        finally:
            client.stop()
        times.append((time.perf_counter_ns() - started) / 1e6)
    return statistics.median(times)


# Report


def render_markdown(results: dict) -> str:
    clients = results["meta"]["clients"]
    lines = [
        "## Rendimiento local (loopback, perfil `%s`)" % results["meta"]["profile"],
        "",
        "%s · Python %s · %s"
        % (
            platform.platform(),
            platform.python_version(),
            results["meta"]["timestamp"],
        ),
        "",
        "| escenario | " + " | ".join(clients) + " |",
        "|---|" + "---|" * len(clients),
    ]
    for scenario in results["scenarios"].values():
        cells = []
        for client in clients:
            data = scenario["clients"].get(client)
            if data is None:
                cells.append("-")
            elif "mb_per_s" in data:
                cells.append("%.0f MB/s (p50 %.2f ms)" % (data["mb_per_s"], data["p50_ms"]))
            else:
                cells.append("%.0f req/s (p50 %.2f ms)" % (data["rate"], data["p50_ms"]))
        lines.append("| %s | %s |" % (scenario["description"], " | ".join(cells)))

    baseline = "damned" if "damned" in clients else clients[0]
    lines += [
        "",
        "Throughput relativo a `%s`:" % baseline,
        "",
        "| escenario | " + " | ".join(clients) + " |",
        "|---|" + "---|" * len(clients),
    ]
    for scenario_id, scenario in results["scenarios"].items():
        cells = []
        ref = scenario["clients"].get(baseline)
        for client in clients:
            data = scenario["clients"].get(client)
            if data is None or not ref:
                cells.append("-")
            else:
                key = "mb_per_s" if "mb_per_s" in data else "rate"
                cells.append("x%.2f" % (data[key] / ref[key]))
        lines.append("| %s | %s |" % (scenario_id, " | ".join(cells)))

    lines += [
        "",
        "Conexiones nuevas por petición (1.00 = sin keep-alive):",
        "",
        "| escenario | " + " | ".join(clients) + " |",
        "|---|" + "---|" * len(clients),
    ]
    for scenario_id, scenario in results["scenarios"].items():
        cells = []
        for client in clients:
            data = scenario["clients"].get(client)
            value = None if data is None else data.get("conns_per_req")
            cells.append("-" if value is None else "%.2f" % value)
        lines.append("| %s | %s |" % (scenario_id, " | ".join(cells)))

    lines += [
        "",
        "Arranque en frío (crear cliente + primer GET HTTPS), mediana:",
        "",
        "| cliente | ms |",
        "|---|---|",
    ]
    for client, value in results["cold_start"].items():
        lines.append("| %s | %.1f |" % (client, value))
    return "\n".join(lines)


def main() -> int:
    import warnings

    warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", default="damned,curl_cffi,primp,requests")
    parser.add_argument("--repeat", type=int, default=3, help="pasadas por escenario (mediana)")
    parser.add_argument("--quick", action="store_true", help="menos peticiones y una pasada")
    parser.add_argument("--json", default="", help="guardar el resultado JSON en esta ruta")
    parser.add_argument("--rebuild", action="store_true", help="recompilar el servidor Go")
    args = parser.parse_args()

    names = [name.strip() for name in args.clients.split(",") if name.strip()]
    adapters: list[type[Adapter]] = []
    for name in names:
        adapter = ADAPTERS.get(name)
        if adapter is None:
            print("aviso: cliente desconocido %r" % name, file=sys.stderr)
            continue
        try:
            adapter()
        except Exception as exc:  # pragma: no cover - import roto
            print("aviso: %s no disponible (%s)" % (name, exc), file=sys.stderr)
            continue
        adapters.append(adapter)
    if not adapters:
        print("no hay clientes que medir", file=sys.stderr)
        return 2

    origin = Origin(build_server(force=args.rebuild))
    repeat = 1 if args.quick else max(1, args.repeat)
    scenarios = SCENARIOS
    if args.quick:
        scenarios = [
            Scenario(
                s.id,
                s.description,
                s.path,
                n=max(25, s.n // 4),
                tls=s.tls,
                fresh=s.fresh,
                threads=s.threads,
                body=s.body,
                h3=s.h3,
            )
            for s in SCENARIOS
        ]

    h3_clients = {
        adapter_cls.name
        for adapter_cls in adapters
        if _probe_h3(adapter_cls, origin)
    }

    result: dict = {
        "meta": {
            "profile": PROFILE,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu": _cpu(),
            "clients": [a.name for a in adapters],
            "versions": {},
            "repeat": repeat,
            "origin": {
                "http": origin.http,
                "https": origin.https,
                **({"h3": origin.h3} if origin.h3 else {}),
            },
            "h3_clients": [a.name for a in adapters if a.name in h3_clients],
        },
        "scenarios": {},
        "cold_start": {},
    }

    try:
        for adapter_cls in adapters:
            result["meta"]["versions"][adapter_cls.name] = adapter_cls().version

        for adapter_cls in adapters:
            print("midiendo %s..." % adapter_cls.name, file=sys.stderr)
            result["cold_start"][adapter_cls.name] = round(
                measure_cold_start(adapter_cls, origin, runs=3 if args.quick else 5), 1
            )
            for scenario in scenarios:
                if scenario.h3 and adapter_cls.name not in h3_clients:
                    continue
                runs = [run_scenario(adapter_cls, scenario, origin) for _ in range(repeat)]
                key = "mb_per_s" if "mb_per_s" in runs[0] else "rate"
                runs.sort(key=lambda item: item[key])
                chosen = runs[len(runs) // 2]
                result["scenarios"].setdefault(
                    scenario.id,
                    {"description": scenario.description, "clients": {}},
                )["clients"][adapter_cls.name] = chosen
    finally:
        origin.close()

    markdown = render_markdown(result)
    print(markdown)
    if args.json:
        path = Path(args.json)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
        print("\nJSON: %s" % path, file=sys.stderr)
    return 0


def _cpu() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


if __name__ == "__main__":
    raise SystemExit(main())
