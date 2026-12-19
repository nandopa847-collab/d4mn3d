#!/usr/bin/env python3
"""Build the c-shared native engine for the current platform.

Outputs dist/libdamned.{so,dylib} or dist/damned.dll and copies it to
python/damned/_lib/.

Environment: DAMNED_VERSION (defaults to git describe), CGO_ENABLED=1, CC.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
PYLIB = ROOT / "python" / "damned" / "_lib"


def library_suffix() -> str:
    if sys.platform == "darwin":
        return ".dylib"
    if os.name == "nt":
        return ".dll"
    return ".so"


SUFFIX = library_suffix()
SO_NAME = ("damned" if os.name == "nt" else "libdamned") + SUFFIX
# go build writes the header next to the library with the same basename.
H_NAME = SO_NAME[: -len(SUFFIX)] + ".h"


def die(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, **kwargs)


def go_env(name: str) -> str:
    proc = run(["go", "env", name])
    if proc.returncode != 0:
        die(f"'go env {name}' falló; la instalación de Go está rota.")
    return proc.stdout.strip()


def build_version() -> str:
    env = os.environ.get("DAMNED_VERSION", "").strip()
    if env:
        return env
    try:
        proc = subprocess.run(
            ["git", "describe", "--tags", "--always", "--dirty"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
    except OSError:
        return "dev"
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return "dev"


def main() -> int:
    if shutil.which("go") is None:
        die(
            "no se encontró 'go' en PATH. Instala Go (https://go.dev/dl/) y "
            "vuelve a intentarlo."
        )

    go_version = go_env("GOVERSION")
    if not go_version:
        die("'go env' no devolvió versión; la instalación de Go está rota.")

    cgo = os.environ.get("CGO_ENABLED", go_env("CGO_ENABLED"))
    if cgo != "1":
        die("cgo está deshabilitado (CGO_ENABLED=0). c-shared lo necesita: exporta CGO_ENABLED=1.")

    cc = os.environ.get("CC") or go_env("CC") or "cc"
    cc_path = shutil.which(cc)
    if cc_path is None and shutil.which("cc") is None:
        die(
            f"no se encontró compilador de C ('{cc}'). Instala gcc/clang "
            "(en Windows, mingw-w64) y vuelve a intentarlo."
        )

    if not (ROOT / "bridge").is_dir():
        die("falta el directorio bridge/ (¿repo incompleto?).")

    version = build_version()
    DIST.mkdir(parents=True, exist_ok=True)
    PYLIB.mkdir(parents=True, exist_ok=True)

    target = DIST / SO_NAME
    print(f"==> go build -buildmode=c-shared (version {version}, {go_version}, cc {cc})")
    env = dict(os.environ, CGO_ENABLED="1")
    proc = subprocess.run(
        [
            "go",
            "build",
            "-buildmode=c-shared",
            "-trimpath",
            # Skip VCS stamping: fails on checkouts owned by another user.
            "-buildvcs=false",
            f"-ldflags=-X main.Version={version}",
            "-o",
            str(target),
            "./bridge",
        ],
        cwd=ROOT,
        env=env,
        text=True,
    )
    if proc.returncode != 0:
        die("el build de Go falló (mira el error de arriba).")

    if not target.is_file():
        die(f"el build terminó pero no se generó {target}.")
    header = DIST / H_NAME
    if not header.is_file():
        die(f"el build terminó pero no se generó {header}.")

    for artifact in (target, header):
        shutil.copy2(artifact, PYLIB / artifact.name)

    print("==> artefactos:")
    print(f"    {target}")
    print(f"    {header}")
    print(f"    {PYLIB / SO_NAME}")
    print(f"    {PYLIB / H_NAME}")

    build_fast_ext(cc)
    return 0


def build_fast_ext(cc: str) -> None:
    """Compila python/damned/_fast.c -> _lib/_damnedfast.* (opcional).

    La extensión CPython evita ctypes en el camino caliente. Usa dlopen, así
    que solo aplica a POSIX; en Windows se omite y Python cae a ctypes.
    """
    if os.name == "nt":
        print("==> _damnedfast: omitido en Windows (sin dlopen); se usa ctypes")
        return
    src = ROOT / "python" / "damned" / "_fast.c"
    if not src.is_file():
        return
    include = sysconfig.get_paths()["include"]
    ext_suffix = ".so"
    out = PYLIB / f"_damnedfast{ext_suffix}"
    cmd = [cc, "-O2", "-shared", "-fPIC", f"-I{include}", "-o", str(out), str(src)]
    if sys.platform.startswith("linux"):
        cmd.append("-ldl")
    print(f"==> cc _damnedfast -> {out}")
    proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
    if proc.returncode != 0:
        print(f"aviso: no se pudo compilar _damnedfast ({proc.stderr.strip()}); "
              "se usará el camino ctypes", file=sys.stderr)
        return
    print(f"    {out}")


if __name__ == "__main__":
    raise SystemExit(main())
