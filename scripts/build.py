#!/usr/bin/env python3
"""Compila el puente c-shared de D4MN3D para la plataforma actual.

Genera ``dist/libdamned.<ext>`` (+ ``libdamned.h``) y los copia a
``python/damned/_lib/``.  El sufijo depende del sistema:

    Linux    libdamned.so
    macOS    libdamned.dylib
    Windows  libdamned.dll

Funciona con Go y un compilador de C en el PATH, sin bash, así que es el mismo
comando en Linux, macOS y Windows:

    python scripts/build.py

Variables de entorno:

    DAMNED_VERSION   versión embebida (por defecto ``git describe --tags``)
    CGO_ENABLED      debe ser 1 (c-shared lo exige)
    CC               compilador de C (por defecto el que diga ``go env CC``)
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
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
# ``go build -buildmode=c-shared`` writes the header next to the output with
# the same basename: dist/libdamned.so -> dist/libdamned.h, damned.dll ->
# damned.h.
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
            # Do not stamp VCS metadata: on a checkout owned by another user
            # (root inside a container) Go refuses to run git and the build
            # fails; the version is already embedded through ldflags.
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
