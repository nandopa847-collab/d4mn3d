"""Setuptools shim: the wheel ships the prebuilt native engine.

``damned`` is pure Python on the surface (stdlib + ``ctypes``), but it needs
``damned/_lib/libdamned.so``.  A wheel containing that shared library is
platform specific and can run on any Python 3, so the tag is overridden to
``py3-none-<platform>`` instead of the ``cpXY-cpXY`` tag setuptools would pick
for an extension module.

Build the library first (``./scripts/build.sh``); the check below fails early
with a readable message instead of a wheel that breaks at import time.
"""

from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

from setuptools import Distribution, setup

try:  # setuptools >= 70.1 ships its own bdist_wheel
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
except ImportError:  # pragma: no cover - old setuptools with the wheel package
    from wheel.bdist_wheel import bdist_wheel as _bdist_wheel


HERE = Path(__file__).resolve().parent
LIBDIR = HERE / "damned" / "_lib"
# One shared library per platform; Go names it after the target's convention.
LIBRARY_NAMES = ("libdamned.so", "libdamned.dylib", "damned.dll")


class BinaryDistribution(Distribution):
    """The wheel is not pure: it embeds a compiled shared library."""

    def has_ext_modules(self) -> bool:  # noqa: D102 - setuptools hook
        return True


def macos_plat_name() -> str:
    """Etiqueta macOS de la arquitectura que de verdad lleva el ``.dylib``.

    El Python de ``actions/setup-python`` en macOS es *universal2*, así que
    setuptools etiqueta la rueda como ``macosx_*_universal2`` aunque el motor
    se haya compilado solo para la arquitectura del runner.  Esa rueda
    fallaría en la otra arquitectura y, peor, los dos jobs producirían el
    mismo nombre de archivo.  Se usa la arquitectura de la máquina y el
    ``MACOSX_DEPLOYMENT_TARGET`` del build (11.0 por defecto).
    """

    arch = platform.machine()
    target = os.environ.get("MACOSX_DEPLOYMENT_TARGET", "").strip() or "11.0"
    return f"macosx-{target}-{arch}"


class bdist_wheel(_bdist_wheel):
    """Tag the wheel ``py3-none-<platform>``.

    ``has_ext_modules`` makes setuptools produce a ``cp312-cp312`` tag even
    though there is no CPython ABI dependency (the library is loaded through
    ``ctypes``).  Forcing ``py3-none`` keeps a single wheel valid for 3.9+.
    """

    def finalize_options(self) -> None:
        super().finalize_options()
        self.root_is_pure = False
        # Respetar un --plat-name explícito; si no, en macOS no heredar el
        # universal2 del intérprete.
        if sys.platform == "darwin" and not self.plat_name_supplied:
            self.plat_name = macos_plat_name()
            self.plat_name_supplied = True

    def get_tag(self):  # noqa: D102 - wheel hook
        _, _, plat = super().get_tag()
        return "py3", "none", plat


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command in {"bdist_wheel", "build", "install"} and not any(
        (LIBDIR / name).is_file() for name in LIBRARY_NAMES
    ):
        raise SystemExit(
            f"missing native engine in {LIBDIR} "
            f"(expected one of: {', '.join(LIBRARY_NAMES)})\n"
            "Compila el motor nativo antes de empaquetar:\n"
            "    python scripts/build.py\n"
            "(desde la raíz del repositorio)"
        )

    setup(distclass=BinaryDistribution, cmdclass={"bdist_wheel": bdist_wheel})


if __name__ == "__main__":
    main()
