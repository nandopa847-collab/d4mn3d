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

import sys
from pathlib import Path

from setuptools import Distribution, setup

try:  # setuptools >= 70.1 ships its own bdist_wheel
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
except ImportError:  # pragma: no cover - old setuptools with the wheel package
    from wheel.bdist_wheel import bdist_wheel as _bdist_wheel


HERE = Path(__file__).resolve().parent
LIBRARY = HERE / "damned" / "_lib" / "libdamned.so"


class BinaryDistribution(Distribution):
    """The wheel is not pure: it embeds a compiled shared library."""

    def has_ext_modules(self) -> bool:  # noqa: D102 - setuptools hook
        return True


class bdist_wheel(_bdist_wheel):
    """Tag the wheel ``py3-none-<platform>``.

    ``has_ext_modules`` makes setuptools produce a ``cp312-cp312`` tag even
    though there is no CPython ABI dependency (the library is loaded through
    ``ctypes``).  Forcing ``py3-none`` keeps a single wheel valid for 3.9+.
    """

    def finalize_options(self) -> None:
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):  # noqa: D102 - wheel hook
        _, _, plat = super().get_tag()
        return "py3", "none", plat


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command in {"bdist_wheel", "build", "install"} and not LIBRARY.is_file():
        raise SystemExit(
            f"missing {LIBRARY}\n"
            "Compila el motor nativo antes de empaquetar:\n"
            "    ./scripts/build.sh\n"
            "(desde la raíz del repositorio)"
        )

    setup(distclass=BinaryDistribution, cmdclass={"bdist_wheel": bdist_wheel})


if __name__ == "__main__":
    main()
