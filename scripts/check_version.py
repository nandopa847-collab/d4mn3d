#!/usr/bin/env python3
"""Comprueba que la versión está en un solo sitio (y que el tag coincide).

``python/pyproject.toml`` y ``python/damned/__init__.py`` declaran la versión dos
veces; si se desincronizan, PyPI publica una versión y ``damned.__version__``
dice otra.  CI y el workflow de release llaman a este script antes de compilar.

Uso::

    python scripts/check_version.py          # pyproject == __init__
    python scripts/check_version.py v0.1.0   # además, tag == versión
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "python" / "pyproject.toml"
INIT = ROOT / "python" / "damned" / "__init__.py"


def die(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def pyproject_version() -> str:
    # Parse with a regex instead of tomllib so the script runs on Python 3.9,
    # where tomllib does not exist yet.
    text = PYPROJECT.read_text()
    project = re.search(r"^\[project\](.*?)(?=^\[|\Z)", text, re.MULTILINE | re.DOTALL)
    if project is None:
        die(f"{PYPROJECT} no tiene una sección [project]")
    match = re.search(r'^version\s*=\s*"([^"]+)"', project.group(1), re.MULTILINE)
    if match is None:
        die(f"{PYPROJECT} no declara [project].version")
    return match.group(1)


def module_version() -> str:
    match = re.search(
        r'^__version__\s*=\s*"([^"]+)"', INIT.read_text(), re.MULTILINE
    )
    if match is None:
        die(f"{INIT} no declara __version__")
    return match.group(1)


def main(argv: list[str]) -> int:
    declared = pyproject_version()
    exported = module_version()

    if declared != exported:
        die(
            "la versión no coincide:\n"
            f"  {PYPROJECT.relative_to(ROOT)}: {declared}\n"
            f"  {INIT.relative_to(ROOT)}: {exported}"
        )

    if len(argv) > 1:
        tag = argv[1]
        if tag != f"v{declared}":
            die(
                f"el tag {tag} no coincide con la versión {declared}; "
                f"se esperaba v{declared}"
            )

    print(f"versión {declared} consistente")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
