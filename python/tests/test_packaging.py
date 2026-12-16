"""Regresiones del empaquetado: la etiqueta de plataforma debe ser honesta.

Las ruedas llevan un binario nativo por plataforma.  En macOS el intérprete
universal2 hacía que las ruedas x86_64 y arm64 se llamaran ambas
``macosx_11_0_universal2`` aunque cada ``.dylib`` fuera de una arquitectura.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SETUP_PY = Path(__file__).resolve().parents[1] / "setup.py"


def _load_setup():
    pytest.importorskip("setuptools")
    spec = importlib.util.spec_from_file_location("damned_setup", SETUP_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_macos_tag_uses_host_arch(monkeypatch) -> None:
    setup = _load_setup()
    monkeypatch.setenv("MACOSX_DEPLOYMENT_TARGET", "11.0")
    monkeypatch.setattr(setup.platform, "machine", lambda: "arm64")
    assert setup.macos_plat_name() == "macosx-11.0-arm64"
    monkeypatch.setattr(setup.platform, "machine", lambda: "x86_64")
    assert setup.macos_plat_name() == "macosx-11.0-x86_64"
    assert "universal2" not in setup.macos_plat_name()


def test_macos_tag_defaults_deployment_target(monkeypatch) -> None:
    setup = _load_setup()
    monkeypatch.delenv("MACOSX_DEPLOYMENT_TARGET", raising=False)
    monkeypatch.setattr(setup.platform, "machine", lambda: "x86_64")
    assert setup.macos_plat_name() == "macosx-11.0-x86_64"
