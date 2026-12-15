"""Configuración común de pytest para los tests de tlsforge.

- Deja importables ``echo_server`` (tests/servers) y ``fingerprint_core``
  (scripts/) sin instalar nada.
- Registra el marker ``network`` también aquí: así funciona aunque pytest no
  encuentre ``tests/pytest.ini`` (p. ej. al invocar ``pytest`` desde la raíz).
"""

import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent

for extra in (TESTS_DIR / "servers", REPO_ROOT / "scripts"):
    if extra.is_dir() and str(extra) not in sys.path:
        sys.path.insert(0, str(extra))


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "network: requiere red real (tls.peet.ws). Saltar con -m 'not network'",
    )
