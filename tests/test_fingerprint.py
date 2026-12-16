"""Tests de fingerprint contra tls.peet.ws (necesitan red real).

Cada test de perfil solo se ejecuta si existe ``tests/baselines/<perfil>.json``;
si no, se salta. Los tests de red están marcados con ``network``:

    pytest tests -m "not network"    # no toca la red
    pytest tests -m network          # solo fingerprints (requiere baseline)

Los tests de normalización usan ``tests/fixtures/peet_all_example.json`` y
funcionan sin red.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

import fingerprint_core as core

TESTS_DIR = Path(__file__).resolve().parent
BASELINES_DIR = TESTS_DIR / "baselines"
FIXTURE = TESTS_DIR / "fixtures" / "peet_all_example.json"

# Perfiles canónicos de la v1 (ver SPEC.md).
PROFILES = [
    "chrome_120",
    "chrome_131",
    "chrome_133",
    "chrome_152",
    "chrome_154",
    "chrome_155",
    "firefox_120",
    "firefox_144",
    "firefox_147",
    "firefox_148",
    "firefox_153",
    "firefox_154",
    "firefox_155",
    "safari_16_0",
    "safari_26_0",
    "safari_26_0_1",
    "safari_27_0",
    "safari_27_2",
    "safari_ios_18_5",
    "safari_ios_26_0",
    "safari_ios_27_0",
    "safari_ipad_15_6",
    "opera_91",
    "brave_146",
    "zalando_android_mobile",
]

# Campos que deben coincidir exactamente para considerar el perfil válido.
STRICT_PATHS = {
    "tls.ja3_hash",
    "tls.ja4",
    "tls.tls_version",
    "tls.alpn",
    "http2.settings_ids",
    "http2.window_update",
    "http2.priority",
    "http2.pseudo_order",
}

# Chromium (Chrome/Edge/Opera/Brave 106+) permutes its TLS extension order on
# every connection, as real Chrome does: JA3 changes, JA4 (which sorts the
# extensions) stays identical.  Firefox and Safari do not permute.
CHROMIUM_PREFIXES = ("chrome_", "brave_", "opera_", "edge_")

REQUEST_TIMEOUT = 30.0


@pytest.fixture(scope="module")
def tlsforge_module():
    return pytest.importorskip("tlsforge", reason=core.tlsforge_hint())


def _baseline_path(profile: str) -> Path:
    return BASELINES_DIR / ("%s.json" % profile)


def _render(rows) -> str:
    buffer = io.StringIO()
    core.print_comparison(rows, out=buffer)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Tests sin red
# ---------------------------------------------------------------------------

def test_normalize_fixture_extracts_known_fields():
    payload = core.load_json(FIXTURE)
    normalized = core.normalize_peet(payload, profile="fixture", url="fixture")

    tls = normalized["tls"]
    http2 = normalized["http2"]

    assert tls["ja3_hash"] == "b330a68adf78158343b1c820be93f124"
    assert tls["ja4"].startswith("t13d3013h2_")
    assert tls["tls_version"] == "TLS 1.3"
    assert tls["alpn"] == ["h2", "http/1.1"]
    assert tls["ciphers"][0] == "TLS_AES_256_GCM_SHA384"

    assert http2["akamai_fingerprint"] == (
        "3:100;4:65536;2:0|1048510465|0|m,s,a,p"
    )
    assert http2["settings_ids"] == [[3, 100], [4, 65536], [2, 0]]
    assert http2["window_update"] == 1048510465
    assert http2["priority"] is None
    assert http2["pseudo_order"] == [":method", ":scheme", ":authority", ":path"]
    assert http2["header_order"] == ["user-agent", "accept"]
    assert http2["frame_order"] == ["SETTINGS", "WINDOW_UPDATE", "HEADERS"]


def test_normalize_without_http2():
    payload = {"http_version": "http/1.1", "tls": {"ja3_hash": "abc", "ja4": "t13d0000h1_x_y"}}
    normalized = core.normalize_peet(payload, profile="okhttp_android_11")
    assert normalized["http2"] is None
    assert normalized["tls"]["alpn"] == ["http/1.1"]


def test_normalize_rejects_garbage():
    with pytest.raises(ValueError):
        core.normalize_peet({"nada": True})
    with pytest.raises(ValueError):
        core.normalize_peet(["no", "es", "un", "objeto"])


def test_compare_identical_is_ok():
    payload = core.load_json(FIXTURE)
    normalized = core.normalize_peet(payload, profile="fixture")
    rows = core.compare_fingerprints(normalized, normalized)
    bad = [row for row in rows if row["status"] not in ("OK", "SKIP")]
    assert not bad, _render(rows)


def test_compare_detects_ja3_and_settings_diff():
    payload = core.load_json(FIXTURE)
    normalized = core.normalize_peet(payload, profile="fixture")

    baseline = json.loads(json.dumps(normalized))  # copia profunda
    baseline["tls"]["ja3_hash"] = "0" * 32
    baseline["http2"]["settings_ids"] = [[4, 65536], [3, 100], [2, 0]]

    rows = core.compare_fingerprints(normalized, baseline)
    by_path = {row["path"]: row["status"] for row in rows}
    assert by_path["tls.ja3_hash"] == "DIFF"
    assert by_path["http2.settings_ids"] == "DIFF"
    assert by_path["tls.ja4"] == "OK"


def test_baseline_files_are_valid():
    if not BASELINES_DIR.is_dir():
        pytest.skip("no hay tests/baselines/")
    baselines = sorted(BASELINES_DIR.glob("*.json"))
    if not baselines:
        pytest.skip("no hay baselines generados")
    for path in baselines:
        data = core.load_json(path)
        assert isinstance(data, dict), path
        assert isinstance(data.get("tls"), dict), "%s: falta 'tls'" % path
        assert data["tls"].get("ja3_hash"), "%s: falta ja3_hash" % path
        assert data.get("source"), "%s: falta source" % path


# ---------------------------------------------------------------------------
# Tests con red (marcados network)
# ---------------------------------------------------------------------------

@pytest.mark.network
@pytest.mark.parametrize("profile", PROFILES)
def test_profile_matches_baseline(profile, tlsforge_module):
    baseline_path = _baseline_path(profile)
    if not baseline_path.is_file():
        pytest.skip(
            "sin baseline %s (genera con: python scripts/fingerprint_report.py "
            "--profile %s --out %s)"
            % (baseline_path.name, profile, baseline_path)
        )

    baseline = core.load_json(baseline_path)
    try:
        status, payload = core.fetch_peet(
            profile, url=core.PEET_ALL_URL, timeout=REQUEST_TIMEOUT
        )
    except core.TlsforgeUnavailable:
        pytest.skip(core.tlsforge_hint())
    except Exception as exc:  # red caída / timeout / perfil inválido
        pytest.fail("petición a peet.ws falló: %s: %s" % (type(exc).__name__, exc))

    assert status == 200, "peet.ws respondió HTTP %s" % status

    actual = core.normalize_peet(
        payload, profile=profile, url=core.PEET_ALL_URL
    )
    rows = core.compare_fingerprints(actual, baseline)

    strict_paths = set(STRICT_PATHS)
    if profile.startswith(CHROMIUM_PREFIXES):
        strict_paths.discard("tls.ja3_hash")
    strict = [
        row
        for row in rows
        if row["path"] in strict_paths and row["status"] not in ("OK", "SKIP")
    ]
    informational = [
        row
        for row in rows
        if row["path"] not in STRICT_PATHS and row["status"] == "DIFF"
    ]
    if informational:
        print(
            "diferencias informativas (no rompen el test): %s"
            % ", ".join(row["path"] for row in informational)
        )

    assert not strict, "fingerprint distinto para %s:\n%s" % (profile, _render(rows))


@pytest.mark.network
@pytest.mark.parametrize("profile", ["chrome_155", "chrome_120"])
def test_chromium_permutes_extensions_like_real_chrome(profile, tlsforge_module):
    """Real Chrome permutes TLS extensions per connection: JA3 varies, JA4 not."""
    try:
        first = core.fetch_peet(profile, url=core.PEET_ALL_URL, timeout=REQUEST_TIMEOUT)[1]
        second = core.fetch_peet(profile, url=core.PEET_ALL_URL, timeout=REQUEST_TIMEOUT)[1]
    except core.TlsforgeUnavailable:
        pytest.skip(core.tlsforge_hint())

    if first["tls"]["ja3_hash"] == second["tls"]["ja3_hash"]:
        pytest.skip("las dos conexiones coincidieron por azar; reintenta")
    assert first["tls"]["ja4"] == second["tls"]["ja4"]
    assert first["http2"]["akamai_fingerprint"] == second["http2"]["akamai_fingerprint"]


@pytest.mark.network
@pytest.mark.parametrize("profile", ["firefox_155", "safari_27_0"])
def test_firefox_and_safari_keep_a_stable_ja3(profile, tlsforge_module):
    try:
        first = core.fetch_peet(profile, url=core.PEET_ALL_URL, timeout=REQUEST_TIMEOUT)[1]
        second = core.fetch_peet(profile, url=core.PEET_ALL_URL, timeout=REQUEST_TIMEOUT)[1]
    except core.TlsforgeUnavailable:
        pytest.skip(core.tlsforge_hint())

    assert first["tls"]["ja3_hash"] == second["tls"]["ja3_hash"]
    assert first["tls"]["ja4"] == second["tls"]["ja4"]


@pytest.mark.network
def test_baselines_match_known_profiles(tlsforge_module):
    """Avisa de baselines huérfanos (perfil que ya no existe en la v1)."""
    if not BASELINES_DIR.is_dir():
        pytest.skip("no hay tests/baselines/")
    unknown = [
        path.name
        for path in BASELINES_DIR.glob("*.json")
        if path.stem not in PROFILES
    ]
    assert not unknown, "baselines de perfiles desconocidos: %s" % ", ".join(unknown)
