"""Tests for fingerprint diagnostics (no network, mock native library)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from damned import AsyncSession, Diagnosis, Session, available_baselines
from damned.diagnose import (
    diagnose_payload,
    load_baseline,
    normalize_peet,
)

FIXTURE = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "peet_all_example.json"


def _fixture_payload() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _fake_once_with(payload: dict):
    from damned.models import Response

    body = json.dumps(payload).encode("utf-8")

    def fake_once(self, method, url, **kwargs):  # noqa: ANN001, ANN202
        return Response(
            200,
            [("content-type", "application/json")],
            body,
            url,
            "HTTP/2.0",
        )

    return fake_once


def test_bundled_baselines_are_available() -> None:
    names = available_baselines()
    assert "chrome_133" in names
    assert "chrome_155" in names
    assert "chrome_154" in names
    assert "firefox_148" in names
    assert "firefox_155" in names
    assert "safari_26_0" in names
    assert "safari_26_0_1" in names
    assert "safari_27_0" in names
    assert "safari_ios_27_0" in names
    baseline = load_baseline("chrome_133")
    assert baseline is not None
    assert baseline["profile"] == "chrome_133"
    assert baseline["tls"]["ja4"].startswith("t13d")
    assert load_baseline("does_not_exist") is None
    assert load_baseline("../escape") is None


def test_diagnose_ok_against_supplied_baseline(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = _fixture_payload()
    baseline = normalize_peet(payload, profile="fixture", url="fixture")

    session = Session(impersonate="chrome_133")
    monkeypatch.setattr(
        session, "_request_once", _fake_once_with(payload).__get__(session)
    )

    diagnosis = session.diagnose(
        "https://tls.peet.ws/api/all", baseline=baseline
    )

    assert isinstance(diagnosis, Diagnosis)
    assert diagnosis.ok is True
    assert diagnosis.baseline_profile == "fixture"
    assert diagnosis.profile == "chrome_133"
    assert diagnosis.summary["DIFF"] == 0
    assert diagnosis.summary["OK"] >= 5
    assert diagnosis.critical_differences == []
    text = str(diagnosis)
    assert "ja3_hash" in text
    assert "OK:" in text

    data = json.loads(json.dumps(diagnosis.to_dict()))
    assert data["ok"] is True
    assert data["fingerprint"]["tls"]["ja3_hash"] == "b330a68adf78158343b1c820be93f124"


def test_diagnose_reports_diffs_against_bundled_baseline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = _fixture_payload()
    session = Session(impersonate="chrome_133")
    monkeypatch.setattr(
        session, "_request_once", _fake_once_with(payload).__get__(session)
    )

    diagnosis = session.diagnose("https://tls.peet.ws/api/all")

    assert diagnosis.baseline_profile == "chrome_133"
    assert diagnosis.ok is False
    assert diagnosis.summary["DIFF"] > 0
    labels = {row["label"] for row in diagnosis.critical_differences}
    assert {"ja4", "settings", "window_update"} <= labels
    # Chromium permutes TLS extensions: JA3 is skipped with a note, not a 
    # critical mismatch, and GREASE cipher values are normalized.
    ja3 = next(row for row in diagnosis.rows if row["path"] == "tls.ja3_hash")
    assert ja3["status"] == "SKIP" and ja3["level"] == "info" and ja3["note"]
    assert "DIFF:" in diagnosis.verdict
    # Info-level differences do not decide ok when critical ones match.
    assert "cipher_suites" in {
        row["label"] for row in diagnosis.differences if row["level"] == "info"
    }


def test_diagnose_without_baseline_returns_fingerprint_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = _fixture_payload()
    session = Session(impersonate="chrome_150")
    monkeypatch.setattr(
        session, "_request_once", _fake_once_with(payload).__get__(session)
    )

    diagnosis = session.diagnose("https://tls.peet.ws/api/all")

    assert diagnosis.baseline_profile is None
    assert diagnosis.rows == []
    assert diagnosis.ok is False
    assert "sin baseline" in diagnosis.verdict
    text = str(diagnosis)
    assert "ja4" in text and "b330a68adf78158343b1c820be93f124" in text


def test_diagnose_profile_override_uses_alternate_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = _fixture_payload()
    baseline = normalize_peet(payload, profile="firefox_120", url="fixture")
    session = Session(impersonate="chrome_133")
    seen = {}

    def fake_once(self, method, url, **kwargs):  # noqa: ANN001, ANN202
        from damned.models import Response

        seen.update(kwargs)
        seen["url"] = url
        return Response(
            200,
            [("content-type", "application/json")],
            json.dumps(payload).encode(),
            url,
            "HTTP/2.0",
        )

    monkeypatch.setattr(session, "_request_once", fake_once.__get__(session))
    diagnosis = session.diagnose(
        "https://example.test/fp", profile="firefox_120", baseline=baseline
    )

    assert diagnosis.profile == "firefox_120"
    assert diagnosis.ok is True
    assert seen["url"] == "https://example.test/fp"
    assert seen["impersonate"] == "firefox_120"


def test_diagnose_rejects_non_json_and_error_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from damned import DamnedError
    from damned.models import Response

    session = Session()
    monkeypatch.setattr(
        session,
        "_request_once",
        lambda method, url, **kw: Response(502, [], b"bad gateway", url, "HTTP/1.1"),
    )
    with pytest.raises(DamnedError, match="HTTP 502"):
        session.diagnose("https://tls.peet.ws/api/all")

    monkeypatch.setattr(
        session,
        "_request_once",
        lambda method, url, **kw: Response(200, [], b"not json", url, "HTTP/1.1"),
    )
    with pytest.raises(DamnedError, match="JSON"):
        session.diagnose("https://tls.peet.ws/api/all")


def test_diagnose_payload_direct() -> None:
    payload = _fixture_payload()
    diagnosis = diagnose_payload(payload, profile="fixture")
    assert diagnosis.baseline_profile is None
    assert diagnosis.fingerprint["tls"]["ja3_hash"] == "b330a68adf78158343b1c820be93f124"


def test_async_session_diagnose(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = _fixture_payload()
    baseline = normalize_peet(payload, profile="fixture")
    session = AsyncSession(impersonate="chrome_133")
    monkeypatch.setattr(
        session._session, "_request_once", _fake_once_with(payload).__get__(session._session)
    )
    diagnosis = asyncio.run(
        session.diagnose("https://tls.peet.ws/api/all", baseline=baseline)
    )
    assert diagnosis.ok is True
    assert diagnosis.profile == "chrome_133"


def test_grease_ciphers_compare_equal_across_random_values() -> None:
    from damned.diagnose import compare_fingerprints

    baseline = {"tls": {"ciphers": ["TLS_GREASE (0xDADA)", "TLS_AES_128_GCM_SHA256"]}}
    actual = {"tls": {"ciphers": ["TLS_GREASE (0x5A5A)", "TLS_AES_128_GCM_SHA256"]}}
    rows = compare_fingerprints(actual, baseline, fields=[("tls.ciphers", "cipher_suites", "info")])
    assert rows[0]["status"] == "OK"


def test_peetprint_is_strict_and_ja3_is_informational() -> None:
    payload = _fixture_payload()
    baseline = normalize_peet(payload, profile="firefox_148")
    changed = json.loads(json.dumps(payload))
    changed["tls"]["ja3_hash"] = "0" * 32
    changed["tls"]["peetprint_hash"] = "1" * 32
    from damned.diagnose import diagnose_payload

    diagnosis = diagnose_payload(changed, profile="firefox_148", baseline=baseline)
    assert diagnosis.ok is False
    rows = {row["path"]: row for row in diagnosis.rows}
    # peetprint ignores extension order/GREASE, so it is the field that must
    # match; JA3 legitimately changes for Chromium and is informational.
    assert rows["tls.peetprint_hash"]["level"] == "critical"
    assert rows["tls.peetprint_hash"]["status"] == "DIFF"
    assert rows["tls.ja3_hash"]["level"] == "info"
    assert rows["tls.ja3_hash"]["status"] == "DIFF"


def test_alpn_fallback_maps_http3_versions() -> None:
    from damned.diagnose import _alpn

    for version in ("h3", "HTTP/3", "http/3.0"):
        assert _alpn({"http_version": version}, {}) == ["h3"]
    assert _alpn({"http_version": "h2"}, {}) == ["h2"]
    assert _alpn({"http_version": "HTTP/1.1"}, {}) == ["http/1.1"]
