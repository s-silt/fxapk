from pathlib import Path
from zipfile import ZipFile

import pytest

from fxapk.analyzers.hybrid_container import MARKERS, HybridContainerAnalyzer
from fxapk.report.digest import build_digest
from fxapk.core import appframework
from tests.test_unity_il2cpp import BoundFake


def _context(tmp_path: Path, files: dict[str, bytes]) -> BoundFake:
    sample = tmp_path / "hybrid.apk"
    with ZipFile(sample, "w") as archive:
        for path, value in files.items():
            archive.writestr(path, value)
    return BoundFake(sample, files)


def test_fixed_markers_and_no_application_values(tmp_path: Path) -> None:
    inputs = {
        "capacitor_config": b'{"appId":"test.fixture.app","server":{"url":"https://fixture.test/"}}',
        "capacitor_plugins": b'[{"classpath":"fixture.Plugin"}]',
        "cordova_config": b'<widget xmlns="http://www.w3.org/ns/widgets" id="test.fixture.app"/>',
        "cordova_bridge": b"not executed",
        "cocos_settings": b'{"engineVersion":"fixture-version"}',
        "cocos_script_container": b"opaque",
    }
    result = HybridContainerAnalyzer().analyze(
        _context(tmp_path, {MARKERS[marker][1]: value for marker, value in inputs.items()})
    )
    record = result.meta["hybrid_container"]
    assert record["basis"] == "derived_static"
    assert [row["marker"] for row in record["observations"]] == list(inputs)
    assert [row["status"] for row in record["observations"]] == [
        "parsed", "parsed", "parsed", "path_only", "parsed", "path_only",
    ]
    assert "fixture" not in repr(record)
    assert not result.leads and not result.findings and not result.endpoints
    assert build_digest({"meta": result.meta})["static_detection"] == result.meta


def test_invalid_and_lookalike_metadata(tmp_path: Path) -> None:
    result = HybridContainerAnalyzer().analyze(_context(tmp_path, {
        "assets/import/capacitor.config.json": b'{"webDir":"public"}',
        "assets/capacitor.config.json": b'{"appId": NaN}',
        "res/xml/config.xml": b"<settings />",
    }))
    rows = result.meta["hybrid_container"]["observations"]
    assert [(row["marker"], row["status"]) for row in rows] == [
        ("capacitor_config", "invalid"), ("cordova_config", "invalid"),
    ]


def test_digest_rejects_unexpected_persisted_fields() -> None:
    record = {
        "basis": "derived_static",
        "observations": [{
            "framework": "capacitor", "marker": "capacitor_config", "status": "parsed",
            "value": "not for export",
        }],
    }
    assert "static_detection" not in build_digest({"meta": {"hybrid_container": record}})


def test_binary_cordova_config_is_an_explicit_gap(tmp_path: Path) -> None:
    result = HybridContainerAnalyzer().analyze(_context(tmp_path, {
        "res/xml/config.xml": b"\x03\x00\x08\x00\x08\x00\x00\x00",
        "assets/www/cordova.js": b"bridge marker",
    }))
    rows = result.meta["hybrid_container"]["observations"]
    assert [row["status"] for row in rows] == ["unsupported_binary_xml", "path_only"]
    assert build_digest({"meta": result.meta})["static_detection"] == result.meta


def test_markers_share_verified_bytes_after_path_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = MARKERS["capacitor_config"][1]
    plugins = MARKERS["capacitor_plugins"][1]
    ctx = _context(tmp_path, {config: b'{"webDir":"public"}', plugins: b"[]"})
    original_read = appframework.read_reference
    reads = []

    def read_then_replace(path: str, limit: int) -> bytes:
        raw = original_read(path, limit)
        reads.append(path)
        with ZipFile(path, "w") as archive:
            archive.writestr(config, b"{}")
            archive.writestr(plugins, b"{}")
        return raw

    monkeypatch.setattr(appframework, "read_reference", read_then_replace)
    rows = HybridContainerAnalyzer().analyze(ctx).meta["hybrid_container"]["observations"]
    assert reads == [ctx.apk_path]
    assert [row["status"] for row in rows] == ["parsed", "parsed"]


def test_member_cap_does_not_suppress_other_markers(tmp_path: Path) -> None:
    ctx = _context(tmp_path, {
        MARKERS["capacitor_config"][1]: b" " * (128 * 1024 + 1),
        MARKERS["capacitor_plugins"][1]: b"[]",
    })
    rows = HybridContainerAnalyzer().analyze(ctx).meta["hybrid_container"]["observations"]
    assert [row["status"] for row in rows] == ["over_budget", "parsed"]
