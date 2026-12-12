"""Only read the raw manifest for the final package-name fallback."""

from __future__ import annotations

import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from fxapk.core import apk
from fxapk.core.models import AnalysisConfig
from tests.test_manifest_poison import _build_axml_manifest


@pytest.mark.parametrize(
    "andro,aapt,valid,expected_reads",
    [
        ("org.example.notes", None, True, 0),
        (" org.example.notes ", " ", True, 0),
        ("org.example.notes", "org.example.notes", True, 0),
        ("org.example.notes", "org.example.other", True, 0),
        ("", " org.example.notes ", True, 0),
        ("", "unqualified", True, 0),
        ("", None, False, 0),
        ("", None, True, 1),
        ("unqualified", "", True, 1),
        (" ", " \t", True, 1),
    ],
)
@pytest.mark.parametrize("fallback", ["org.example.notes", ""])
def test_package_decision_reads_manifest_only_as_needed(
    monkeypatch: pytest.MonkeyPatch, andro: str, aapt: str | None, valid: bool,
    expected_reads: int, fallback: str,
) -> None:
    reads: list[str] = []

    def get_file(name: str) -> bytes:
        reads.append(name)
        if not fallback:
            raise KeyError(name)
        return b"inert-manifest"

    source = SimpleNamespace(get_package=lambda: andro, get_file=get_file)
    ctx = apk.ApkContext(source, [], AnalysisConfig(online=False), apk_validation_ok=valid)
    monkeypatch.setattr(apk.ApkContext, "_aapt_package", aapt)
    monkeypatch.setattr(apk, "_axml_package_from_bytes", lambda raw: fallback)

    expected = apk._decide_manifest_package(andro, aapt, valid, axml=fallback)
    assert (ctx.package_name, ctx.manifest_anomaly) == expected
    assert (ctx.manifest_anomaly, ctx.package_name) == expected[::-1]
    assert reads == ["AndroidManifest.xml"] * expected_reads


def _fallback_context(tmp_path: Path, raw: bytes, compression: int) -> apk.ApkContext:
    path = tmp_path / "fixture.zip"
    with zipfile.ZipFile(path, "w", compression=compression) as archive:
        archive.writestr("AndroidManifest.xml", raw)
    source = SimpleNamespace(get_file=lambda name: b"")
    return apk.ApkContext(source, [], AnalysisConfig(online=False), apk_path=str(path))


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
@pytest.mark.parametrize("fragment", [7, 65536])
def test_axml_zip_fallback_at_exact_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, compression: int, fragment: int,
) -> None:
    raw = _build_axml_manifest("org.example.notes")
    ctx = _fallback_context(tmp_path, raw, compression)
    monkeypatch.setattr(apk, "_MAX_MANIFEST_XML_BYTES", len(raw))
    requests: list[int] = []
    read = zipfile.ZipExtFile.read

    def short_read(stream: zipfile.ZipExtFile, n: int = -1) -> bytes:
        requests.append(n)
        return read(stream, min(fragment, n))

    monkeypatch.setattr(zipfile.ZipExtFile, "read", short_read)
    assert ctx._axml_package == "org.example.notes"
    assert len(requests) >= 2 and requests[-1] == 1
    assert all(0 < n <= min(len(raw) + 1, 65536) for n in requests)


@pytest.mark.parametrize("fault", ["empty", "early_eof", "extra_byte", "crc", "late_crc"])
def test_axml_zip_fallback_never_parses_an_incomplete_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str,
) -> None:
    raw = _build_axml_manifest("org.example.notes")
    ctx = _fallback_context(tmp_path, raw, zipfile.ZIP_STORED)
    parsed: list[int] = []
    reads: list[int] = []

    def read(stream: zipfile.ZipExtFile, n: int = -1) -> bytes:
        reads.append(n)
        if fault == "late_crc" and len(reads) <= 2:
            return raw[:7] if len(reads) == 1 else raw[7:]
        if len(reads) == 1:
            return {"empty": b"", "early_eof": raw[:-1]}.get(fault, raw)
        if fault in {"crc", "late_crc"}:
            raise zipfile.BadZipFile("simulated CRC failure")
        return b"!" if fault == "extra_byte" and len(reads) == 2 else b""

    def parse(data: bytes | bytearray) -> str:
        parsed.append(len(data))
        return "org.example.notes"

    monkeypatch.setattr(zipfile.ZipExtFile, "read", read)
    monkeypatch.setattr(apk, "_axml_package_from_bytes", parse)
    assert ctx._axml_package == ""
    assert reads and not parsed


@pytest.mark.parametrize("size", [0, 9])
def test_axml_zip_fallback_rejects_empty_or_oversize_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int,
) -> None:
    ctx = _fallback_context(tmp_path, bytes(size), zipfile.ZIP_STORED)
    monkeypatch.setattr(apk, "_MAX_MANIFEST_XML_BYTES", 8)

    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("ineligible manifest opened")

    monkeypatch.setattr(zipfile.ZipFile, "open", unexpected)
    assert ctx._axml_package == ""
