"""Only read the raw manifest for the final package-name fallback."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from fxapk.core import apk
from fxapk.core.models import AnalysisConfig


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
