"""PE 扫描预算的花法：Go buildinfo 先看每个节的开头，字符串扫描在预算不够时先扫非可执行节。"""

from __future__ import annotations

import pytest

from fxapk.core import pe_static
from fxapk.core.pe_static import parse_pe
from tests.test_pe_static import DATA_CHARS, TEXT_CHARS, S, build_pe

GO_VERSION = b"go1.22.3"
GO_BUILDINFO = b"\xff Go buildinf:" + bytes([8, 2]) + b"\x00" * 16 + bytes([len(GO_VERSION)]) + GO_VERSION + b"\x00"
TEXT_URL = "https://code.example.test/in-text"
RDATA_URL = "https://data.example.test/in-rdata"


def _go_pe(buildinfo_offset: int) -> bytes:
    return build_pe([
        S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
        S(b".rdata", 0x2000, b"\x01" * 4096),
        S(b".data", 0x3000, b"\x00" * buildinfo_offset + GO_BUILDINFO, DATA_CHARS),
    ])


def test_go_buildinfo_at_the_head_of_data_is_found_after_the_budget_is_spent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pe_static, "MAX_SECTION_SCAN_BYTES", 4096)
    result = parse_pe(_go_pe(0), extract_strings=False)
    assert result.is_go is True
    assert result.go_version == "go1.22.3"
    assert "toolchain_scan_budget_reached" in result.warnings


def test_go_magic_beyond_the_head_window_and_budget_stays_unfound(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pe_static, "MAX_SECTION_SCAN_BYTES", 4096)
    monkeypatch.setattr(pe_static, "GO_BUILDINFO_HEAD_BYTES", 16)
    result = parse_pe(_go_pe(256), extract_strings=False)
    assert result.is_go is False
    assert "toolchain_scan_budget_reached" in result.warnings


def _string_pe() -> bytes:
    return build_pe([
        S(b".text", 0x1000, b"\x00" + TEXT_URL.encode() + b"\x00", TEXT_CHARS),
        S(b".rdata", 0x2000, b"\x00" + RDATA_URL.encode() + b"\x00"),
    ])


def test_strings_in_data_sections_are_scanned_before_code_when_over_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pe_static, "MAX_SECTION_SCAN_BYTES", 4096)
    result = parse_pe(_string_pe())
    values = {item.value for item in result.strings}
    assert RDATA_URL in values and TEXT_URL not in values
    assert "section_scan_budget_reached:.text" in result.warnings


def test_section_order_is_unchanged_when_everything_fits_the_budget() -> None:
    result = parse_pe(_string_pe())
    assert [item.value for item in result.strings if item.value in {TEXT_URL, RDATA_URL}] == [TEXT_URL, RDATA_URL]
    assert not any(w.startswith("section_scan_budget_reached") for w in result.warnings)
