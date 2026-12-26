"""C2：Unity IL2CPP ``global-metadata.dat`` 有界字面量回灌（8 MiB / 10 万条）。"""

from __future__ import annotations

from pathlib import Path
import struct

import pytest

from fxapk.analyzers import unity_il2cpp
from fxapk.analyzers.unity_il2cpp import METADATA_PATH, UnityIL2CPPAnalyzer, extract_url_literals
from tests.test_unity_il2cpp import BoundFake, _write_apk


def _metadata(literals: list[bytes]) -> bytes:
    header = 256
    table = b"".join(struct.pack("<II", len(lit), sum(map(len, literals[:i]))) for i, lit in enumerate(literals))
    data = b"".join(literals)
    return (
        struct.pack("<IIIIII", 0xFAB11BAF, 29, header, len(table), header + len(table), len(data)).ljust(header, b"\0")
        + table + data
    )


def _run(raw: bytes, tmp_path: Path) -> object:
    sample = tmp_path / "unity.apk"
    _write_apk(sample, raw)
    return UnityIL2CPPAnalyzer().analyze(BoundFake(sample))


def test_url_literals_become_endpoints_and_receipt_stays_closed(tmp_path: Path) -> None:
    result = _run(_metadata([b"hello", b"https://api.example.test/v1/pay", b"\xff\xfe", b"wss://ws.example.test/im",
                             b"https://api.example.test/v1/pay", b"not a url https://x.test", b"https://-bad-.test/x"]), tmp_path)
    values = [ep.value for ep in result.endpoints]  # type: ignore[attr-defined]
    assert values == ["https://api.example.test/v1/pay", "wss://ws.example.test/im"]
    ev = result.endpoints[0].evidences[0]  # type: ignore[attr-defined]
    assert ev.source == "native" and ev.location == f"{METADATA_PATH}#literal1"
    assert set(result.meta["unity_il2cpp"]) == {"basis", "status", "version", "literal_count", "literal_data_bytes"}  # type: ignore[attr-defined]
    assert result.meta["unity_il2cpp_literals"] == {  # type: ignore[attr-defined]
        "basis": "derived_static", "decoded_literals": 7, "decoded_bytes": 137, "undecodable_literals": 1,
        "url_literals": 2, "truncated": False,
    }


def test_record_cap_truncates_in_table_order(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unity_il2cpp, "LITERAL_DECODE_MAX_RECORDS", 2)
    urls, counts = extract_url_literals(_metadata([b"https://a.example.test/", b"x", b"https://b.example.test/"]))
    assert urls == [(0, "https://a.example.test/")]
    assert counts["decoded_literals"] == 2 and counts["truncated"] is True


def test_byte_cap_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = b"https://a.example.test/", b"https://b.example.test/"
    monkeypatch.setattr(unity_il2cpp, "LITERAL_DECODE_MAX_BYTES", len(first) + len(second))
    urls, counts = extract_url_literals(_metadata([first, second]))
    assert len(urls) == 2 and counts["truncated"] is False
    monkeypatch.setattr(unity_il2cpp, "LITERAL_DECODE_MAX_BYTES", len(first) + len(second) - 1)
    urls, counts = extract_url_literals(_metadata([first, second]))
    assert urls == [(0, first.decode())] and counts["truncated"] is True


def test_default_caps_match_the_roadmap() -> None:
    assert unity_il2cpp.LITERAL_DECODE_MAX_BYTES == 8 * 1024 * 1024
    assert unity_il2cpp.LITERAL_DECODE_MAX_RECORDS == 100_000
