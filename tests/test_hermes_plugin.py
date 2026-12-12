"""Synthetic structure tests and genuine compiler output for Hermes string tables."""

from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
import struct

import pytest

MAGIC = 0x1F1903C103BC1FC6
DEFAULT_STRINGS = (("main", False, True), ("héllo", True, False), ("x" * 300, False, False))
AB = (("ab", False, False),)
AB16 = (("ab", True, False),)
# Header u32 indexes (after magic/version/sourceHash).
FUNCTION_COUNT, STRING_COUNT, STORAGE_SIZE = 2, 5, 7
FIXTURES = Path(__file__).with_name("fixtures") / "hermes_multi"
FIXTURE_HASHES = json.loads((FIXTURES / "sha256.json").read_text(encoding="utf-8"))


@pytest.fixture
def hbc(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    return importlib.import_module("fxapk_hermes.hbc")


def _build(
    *,
    strings=DEFAULT_STRINGS,
    magic=MAGIC,
    version=89,
    source_hash=b"\x11" * 20,
    kinds=None,
    small=None,
    overflow_table=None,
    storage=None,
    header_patch=None,
    corrupt_hash=False,
):
    """Header, function headers, kinds, hashes, small/overflow entries, storage, footer."""
    blob = bytearray()
    entries, overflow = [], []
    for text, utf16, _ in strings:
        raw = text.encode("utf-16-le" if utf16 else "utf-8")
        units = len(raw) // 2 if utf16 else len(raw)
        if units < 0xFF:
            entries.append(int(utf16) | len(blob) << 1 | units << 24)
        else:
            entries.append(int(utf16) | len(overflow) << 1 | 0xFF << 24)
            overflow.append((len(blob), units))
        blob += raw
    entries = entries if small is None else small
    overflow = overflow if overflow_table is None else overflow_table
    blob = bytearray(blob if storage is None else storage)
    blob += b"\0" * (-len(blob) % 4)
    identifiers = sum(1 for *_, ident in strings if ident)
    if kinds is None:
        runs = ((identifiers, 1 << 31), (len(strings) - identifiers, 0))
        kinds = [count | kind for count, kind in runs if count]
    function_count = 2
    compact = version in (98, 99)
    body = bytes((12 if compact else 16) * function_count)
    body += b"".join(struct.pack("<I", k) for k in kinds)
    body += b"\xaa\xbb\xcc\xdd" * identifiers
    body += b"".join(struct.pack("<I", e) for e in entries)
    body += b"".join(struct.pack("<II", o, n) for o, n in overflow)
    body += bytes(blob)
    debug_offset = 128 + len(body)
    if compact:
        body += bytes(16)
    total = 128 + len(body) + 20
    fields = [total, 0, function_count, len(kinds), identifiers, len(entries), len(overflow)]
    fields += [len(blob)] + [0] * 12
    fields[19 if compact else 18] = debug_offset
    for index, value in (header_patch or {}).items():
        fields[index] = value
    header = struct.pack("<QI20s20I16x", magic, version, source_hash, *fields)
    content = header + body
    digest = hashlib.sha1(content).digest()
    if corrupt_hash:
        digest = bytes([digest[0] ^ 1]) + digest[1:]
    return content + digest


def _reason(hbc, data):
    with pytest.raises(hbc.HbcError) as info:
        hbc.extract_strings(data)
    return info.value.reason


def test_extracts_ascii_utf16_and_overflow_strings(hbc):
    assert hbc.extract_strings(_build()) == ("main", "héllo", "x" * 300)


@pytest.mark.parametrize("version", [84, 89, 93, 94, 95, 96])
def test_w0_compiler_output(hbc, version):
    name = f"v{version}.hbc"
    data = (FIXTURES / name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == FIXTURE_HASHES[name]
    assert struct.unpack_from("<I", data, 8) == (version,)
    assert hbc.extract_strings(data) == (
        "global", "https://example.com/w0-b", "https://fixture.test/w0-b", "fixture",
    )

    worker = importlib.import_module("fxapk_hermes.worker")
    assert worker.inspect_file(str(FIXTURES / name)) == {
        "status": "ok",
        "coverage_gap": None,
        "endpoint_candidates": ["example.com", "fixture.test"],
    }

    assert _reason(hbc, data[:-1] + bytes([data[-1] ^ 1])) == "file_hash_mismatch"

    corrupted_header = bytearray(data[:-20])
    struct.pack_into("<I", corrupted_header, 96 if version == 84 else 104, len(data))
    assert _reason(
        hbc, bytes(corrupted_header) + hashlib.sha1(corrupted_header).digest()
    ) == "inconsistent_header"


@pytest.mark.parametrize("version", [98, 99])
def test_compact_compiler_output(hbc, version, monkeypatch):
    # Reproduce with the pinned compiler in plugins/fxapk-hermes/README.md.
    path = FIXTURES / f"v{version}.hbc"
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == FIXTURE_HASHES[path.name]
    source = (
        'function fixture() { return ["https://fixture.test/u3", "https://example.com/雪", "'
        + "x" * 300 + '"]; }\n'
    ).encode()
    assert data[12:32] == hashlib.sha1(source).digest()
    assert struct.unpack_from("<I", data, 8) == (version,)
    assert struct.unpack_from("<I", data, 40) == (2,)  # Two 12-byte small function headers.
    assert struct.unpack_from("<I", data, 108) == (604,)

    # Matches hermesc -dump-bytecode, including overflow, UTF-16 and a shared substring.
    assert hbc.extract_strings(data) == (
        "global", "https://fixture.test/u3", "x" * 300, "https://example.com/雪", "fixture",
    )
    worker = importlib.import_module("fxapk_hermes.worker")
    assert worker.inspect_file(str(path)) == {
        "status": "ok",
        "coverage_gap": None,
        "endpoint_candidates": ["fixture.test", "example.com"],
    }
    assert _reason(hbc, data[:-1] + bytes([data[-1] ^ 1])) == "file_hash_mismatch"
    monkeypatch.setattr(hbc, "MAX_OUTPUT_UNITS", 356)
    assert _reason(hbc, data) == "output_budget_exceeded"


@pytest.mark.parametrize("version", [98, 99])
@pytest.mark.parametrize(
    ("offset", "value", "reason"),
    [
        (108, 560, "inconsistent_header"),  # Debug header overlaps string storage.
        (108, 603, "inconsistent_header"),  # Not aligned.
        (108, 608, "inconsistent_header"),  # Debug header overlaps footer.
        (40, (1 << 20) + 1, "count_out_of_bounds"),
        (152, 3, "string_kind_mismatch"),  # First run after two 12-byte headers.
        (172, 0xFF000002, "overflow_index_out_of_bounds"),
        (184, 371, "string_out_of_bounds"),
    ],
)
def test_compact_bad_table_with_valid_checksum_rejects_all_hosts(
    hbc, tmp_path, version, offset, value, reason
):
    body = bytearray((FIXTURES / f"v{version}.hbc").read_bytes()[:-20])
    struct.pack_into("<I", body, offset, value)
    path = tmp_path / "invalid.hbc"
    path.write_bytes(body + hashlib.sha1(body).digest())
    worker = importlib.import_module("fxapk_hermes.worker")
    assert worker.inspect_file(str(path)) == {
        "status": "failed",
        "coverage_gap": reason,
        "endpoint_candidates": [],
    }


_ONE_BYTE = (("a", False, False),)
_LONG = (("x" * 255, False, False),)
_FIRST_OVERFLOW = 0xFF000000
_SECOND_OVERFLOW = 0xFF000002


@pytest.mark.parametrize("version", [98, 99])
@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"strings": _ONE_BYTE + AB16}, "unaligned_utf16"),
        ({"strings": _ONE_BYTE + (("雪" * 255, True, False),)}, "unaligned_utf16"),
        ({"strings": AB * 2, "kinds": [0, 2]}, "string_kind_mismatch"),
        ({"strings": AB * 2, "kinds": [1 << 31, 2]}, "string_kind_mismatch"),
        ({"strings": _LONG, "small": [1 << 24]}, "overflow_table_mismatch"),
        ({"strings": _LONG * 2, "small": [_FIRST_OVERFLOW] * 2}, "overflow_table_mismatch"),
        (
            {"strings": _LONG * 2, "small": [_SECOND_OVERFLOW, _FIRST_OVERFLOW]},
            "overflow_table_mismatch",
        ),
        ({"strings": AB, "small": [_FIRST_OVERFLOW], "overflow_table": [(0, 2)]},
         "overflow_table_mismatch"),
    ],
)
def test_compact_table_consistency_is_version_scoped(hbc, tmp_path, version, fields, reason):
    # The old v89 path still reads these synthetic fields without compact-only checks.
    assert hbc.extract_strings(_build(**fields))
    path = tmp_path / "synthetic.hbc"
    path.write_bytes(_build(version=version, **fields))
    worker = importlib.import_module("fxapk_hermes.worker")
    assert worker.inspect_file(str(path)) == {
        "status": "failed",
        "coverage_gap": reason,
        "endpoint_candidates": [],
    }


@pytest.mark.parametrize("version", [98, 99])
def test_compact_odd_overflow_index_with_even_utf16_offset_is_valid(hbc, version):
    strings = (("x" * 256, False, False), ("雪" * 255, True, False))
    assert hbc.extract_strings(_build(version=version, strings=strings)) == ("x" * 256, "雪" * 255)


def test_source_hash_is_not_checked_as_content_digest(hbc):
    data = _build(strings=AB, source_hash=b"\x00" * 20)
    assert hbc.extract_strings(data) == ("ab",)


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"magic": 0x1234}, "not_hbc"),
        ({"magic": MAGIC ^ 0xFFFF_FFFF_FFFF_FFFF}, "unsupported_variant"),
        ({"version": 97}, "unsupported_version"),
        ({"version": 100}, "unsupported_version"),
        ({"version": 90}, "unsupported_version"),
        ({"version": 88}, "unsupported_version"),
        ({"header_patch": {0: 1}}, "length_mismatch"),
        ({"corrupt_hash": True}, "file_hash_mismatch"),
        ({"header_patch": {FUNCTION_COUNT: 0}}, "inconsistent_header"),
        ({"header_patch": {STRING_COUNT: (1 << 20) + 1}}, "count_out_of_bounds"),
        ({"header_patch": {STORAGE_SIZE: 1 << 16}}, "span_out_of_bounds"),
        ({"kinds": [1 << 31 | 1, 1]}, "string_kind_mismatch"),
        ({"strings": AB, "small": [40 << 24]}, "string_out_of_bounds"),
        ({"strings": AB, "small": [0xFF << 24 | 3 << 1]}, "overflow_index_out_of_bounds"),
        ({"strings": AB, "storage": b"\xc3\x28"}, "invalid_encoding"),
        ({"strings": AB16, "storage": b"\x00\xd8\x41\x00"}, "invalid_encoding"),
    ],
)
def test_malformed_or_unsupported_inputs_fail_closed(hbc, kwargs, reason):
    assert _reason(hbc, _build(**kwargs)) == reason


def test_truncated_input_and_budgets_fail_closed(hbc, monkeypatch):
    data = _build()
    assert _reason(hbc, data[:100]) == "truncated"
    assert _reason(hbc, bytearray(data)) == "invalid_input"
    monkeypatch.setattr(hbc, "MAX_OUTPUT_UNITS", 10)
    assert _reason(hbc, data) == "output_budget_exceeded"
    monkeypatch.setattr(hbc, "MAX_FILE_BYTES", len(data) - 1)
    assert _reason(hbc, data) == "file_too_large"


def test_plugin_rejects_malformed_or_failed_with_candidates(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    plugin = importlib.import_module("fxapk_hermes.plugin")
    bad_payloads = [
        '{"status":"failed","coverage_gap":"hbc_invalid","endpoint_candidates":["api.example.com"]}',
        '{"status":"partial","coverage_gap":null,"endpoint_candidates":[]}',
        '{"status":"ok","coverage_gap":null,"endpoint_candidates":["API.EXAMPLE.COM"]}',
        '{"status":"ok","coverage_gap":null,"endpoint_candidates":['
        + ",".join(f'"h{i}.example.com"' for i in range(513))
        + "]}",
    ]
    for raw in bad_payloads:
        res = plugin._validate_child_payload(raw)
        assert res == {
            "status": "failed",
            "coverage_gap": "worker_unexpected_shape",
            "endpoint_candidates": [],
        }


def test_worker_rejects_userinfo_and_unc_before_fs(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    hosts, truncated = worker._extract_endpoint_candidates(
        ("https://user:secret@leak.example.com/v1", "https://api.example.com/v2")
    )
    assert (hosts, truncated) == (["api.example.com"], False)

    def _boom(*_args, **_kwargs):
        raise AssertionError("FS should not be touched for UNC path")

    monkeypatch.setattr(worker.os, "lstat", _boom)
    monkeypatch.setattr(worker.os, "stat", _boom)
    for unc in (r"\\server\share\local.hbc", "//server/share/local.hbc"):
        assert worker.inspect_file(unc) == {
            "status": "failed",
            "coverage_gap": "input_unc_rejected",
            "endpoint_candidates": [],
        }
