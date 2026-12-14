"""Synthetic structure tests and genuine compiler output for Hermes string tables."""

from __future__ import annotations

import functools
import hashlib
import importlib
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import zipfile

import pytest

from fxapk.core.proctree import OwnedRun


@functools.lru_cache(maxsize=1)
def _hermes_installed_for_isolated_python() -> bool:
    """Return True when ``python -I`` can import the installed ``fxapk_hermes`` plugin."""
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", "import fxapk_hermes.worker"],
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


_REQUIRES_INSTALLED_HERMES = pytest.mark.skipif(
    not _hermes_installed_for_isolated_python(),
    reason="fxapk-hermes not installed in isolated python -I environment",
)

MAGIC = 0x1F1903C103BC1FC6
DELTA_MAGIC = MAGIC ^ 0xFFFF_FFFF_FFFF_FFFF
DEFAULT_STRINGS = (("main", False, True), ("héllo", True, False), ("x" * 300, False, False))
AB = (("ab", False, False),)
AB16 = (("ab", True, False),)
# Header u32 indexes (after magic/version/sourceHash).
FUNCTION_COUNT, STRING_COUNT, STORAGE_SIZE = 2, 5, 7
FIXTURES = Path(__file__).with_name("fixtures") / "hermes_multi"
FIXTURE_HASHES = json.loads((FIXTURES / "sha256.json").read_text(encoding="utf-8"))
ALL_SUPPORTED_VERSIONS = tuple(range(84, 100))


@pytest.fixture
def hbc(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    return importlib.import_module("fxapk_hermes.hbc")


def _layout_params(version: int) -> tuple[int, int, bool]:
    if version <= 86:
        return 16, 16, False
    if version <= 96:
        return 16, 18, False
    if version == 97:
        return 12, 18, False
    return 12, 19, True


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
    align_utf16=True,
):
    """Header, function headers, kinds, hashes, small/overflow entries, storage, footer."""
    blob = bytearray()
    entries, overflow = [], []
    for text, utf16, _ in strings:
        if utf16 and align_utf16 and len(blob) % 2:
            blob.append(0)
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
    func_header_size, debug_field_index, compact = _layout_params(version)
    body = bytes(func_header_size * function_count)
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
    fields[debug_field_index] = debug_offset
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


@pytest.mark.parametrize("version", ALL_SUPPORTED_VERSIONS)
def test_all_16_versions_v84_to_v99_parse_and_reject_tampered_sha1(hbc, version):
    data = _build(version=version)
    parsed_version, parsed_strings = hbc.extract_strings_with_version(data)
    assert parsed_version == version
    assert parsed_strings == ("main", "héllo", "x" * 300)
    assert hbc.extract_strings(data) == ("main", "héllo", "x" * 300)

    # Tampered trailing SHA-1 footer must fail closed across all 16 versions.
    assert _reason(hbc, _build(version=version, corrupt_hash=True)) == "file_hash_mismatch"

    # Debug info offset outside [storage_end, body_end] must fail closed.
    _, debug_field_index, _ = _layout_params(version)
    assert _reason(hbc, _build(version=version, header_patch={debug_field_index: 128})) == "inconsistent_header"
    assert _reason(hbc, _build(version=version, header_patch={debug_field_index: len(data)})) == "inconsistent_header"


@pytest.mark.parametrize("version", ALL_SUPPORTED_VERSIONS)
@pytest.mark.parametrize(
    "strings",
    [
        (("a", False, False), ("ab", True, False)),
        (("a", False, False), ("雪" * 255, True, False)),
    ],
)
def test_unaligned_utf16_rejected_across_all_versions(hbc, tmp_path, version, strings):
    raw = _build(version=version, strings=strings, align_utf16=False)
    assert _reason(hbc, raw) == "unaligned_utf16"
    path = tmp_path / f"unaligned_v{version}.hbc"
    path.write_bytes(raw)
    worker = importlib.import_module("fxapk_hermes.worker")
    assert worker.inspect_file(str(path)) == {
        "status": "failed",
        "coverage_gap": "unaligned_utf16",
        "endpoint_candidates": [],
    }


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


_LONG = (("x" * 255, False, False),)
_FIRST_OVERFLOW = 0xFF000000
_SECOND_OVERFLOW = 0xFF000002


@pytest.mark.parametrize("version", [98, 99])
@pytest.mark.parametrize(
    ("fields", "reason"),
    [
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
    # Pre-compact paths (v89, v97) still read these synthetic fields without compact-only checks.
    assert hbc.extract_strings(_build(version=89, **fields))
    assert hbc.extract_strings(_build(version=97, **fields))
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
        ({"magic": DELTA_MAGIC}, "unsupported_variant"),
        ({"version": 83}, "unsupported_version"),
        ({"version": 100}, "unsupported_version"),
        ({"version": 101}, "unsupported_version"),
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


def _fake_owned_run(stdout: str) -> OwnedRun:
    return OwnedRun(
        returncode=0,
        stdout=stdout,
        stderr="",
        timed_out=False,
        ownership_complete=True,
        termination_complete=True,
        forced_tree_kill=False,
        reason_codes=(),
    )


def test_inspect_local_preserves_exact_three_key_contract_mocked_subprocess(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    plugin = importlib.import_module("fxapk_hermes.plugin")
    worker = importlib.import_module("fxapk_hermes.worker")

    def _run_in_process(cmd, **_kwargs):
        return _fake_owned_run(json.dumps(worker.inspect_file(cmd[-1])))

    monkeypatch.setattr(plugin, "run_owned", _run_in_process)

    bad = tmp_path / "not_hbc.hbc"
    bad.write_bytes(b"not-hbc!")
    res_bad = plugin.inspect_local(bad)
    assert res_bad == {
        "status": "failed",
        "coverage_gap": "not_hbc",
        "endpoint_candidates": [],
    }
    assert set(res_bad) == {"status", "coverage_gap", "endpoint_candidates"}

    good = tmp_path / "valid_v90.hbc"
    good.write_bytes(
        _build(
            version=90,
            strings=(
                ("https://api.example.test/v1", False, False),
                ("https://192.0.2.10/ping", False, False),
            ),
        )
    )
    res_good = plugin.inspect_local(good)
    assert res_good == {
        "status": "ok",
        "coverage_gap": None,
        "endpoint_candidates": ["api.example.test", "192.0.2.10"],
    }
    assert set(res_good) == {"status", "coverage_gap", "endpoint_candidates"}


@_REQUIRES_INSTALLED_HERMES
def test_inspect_local_preserves_exact_three_key_contract(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    plugin = importlib.import_module("fxapk_hermes.plugin")
    bad = tmp_path / "not_hbc.hbc"
    bad.write_bytes(b"not-hbc!")
    res_bad = plugin.inspect_local(bad)
    assert res_bad == {
        "status": "failed",
        "coverage_gap": "not_hbc",
        "endpoint_candidates": [],
    }
    assert set(res_bad) == {"status", "coverage_gap", "endpoint_candidates"}

    good = tmp_path / "valid_v90.hbc"
    good.write_bytes(
        _build(
            version=90,
            strings=(
                ("https://api.example.test/v1", False, False),
                ("https://192.0.2.10/ping", False, False),
            ),
        )
    )
    res_good = plugin.inspect_local(good)
    assert res_good == {
        "status": "ok",
        "coverage_gap": None,
        "endpoint_candidates": ["api.example.test", "192.0.2.10"],
    }
    assert set(res_good) == {"status", "coverage_gap", "endpoint_candidates"}


def test_rich_worker_extracts_urls_features_and_rejects_templates_and_collisions(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    plugin = importlib.import_module("fxapk_hermes.plugin")
    worker = importlib.import_module("fxapk_hermes.worker")

    syn_jwt = ".".join(["eyJ" + "a" * 10, "b" * 12, "c" * 8])
    syn_hex = "01234567" * 4
    rich_strings = (
        ("https://api.example.test/v1/order?access_token=synthetic&a=1#frag", False, False),
        ("https://api.example.test/v1/token/tok123456789/profile", False, False),
        ("https://api.example.test/v1/access_token=syn_tok_123/info", False, False),
        (f"https://api.example.test/v1/{syn_hex}/data", False, False),
        (f"https://api.example.test/v1/{syn_jwt}/me", False, False),
        # Valid RFC 3986 percent-encoded bytes (%D0, %F0, %20, UTF-8 %E4%B8%AD) and printable Unicode pass:
        ("https://enc.example.test/%D0%BE/a%20file/%F0%9F%98%80", False, False),
        ("https://enc.example.test/v1/search?q=%E4%B8%AD%E6%96%87&name=hello%20a", False, False),
        ("https://enc.example.test/路径/查询?关键词=充值#section", True, False),
        # Control / bidi chars in path or query must be rejected:
        ("https://bad-ctrl.example.test/v1/search?q=bad\x81ctrl", True, False),
        ("https://bad-bidi.example.test/v1/search?q=bad\u202eexe", True, False),
        # Userinfo & ambiguous Unicode/apostrophe/tab authorities must be rejected without host fabrication (Finding 2):
        ("https://user:secret@auth.example.invalid:8443/token#section", False, False),
        ("https://api.example.中国/path", True, False),
        ("https://user.name:密码@real.example.test/path", True, False),
        ("https://api.example'evil.test/path", False, False),
        ("https://api.example。test/path", True, False),
        ("https://api.example\t.evil.test/path", False, False),
        ("https://user.name\t@real.example.test/path", False, False),
        ("wss://ws.example.test/live?channel=main", False, False),
        ("http://198.51.100.25:8080/gate?ver=2", False, False),
        # Boilerplate & placeholder URLs must be rejected (zero truncated prefixes!):
        ("https://www.w3.org/1999/xhtml", False, False),
        ("https://schemas.android.com/apk/res/android", False, False),
        ("https://reactnative.dev/docs/getting-started", False, False),
        ("https://facebook.github.io/react-native/docs", False, False),
        ("http://localhost:8081/index.bundle", False, False),
        ("https://tmpl-dollar.example.test/${env}/v1", False, False),
        ("https://tmpl-mustache.example.test/{{tenant}}/v1", False, False),
        ("https://tmpl-brace.example.test/users/{id}/profile", False, False),
        ("https://tmpl-angle.example.test/<token>/v1", False, False),
        ("https://tmpl-printf.example.test/%s/v1", False, False),
        ("https://tmpl-printf2.example.test/%1$s/%02d/%.2f", False, False),
        ("https://tmpl-qprintf.example.test/v1/item?id=%08x&n=%02d&k=%1$s", False, False),
        ("https://tmpl-qbrace.example.test/v1/item?id=${uid}", False, False),
        ("https://tmpl-qmustache.example.test/v1/item?id={{uid}}", False, False),
        ("https://tmpl-qangle.example.test/v1/item?id=<uid>", False, False),
        ("https://api.example.test/${env}/v1", False, False),
        ("https://api.example.test/{{tenant}}/v1", False, False),
        ("https://long.example.test/" + "a" * 520, False, False),
        # Clean RN features and readable Chinese business cues:
        ("CodePush", False, False),
        ("RNCWebView", False, False),
        ("立即充值", True, False),
        ("钱包提现", True, False),
        ("在线客服", True, False),
        # Noisy / illegal feature cues must be rejected:
        ("星期一", True, False),
        ("客服00000000000", True, False),
        ("<script>立即充值</script>", True, False),
    )
    bundle_v90 = _build(version=90, strings=rich_strings)
    bundle_v97 = _build(
        version=97,
        strings=(
            ("https://edge.example.test/cfg", False, False),
            ("RNDeviceInfo", False, False),
        ),
    )

    # Standalone HBC check
    standalone = tmp_path / "v90.hbc"
    standalone.write_bytes(bundle_v90)
    standalone_res = worker.inspect_file_rich(str(standalone))
    assert standalone_res["status"] == "ok"
    assert standalone_res["coverage_gap"] is None
    assert standalone_res["coverage_gaps"] == []
    assert standalone_res["bytecode_versions"] == [90]
    assert standalone_res["inspected_members"] == ["standalone.hbc"]
    assert standalone_res["member_count"] == 1
    assert len(standalone_res["member_results"]) == 1
    assert standalone_res["member_results"][0]["status"] == "ok"
    assert standalone_res["member_results"][0]["url_count"] == 10
    assert standalone_res["member_results"][0]["host_count"] == 4
    urls = {row["url"]: row for row in standalone_res["url_candidates"]}
    assert set(urls) == {
        "https://api.example.test/v1/order?access_token=synthetic&a=1",
        "https://api.example.test/v1/token/tok123456789/profile",
        "https://api.example.test/v1/access_token=syn_tok_123/info",
        f"https://api.example.test/v1/{syn_hex}/data",
        f"https://api.example.test/v1/{syn_jwt}/me",
        "https://enc.example.test/%D0%BE/a%20file/%F0%9F%98%80",
        "https://enc.example.test/v1/search?q=%E4%B8%AD%E6%96%87&name=hello%20a",
        "https://enc.example.test/路径/查询?关键词=充值",
        "wss://ws.example.test/live?channel=main",
        "http://198.51.100.25:8080/gate?ver=2",
    }
    # Fragments, userinfo, control/bidi chars, and fabricated Unicode/tab hosts never leak!
    assert all("#" not in u and "[redacted]" not in u for u in urls)
    for bad_fabricated in (
        "auth.example.invalid",
        "api.example",
        "user.name",
        "real.example.test",
        "bad-ctrl.example.test",
        "bad-bidi.example.test",
    ):
        assert bad_fabricated not in standalone_res["endpoint_candidates"]
        assert all(row["host"] != bad_fabricated for row in standalone_res["url_candidates"])
    # Explicitly verify template placeholders (in path OR query) never leak truncated prefixes or hosts!
    assert "https://api.example.test/$" not in urls
    assert "https://api.example.test/" not in urls
    for tmpl_host in (
        "tmpl-dollar.example.test",
        "tmpl-mustache.example.test",
        "tmpl-brace.example.test",
        "tmpl-angle.example.test",
        "tmpl-printf.example.test",
        "tmpl-printf2.example.test",
        "tmpl-qprintf.example.test",
        "tmpl-qbrace.example.test",
        "tmpl-qmustache.example.test",
        "tmpl-qangle.example.test",
    ):
        assert tmpl_host not in standalone_res["endpoint_candidates"]
        assert all(tmpl_host not in u for u in urls)
    assert all("user:secret" not in u and "#" not in u for u in urls)
    assert all(
        bad_host not in standalone_res["endpoint_candidates"]
        for bad_host in ("www.w3.org", "schemas.android.com", "reactnative.dev", "facebook.github.io", "localhost")
    )
    assert {"CodePush", "RNCWebView", "立即充值", "钱包提现", "在线客服"} <= set(
        standalone_res["feature_candidates"]
    )
    assert "星期一" not in standalone_res["feature_candidates"]
    assert "客服00000000000" not in standalone_res["feature_candidates"]
    assert all("<script>" not in cue for cue in standalone_res["feature_candidates"])
    # Validator accepts the worker's exact rich payload
    assert plugin._validate_rich_child_payload(json.dumps(standalone_res))["status"] == "ok"

    # APK ZIP archive in-process + mocked run_owned (including unrelated res/ case siblings!)
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("res/a.xml", b"<a/>")
        zf.writestr("res/A.xml", b"<A/>")
        zf.writestr("assets/plain.bundle", b"var plainJs = 1;")
        zf.writestr("assets/index.android.bundle", bundle_v90)
        zf.writestr("assets/sub/secondary.bundle", bundle_v97)
    apk_sha = hashlib.sha256(apk.read_bytes()).hexdigest()

    rich_res = plugin._validate_rich_child_payload(
        json.dumps(worker.inspect_file_rich(str(apk), expected_sha256=apk_sha))
    )
    assert rich_res["status"] == "ok"
    assert rich_res["coverage_gap"] is None
    assert rich_res["bytecode_versions"] == [90, 97]
    assert rich_res["inspected_members"] == [
        "assets/index.android.bundle",
        "assets/sub/secondary.bundle",
    ]
    assert "edge.example.test" in rich_res["endpoint_candidates"]
    assert {"host": "edge.example.test", "member": "assets/sub/secondary.bundle"} in rich_res[
        "host_candidates"
    ]
    assert "RNDeviceInfo" in rich_res["feature_candidates"]

    # Wrong SHA-256 must fail closed
    wrong_sha = "0" * 64 if apk_sha != "0" * 64 else "f" * 64
    mismatch = worker.inspect_file_rich(str(apk), expected_sha256=wrong_sha)
    assert mismatch["status"] == "failed"
    assert mismatch["coverage_gap"] == "sample_sha256_mismatch"
    assert mismatch["url_candidates"] == []
    assert mismatch["endpoint_candidates"] == []

    # Duplicate Hermes members (case collision) must fail closed
    dup_apk = tmp_path / "dup.apk"
    with zipfile.ZipFile(dup_apk, "w") as zf:
        zf.writestr("assets/index.android.bundle", bundle_v90)
        zf.writestr("assets/Index.android.bundle", bundle_v90)
    dup_res = worker.inspect_file_rich(str(dup_apk))
    assert dup_res["status"] == "failed"
    assert dup_res["coverage_gap"] == "apk_zip_duplicate_member"

    # Path collisions involving Hermes candidates (file vs child or file vs parent dir) must fail closed
    child_col_apk = tmp_path / "child_collision.apk"
    with zipfile.ZipFile(child_col_apk, "w") as zf:
        zf.writestr("assets/index.android.bundle", bundle_v90)
        zf.writestr("assets/index.android.bundle/child", b"collision")
    child_col_res = worker.inspect_file_rich(str(child_col_apk))
    assert child_col_res["status"] == "failed"
    assert child_col_res["coverage_gap"] == "apk_zip_path_collision"

    parent_col_apk = tmp_path / "parent_collision.apk"
    with zipfile.ZipFile(parent_col_apk, "w") as zf:
        zf.writestr("assets", b"file-not-dir")
        zf.writestr("assets/index.android.bundle", bundle_v90)
    parent_col_res = worker.inspect_file_rich(str(parent_col_apk))
    assert parent_col_res["status"] == "failed"
    assert parent_col_res["coverage_gap"] == "apk_zip_path_collision"

    # Symlink Hermes member must fail closed
    link_apk = tmp_path / "link.apk"
    with zipfile.ZipFile(link_apk, "w") as zf:
        info = zipfile.ZipInfo("assets/link.hbc")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"target")
    link_res = worker.inspect_file_rich(str(link_apk))
    assert link_res["status"] == "failed"
    assert link_res["coverage_gap"] == "apk_zip_unsupported_member_type"


@_REQUIRES_INSTALLED_HERMES
def test_rich_plugin_isolated_python_subprocess_integration(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    plugin = importlib.import_module("fxapk_hermes.plugin")
    bundle_v90 = _build(
        version=90,
        strings=(
            ("https://api.example.test/v1", False, False),
            ("CodePush", False, False),
        ),
    )
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/index.android.bundle", bundle_v90)
    apk_sha = hashlib.sha256(apk.read_bytes()).hexdigest()

    rich_res = plugin.inspect_local_rich(apk, timeout=30, expected_sha256=apk_sha)
    assert rich_res["status"] == "ok"
    assert rich_res["bytecode_versions"] == [90]
    assert rich_res["endpoint_candidates"] == ["api.example.test"]

    wrong_sha = "0" * 64 if apk_sha != "0" * 64 else "f" * 64
    mismatch = plugin.inspect_local_rich(apk, timeout=30, expected_sha256=wrong_sha)
    assert mismatch["status"] == "failed"
    assert mismatch["coverage_gap"] == "sample_sha256_mismatch"


def test_rich_worker_preserves_failed_skipped_members_all_gaps_and_feature_truncation(
    tmp_path, monkeypatch
):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    valid_a = _build(version=90, strings=(("https://a.example.test/1", False, False),))
    valid_b = _build(version=97, strings=(("https://b.example.test/2", False, False),))
    bad_ver = _build(version=100)
    bad_sha = _build(version=90, corrupt_hash=True)
    extra = _build(version=90, strings=(("https://extra.example.test/5", False, False),))

    apk = tmp_path / "mixed.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/01_valid.hbc", valid_a)
        zf.writestr("assets/02_valid.hbc", valid_b)
        zf.writestr("assets/03_v100.hbc", bad_ver)
        zf.writestr("assets/04_badsha.hbc", bad_sha)
        zf.writestr("assets/05_extra.hbc", extra)

    res = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(apk))))
    assert res["status"] == "partial"
    assert res["member_count"] == 5
    assert res["skipped_members"] == ["assets/05_extra.hbc"]
    assert res["inspected_members"] == ["assets/01_valid.hbc", "assets/02_valid.hbc"]
    assert set(res["coverage_gaps"]) == {
        "hbc_member_limit_exceeded",
        "unsupported_version",
        "file_hash_mismatch",
    }
    by_member = {row["member"]: row for row in res["member_results"]}
    assert by_member["assets/01_valid.hbc"]["status"] == "ok"
    assert by_member["assets/01_valid.hbc"]["coverage_gap"] is None
    assert by_member["assets/02_valid.hbc"]["status"] == "ok"
    assert by_member["assets/02_valid.hbc"]["coverage_gap"] is None
    assert by_member["assets/03_v100.hbc"]["status"] == "failed"
    assert by_member["assets/03_v100.hbc"]["coverage_gap"] == "unsupported_version"
    assert by_member["assets/04_badsha.hbc"]["status"] == "failed"
    assert by_member["assets/04_badsha.hbc"]["coverage_gap"] == "file_hash_mismatch"

    # 65 distinct valid feature cues must degrade to partial + feature_candidate_truncated
    cues = tuple((f"在线充值通道{i}", True, False) for i in range(65))
    feat_hbc = tmp_path / "many_features.hbc"
    feat_hbc.write_bytes(_build(version=90, strings=cues))
    feat_res = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(feat_hbc))))
    assert feat_res["status"] == "partial"
    assert "feature_candidate_truncated" in feat_res["coverage_gaps"]
    assert len(feat_res["feature_candidates"]) == 64


def test_plugin_rich_validator_rejects_spoofed_payloads(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    plugin = importlib.import_module("fxapk_hermes.plugin")
    base = {
        "status": "ok",
        "coverage_gap": None,
        "coverage_gaps": [],
        "bytecode_versions": [90],
        "member_count": 1,
        "inspected_members": ["assets/index.android.bundle"],
        "member_results": [
            {
                "member": "assets/index.android.bundle",
                "status": "ok",
                "bytecode_version": 90,
                "coverage_gap": None,
                "url_count": 1,
                "host_count": 1,
                "feature_count": 1,
            }
        ],
        "skipped_members": [],
        "endpoint_candidates": ["api.example.test"],
        "host_candidates": [
            {"host": "api.example.test", "member": "assets/index.android.bundle"}
        ],
        "url_candidates": [
            {
                "url": "https://api.example.test/v1",
                "host": "api.example.test",
                "member": "assets/index.android.bundle",
            }
        ],
        "feature_candidates": ["CodePush"],
    }
    assert plugin._validate_rich_child_payload(json.dumps(base))["status"] == "ok"
    # Full URLs with query strings and printable non-control Unicode in path/query are valid!
    for valid_url in (
        "https://api.example.test/v1?access_token=synthetic&a=1",
        "https://api.example.test/路径/查询?q=中文&name=hello%20a",
    ):
        ok_override = {
            "url_candidates": [
                {"url": valid_url, "host": "api.example.test", "member": "assets/index.android.bundle"}
            ]
        }
        assert plugin._validate_rich_child_payload(json.dumps(base | ok_override))["status"] == "ok"

    bad_overrides = [
        {"bytecode_versions": [100]},
        {"bytecode_versions": [True]},
        {"member_count": True},
        {"inspected_members": ["../escape.hbc"]},
        {"inspected_members": ["assets/absent.hbc"]},
        {"host_candidates": [{"host": "api.example.test", "member": "../escape.hbc"}]},
        {"host_candidates": [{"host": "api.example.test", "member": "assets/absent.hbc"}]},
        {"url_candidates": [{"url": "https://api.example.test/v1", "host": "api.example.test", "member": "assets/absent.hbc"}]},
        {"url_candidates": [{"url": "https://api.example.test/v1?q=bad\x81ctrl", "host": "api.example.test", "member": "assets/index.android.bundle"}]},
        {"url_candidates": [{"url": "https://api.example.test/v1?q=bad\u202eexe", "host": "api.example.test", "member": "assets/index.android.bundle"}]},
        {"url_candidates": [{"url": "https://api.example.test/v1?q=has space", "host": "api.example.test", "member": "assets/index.android.bundle"}]},
        {"url_candidates": [{"url": "https://api.example.test:99999/v1", "host": "api.example.test", "member": "assets/index.android.bundle"}]},
        {"url_candidates": [{"url": "https://u:p@api.example.test/v1", "host": "api.example.test", "member": "assets/index.android.bundle"}]},
        {"url_candidates": [{"url": "https://api.example.test/v1#frag", "host": "api.example.test", "member": "assets/index.android.bundle"}]},
        {"url_candidates": [{"url": "https://other.example.test/v1", "host": "api.example.test", "member": "assets/index.android.bundle"}]},
        {"member_results": [{**base["member_results"][0], "url_count": 2}]},
        {"member_results": [{**base["member_results"][0], "host_count": 0}]},
        {"coverage_gaps": ["url_candidates_truncated"]},
        {"skipped_members": ["assets/extra.hbc"], "member_count": 2},
        {"feature_candidates": ["<script>"]},
        {"status": "failed", "coverage_gap": "hbc_invalid", "endpoint_candidates": ["api.example.test"]},
    ]
    assert plugin._is_sanitized_url("https://api.example.test/v1?q=\ud800", "api.example.test") is False
    assert plugin._is_sanitized_url("https://api.example.中国/v1", "api.example.中国") is False
    # Red-team audit Finding 1: reject uppercase scheme (cleartext bypass) and forbidden boundary chars | \ < > { }.
    for bad_url in (
        "HTTP://api.example.test/v1",
        "WS://api.example.test/v1",
        "HTTPS://api.example.test/v1",
        "https://api.example.test/v1?a=1|b=2",
        "https://api.example.test/v1\\evil",
        "https://api.example.test/v1/<tag>",
        "https://api.example.test/v1/{id}",
    ):
        assert plugin._is_sanitized_url(bad_url, "api.example.test") is False
    for override in bad_overrides:
        res = plugin._validate_rich_child_payload(json.dumps(base | override))
        assert res["status"] == "failed"
        assert res["coverage_gap"] == "worker_unexpected_shape"
        assert res["endpoint_candidates"] == []
        assert res["url_candidates"] == []
        assert res["feature_candidates"] == []


def test_rich_worker_rejects_tampered_zip_local_header_and_preserves_duplicate_url_provenance(
    tmp_path, monkeypatch
):
    """Findings 3 & 6: local-header consistency check + per-member duplicate URL provenance."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    v89_data = (FIXTURES / "v89.hbc").read_bytes()

    # Finding 3: corrupt local-header CRC32 while Central Directory stays valid.
    bad_crc_apk = tmp_path / "bad_local_crc.apk"
    with zipfile.ZipFile(bad_crc_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/index.android.bundle", v89_data)
    raw = bytearray(bad_crc_apk.read_bytes())
    raw[14] ^= 0xFF  # local header CRC32 byte 0
    bad_crc_apk.write_bytes(bytes(raw))
    bad_res = worker.inspect_file_rich(str(bad_crc_apk))
    assert bad_res["status"] == "failed"
    assert bad_res["coverage_gap"] == "archive_local_header_invalid"
    assert bad_res["endpoint_candidates"] == []
    assert bad_res["url_candidates"] == []

    # Finding 3: corrupt local-header uncompressed size on explicit .hbc member.
    bad_size_apk = tmp_path / "bad_local_size.apk"
    with zipfile.ZipFile(bad_size_apk, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("assets/app.hbc", v89_data)
    raw2 = bytearray(bad_size_apk.read_bytes())
    raw2[22] ^= 0x01  # local header uncompressed size byte 0
    bad_size_apk.write_bytes(bytes(raw2))
    bad_res2 = worker.inspect_file_rich(str(bad_size_apk))
    assert bad_res2["status"] == "failed"
    assert bad_res2["coverage_gap"] == "archive_local_header_invalid"
    assert bad_res2["endpoint_candidates"] == []

    # Finding 6: identical v89 fixture in two HBC members retains per-member URL & host counts/provenance.
    dup_url_apk = tmp_path / "dup_urls.apk"
    with zipfile.ZipFile(dup_url_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/01_a.hbc", v89_data)
        zf.writestr("assets/02_b.hbc", v89_data)
    dup_res = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(dup_url_apk))))
    assert dup_res["status"] == "ok"
    assert dup_res["inspected_members"] == ["assets/01_a.hbc", "assets/02_b.hbc"]
    by_member = {row["member"]: row for row in dup_res["member_results"]}
    assert by_member["assets/01_a.hbc"]["url_count"] == 2
    assert by_member["assets/01_a.hbc"]["host_count"] == 2
    assert by_member["assets/02_b.hbc"]["url_count"] == 2
    assert by_member["assets/02_b.hbc"]["host_count"] == 2
    url_members = {(row["url"], row["member"]) for row in dup_res["url_candidates"]}
    assert url_members == {
        ("https://example.com/w0-b", "assets/01_a.hbc"),
        ("https://fixture.test/w0-b", "assets/01_a.hbc"),
        ("https://example.com/w0-b", "assets/02_b.hbc"),
        ("https://fixture.test/w0-b", "assets/02_b.hbc"),
    }


def _make_encrypted_flag_apk(path: Path, member_name: str, payload: bytes) -> Path:
    """Create a ZIP with general-purpose bit 0 (encrypted) set in local + CD headers."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(member_name, payload)
    raw = bytearray(path.read_bytes())
    raw[6] |= 0x01
    cd_pos = raw.index(b"PK\x01\x02")
    raw[cd_pos + 8] |= 0x01
    path.write_bytes(bytes(raw))
    return path


@pytest.mark.parametrize("member_name", ["assets/index.android.bundle", "assets/extra.hbc"])
def test_encrypted_zip_hermes_member_fails_closed(tmp_path, monkeypatch, member_name):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    enc_apk = _make_encrypted_flag_apk(tmp_path / "enc.apk", member_name, _build(version=90))
    res = worker.inspect_file_rich(str(enc_apk))
    assert res["status"] == "failed"
    assert res["coverage_gap"] == "encrypted_archive_member"
    assert res["bytecode_versions"] == []
    assert res["inspected_members"] == []
    assert res["endpoint_candidates"] == []
    assert res["url_candidates"] == []
    assert res["feature_candidates"] == []

    validated = plugin._validate_rich_child_payload(json.dumps(res))
    assert validated["status"] == "failed"
    assert validated["coverage_gap"] == "encrypted_archive_member"


@_REQUIRES_INSTALLED_HERMES
@pytest.mark.parametrize("member_name", ["assets/index.android.bundle", "assets/extra.hbc"])
def test_encrypted_zip_hermes_member_isolated_subprocess_fails_closed(tmp_path, monkeypatch, member_name):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    plugin = importlib.import_module("fxapk_hermes.plugin")
    enc_apk = _make_encrypted_flag_apk(tmp_path / "enc.apk", member_name, _build(version=90))
    apk_sha = hashlib.sha256(enc_apk.read_bytes()).hexdigest()
    sub_res = plugin.inspect_local_rich(enc_apk, timeout=30, expected_sha256=apk_sha)
    assert sub_res["status"] == "failed"
    assert sub_res["coverage_gap"] == "encrypted_archive_member"
    assert sub_res["endpoint_candidates"] == []
    assert sub_res["url_candidates"] == []
    assert sub_res["feature_candidates"] == []


def test_worker_handles_zip_open_runtime_error_fail_closed(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")

    apk = tmp_path / "normal.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/index.android.bundle", _build(version=90))

    def _boom(*args, **kwargs):
        raise RuntimeError("simulated encrypted/runtime zip failure")

    monkeypatch.setattr(worker, "_peek_zip_member_magic", _boom)
    res = worker.inspect_file_rich(str(apk))
    assert res["status"] == "failed"
    assert res["coverage_gap"] == "archive_decode_failed"
    assert res["endpoint_candidates"] == []
    assert res["url_candidates"] == []
    assert res["feature_candidates"] == []


def test_rich_worker_round3_url_sanitization_hardening(tmp_path, monkeypatch):
    """Findings 1, 8, 9, 11 + cross-branch scheme boundary, noncanonical IPv4, and home.arpa."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    strings = (
        # Finding 1: adjacent single-quoted URLs tokenize independently; second URL userinfo rejected!
        ("https://a.example.test/v1','https://user:secret@b.example.test/v2", False, False),
        # Finding 1: comma-glued multi-URL with embedded scheme rejected (both path and query)!
        ("https://a2.example.test/v1,https://user:secret@b2.example.test/v2", False, False),
        ("https://a3.example.test/v1?x=1,https://user:secret@b3.example.test/v2", False, False),
        # Finding 8: tab followed by whitespace/newline only must not raise IndexError!
        ("https://tab-ws.example.test/v1\t   \n", False, False),
        # PR-R2: static HBC business paths and valid RFC 3986 escapes are preserved verbatim!
        ("https://enc-cred.example.test/v1/access_token%3Dsynthetic/info", False, False),
        ("https://enc-cred.example.test/v1/api_key%253Dsynthetic/data", False, False),
        ("https://enc-ok.example.test/%D0%BE/a%20file", False, False),
        # Finding 11: bare IPv6 URLs without trailing slash preserve closing `]`!
        ("https://[2001:db8::42]", False, False),
        ("[https://[fd00::7]]", False, False),
        # Cross-branch hardening: left-hand scheme boundaries + noncanonical IPv4 + home.arpa!
        ("news://news-host.example.test/group", False, False),
        ("git+https://git-host.example.test/repo", False, False),
        ("x-https://dash-host.example.test/v1", False, False),
        ("https://127.0x1/admin", False, False),
        ("https://10.0x1/cfg", False, False),
        ("https://home.arpa/router", False, False),
        ("https://gw.home.arpa/cfg", False, False),
    )
    hbc_path = tmp_path / "r3_urls.hbc"
    hbc_path.write_bytes(_build(version=90, strings=strings))
    res = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(hbc_path))))
    assert res["status"] == "ok"

    urls = {row["url"] for row in res["url_candidates"]}
    assert urls == {
        "https://a.example.test/v1",
        "https://tab-ws.example.test/v1",
        "https://enc-cred.example.test/v1/access_token%3Dsynthetic/info",
        "https://enc-cred.example.test/v1/api_key%253Dsynthetic/data",
        "https://enc-ok.example.test/%D0%BE/a%20file",
        "https://[2001:db8::42]",
        "https://[fd00::7]",
    }
    assert all("secret" not in u and "[redacted]" not in u for u in urls)
    for rejected_host in (
        "b.example.test",
        "a2.example.test",
        "b2.example.test",
        "a3.example.test",
        "b3.example.test",
        "news-host.example.test",
        "git-host.example.test",
        "dash-host.example.test",
        "127.0x1",
        "10.0x1",
        "home.arpa",
        "gw.home.arpa",
    ):
        assert rejected_host not in res["endpoint_candidates"]
    assert plugin._is_sanitized_host("127.0x1") is False
    assert plugin._is_sanitized_host("10.0x1") is False


def _build_raw_single_entry_zip(
    member_name: str,
    *,
    method: int,
    payload: bytes,
    declared_crc: int,
    declared_comp_size: int,
    declared_uncomp_size: int,
) -> bytes:
    name_bytes = member_name.encode("utf-8")
    local_hdr = struct.pack(
        "<4s5H3L2H",
        b"PK\x03\x04",
        20,
        0,
        method,
        0,
        0,
        declared_crc & 0xFFFFFFFF,
        declared_comp_size,
        declared_uncomp_size,
        len(name_bytes),
        0,
    )
    local_rec = local_hdr + name_bytes + payload
    cd_offset = len(local_rec)
    cd_hdr = struct.pack(
        "<4s6H3L5H2L",
        b"PK\x01\x02",
        20,
        20,
        0,
        method,
        0,
        0,
        declared_crc & 0xFFFFFFFF,
        declared_comp_size,
        declared_uncomp_size,
        len(name_bytes),
        0,
        0,
        0,
        0,
        0,
        0,
    )
    cd_rec = cd_hdr + name_bytes
    eocd = struct.pack(
        "<4s4H2LH",
        b"PK\x05\x06",
        0,
        0,
        1,
        1,
        len(cd_rec),
        cd_offset,
        0,
    )
    return local_rec + cd_rec + eocd


def test_rich_worker_round3_zip_payload_completion_and_directory_preflight(tmp_path, monkeypatch):
    """Findings 2 & 7: reject trailing stored/deflated bytes and spoofed EOCD entry counts."""
    import zlib

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")

    v89_data = (FIXTURES / "v89.hbc").read_bytes()
    v89_crc = zlib.crc32(v89_data) & 0xFFFFFFFF

    # Finding 2a: STORED member with trailing bytes inside declared compress_size (> file_size).
    stored_trailing = _build_raw_single_entry_zip(
        "assets/index.android.bundle",
        method=zipfile.ZIP_STORED,
        payload=v89_data + b"TRAILING_BYTES",
        declared_crc=v89_crc,
        declared_comp_size=len(v89_data) + len(b"TRAILING_BYTES"),
        declared_uncomp_size=len(v89_data),
    )
    p_stored = tmp_path / "stored_trailing.apk"
    p_stored.write_bytes(stored_trailing)
    res_stored = worker.inspect_file_rich(str(p_stored))
    assert res_stored["status"] == "failed"
    assert res_stored["coverage_gap"] == "archive_decode_failed"
    assert res_stored["endpoint_candidates"] == []

    # Finding 2b: DEFLATED member with trailing bytes appended after raw DEFLATE EOF.
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    comp_v89 = co.compress(v89_data) + co.flush()
    deflate_trailing_comp = _build_raw_single_entry_zip(
        "assets/index.android.bundle",
        method=zipfile.ZIP_DEFLATED,
        payload=comp_v89 + b"EXTRA_COMP_TAIL",
        declared_crc=v89_crc,
        declared_comp_size=len(comp_v89) + len(b"EXTRA_COMP_TAIL"),
        declared_uncomp_size=len(v89_data),
    )
    p_def_tail = tmp_path / "deflate_comp_tail.apk"
    p_def_tail.write_bytes(deflate_trailing_comp)
    res_def_tail = worker.inspect_file_rich(str(p_def_tail))
    assert res_def_tail["status"] == "failed"
    assert res_def_tail["coverage_gap"] == "archive_decode_failed"
    assert res_def_tail["endpoint_candidates"] == []

    # Finding 2c: DEFLATED stream encoding valid HBC prefix + extra uncompressed bytes,
    # while headers declare only prefix size & CRC.
    co2 = zlib.compressobj(6, zlib.DEFLATED, -15)
    comp_extended = co2.compress(v89_data + b"EXTRA_PLAIN_BYTES") + co2.flush()
    deflate_extra_plain = _build_raw_single_entry_zip(
        "assets/index.android.bundle",
        method=zipfile.ZIP_DEFLATED,
        payload=comp_extended,
        declared_crc=v89_crc,
        declared_comp_size=len(comp_extended),
        declared_uncomp_size=len(v89_data),
    )
    p_def_plain = tmp_path / "deflate_plain_tail.apk"
    p_def_plain.write_bytes(deflate_extra_plain)
    res_def_plain = worker.inspect_file_rich(str(p_def_plain))
    assert res_def_plain["status"] == "failed"
    assert res_def_plain["coverage_gap"] == "archive_decode_failed"
    assert res_def_plain["endpoint_candidates"] == []

    # Finding 7a: 2-member archive whose EOCD underreports count=1 must fail closed BEFORE ZipFile.
    two_apk = tmp_path / "underreported.apk"
    with zipfile.ZipFile(two_apk, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("assets/01_a.hbc", v89_data)
        zf.writestr("assets/02_b.hbc", v89_data)
    raw_two = bytearray(two_apk.read_bytes())
    eocd_pos = raw_two.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", raw_two, eocd_pos + 8, 1, 1)
    two_apk.write_bytes(bytes(raw_two))
    res_under = worker.inspect_file_rich(str(two_apk))
    assert res_under["status"] == "failed"
    assert res_under["coverage_gap"] == "archive_decode_failed"
    assert res_under["inspected_members"] == []

    # Finding 7b: underreported EOCD exceeding MAX_APK_MEMBERS rejected BEFORE constructing ZipFile.
    three_apk = tmp_path / "over_limit_underreported.apk"
    with zipfile.ZipFile(three_apk, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("assets/1.txt", b"1")
        zf.writestr("assets/2.txt", b"2")
        zf.writestr("assets/3.hbc", v89_data)
    raw_three = bytearray(three_apk.read_bytes())
    eocd_pos3 = raw_three.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", raw_three, eocd_pos3 + 8, 1, 1)
    three_apk.write_bytes(bytes(raw_three))
    monkeypatch.setattr(worker, "MAX_APK_MEMBERS", 2)
    monkeypatch.setattr(
        worker.zipfile,
        "ZipFile",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("ZipFile must not be allocated")),
    )
    res_over = worker.inspect_file_rich(str(three_apk))
    assert res_over["status"] == "failed"
    assert res_over["coverage_gap"] == "apk_member_limit_exceeded"


def test_rich_worker_round3_independent_per_member_feature_counts(tmp_path, monkeypatch):
    """Finding 12: duplicate feature cues across HBC members are counted independently per member."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    bundle = _build(
        version=90,
        strings=(
            ("CodePush", False, False),
            ("立即充值", True, False),
            ("https://shared-feat.example.test/api", False, False),
        ),
    )
    apk = tmp_path / "dup_features.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/01_a.hbc", bundle)
        zf.writestr("assets/02_b.hbc", bundle)
    res = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(apk))))
    assert res["status"] == "ok"
    by_member = {row["member"]: row for row in res["member_results"]}
    assert by_member["assets/01_a.hbc"]["feature_count"] == 2
    assert by_member["assets/02_b.hbc"]["feature_count"] == 2
    assert set(res["feature_candidates"]) == {"CodePush", "立即充值"}


def test_rich_worker_round4_apostrophe_userinfo_encoded_params_and_redirect_query(tmp_path, monkeypatch):
    """P1-1, P1-2, P3-1: apostrophe userinfo rejection, decoded sub-segment credential redaction, redirect queries."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    strings = (
        # P1-1: apostrophe inside userinfo with '_' or ',' must NEVER fabricate authority endpoints!
        ("https://alice.example.test:1234'_ops@real.example.test/v2", False, False),
        ("https://alice.example.test:1234',ops@real.example.test/v2", False, False),
        # P1-1 positive control: adjacent single-quoted URLs still yield clean first URL and reject second userinfo.
        ("'https://a.example.test/v1','https://user:secret@b.example.test/v2'", False, False),
        # PR-R2: static HBC paths are preserved verbatim without [redacted] masking!
        ("https://a.example.test/v1%2Fapi_key%3Dsynthetic/data", False, False),
        ("https://a.example.test/v1;access_token%3Dsynthetic/info", False, False),
        ("https://a.example.test/v1;secret=synthetic123/item", False, False),
        ("https://a.example.test/v1%2Ftoken%2Ftok123456789/profile", False, False),
        # P3-1: legitimate redirect query URL preserves full query while keeping outer host only; path-embedded scheme is rejected!
        ("https://outer.example.test/login?next=https://target.example.test/ok", False, False),
        ("https://outer2.example.test/v1,https://user:secret@b2.example.test/v2", False, False),
    )
    hbc_path = tmp_path / "r4_urls.hbc"
    hbc_path.write_bytes(_build(version=90, strings=strings))
    res = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(hbc_path))))
    assert res["status"] == "ok"

    urls = {row["url"] for row in res["url_candidates"]}
    assert urls == {
        "https://a.example.test/v1",
        "https://a.example.test/v1%2Fapi_key%3Dsynthetic/data",
        "https://a.example.test/v1;access_token%3Dsynthetic/info",
        "https://a.example.test/v1;secret=synthetic123/item",
        "https://a.example.test/v1%2Ftoken%2Ftok123456789/profile",
        "https://outer.example.test/login?next=https://target.example.test/ok",
    }
    for leak in ("alice.example.test", "real.example.test", "b.example.test", "outer2.example.test", "target.example.test"):
        assert leak not in res["endpoint_candidates"]
    assert all("[redacted]" not in u for u in urls)


def _build_conflicting_zip64_apk(path: Path, members: list[tuple[str, bytes]]) -> Path:
    """Build a ZIP where classic EOCD claims count=1 while unconditional ZIP64 claims len(members)."""
    import zlib

    local_parts: list[bytes] = []
    cd_parts: list[bytes] = []
    offset = 0
    for name, payload in members:
        name_b = name.encode("utf-8")
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        local = (
            struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, zipfile.ZIP_STORED, 0, 0, crc, len(payload), len(payload), len(name_b), 0)
            + name_b
            + payload
        )
        cd = (
            struct.pack(
                "<4s6H3L5H2L",
                b"PK\x01\x02", 20, 20, 0, zipfile.ZIP_STORED, 0, 0, crc, len(payload), len(payload),
                len(name_b), 0, 0, 0, 0, 0, offset,
            )
            + name_b
        )
        local_parts.append(local)
        cd_parts.append(cd)
        offset += len(local)
    cd_offset = offset
    cd_blob = b"".join(cd_parts)
    z64_offset = cd_offset + len(cd_blob)
    z64_eocd = struct.pack(
        "<4sQ2H2L4Q",
        b"PK\x06\x06", 44, 45, 45, 0, 0, len(members), len(members), len(cd_blob), cd_offset,
    )
    z64_loc = struct.pack("<4sLQL", b"PK\x06\x07", 0, z64_offset, 1)
    # Classic EOCD deliberately omits 0xFFFF sentinel and reports count=1 while ZIP64 reports len(members).
    classic_eocd = struct.pack(
        "<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(cd_blob), cd_offset, 0,
    )
    path.write_bytes(b"".join(local_parts) + cd_blob + z64_eocd + z64_loc + classic_eocd)
    return path


def _build_overlapping_members_apk(path: Path, hbc_bytes: bytes) -> Path:
    """Build a ZIP whose two CD entries point to overlapping local member byte regions."""
    import zlib

    name1 = b"assets/01_a.hbc"
    name2 = b"assets/02_b.hbc"
    crc = zlib.crc32(hbc_bytes) & 0xFFFFFFFF
    local1 = (
        struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, zipfile.ZIP_STORED, 0, 0, crc, len(hbc_bytes), len(hbc_bytes), len(name1), 0)
        + name1
        + hbc_bytes
    )
    # Both CD records reference offset 0 (identical overlapping local header/payload region).
    cd1 = (
        struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, zipfile.ZIP_STORED, 0, 0, crc, len(hbc_bytes), len(hbc_bytes), len(name1), 0, 0, 0, 0, 0, 0)
        + name1
    )
    cd2 = (
        struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, zipfile.ZIP_STORED, 0, 0, crc, len(hbc_bytes), len(hbc_bytes), len(name2), 0, 0, 0, 0, 0, 0)
        + name2
    )
    cd_blob = cd1 + cd2
    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 2, 2, len(cd_blob), len(local1), 0)
    path.write_bytes(local1 + cd_blob + eocd)
    return path


def test_rich_worker_round4_zip64_conflict_overlap_and_large_deflate_preview(tmp_path, monkeypatch):
    """P1-3, P2-1, P2-2: reject conflicting ZIP64 pre-allocation, reject member overlaps, detect >64KiB deflate magic."""
    import zlib
    from fxapk.core import hermes_analysis

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    v89_data = (FIXTURES / "v89.hbc").read_bytes()

    # P1-3: Conflicting classic (count=1) vs ZIP64 (count=3) must fail closed BEFORE ZipFile allocation.
    z64_apk = _build_conflicting_zip64_apk(
        tmp_path / "conflict_z64.apk",
        [("assets/1.txt", b"a"), ("assets/2.txt", b"b"), ("assets/3.hbc", v89_data)],
    )
    monkeypatch.setattr(worker, "MAX_APK_MEMBERS", 2)
    monkeypatch.setattr(hermes_analysis, "MAX_APK_MEMBERS", 2)
    monkeypatch.setattr(
        worker.zipfile,
        "ZipFile",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("worker ZipFile must not allocate")),
    )
    monkeypatch.setattr(
        hermes_analysis.zipfile,
        "ZipFile",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("core ZipFile must not allocate")),
    )
    res_z64 = worker.inspect_file_rich(str(z64_apk))
    assert res_z64["status"] == "failed"
    assert res_z64["coverage_gap"] == "archive_decode_failed"
    assert hermes_analysis.apk_has_hermes_member(z64_apk) is False
    monkeypatch.undo()
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))

    # P2-1: Overlapping member regions must be rejected fail-closed with apk_zip_member_overlap.
    overlap_apk = _build_overlapping_members_apk(tmp_path / "overlap.apk", v89_data)
    res_ov = worker.inspect_file_rich(str(overlap_apk))
    assert res_ov["status"] == "failed"
    assert res_ov["coverage_gap"] == "apk_zip_member_overlap"
    assert res_ov["endpoint_candidates"] == []

    # P2-2: Valid DEFLATE bundle needing >64 KiB compressed empty sync blocks before emitting 8-byte magic.
    # Each empty stored DEFLATE block with BFINAL=0 is 5 bytes (0x00, 0x00, 0x00, 0xff, 0xff); 14000 blocks = 70 KiB.
    empty_sync_prefix = b"\x00\x00\x00\xff\xff" * 14000
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    comp_v89 = empty_sync_prefix + co.compress(v89_data) + co.flush()
    assert len(comp_v89) > 65536
    # Verify our raw DEFLATE stream really decompresses cleanly to v89_data.
    assert zlib.decompress(comp_v89, -15) == v89_data

    # Pack both an ordinary .hbc member and the >64KiB-preview DEFLATE bundle into one valid APK.
    name_hbc = b"assets/01_plain.hbc"
    name_bun = b"assets/sub/padded.bundle"
    other_hbc = _build(version=90, strings=(("https://plain-hbc.example.test/v1", False, False),))
    crc_other = zlib.crc32(other_hbc) & 0xFFFFFFFF
    crc_v89 = zlib.crc32(v89_data) & 0xFFFFFFFF
    loc1 = (
        struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, zipfile.ZIP_STORED, 0, 0, crc_other, len(other_hbc), len(other_hbc), len(name_hbc), 0)
        + name_hbc
        + other_hbc
    )
    loc2 = (
        struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, zipfile.ZIP_DEFLATED, 0, 0, crc_v89, len(comp_v89), len(v89_data), len(name_bun), 0)
        + name_bun
        + comp_v89
    )
    cd1 = (
        struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, zipfile.ZIP_STORED, 0, 0, crc_other, len(other_hbc), len(other_hbc), len(name_hbc), 0, 0, 0, 0, 0, 0)
        + name_hbc
    )
    cd2 = (
        struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, zipfile.ZIP_DEFLATED, 0, 0, crc_v89, len(comp_v89), len(v89_data), len(name_bun), 0, 0, 0, 0, 0, len(loc1))
        + name_bun
    )
    cd_blob = cd1 + cd2
    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 2, 2, len(cd_blob), len(loc1) + len(loc2), 0)
    padded_apk = tmp_path / "padded_deflate.apk"
    padded_apk.write_bytes(loc1 + loc2 + cd_blob + eocd)

    res_pad = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(padded_apk))))
    assert res_pad["status"] == "ok"
    assert res_pad["member_count"] == 2
    assert res_pad["inspected_members"] == ["assets/01_plain.hbc", "assets/sub/padded.bundle"]
    assert "fixture.test" in res_pad["endpoint_candidates"]
    assert "plain-hbc.example.test" in res_pad["endpoint_candidates"]
    assert hermes_analysis.list_hermes_candidate_members(padded_apk, limit=None) == [
        "assets/01_plain.hbc",
        "assets/sub/padded.bundle",
    ]


def test_round5_pr_r2_preserves_verbatim_paths_queries_and_embedded_query_peeling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR-R2: static HBC paths & query strings stay verbatim; embedded query prose wrappers peel cleanly."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    hbc = tmp_path / "r2_full_urls.hbc"
    hbc.write_bytes(
        _build(
            version=90,
            strings=(
                ("https://a.example.test/v1%2Fapi_key%3Dtest%2Ftoken/tok123456789/profile", False, False),
                ("https://b.example.test/token/tok987654321/profile?q=%E4%B8%AD%E6%96%87&x=hello%20a#frag", False, False),
                ("https://c.example.test/v1/item?flag=1!", False, False),
                ("See (https://d.example.test/v1/item?flag=1).", False, False),
                ("Visit https://e.example.test/v1/item?q=中文. Next", True, False),
                ("<https://f.example.test/v1/item?id=42>", False, False),
                ("https://g.example.test:8443/v1/item?a=1#frag", False, False),
                ("https://[::ffff:198.51.100.9]:8080/v1/mapped?k=1", False, False),
            ),
        )
    )
    res = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(hbc))))
    assert res["status"] == "ok"
    urls = {row["host"]: row["url"] for row in res["url_candidates"]}
    assert urls["a.example.test"] == "https://a.example.test/v1%2Fapi_key%3Dtest%2Ftoken/tok123456789/profile"
    assert urls["b.example.test"] == "https://b.example.test/token/tok987654321/profile?q=%E4%B8%AD%E6%96%87&x=hello%20a"
    assert urls["c.example.test"] == "https://c.example.test/v1/item?flag=1!"
    assert urls["d.example.test"] == "https://d.example.test/v1/item?flag=1"
    assert urls["e.example.test"] == "https://e.example.test/v1/item?q=中文"
    assert urls["f.example.test"] == "https://f.example.test/v1/item?id=42"
    assert urls["g.example.test"] == "https://g.example.test:8443/v1/item?a=1"
    assert urls["::ffff:198.51.100.9"] == "https://[::ffff:198.51.100.9]:8080/v1/mapped?k=1"
    assert "[redacted]" not in json.dumps(res)


def test_pr_r2_redteam_query_glue_nested_userinfo_boilerplate_and_authority_continuations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR-R2 Red-Team Findings 2 & 4: pipe split, query scheme allowlist, nested userinfo, IPv4-mapped boilerplate, %0d/%0D, bare-auth continuation."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    strings = (
        # Pipe-separated URLs tokenize cleanly (matching Flutter aot_unicode.py).
        ("https://pipe-a.example.test/v1?k=1|https://pipe-b.example.test/v2?m=2", False, False),
        # Legitimate redirect query URL (clean key=https:// without @) passes; nested userinfo rejected!
        ("https://redir-ok.example.test/login?a=1&next=https://target.example.test/ok", False, False),
        ("https://redir-userinfo.example.test/login?next=https://user:pass@target.example.test/ok", False, False),
        # Multi-URL glue in query (CJK prose punctuation, &, ), digit, ftp) must fail closed!
        ("https://glue-cjk1.example.test/v1?x=1，https://evil.example.test/v2", True, False),
        ("https://glue-cjk2.example.test/v1?x=1；https://evil.example.test/v2", True, False),
        ("https://glue-cjk3.example.test/v1?x=1、https://evil.example.test/v2", True, False),
        ("https://glue-cjk4.example.test/v1?x=1。https://evil.example.test/v2", True, False),
        ("https://glue-amp.example.test/v1?x=1&https://evil.example.test/v2", False, False),
        ("https://glue-paren.example.test/v1?x=(1)https://evil.example.test/v2", False, False),
        ("https://glue-digit.example.test/v1?x=1https://evil.example.test/v2", False, False),
        ("https://glue-ftp.example.test/v1?x=1,ftp://evil.example.test/v2", False, False),
        # IPv4-mapped boilerplate hosts (dotted and hex form) must be blocked!
        ("https://[::ffff:127.0.0.1]/admin", False, False),
        ("https://[::ffff:7f00:1]/admin", False, False),
        ("https://[::ffff:0.0.0.0]/zero", False, False),
        ("https://[::ffff:10.0.2.2]/emu", False, False),
        # Case-consistent control-byte %0d / %0D rejection!
        ("https://ctrl-lower.example.test/v1?x=a%0db", False, False),
        ("https://ctrl-upper.example.test/v1?x=a%0Db", False, False),
        # Bare authority followed by \, ^, or control whitespace \x0b..\x85 rejected!
        ("https://auth-bs.example.test\\user@real.example.test/v1", False, False),
        ("https://auth-caret.example.test^user@real.example.test/v1", False, False),
        ("https://auth-vt.example.test\x0buser@real.example.test/v1", False, False),
        ("https://auth-ff.example.test\x0cuser@real.example.test/v1", False, False),
        ("https://auth-nel.example.test\x85user@real.example.test/v1", True, False),
    )
    hbc = tmp_path / "r2_redteam_audit.hbc"
    hbc.write_bytes(_build(version=90, strings=strings))
    res = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(hbc))))
    assert res["status"] == "ok"
    urls = {row["url"] for row in res["url_candidates"]}
    assert urls == {
        "https://pipe-a.example.test/v1?k=1",
        "https://pipe-b.example.test/v2?m=2",
        "https://redir-ok.example.test/login?a=1&next=https://target.example.test/ok",
    }
    assert set(res["endpoint_candidates"]) == {
        "pipe-a.example.test",
        "pipe-b.example.test",
        "redir-ok.example.test",
    }
    assert worker._has_template_placeholder("a%0db") is True
    assert worker._has_template_placeholder("a%0Db") is True
    assert worker._has_template_placeholder("a%20b") is False
    assert worker._is_boilerplate_host("::ffff:127.0.0.1") is True
    assert worker._is_boilerplate_host("::ffff:0.0.0.0") is True
    assert worker._is_boilerplate_host("::ffff:10.0.2.2") is True
    assert worker._is_boilerplate_host("::ffff:198.51.100.9") is False


def test_round5_legacy_inspect_rejects_apostrophe_userinfo_continuation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round-5 Partial P1-1: legacy host-only inspect_file applies the same apostrophe userinfo continuation guard."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")

    hbc = tmp_path / "r5_legacy_userinfo.hbc"
    hbc.write_bytes(
        _build(
            version=90,
            strings=(
                ("https://alice.example.test:1234'_ops@real.example.test/v2", False, False),
                ("'https://good.example.test/v1','https://user:secret@bad.example.test/v2'", False, False),
                ("https://clean.example.test/ok", False, False),
            ),
        )
    )
    res = worker.inspect_file(str(hbc))
    assert set(res.keys()) == {"status", "coverage_gap", "endpoint_candidates"}
    assert res["status"] == "ok"
    assert "alice.example.test" not in res["endpoint_candidates"]
    assert "bad.example.test" not in res["endpoint_candidates"]
    assert "good.example.test" in res["endpoint_candidates"]
    assert "clean.example.test" in res["endpoint_candidates"]


def test_round5_preflight_eocd_matches_cpython_single_rfind_before_zipfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round-5 P1-3: trailing EOCD in comment must fail closed BEFORE ZipFile allocates its 3-member CD."""
    import zlib

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    from fxapk.core import hermes_analysis

    v89_data = (FIXTURES / "v89.hbc").read_bytes()
    entries = [("assets/1.txt", b"a"), ("assets/2.txt", b"b"), ("assets/3.hbc", v89_data)]
    locals_blob = bytearray()
    cds: list[bytes] = []
    for name, payload in entries:
        nb = name.encode("utf-8")
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        off = len(locals_blob)
        locals_blob.extend(
            struct.pack(
                "<4s5H3L2H", b"PK\x03\x04", 20, 0, zipfile.ZIP_STORED, 0, 0, crc, len(payload), len(payload), len(nb), 0
            )
            + nb
            + payload
        )
        cds.append(
            struct.pack(
                "<4s6H3L5H2L",
                b"PK\x01\x02", 20, 20, 0, zipfile.ZIP_STORED, 0, 0, crc, len(payload), len(payload), len(nb), 0, 0, 0, 0, 0, off,
            )
            + nb
        )

    # Place a 1-member CD followed by a 3-member CD; eocd1 covers eocd3+JUNK inside its comment.
    # CPython zipfile._EndRecData runs rfind ONCE and selects eocd3 (ignoring trailing JUNK),
    # allocating 3 ZipInfo entries!
    cd1_offset = len(locals_blob)
    cd1 = cds[0]
    cd3_offset = cd1_offset + len(cd1)
    cd3 = b"".join(cds)
    eocd3 = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 3, 3, len(cd3), cd3_offset, 0)
    trailing_junk = b"JUNK"
    comment_for_eocd1 = cd3 + eocd3 + trailing_junk
    eocd1 = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(cd1), cd1_offset, len(comment_for_eocd1))
    crafted = bytes(locals_blob) + cd1 + eocd1 + comment_for_eocd1

    apk = tmp_path / "eocd_split.apk"
    apk.write_bytes(crafted)

    # Confirm CPython's ZipFile genuinely selects the trailing 3-member EOCD.
    with zipfile.ZipFile(apk, "r") as zf:
        assert len(zf.infolist()) == 3

    expected_sha = hashlib.sha256(crafted).hexdigest()
    monkeypatch.setattr(worker, "MAX_APK_MEMBERS", 2)
    monkeypatch.setattr(hermes_analysis, "MAX_APK_MEMBERS", 2)
    monkeypatch.setattr(
        worker.zipfile,
        "ZipFile",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("worker ZipFile must not allocate")),
    )
    monkeypatch.setattr(
        hermes_analysis.zipfile,
        "ZipFile",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("core ZipFile must not allocate")),
    )

    res = worker.inspect_file_rich(str(apk))
    assert res["status"] == "failed"
    assert res["coverage_gap"] == "archive_decode_failed"
    assert hermes_analysis.apk_has_hermes_member(apk) is False
    cands, scan_err = hermes_analysis.scan_hermes_candidates_verified(apk, expected_sha256=expected_sha)
    assert cands is None
    assert scan_err == "archive_directory_invalid"


def test_pr392_plain_js_case_duplicate_bundles_do_not_abort_valid_hbc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR #392 Finding 4: non-HBC plain-JS .bundle case duplicates must not abort valid HBC extraction."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    plugin = importlib.import_module("fxapk_hermes.plugin")

    v89_data = (FIXTURES / "v89.hbc").read_bytes()

    # Valid HBC feature.bundle + two case-folded plain-JS .bundle files -> must succeed and parse feature.bundle!
    apk_ok = tmp_path / "plain_case_dup.apk"
    with zipfile.ZipFile(apk_ok, "w") as zf:
        zf.writestr("assets/feature.bundle", v89_data)
        zf.writestr("assets/plain.bundle", b"var plainLower = 1;")
        zf.writestr("assets/Plain.bundle", b"var plainUpper = 2;")
    res_ok = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(apk_ok))))
    assert res_ok["status"] == "ok"
    assert res_ok["coverage_gap"] is None
    assert res_ok["inspected_members"] == ["assets/feature.bundle"]
    assert "fixture.test" in res_ok["endpoint_candidates"]

    # Case-folded collision involving an ACTUAL HBC bundle (HBC vs plain JS) MUST still fail closed!
    apk_hbc_vs_plain = tmp_path / "hbc_vs_plain_case.apk"
    with zipfile.ZipFile(apk_hbc_vs_plain, "w") as zf:
        zf.writestr("assets/feature.bundle", v89_data)
        zf.writestr("assets/Feature.bundle", b"var decoyPlain = 1;")
    res_mixed = worker.inspect_file_rich(str(apk_hbc_vs_plain))
    assert res_mixed["status"] == "failed"
    assert res_mixed["coverage_gap"] == "apk_zip_duplicate_member"
    assert res_mixed["endpoint_candidates"] == []

    # Duplicate case-folded HBC bundles MUST still fail closed!
    apk_hbc_dup = tmp_path / "hbc_case_dup.apk"
    with zipfile.ZipFile(apk_hbc_dup, "w") as zf:
        zf.writestr("assets/feature.bundle", v89_data)
        zf.writestr("assets/Feature.bundle", v89_data)
    res_dup = worker.inspect_file_rich(str(apk_hbc_dup))
    assert res_dup["status"] == "failed"
    assert res_dup["coverage_gap"] == "apk_zip_duplicate_member"
    assert res_dup["endpoint_candidates"] == []
