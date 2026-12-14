"""Independent Red-Team Adversarial Audit & Regression Suite for pre-v2.6.0.

Covers stacked commits:
- Branch 1 (b1 / ad1fe75): proctree.py, parser_worker.py, snapshot.py, apk.py,
  axml_stream.py, apk_sig_verify.py
- Branch 2 (b2 / b6a84ce): fxapk-hermes (hbc.py, worker.py, plugin.py),
  hermes_analysis.py, leads.py, models.py, classify.py
- Branch 3 (b3 / 65a0e16): fxapk-flutter (aot_unicode.py, plugin.py),
  flutter_analysis.py, classify.py, sideload_correlator.py

Every test asserts the REQUIRED secure / fail-closed / zero-FP invariant.
All inputs are constructed synthetically in tmp_path using only reserved test
domains (.test, .invalid, example.com) and RFC 5737 TEST-NET IP ranges.
"""

from __future__ import annotations

import functools
import hashlib
import importlib
import io
import json
import os
import random
import stat
import struct
import subprocess
import sys
import threading
import time
import tracemalloc
import zipfile
import zlib
from pathlib import Path
from typing import Any

import psutil
import pytest

from fxapk.analyzers.classify import classify_app
from fxapk.core import apk as apk_mod
from fxapk.core import parser_worker
from fxapk.core.apk import (
    _analyzer_file_read_scope,
    _build_streaming_apk,
    _install_bounded_zip_extract_shim,
    _silence_androguard_logging,
)
from fxapk.core.apk_sig_verify import verify_apk_v2_v3_signature
from fxapk.core.axml_stream import (
    AXML_NO_INDEX,
    AmbiguousManifestError,
    AxmlStreamError,
    BytesSliceStream,
    ManifestSizeExceededError,
    ZipSliceStream,
    parse_axml_manifest_identity,
    parse_axml_to_etree,
)
from fxapk.core.enrichment import _enrichment_targets
from fxapk.core.hermes_analysis import apk_has_hermes_member, run_hermes_stage
from fxapk.core.leads import build_endpoint_leads, quarantine_reference_only_leads
from fxapk.core.models import (
    ADVICE_INVESTIGATE,
    ADVICE_REVIEW,
    DOWNGRADE_EVIDENCE_SCOPE,
    AnalysisConfig,
    ComponentSet,
    Confidence,
    Endpoint,
    Evidence,
    Report,
    has_case_evidence,
)
from fxapk.core.parser_limits import ParserLimits
from fxapk.core.proctree import OwnedProcessSession
from fxapk.core.sideload_correlator import assess_sideload
from fxapk.core.sideload_trust import (
    MODEL_SCOPE_POLICY,
    TRUSTED_BASELINE_SCHEMA,
    TrustedSignerBaseline,
    TrustedSignerEntry,
)
from fxapk.core.snapshot import SnapshotContext
from tests.test_sideload_m1_trust_gate import _make_key_and_cert, _sign_zip_v2_v3

# ---------------------------------------------------------------------------
# Shared synthetic builders (purely offline, zero external fixtures)
# ---------------------------------------------------------------------------

_WORKTREE_ROOT = Path(__file__).resolve().parents[1]
_HERMES_SRC = str(_WORKTREE_ROOT / "plugins" / "fxapk-hermes" / "src")
_FLUTTER_SRC = str(_WORKTREE_ROOT / "plugins" / "fxapk-flutter" / "src")


@functools.lru_cache(maxsize=1)
def _hermes_worker_installed_isolated() -> bool:
    """Return True iff `python -I -m fxapk_hermes.worker` can import in isolated mode."""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", "import fxapk_hermes.worker"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=10,
    )
    return proc.returncode == 0


def _import_hermes(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.syspath_prepend(_HERMES_SRC)
    return (
        importlib.import_module("fxapk_hermes.hbc"),
        importlib.import_module("fxapk_hermes.worker"),
        importlib.import_module("fxapk_hermes.plugin"),
    )


def _import_flutter_aot(monkeypatch: pytest.MonkeyPatch):
    """Import only the pure-stdlib AOT parser (no optional elftools dependency)."""
    monkeypatch.syspath_prepend(_FLUTTER_SRC)
    return importlib.import_module("fxapk_flutter.aot_unicode")


def _make_simple_apk(path: Path, members: dict[str, bytes], *, compress: int = zipfile.ZIP_STORED) -> str:
    with zipfile.ZipFile(path, "w", compression=compress) as zf:
        if "AndroidManifest.xml" not in members:
            zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.redteam"/>')
        for name, data in members.items():
            zf.writestr(name, data)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_snapshot_ctx(
    apk_path: Path,
    digest: str,
    limits: ParserLimits,
    members: dict[str, bytes],
) -> SnapshotContext:
    return SnapshotContext(
        package_name="com.example.redteam",
        manifest_xml="",
        platform="android",
        config=AnalysisConfig(online=False),
        apk_path=str(apk_path),
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=list(members),
        native_libs=[],
        certificates=[],
        files={},
        sample_sha256=digest,
        parser_limits=limits.to_dict(),
        parser_execution={"status": "completed_under_limits"},
        declared_sizes={name: len(data) for name, data in members.items()},
        hiddenapi_relaxation={},
    )


def _forge_same_crc32(prefix: bytes, target_crc: int) -> bytes:
    """Append 4 bytes to prefix so zlib.crc32(prefix + suffix) == target_crc."""
    target = target_crc & 0xFFFFFFFF
    base = zlib.crc32(prefix + b"\x00\x00\x00\x00") & 0xFFFFFFFF
    diff = base ^ target
    basis = [
        (zlib.crc32(prefix + (1 << bit).to_bytes(4, "little")) & 0xFFFFFFFF) ^ base
        for bit in range(32)
    ]
    mat: list[list[int]] = []
    for row in range(32):
        mask = 0
        for col in range(32):
            if (basis[col] >> row) & 1:
                mask |= 1 << col
        mat.append([mask, (diff >> row) & 1])
    pivots: dict[int, int] = {}
    used_rows: set[int] = set()
    for col in range(32):
        piv = next(r for r in range(32) if r not in used_rows and ((mat[r][0] >> col) & 1))
        pivots[col] = piv
        used_rows.add(piv)
        for r in range(32):
            if r != piv and ((mat[r][0] >> col) & 1):
                mat[r][0] ^= mat[piv][0]
                mat[r][1] ^= mat[piv][1]
    sol = 0
    for col, piv in pivots.items():
        if mat[piv][1]:
            sol |= 1 << col
    out = prefix + sol.to_bytes(4, "little")
    assert (zlib.crc32(out) & 0xFFFFFFFF) == target
    return out


# ---- AXML binary builders -------------------------------------------------


def _axml_chunk(ctype: int, header_body: bytes, payload: bytes) -> bytes:
    hdr_size = 8 + len(header_body)
    return struct.pack("<HHI", ctype, hdr_size, hdr_size + len(payload)) + header_body + payload


def _axml_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    char_len = len(text.encode("utf-16-le")) // 2
    out = bytearray()
    if char_len >= 0x80:
        out.extend([((char_len >> 8) & 0x7F) | 0x80, char_len & 0xFF])
    else:
        out.append(char_len)
    if len(raw) >= 0x80:
        out.extend([((len(raw) >> 8) & 0x7F) | 0x80, len(raw) & 0xFF])
    else:
        out.append(len(raw))
    out.extend(raw)
    out.append(0)
    return bytes(out)


def _axml_utf16(text: str) -> bytes:
    raw = text.encode("utf-16-le")
    char_len = len(raw) // 2
    if char_len >= 0x8000:
        prefix = struct.pack("<HH", ((char_len >> 16) & 0x7FFF) | 0x8000, char_len & 0xFFFF)
    else:
        prefix = struct.pack("<H", char_len)
    return prefix + raw + b"\x00\x00"


def _axml_pool(strings: list[str], *, utf16: bool = False, raw_overrides: dict[int, bytes] | None = None) -> bytes:
    sdata = bytearray()
    offsets: list[int] = []
    overrides = raw_overrides or {}
    for idx, text in enumerate(strings):
        offsets.append(len(sdata))
        if idx in overrides:
            sdata.extend(overrides[idx])
        else:
            sdata.extend(_axml_utf16(text) if utf16 else _axml_utf8(text))
    while len(sdata) % 4:
        sdata.append(0)
    off_table = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = 28 + len(off_table)
    flags = 0 if utf16 else 0x0100
    body = struct.pack("<IIIII", len(strings), 0, flags, strings_start, 0)
    return _axml_chunk(0x0001, body, off_table + bytes(sdata))


def _axml_start_elem(
    name_idx: int,
    attrs: list[tuple[int, int, int, int, int]] | None = None,
    *,
    ns_idx: int = AXML_NO_INDEX,
) -> bytes:
    attr_list = attrs or []
    attr_blob = b"".join(
        struct.pack("<IIIHBBI", a_ns, a_name, a_raw, 8, 0, a_type, a_data)
        for a_ns, a_name, a_raw, a_type, a_data in attr_list
    )
    node_hdr = struct.pack("<II", 1, AXML_NO_INDEX)
    ext = struct.pack("<IIHHHHHH", ns_idx, name_idx, 20, 20, len(attr_list), 0, 0, 0)
    return _axml_chunk(0x0102, node_hdr, ext + attr_blob)


def _axml_end_elem(name_idx: int, *, ns_idx: int = AXML_NO_INDEX) -> bytes:
    return _axml_chunk(0x0103, struct.pack("<II", 1, AXML_NO_INDEX), struct.pack("<II", ns_idx, name_idx))


def _axml_wrap(body: bytes, *, trailing: bytes = b"") -> bytes:
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body + trailing


def _signed_apk_with_raw_manifest(
    comp_payload: bytes,
    *,
    declared_uncomp_size: int,
    crc32: int,
    compress_type: int = zipfile.ZIP_DEFLATED,
    common_name: str = "Synthetic Vendor Release",
) -> bytes:
    """Build a v2-signed APK whose AndroidManifest.xml uses an arbitrary pre-compressed payload."""
    name = b"AndroidManifest.xml"
    lh = (
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            compress_type,
            0,
            0,
            crc32 & 0xFFFFFFFF,
            len(comp_payload),
            declared_uncomp_size,
            len(name),
            0,
        )
        + name
        + comp_payload
    )
    dex_name = b"classes.dex"
    dex_body = b"dex\n035\x00" + b"synthetic" * 8
    dex_crc = zlib.crc32(dex_body) & 0xFFFFFFFF
    lh2_off = len(lh)
    lh2 = (
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            dex_crc,
            len(dex_body),
            len(dex_body),
            len(dex_name),
            0,
        )
        + dex_name
        + dex_body
    )
    cd_off = len(lh) + len(lh2)
    cd1 = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            compress_type,
            0,
            0,
            crc32 & 0xFFFFFFFF,
            len(comp_payload),
            declared_uncomp_size,
            len(name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + name
    )
    cd2 = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            dex_crc,
            len(dex_body),
            len(dex_body),
            len(dex_name),
            0,
            0,
            0,
            0,
            0,
            lh2_off,
        )
        + dex_name
    )
    cd = cd1 + cd2
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(cd), cd_off, 0)
    raw_zip = lh + lh2 + cd + eocd
    key, cert_der, _ = _make_key_and_cert(kind="rsa", common_name=common_name)
    return _sign_zip_v2_v3(raw_zip, key, cert_der, include_v2=True)


# ---- Hermes HBC binary builder --------------------------------------------


_HBC_MAGIC = 0x1F1903C103BC1FC6
_HBC_DELTA_MAGIC = _HBC_MAGIC ^ 0xFFFF_FFFF_FFFF_FFFF


def _hbc_layout(version: int) -> tuple[int, int, bool]:
    if version <= 86:
        return 16, 16, False
    if version <= 96:
        return 16, 18, False
    if version == 97:
        return 12, 18, False
    return 12, 19, True


def _build_hbc(
    *,
    version: int = 90,
    magic: int = _HBC_MAGIC,
    strings: tuple[tuple[str, bool, bool], ...] = (
        ("https://api.redteam.test/v1", False, False),
        ("充值通道", True, False),
    ),
    align_utf16: bool = True,
    small: list[int] | None = None,
    overflow_table: list[tuple[int, int]] | None = None,
    storage: bytes | None = None,
    header_patch: dict[int, int] | None = None,
    flip_footer_bit: int | None = None,
) -> bytes:
    blob = bytearray()
    entries: list[int] = []
    overflow: list[tuple[int, int]] = []
    for text, utf16, _ident in strings:
        if utf16 and align_utf16 and len(blob) % 2:
            blob.append(0)
        raw = text.encode("utf-16-le" if utf16 else "utf-8")
        units = len(raw) // 2 if utf16 else len(raw)
        if units < 0xFF:
            entries.append(int(utf16) | (len(blob) << 1) | (units << 24))
        else:
            entries.append(int(utf16) | (len(overflow) << 1) | (0xFF << 24))
            overflow.append((len(blob), units))
        blob += raw
    entries = entries if small is None else small
    overflow = overflow if overflow_table is None else overflow_table
    blob = bytearray(blob if storage is None else storage)
    blob += b"\x00" * (-len(blob) % 4)
    identifiers = sum(1 for *_, ident in strings if ident)
    runs = ((identifiers, 1 << 31), (len(entries) - identifiers, 0))
    kinds = [count | kind for count, kind in runs if count]
    function_count = 2
    func_hdr_sz, dbg_idx, compact = _hbc_layout(version)
    body = bytes(func_hdr_sz * function_count)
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
    fields[dbg_idx] = debug_offset
    for idx, val in (header_patch or {}).items():
        fields[idx] = val
    header = struct.pack("<QI20s20I16x", magic, version, b"\x22" * 20, *fields)
    content = header + body
    digest = bytearray(hashlib.sha1(content).digest())
    if flip_footer_bit is not None:
        digest[flip_footer_bit // 8] ^= 1 << (flip_footer_bit % 8)
    return content + bytes(digest)


# ---- Dart AOT ELF builder -------------------------------------------------


def _dart_num(value: int, *, signed: bool = False) -> bytes:
    parts = bytearray()
    limit = 64 if signed else 128
    while not -limit <= value < limit:
        parts.append(value & 127)
        value >>= 7
    parts.append(value + (192 if signed else 128))
    return bytes(parts)


def _build_dart_aot_elf(strings: list[tuple[bytes, bool]]) -> bytes:
    """Build a valid verified ARM64 Dart 3.10.9 AOT ELF with arbitrary canonical strings."""
    snapshot = b"1ce86630892e2dca9a8543fdb8ed8e22"
    flags = (
        b"product no-code_comments no-dwarf_stack_traces_mode dedup_instructions "
        b"no-tsan no-msan no-shared_data arm64 android compressed-pointers\0"
    )
    encoded_lengths: list[int] = []
    fill_parts = bytearray()
    for payload, is_wide in strings:
        units = len(payload) // 2 if is_wide else len(payload)
        encoded = (units << 1) | (1 if is_wide else 0)
        encoded_lengths.append(encoded)
        fill_parts.extend(_dart_num(encoded))
        fill_parts.extend(payload)

    count = len(strings)
    buckets = 1
    while buckets <= count + 2:
        buckets <<= 1
    table_bytes = bytearray(_dart_num(buckets + 2) + _dart_num(0))
    table_bytes.extend(b"\x80" * count)

    def make_tag(cid: int, fl: int, cnt: int) -> bytes:
        return _dart_num(cid * 4096 + fl, signed=True) + _dart_num(cnt)

    alloc = bytearray()
    alloc.extend(make_tag(93, 66, count))
    for encoded in encoded_lengths:
        alloc.extend(_dart_num(encoded))
    alloc.extend(table_bytes)
    alloc.extend(make_tag(18, 0, 1) + _dart_num(5, signed=True) + _dart_num(0))
    alloc.extend(make_tag(7, 0, 1))
    alloc.extend(make_tag(5, 0, 1) + _dart_num(4, signed=True) + _dart_num(1))

    total = 1 + count + 1 + 1 + 2
    header = _dart_num(1) + _dart_num(total) + _dart_num(4) + _dart_num(1) + _dart_num(64)
    body = header + bytes(alloc) + bytes(fill_parts) + b"\x80"

    def make_snap(data: bytes, image: int = 64) -> bytes:
        profile = snapshot + flags
        stream = struct.pack("<Iqq", 0xDCDCF5F5, 16 + len(profile) + len(data), 3) + profile + data
        return stream + bytes(-len(stream) % 64) + struct.pack("<Q", image) + bytes(image - 8)

    vm = make_snap("不相关".encode("utf-16-le"))
    iso = make_snap(body, image=80)
    iso_off = (704 + len(vm) + 63) & ~63
    raw = bytearray(iso_off + len(iso) + 64)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 3, 183, 1, 0, 64, 256, 0, 64, 56, 1, 64, 4, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 4, 0, 0x1000, 0, len(raw), len(raw), 4096)
    names = b"\0_kDartVmSnapshotData\0_kDartIsolateSnapshotData\0"
    raw[512 : 512 + len(names)] = names
    for i, kind, off, size, link, ent in (
        (1, 3, 512, len(names), 0, 0),
        (2, 11, 576, 72, 1, 24),
        (3, 1, 704, len(raw) - 704, 0, 0),
    ):
        struct.pack_into(
            "<IIQQQQIIQQ", raw, 256 + i * 64, 0, kind, 2, 0x1000 + off, off, size, link, 0, 8, ent
        )
    for i, name, off, data in (
        (1, 1, 704, vm),
        (2, names.index(b"_kDartIsolate"), iso_off, iso),
    ):
        struct.pack_into("<IBBHQQ", raw, 576 + i * 24, name, 17, 0, 3, 0x1000 + off, len(data))
        raw[off : off + len(data)] = data
    return bytes(raw)


# ===========================================================================
# TARGET 1 (Branch 1): Persistent ParserReadSession, Process-Tree Kill & TOCTOU
# ===========================================================================


def _grandchild_is_live(pid: int, *, marker: str = "time.sleep(60)") -> bool:
    """Return True only if *pid* is a live (non-zombie) matching sleeper process."""
    try:
        proc = psutil.Process(pid)
        if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
            return False
        return marker in " ".join(proc.cmdline())
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, ProcessLookupError):
        return False


def test_b1_grandchild_liveness_helper_excludes_zombies_and_pid_reuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[Target 1 / b1] Zombie or reused PIDs must never be misclassified as surviving grandchildren."""

    class _FakeProc:
        def __init__(self, *, running: bool, status: str, cmdline: list[str]) -> None:
            self._running = running
            self._status = status
            self._cmdline = cmdline

        def is_running(self) -> bool:
            return self._running

        def status(self) -> str:
            return self._status

        def cmdline(self) -> list[str]:
            return self._cmdline

    monkeypatch.setattr(
        psutil,
        "Process",
        lambda _pid: _FakeProc(running=True, status=psutil.STATUS_ZOMBIE, cmdline=["python", "-c", "time.sleep(60)"]),
    )
    assert _grandchild_is_live(99999) is False

    monkeypatch.setattr(
        psutil,
        "Process",
        lambda _pid: _FakeProc(running=True, status=psutil.STATUS_RUNNING, cmdline=["other-process"]),
    )
    assert _grandchild_is_live(99999) is False

    monkeypatch.setattr(
        psutil,
        "Process",
        lambda _pid: _FakeProc(running=True, status=psutil.STATUS_RUNNING, cmdline=["python", "-c", "time.sleep(60)"]),
    )
    assert _grandchild_is_live(99999) is True

    def _gone(_pid: int) -> object:
        raise psutil.NoSuchProcess(_pid)

    monkeypatch.setattr(psutil, "Process", _gone)
    assert _grandchild_is_live(99999) is False


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_proctree_session_timeout_kills_grandchild_and_respawns_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 1 / b1] Timeout kills full child+grandchild tree and cleanly respawns."""
    # Part A: Real OwnedProcessSession spawning a long-lived grandchild inside the Job Object.
    child_code = (
        "import json, subprocess, sys, time;"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']);"
        "sys.stdout.write(json.dumps({'grandchild_pid': gc.pid}) + '\\n');"
        "sys.stdout.flush();"
        "time.sleep(60)"
    )
    sess = OwnedProcessSession.start(
        [sys.executable, "-c", child_code],
        memory_bytes=512 * 1024 * 1024,
        max_processes=4,
    )
    grandchild_pid: int | None = None
    try:
        kind, line = sess.recv_line(timeout=10.0)
        assert kind == "line" and line is not None
        grandchild_pid = int(json.loads(line)["grandchild_pid"])
        assert _grandchild_is_live(grandchild_pid)

        # Second recv times out while child + grandchild are sleeping.
        kind2, _ = sess.recv_line(timeout=0.2)
        assert kind2 == "timeout"

        terminated = sess.kill_and_reap()
        assert terminated is True
        assert sess.termination_complete is True
    finally:
        sess.kill_and_reap()

    assert grandchild_pid is not None
    deadline = time.monotonic() + 2.0
    while _grandchild_is_live(grandchild_pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _grandchild_is_live(grandchild_pid), "Grandchild process survived TerminateJobObject!"

    # Part B: SnapshotContext timeout isolates failure to single member, cleans temp dir, respawns.
    apk_path = tmp_path / "respawn_rt.apk"
    members = {"assets/a.bin": b"AAA", "assets/b.bin": b"BBB", "assets/c.bin": b"CCC"}
    digest = _make_simple_apk(apk_path, members)
    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024)
    ctx = _make_snapshot_ctx(apk_path, digest, limits, members)
    try:
        assert ctx.read_file("assets/a.bin") == b"AAA"
        first_session = ctx._read_session
        assert first_session is not None and first_session.is_alive()
        first_temp_dir = Path(first_session._temp_dir.name)
        assert first_temp_dir.is_dir()

        monkeypatch.setattr(first_session._proc, "recv_line", lambda timeout: ("timeout", None))
        assert ctx.read_file("assets/b.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/b.bin") == "parser_timeout"
        assert first_session.closed is True
        assert not first_temp_dir.exists(), "Dead session leaked TemporaryDirectory"

        # Clean respawn on next member succeeds.
        assert ctx.read_file("assets/c.bin") == b"CCC"
        assert ctx._read_session is not None and ctx._read_session is not first_session
        assert ctx._read_session.is_alive()
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_proctree_session_oom_kills_tree_and_isolates_failure(tmp_path: Path) -> None:
    """[Target 1 / b1] Memory-limit breach kills worker cleanly with zero lingering PIDs."""
    oom_code = (
        "import sys;"
        "sys.stdout.write('READY\\n'); sys.stdout.flush();"
        "buf = bytearray(256 * 1024 * 1024);"
        "buf[0] = 1; buf[-1] = 2;"
        "sys.stdout.write('DONE\\n'); sys.stdout.flush()"
    )
    sess = OwnedProcessSession.start(
        [sys.executable, "-c", oom_code],
        memory_bytes=96 * 1024 * 1024,
        max_processes=3,
    )
    try:
        kind, line = sess.recv_line(timeout=10.0)
        assert kind == "line" and line == b"READY"
        kind2, line2 = sess.recv_line(timeout=10.0)
        assert kind2 != "line" or line2 != b"DONE", "Worker bypassed 96 MiB Job memory limit"
        terminated = sess.kill_and_reap()
        assert terminated is True
        assert sess.termination_complete is True
    finally:
        sess.kill_and_reap()


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_toctou_small_apk_overwrite_and_symlink_swap_blocked(tmp_path: Path) -> None:
    """[Target 1 / b1] <= 4 MiB same-size overwrite and symlink swap fail closed."""
    apk_path = tmp_path / "small.apk"
    orig = b"SMALL_ORIGINAL_12345____"
    tamp = _forge_same_crc32(b"SMALL_TAMPERED_99999", zlib.crc32(orig))
    members = {"assets/first.bin": b"FIRST", "assets/pad.bin": b"P" * 32_768, "assets/target.bin": orig}
    digest = _make_simple_apk(apk_path, members)
    raw = apk_path.read_bytes()
    idx = raw.index(orig)
    st_before = os.lstat(apk_path)

    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024)
    ctx = _make_snapshot_ctx(apk_path, digest, limits, members)
    try:
        assert ctx.read_file("assets/first.bin") == b"FIRST"
        # Same-size, same-CRC32, preserved-mtime overwrite on <= 4 MiB APK MUST fail closed.
        with open(apk_path, "r+b") as wf:
            wf.seek(idx)
            wf.write(tamp)
        os.utime(apk_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))

        assert ctx.read_file("assets/target.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/target.bin") == "parser_input_changed"
    finally:
        ctx.close_read_session()

    # Symlink / junction replacement on directory path or file swap must also fail closed.
    if sys.platform == "win32":
        import _winapi

        real_dir = tmp_path / "real_dir"
        real_dir.mkdir()
        real_apk = real_dir / "link.apk"
        digest2 = _make_simple_apk(real_apk, {"assets/x.bin": b"HELLO"})
        ctx2 = _make_snapshot_ctx(real_apk, digest2, limits, {"assets/x.bin": b"HELLO"})
        try:
            assert ctx2.read_file("assets/x.bin") == b"HELLO"
            # Replace file with a directory junction at the same path -> not a regular file.
            other_dir = tmp_path / "other_dir"
            other_dir.mkdir()
            real_apk.unlink()
            _winapi.CreateJunction(str(other_dir), str(real_apk))
            assert ctx2.read_file("assets/x.bin") is None
            assert ctx2.file_read_ledger.failure_for("assets/x.bin") == "parser_input_changed"
        finally:
            ctx2.close_read_session()


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_toctou_over_4mib_same_size_preserved_mtime_overwrite_must_fail_closed(
    tmp_path: Path,
) -> None:
    """[Target 1 / b1 EXPLOIT VULN-1A] >4 MiB in-place overwrite with preserved mtime must fail closed."""
    apk_path = tmp_path / "large_over_4mib.apk"
    orig = b"ORIGINAL_SECRET_1234____"
    tamp = _forge_same_crc32(b"TAMPERED_EVIL___9999", zlib.crc32(orig))
    assert len(orig) == len(tamp)
    filler = b"F" * (4 * 1024 * 1024 + 200_000)
    members = {"assets/first.bin": b"FIRST", "assets/pad.bin": filler, "assets/target.bin": orig}
    digest = _make_simple_apk(apk_path, members)
    raw = apk_path.read_bytes()
    assert len(raw) > 4 * 1024 * 1024
    idx = raw.index(orig)
    st_before = os.lstat(apk_path)

    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024)
    ctx = _make_snapshot_ctx(apk_path, digest, limits, members)
    try:
        assert ctx.read_file("assets/first.bin") == b"FIRST"
        with open(apk_path, "r+b") as wf:
            wf.seek(idx)
            wf.write(tamp)
        os.utime(apk_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))

        got = ctx.read_file("assets/target.bin")
        assert got is None, (
            f"VULN-1A: >4 MiB TOCTOU bypass returned tampered bytes ({got!r}) instead of fail-closed!"
        )
        assert ctx.file_read_ledger.failure_for("assets/target.bin") == "parser_input_changed"
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_cross_apk_alternating_reads_no_contamination_and_budget_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 1 / b1] Alternating reads across two APKs never contaminate cache/FD/temp files."""
    apk_a = tmp_path / "apk_a.apk"
    apk_b = tmp_path / "apk_b.apk"
    members_a = {"assets/shared.bin": b"PAYLOAD_FROM_APK_A", "assets/only_a.bin": b"ONLY_A_123"}
    members_b = {"assets/shared.bin": b"PAYLOAD_FROM_APK_B", "assets/only_b.bin": b"ONLY_B_456"}
    dig_a = _make_simple_apk(apk_a, members_a)
    dig_b = _make_simple_apk(apk_b, members_b)

    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024)
    ctx_a = _make_snapshot_ctx(apk_a, dig_a, limits, members_a)
    ctx_b = _make_snapshot_ctx(apk_b, dig_b, limits, members_b)
    temp_dirs: list[Path] = []
    try:
        for _ in range(3):
            assert ctx_a.read_file("assets/shared.bin") == b"PAYLOAD_FROM_APK_A"
            if ctx_a._read_session is not None:
                temp_dirs.append(Path(ctx_a._read_session._temp_dir.name))
            assert ctx_b.read_file("assets/shared.bin") == b"PAYLOAD_FROM_APK_B"
            if ctx_b._read_session is not None:
                temp_dirs.append(Path(ctx_b._read_session._temp_dir.name))
        assert ctx_a.read_file("assets/only_b.bin") is None
        assert ctx_b.read_file("assets/only_a.bin") is None
        assert ctx_a.read_file("assets/only_a.bin") == b"ONLY_A_123"
        assert ctx_b.read_file("assets/only_b.bin") == b"ONLY_B_456"

        # Verify _AnalyzerResourceBudget replays accurately across _lazy_cache hits.
        monkeypatch.setattr(apk_mod, "_OTHER_TOTAL_LIMIT_BYTES", 30)
        with _analyzer_file_read_scope():
            assert ctx_a.read_file("assets/shared.bin") == b"PAYLOAD_FROM_APK_A"
            assert ctx_a.read_file("assets/shared.bin") is None
            assert ctx_a.file_read_ledger.failure_for("assets/shared.bin") == "decompression_budget"
    finally:
        ctx_a.close_read_session()
        ctx_b.close_read_session()

    for td in temp_dirs:
        assert not td.exists(), f"Leaked session temp directory: {td}"


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_session_protocol_rejects_malicious_member_names_and_newline_injection(
    tmp_path: Path,
) -> None:
    """[Target 1 / b1] Malicious member names (../../evil, newline JSON injection) cannot desync session."""
    apk_path = tmp_path / "proto_inject.apk"
    members = {"assets/legit.bin": b"LEGIT_OK"}
    digest = _make_simple_apk(apk_path, members)
    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024)
    ctx = _make_snapshot_ctx(apk_path, digest, limits, members)
    try:
        assert ctx.read_file("assets/legit.bin") == b"LEGIT_OK"
        sess = ctx._read_session
        assert sess is not None and sess.is_alive()

        for bad_name in (
            "../../evil.bin",
            'assets/x\n{"version":1,"operation":"shutdown"}\n',
            "assets/nul\x00name.bin",
            "assets/..\\..\\win.bin",
        ):
            assert ctx.read_file(bad_name) is None
            assert sess.is_alive(), f"Session died on bad member name {bad_name!r}"

        # Session remains synchronized after malicious names.
        data, reason, _diag, _dec = sess.read_file("assets/legit.bin")
        assert data == b"LEGIT_OK" and reason is None
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_session_fd1_stdout_pollution_must_not_corrupt_protocol(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 1 / b1 EXPLOIT VULN-1B] OS fd-1 writes inside session worker must not corrupt JSON protocol."""
    apk_path = tmp_path / "fd1_pollute.apk"
    members = {"assets/ok.bin": b"CLEAN_PAYLOAD"}
    digest = _make_simple_apk(apk_path, members)
    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024)

    # Launch a wrapper child that invokes _run_session_worker after patching _session_extract_member
    # to emit a C-extension-style direct OS fd-1 write (os.write(1, ...)) before returning bytes.
    wrapper = (
        "import os, sys\n"
        "from fxapk.core import parser_worker as pw\n"
        "orig = pw._session_extract_member\n"
        "def noisy(*a, **kw):\n"
        "    os.write(1, b'CLIB_STRAY_STDOUT_LINE\\n')\n"
        "    return orig(*a, **kw)\n"
        "pw._session_extract_member = noisy\n"
        "raise SystemExit(pw._run_session_worker(sys.argv[1]))\n"
    )
    orig_start = OwnedProcessSession.start

    def _patched_start(cmd: list[str], **kwargs: Any) -> OwnedProcessSession:
        startup_json = cmd[-1]
        return orig_start([sys.executable, "-c", wrapper, startup_json], **kwargs)

    monkeypatch.setattr(OwnedProcessSession, "start", classmethod(lambda cls, cmd, **kw: _patched_start(cmd, **kw)))
    sess = parser_worker.ParserReadSession(
        apk_path=str(apk_path),
        expected_sha256=digest,
        declared_sizes={"assets/ok.bin": len(b"CLEAN_PAYLOAD")},
        limits=limits,
    )
    try:
        assert sess.is_alive()
        data, reason, _diag, _dec = sess.read_file("assets/ok.bin")
        assert data == b"CLEAN_PAYLOAD" and reason is None, (
            f"VULN-1B: OS fd-1 stdout pollution broke session protocol (reason={reason!r})"
        )
    finally:
        sess.close()


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_session_must_reject_non_member_temp_filename_hijack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 1 / b1 EXPLOIT VULN-1C] Rogue worker returning 'startup.json' must be rejected, not read/unlinked."""
    apk_path = tmp_path / "hijack.apk"
    members = {"assets/a.bin": b"AAA"}
    digest = _make_simple_apk(apk_path, members)
    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024)
    sess = parser_worker.ParserReadSession(
        apk_path=str(apk_path),
        expected_sha256=digest,
        declared_sizes={"assets/a.bin": 3},
        limits=limits,
    )
    try:
        assert sess.is_alive()
        startup_file = Path(sess._temp_dir.name) / "startup.json"
        assert startup_file.is_file()
        startup_size = startup_file.stat().st_size

        forged = json.dumps({
            "version": parser_worker.IPC_VERSION,
            "kind": "read_file",
            "req_id": 1,
            "file_name": "startup.json",
            "size": startup_size,
            "failure_reason": None,
            "decode_bytes": startup_size,
            "parser_limits": limits.to_dict(),
        }).encode("utf-8")
        monkeypatch.setattr(sess._proc, "send_line", lambda _payload: None)
        monkeypatch.setattr(sess._proc, "recv_line", lambda timeout: ("line", forged))

        data, reason, _diag, _dec = sess.read_file("assets/a.bin")
        assert data is None and reason == "parser_invalid_response", (
            f"VULN-1C: Parent accepted non-member temp file 'startup.json' and returned {data[:40]!r}!"
        )
    finally:
        sess.close()


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_session_error_frame_must_validate_req_id_and_charge_decode_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 1 / b1 EXPLOIT VULN-1D] parser_output_limit error frame must validate req_id and charge decode_bytes."""
    apk_path = tmp_path / "err_frame.apk"
    members = {"assets/big.bin": b"B" * 4096, "assets/small.bin": b"S" * 16}
    digest = _make_simple_apk(apk_path, members)
    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024, max_output_bytes=512)
    ctx = _make_snapshot_ctx(apk_path, digest, limits, members)
    try:
        # Part 1: Reading a 4096-byte member that hits parser_output_limit MUST still charge
        # the 4096 bytes of real decode work against _AnalyzerResourceBudget!
        with _analyzer_file_read_scope():
            budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
            assert budget is not None
            assert ctx.read_file("assets/big.bin") is None
            assert ctx.file_read_ledger.failure_for("assets/big.bin") == "parser_output_limit"
            assert budget.decode_bytes >= 4096, (
                f"VULN-1D: 4096-byte decoded member charged 0 decode_bytes ({budget.decode_bytes}) on parser_output_limit"
            )

        # Part 2: A mismatched req_id on a parser_output_limit error frame MUST kill the session.
        sess = ctx._read_session
        assert sess is not None and sess.is_alive()
        bad_err = json.dumps({
            "version": parser_worker.IPC_VERSION,
            "kind": "error",
            "req_id": 99999,
            "reason": "parser_output_limit",
            "message": "forged",
        }).encode("utf-8")
        monkeypatch.setattr(sess._proc, "send_line", lambda _p: None)
        monkeypatch.setattr(sess._proc, "recv_line", lambda timeout: ("line", bad_err))
        _d, reason, _diag, _dec = sess.read_file("assets/small.bin")
        assert reason == "parser_invalid_response" and sess.closed, (
            "VULN-1D: Mismatched req_id on parser_output_limit error frame left session alive/desynced!"
        )
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_load_file_ref_must_enforce_configured_max_output_bytes(tmp_path: Path) -> None:
    """[Target 1 / b1 EXPLOIT VULN-1E] file_ref load transport must enforce configured max_output_bytes."""
    apk_path = tmp_path / "tight_output.apk"
    _make_simple_apk(apk_path, {"assets/config.json": b'{"k":"' + b"A" * 8192 + b'"}'})
    tight_limits = ParserLimits(
        timeout_sec=30,
        memory_bytes=512 * 1024 * 1024,
        max_output_bytes=1024,
    )
    with pytest.raises(parser_worker.ParserBridgeError) as exc_info:
        parser_worker.run_parser_load(
            str(apk_path),
            AnalysisConfig(online=False),
            None,
            None,
            None,
            tight_limits,
        )
    assert exc_info.value.receipt["reason"] == "parser_output_limit"


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS memory limit is fail-closed")
def test_b1_concurrent_session_startup_must_not_leak_second_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 1 / b1 EXPLOIT VULN-1F] Concurrent ParserReadSession init must uphold max-1-session invariant."""
    apk_a = tmp_path / "conc_a.apk"
    apk_b = tmp_path / "conc_b.apk"
    dig_a = _make_simple_apk(apk_a, {"assets/a.bin": b"A"})
    dig_b = _make_simple_apk(apk_b, {"assets/b.bin": b"B"})
    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024)

    barrier = threading.Barrier(2, timeout=10.0)
    count_lock = threading.Lock()
    live_procs: set[int] = set()
    peak_live = 0
    orig_start = OwnedProcessSession.start

    def _tracking_start(cls: object, cmd: list[str], **kwargs: Any) -> OwnedProcessSession:
        nonlocal peak_live
        proc = orig_start(cmd, **kwargs)
        proc_id = id(proc)
        with count_lock:
            live_procs.add(proc_id)
            peak_live = max(peak_live, len(live_procs))
        orig_close = proc.close_graceful
        orig_kill = proc.kill_and_reap

        def _wrapped_close(timeout: float = 2.0) -> bool:
            res = orig_close(timeout=timeout)
            with count_lock:
                live_procs.discard(proc_id)
            return res

        def _wrapped_kill() -> bool:
            res = orig_kill()
            with count_lock:
                live_procs.discard(proc_id)
            return res

        proc.close_graceful = _wrapped_close  # type: ignore[method-assign]
        proc.kill_and_reap = _wrapped_kill  # type: ignore[method-assign]
        return proc

    monkeypatch.setattr(OwnedProcessSession, "start", classmethod(_tracking_start))
    sessions: list[parser_worker.ParserReadSession] = []
    errors: list[BaseException] = []

    def _worker(path: Path, digest: str) -> None:
        try:
            barrier.wait()
            sessions.append(
                parser_worker.ParserReadSession(
                    apk_path=str(path),
                    expected_sha256=digest,
                    declared_sizes={},
                    limits=limits,
                )
            )
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_worker, args=(apk_a, dig_a))
    t2 = threading.Thread(target=_worker, args=(apk_b, dig_b))
    t1.start()
    t2.start()
    t1.join(timeout=20.0)
    t2.join(timeout=20.0)
    try:
        assert not errors
        assert len(sessions) == 2
        assert peak_live == 1, f"VULN-1F: Peak live persistent workers was {peak_live}, expected 1"
        alive_count = sum(1 for s in sessions if s.is_alive())
        assert alive_count <= 1, (
            f"VULN-1F: Race condition left {alive_count} simultaneous ParserReadSession workers alive!"
        )
    finally:
        for s in sessions:
            s.close()
        parser_worker.close_active_read_session()


# ===========================================================================
# TARGET 2 (Branch 1): 64+ MiB Malicious AXML Bombs & Identity Confusion
# ===========================================================================


def test_b1_axml_64mib_padding_and_depth_200_bomb_bounded_ram() -> None:
    """[Target 2 / b1] 64+ MiB string-pool padding + depth=200 bomb stays < 32 MiB RAM and fails closed."""
    pad_bytes = 64 * 1024 * 1024
    sdata_head = _axml_utf8("manifest") + _axml_utf8("package") + _axml_utf8("com.example.bomb") + _axml_utf8("n")
    offs = [
        0,
        len(_axml_utf8("manifest")),
        len(_axml_utf8("manifest")) + len(_axml_utf8("package")),
        len(_axml_utf8("manifest")) + len(_axml_utf8("package")) + len(_axml_utf8("com.example.bomb")),
    ]
    sdata_total = len(sdata_head) + pad_bytes
    pad_align = (-sdata_total) % 4
    sdata_total += pad_align
    strings_start = 28 + 4 * len(offs)
    sp_size = strings_start + sdata_total

    elems = bytearray(_axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]))
    for _ in range(200):
        elems.extend(_axml_start_elem(3))
    for _ in range(200):
        elems.extend(_axml_end_elem(3))
    elems.extend(_axml_end_elem(0))
    ftotal_size = 8 + sp_size + len(elems)

    comp = zlib.compressobj(level=1, wbits=-15)
    parts: list[bytes] = []
    crc = 0

    def _feed(chunk: bytes) -> None:
        nonlocal crc
        crc = zlib.crc32(chunk, crc)
        out = comp.compress(chunk)
        if out:
            parts.append(out)

    _feed(struct.pack("<HHI", 0x0003, 8, ftotal_size))
    _feed(struct.pack("<HHIIIII", 0x0001, 28, sp_size, len(offs), 0, 0x0100, strings_start))
    _feed(struct.pack("<I", 0))
    _feed(b"".join(struct.pack("<I", o) for o in offs))
    _feed(sdata_head)
    zblock = b"\x00" * (1024 * 1024)
    rem = pad_bytes + pad_align
    while rem > 0:
        take = min(len(zblock), rem)
        _feed(zblock[:take])
        rem -= take
    _feed(bytes(elems))
    parts.append(comp.flush())
    comp_bytes = b"".join(parts)
    crc &= 0xFFFFFFFF

    tracemalloc.start()
    try:
        with pytest.raises(ManifestSizeExceededError):
            parse_axml_manifest_identity(
                lambda: ZipSliceStream(
                    comp_bytes,
                    zipfile.ZIP_DEFLATED,
                    expected_uncomp_size=ftotal_size,
                    expected_crc32=crc,
                    verify_integrity=True,
                ),
                expected_uncomp_size=ftotal_size,
            )
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 32 * 1024 * 1024, f"64 MiB + depth=200 bomb peak RAM {peak} >= 32 MiB"


def test_b1_axml_20m_string_count_sparse_oob_overflow_overlap_and_bad_unicode() -> None:
    """[Target 2 / b1] 20M offset-table bloat (<32 MiB RAM), OOB/overflow offsets, overlaps, bad UTF-8/UTF-16LE."""
    # (a) 20,000,000 string_count (~80 MiB offset table) with sparse slots at 0, 1, 2 -> < 32 MiB RAM.
    string_count = 20_000_000
    strings_start = 28 + 4 * string_count
    pkg = "com.example.sparse20m"
    s0, s1, s2 = _axml_utf8("manifest"), _axml_utf8("package"), _axml_utf8(pkg)
    sdata = s0 + s1 + s2
    sdata += b"\x00" * (-len(sdata) % 4)
    sp_size = strings_start + len(sdata)
    root = _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _axml_end_elem(0)
    ftotal = 8 + sp_size + len(root)

    comp = zlib.compressobj(level=1, wbits=-15)
    parts: list[bytes] = []
    crc = 0

    def _feed(b: bytes) -> None:
        nonlocal crc
        crc = zlib.crc32(b, crc)
        out = comp.compress(b)
        if out:
            parts.append(out)

    _feed(struct.pack("<HHI", 0x0003, 8, ftotal))
    _feed(struct.pack("<HHIIIII", 0x0001, 28, sp_size, string_count, 0, 0x0100, strings_start))
    _feed(struct.pack("<I", 0))
    _feed(struct.pack("<III", 0, len(s0), len(s0) + len(s1)))
    rem = (string_count - 3) * 4
    zblock = b"\x00" * (1024 * 1024)
    while rem > 0:
        take = min(len(zblock), rem)
        _feed(zblock[:take])
        rem -= take
    _feed(sdata)
    _feed(root)
    parts.append(comp.flush())
    comp_payload = b"".join(parts)
    crc &= 0xFFFFFFFF

    tracemalloc.start()
    try:
        first_pass = True

        def _factory() -> ZipSliceStream:
            nonlocal first_pass
            verify = first_pass
            first_pass = False
            return ZipSliceStream(
                comp_payload,
                zipfile.ZIP_DEFLATED,
                expected_uncomp_size=ftotal,
                expected_crc32=crc,
                verify_integrity=verify,
            )

        found_pkg, found_split = parse_axml_manifest_identity(_factory, expected_uncomp_size=ftotal)
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert (found_pkg, found_split) == (pkg, None)
    assert peak < 32 * 1024 * 1024

    # (b) & (c) OOB rel_off >= string_data_len and rel_off = 0xFFFFFFFF wraparound attempt.
    for bad_rel_off in (9999, 0xFFFFFFFF):
        sd = _axml_utf8("manifest") + _axml_utf8("package") + _axml_utf8("com.example.ok")
        sd += b"\x00" * (-len(sd) % 4)
        offs = struct.pack("<III", 0, len(_axml_utf8("manifest")), bad_rel_off)
        sp_oob = _axml_chunk(0x0001, struct.pack("<IIIII", 3, 0, 0x0100, 28 + len(offs), 0), offs + sd)
        axml_oob = _axml_wrap(sp_oob + _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _axml_end_elem(0))
        with pytest.raises(AxmlStreamError) as exc:
            parse_axml_manifest_identity(lambda a=axml_oob: BytesSliceStream(a))
        assert exc.value.reason_code == "manifest_unreadable"

    # (d) Overlapping UTF-8 and UTF-16LE string offsets (string B starts inside string A's payload).
    for utf16 in (False, True):
        inner_pkg = "com.example.overlap.rt"
        if utf16:
            inner_enc = _axml_utf16(inner_pkg)[:-2]
            outer_pfx = "PAD_OUTER_".encode("utf-16-le")
            outer_body = outer_pfx + inner_enc
            s0_ov = struct.pack("<H", len(outer_body) // 2) + outer_body + b"\x00\x00"
            inner_rel = 2 + len(outer_pfx)
            s1_ov, s2_ov = _axml_utf16("manifest"), _axml_utf16("package")
        else:
            inner_enc = _axml_utf8(inner_pkg)[:-1]
            outer_pfx = b"OUTER_"
            outer_body = outer_pfx + inner_enc
            s0_ov = bytes([len(outer_body), len(outer_body)]) + outer_body + b"\x00"
            inner_rel = 2 + len(outer_pfx)
            s1_ov, s2_ov = _axml_utf8("manifest"), _axml_utf8("package")
        sdata_ov = s0_ov + s1_ov + s2_ov
        sdata_ov += b"\x00" * (-len(sdata_ov) % 4)
        offs_ov = struct.pack("<IIII", 0, inner_rel, len(s0_ov), len(s0_ov) + len(s1_ov))
        sp_ov = _axml_chunk(
            0x0001,
            struct.pack("<IIIII", 4, 0, 0 if utf16 else 0x0100, 28 + len(offs_ov), 0),
            offs_ov + sdata_ov,
        )
        root_ov = _axml_start_elem(2, [(AXML_NO_INDEX, 0, 0, 0x03, 0), (AXML_NO_INDEX, 3, 1, 0x03, 1)]) + _axml_end_elem(2)
        axml_ov = _axml_wrap(sp_ov + root_ov)
        assert parse_axml_manifest_identity(lambda a=axml_ov: BytesSliceStream(a)) == (inner_pkg, None)

    # (e) Invalid UTF-8 & unpaired UTF-16LE surrogate in <manifest package=...>.
    sp_bad_utf8 = _axml_pool(
        ["manifest", "package", "placeholder"],
        utf16=False,
        raw_overrides={2: bytes([2, 2, 0xC3, 0x28, 0x00])},
    )
    axml_bad_utf8 = _axml_wrap(sp_bad_utf8 + _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _axml_end_elem(0))
    with pytest.raises(AxmlStreamError) as exc_u8:
        parse_axml_manifest_identity(lambda: BytesSliceStream(axml_bad_utf8))
    assert exc_u8.value.reason_code == "manifest_unreadable"

    sp_bad_utf16 = _axml_pool(
        ["manifest", "package", "placeholder"],
        utf16=True,
        raw_overrides={2: struct.pack("<H", 2) + b"\x00\xd8\x41\x00\x00\x00"},
    )
    axml_bad_utf16 = _axml_wrap(
        sp_bad_utf16 + _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _axml_end_elem(0)
    )
    with pytest.raises(AxmlStreamError) as exc_u16:
        parse_axml_manifest_identity(lambda: BytesSliceStream(axml_bad_utf16))
    assert exc_u16.value.reason_code == "manifest_unreadable"


def test_b1_axml_300mib_deflate_bomb_rejected_streaming_under_32mib_ram(tmp_path: Path) -> None:
    """[Target 2 / b1] 300 MiB DEFLATE bomb (both honest & lied declared size) fails closed in < 32 MiB RAM."""
    sp = _axml_pool(["manifest", "package", "com.example.bomb300"])
    prefix = _axml_wrap(sp + _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _axml_end_elem(0))
    target_size = 300 * 1024 * 1024

    comp = zlib.compressobj(level=1, wbits=-15)
    parts = [comp.compress(prefix)]
    crc = zlib.crc32(prefix)
    zblock = b"\x00" * (1024 * 1024)
    rem = target_size - len(prefix)
    while rem > 0:
        take = min(len(zblock), rem)
        crc = zlib.crc32(zblock[:take], crc)
        out = comp.compress(zblock[:take])
        if out:
            parts.append(out)
        rem -= take
    parts.append(comp.flush())
    comp_payload = b"".join(parts)
    crc &= 0xFFFFFFFF

    # Variant A: Honest 300 MiB declared size -> immediate manifest_size_exceeded.
    apk_honest = tmp_path / "bomb300_honest.apk"
    apk_honest.write_bytes(
        _signed_apk_with_raw_manifest(comp_payload, declared_uncomp_size=target_size, crc32=crc)
    )
    ver_honest = verify_apk_v2_v3_signature(apk_honest)
    assert ver_honest.verified is False
    assert ver_honest.reason_code == "manifest_size_exceeded"

    # Variant B: Lied declared size (1 KiB) -> streaming inflate hits 256 MiB cap in < 32 MiB RAM.
    apk_lied = tmp_path / "bomb300_lied.apk"
    apk_lied.write_bytes(
        _signed_apk_with_raw_manifest(comp_payload, declared_uncomp_size=len(prefix), crc32=crc)
    )
    tracemalloc.start()
    try:
        ver_lied = verify_apk_v2_v3_signature(apk_lied)
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert ver_lied.verified is False
    assert ver_lied.reason_code == "manifest_size_exceeded"
    assert peak < 32 * 1024 * 1024, f"300 MiB DEFLATE bomb peak RAM {peak} >= 32 MiB"


def test_b1_axml_identity_confusion_blocked_defenses() -> None:
    """[Target 2 / b1] Duplicate package/split, raw!=typed, NUL, dual root, and bad trailing CRC/size fail closed."""
    sp = _axml_pool(["manifest", "package", "com.example.a", "com.example.b", "split", "s1", "s2"])
    # Duplicate package
    dup_pkg = _axml_wrap(
        sp + _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2), (AXML_NO_INDEX, 1, 3, 0x03, 3)]) + _axml_end_elem(0)
    )
    with pytest.raises(AmbiguousManifestError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(dup_pkg))

    # Duplicate split
    dup_split = _axml_wrap(
        sp
        + _axml_start_elem(
            0,
            [(AXML_NO_INDEX, 1, 2, 0x03, 2), (AXML_NO_INDEX, 4, 5, 0x03, 5), (AXML_NO_INDEX, 4, 6, 0x03, 6)],
        )
        + _axml_end_elem(0)
    )
    with pytest.raises(AmbiguousManifestError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(dup_split))

    # raw_val != typed_val
    mismatch = _axml_wrap(sp + _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 3)]) + _axml_end_elem(0))
    with pytest.raises(AmbiguousManifestError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(mismatch))

    # Extra bytes past expected_uncompressed_size
    good = _axml_wrap(sp + _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _axml_end_elem(0), trailing=b"EXTRA!")
    comp = zlib.compressobj(level=1, wbits=-15)
    cbytes = comp.compress(good) + comp.flush()
    with pytest.raises(AxmlStreamError) as exc_sz:
        parse_axml_manifest_identity(
            lambda: ZipSliceStream(
                cbytes,
                zipfile.ZIP_DEFLATED,
                expected_uncomp_size=len(good) - 6,
                expected_crc32=zlib.crc32(good) & 0xFFFFFFFF,
                verify_integrity=True,
            ),
            expected_uncomp_size=len(good) - 6,
        )
    assert exc_sz.value.reason_code == "manifest_unreadable"


def test_b1_axml_package_non_string_val_type_must_not_accept_raw_value() -> None:
    """[Target 2 / b1 EXPLOIT VULN-2A] Non-string package val_type (REFERENCE/INT) must fail closed."""
    sp = _axml_pool(["manifest", "package", "com.benign.signed"])
    # val_type = 0x01 (RES_TYPE_REFERENCE) with raw_idx="com.benign.signed", val_data=0x7F050001
    axml_ref = _axml_wrap(
        sp + _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x01, 0x7F050001)]) + _axml_end_elem(0)
    )
    tree = parse_axml_to_etree(lambda: BytesSliceStream(axml_ref))
    assert tree.get("package") == "@7F050001"

    # parse_axml_manifest_identity MUST NOT return "com.benign.signed" when etree sees "@7F050001"!
    with pytest.raises(AxmlStreamError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(axml_ref))


@pytest.mark.parametrize("shadow_ns", ["", "http://bad uri/poison"])
def test_b1_axml_empty_or_invalid_ns_package_attr_must_not_split_identity_and_etree(
    shadow_ns: str,
) -> None:
    """[Target 2 / b1 EXPLOIT VULN-2B] Empty or invalid-URI ns_idx on 2nd package attr splits sig_verify vs apk.py."""
    sp = _axml_pool(["manifest", "package", "com.benign.signed", "com.evil.shadow", shadow_ns])
    axml = _axml_wrap(
        sp
        + _axml_start_elem(
            0,
            [
                (AXML_NO_INDEX, 1, 2, 0x03, 2),  # ns=NO_INDEX -> com.benign.signed
                (4, 1, 3, 0x03, 3),              # ns="" or bad URI -> overwrites package in etree!
            ],
        )
        + _axml_end_elem(0)
    )
    tree = parse_axml_to_etree(lambda: BytesSliceStream(axml))
    try:
        signed_pkg, _ = parse_axml_manifest_identity(lambda: BytesSliceStream(axml))
    except AxmlStreamError:
        return  # Rejecting as ambiguous/unreadable is the safe fail-closed outcome.
    assert tree.get("package") == signed_pkg, (
        f"VULN-2B: Parser differential! sig_verify={signed_pkg!r} vs etree={tree.get('package')!r}"
    )


def test_b1_axml_res_map_0180_must_not_hijack_nonempty_package_attr() -> None:
    """[Target 2 / b1 EXPLOIT VULN-2C] 0x0180 resource map entry must not overwrite non-empty 'package' attr."""
    sp = _axml_pool(["package", "manifest", "com.victim.app"])
    # Resource map assigns android:name (0x01010003) to slot 0 ("package").
    res_map = _axml_chunk(0x0180, b"", struct.pack("<I", 0x01010003))
    axml = _axml_wrap(
        sp + res_map + _axml_start_elem(1, [(AXML_NO_INDEX, 0, 2, 0x03, 2)]) + _axml_end_elem(1)
    )
    signed_pkg, _ = parse_axml_manifest_identity(lambda: BytesSliceStream(axml))
    assert signed_pkg == "com.victim.app"
    tree = parse_axml_to_etree(lambda: BytesSliceStream(axml))
    assert tree.get("package") == "com.victim.app", (
        f"VULN-2C: 0x0180 hijacked 'package' into {dict(tree.attrib)!r}"
    )


def test_b1_streaming_apk_tampered_method_zip_bomb_must_stay_under_32mib_ram(tmp_path: Path) -> None:
    """[Target 2 / b1 EXPLOIT VULN-2D] _build_streaming_apk fallback self.zip.read() must not inflate 40+ MiB."""
    _silence_androguard_logging()
    _install_bounded_zip_extract_shim()
    from androguard.core.apk import APK

    comp = zlib.compressobj(level=9, wbits=-15)
    bomb_comp = comp.compress(b"\x03\x00" + b"\x00" * (40 * 1024 * 1024)) + comp.flush()
    name = b"AndroidManifest.xml"
    # compress_type=99 causes stdlib zipfile to skip probe; apkInspector falls back to DEFLATE!
    lh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 99, 0, 0, 0, len(bomb_comp), 1024, len(name), 0) + name + bomb_comp
    cd = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 99, 0, 0, 0, len(bomb_comp), 1024, len(name), 0, 0, 0, 0, 0, 0) + name
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lh), 0)
    apk_path = tmp_path / "method99_bomb.apk"
    apk_path.write_bytes(lh + cd + eocd)

    tracemalloc.start()
    try:
        apk = _build_streaming_apk(str(apk_path), APK)
        apk.close()
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 32 * 1024 * 1024, (
        f"VULN-2D: _build_streaming_apk materialized {peak / (1024 * 1024):.1f} MiB via self.zip.read()!"
    )


def test_b1_streaming_apk_parse_v2_v3_signature_rejects_malformed_pair_size(tmp_path: Path) -> None:
    """[Target 2 / b1 EXPLOIT VULN-2E] Malformed signing block pair_size < 4 must raise BrokenAPKError, not read(-1)/ValueError."""
    _silence_androguard_logging()
    from androguard.core.apk import APK, BrokenAPKError

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"X")
    zbytes = buf.getvalue()
    eocd_pos = zbytes.rindex(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", zbytes, eocd_pos + 16)[0]

    for bad_pair_size in (0, 3):
        pair = struct.pack("<QI", bad_pair_size, 0x7109871A)
        blk_body = pair + struct.pack("<Q16s", len(pair) + 24, b"APK Sig Block 42")
        sig_blk = struct.pack("<Q", len(pair) + 24) + blk_body
        patched = bytearray(zbytes[:cd_off] + sig_blk + zbytes[cd_off:])
        new_eocd = len(patched) - (len(zbytes) - eocd_pos)
        struct.pack_into("<I", patched, new_eocd + 16, cd_off + len(sig_blk))

        apk_path = tmp_path / f"bad_pair_{bad_pair_size}.apk"
        apk_path.write_bytes(bytes(patched))
        apk = _build_streaming_apk(str(apk_path), APK)
        try:
            with pytest.raises(BrokenAPKError):
                apk.parse_v2_v3_signature()
        finally:
            apk.close()


# ===========================================================================
# TARGET 3 (Branch 2 & Branch 3): Malformed Hermes v84..v99 & Flutter AOT
# ===========================================================================


@pytest.mark.parametrize("version", range(84, 100))
def test_b2_hermes_v84_to_v99_1bit_sha1_flip_zero_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: int
) -> None:
    """[Target 3 / b2] Flipping 1 bit in trailing SHA-1 fileHash for EVERY version 84..99 yields 0 leaks."""
    hbc, worker, _plugin = _import_hermes(monkeypatch)
    raw = _build_hbc(
        version=version,
        strings=((f"https://c2-v{version}.example.test/api", False, False), ("充值通道", True, False)),
        flip_footer_bit=(version * 7) % 160,
    )
    with pytest.raises(hbc.HbcError) as exc:
        hbc.extract_strings_with_version(raw)
    assert exc.value.reason == "file_hash_mismatch"

    path = tmp_path / f"tampered_v{version}.hbc"
    path.write_bytes(raw)
    res = worker.inspect_file_rich(str(path))
    assert res["status"] == "failed"
    assert res["coverage_gap"] == "file_hash_mismatch"
    assert res["endpoint_candidates"] == []
    assert res["url_candidates"] == []
    assert res["feature_candidates"] == []


def test_b2_hermes_malformed_layouts_fail_closed_zero_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 3 / b2] Misaligned UTF-16, v83, v100, DELTA_MAGIC, bad debugInfoOffset, OOB tables fail closed."""
    hbc, worker, _plugin = _import_hermes(monkeypatch)
    cases = [
        ("misaligned_small", _build_hbc(version=92, strings=(("a", False, False), ("充值", True, False)), align_utf16=False), "unaligned_utf16"),
        ("misaligned_overflow", _build_hbc(version=98, strings=(("a", False, False), ("充" * 260, True, False)), align_utf16=False), "unaligned_utf16"),
        ("v83", _build_hbc(version=83), "unsupported_version"),
        ("v100", _build_hbc(version=100), "unsupported_version"),
        ("delta", _build_hbc(version=90, magic=_HBC_DELTA_MAGIC), "unsupported_variant"),
        ("debug_past_body", _build_hbc(version=95, header_patch={18: 0x00FFFFFF}), "inconsistent_header"),
        ("debug_before_storage", _build_hbc(version=95, header_patch={18: 128}), "inconsistent_header"),
        ("oob_small_str", _build_hbc(version=90, strings=(("ab", False, False),), small=[200 << 24]), "string_out_of_bounds"),
        ("oob_overflow_idx", _build_hbc(version=90, strings=(("ab", False, False),), small=[(0xFF << 24) | (5 << 1)]), "overflow_index_out_of_bounds"),
        ("oob_overflow_span", _build_hbc(version=90, strings=(("a" * 260, False, False),), overflow_table=[(0, 99999)]), "string_out_of_bounds"),
    ]
    for label, raw, expected_reason in cases:
        with pytest.raises(hbc.HbcError) as exc:
            hbc.extract_strings_with_version(raw)
        assert exc.value.reason == expected_reason, f"{label}: got {exc.value.reason}"
        p = tmp_path / f"{label}.hbc"
        p.write_bytes(raw)
        res = worker.inspect_file_rich(str(p))
        assert res["status"] == "failed" and res["coverage_gap"] == expected_reason
        assert res["endpoint_candidates"] == [] and res["url_candidates"] == [] and res["feature_candidates"] == []


def test_b2_hermes_apk_zip_bomb_symlink_traversal_and_sha256_tamper_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 3 / b2] Zip bomb (>64 MiB), symlink, path traversal, and tampered apk_sha256 inject 0 endpoints."""
    _hbc, worker, plugin = _import_hermes(monkeypatch)

    # (a) Zip bombs > MAX_HBC_MEMBER_BYTES (64 MiB):
    #     1) Honest declared size (65 MiB) -> immediate hbc_member_oversize;
    #     2) Lied declared size (64 MiB) inflating to 75 MiB -> streaming cap hbc_member_oversize.
    bomb_declared_apk = tmp_path / "hermes_bomb_declared.apk"
    with zipfile.ZipFile(bomb_declared_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "assets/index.android.bundle",
            struct.pack("<Q", _HBC_MAGIC) + b"\x00" * (65 * 1024 * 1024),
        )
    res_bomb_decl = worker.inspect_file_rich(str(bomb_declared_apk))
    assert res_bomb_decl["status"] == "failed" and res_bomb_decl["coverage_gap"] == "hbc_member_oversize"
    assert res_bomb_decl["endpoint_candidates"] == [] and res_bomb_decl["url_candidates"] == []

    # Lied declared size (64 MiB) on a 75 MiB valid-CRC DEFLATE stream so streaming inflate trips cap.
    comp = zlib.compressobj(level=1, wbits=-15)
    magic_hdr = struct.pack("<Q", _HBC_MAGIC)
    crc = zlib.crc32(magic_hdr)
    parts = [comp.compress(magic_hdr)]
    zblock = b"\x00" * (1024 * 1024)
    for _ in range(75):
        crc = zlib.crc32(zblock, crc)
        out = comp.compress(zblock)
        if out:
            parts.append(out)
    parts.append(comp.flush())
    crc &= 0xFFFFFFFF
    bomb_comp = b"".join(parts)
    bname = b"assets/index.android.bundle"
    lh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, crc, len(bomb_comp), 64 * 1024 * 1024, len(bname), 0) + bname + bomb_comp
    cd = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 8, 0, 0, crc, len(bomb_comp), 64 * 1024 * 1024, len(bname), 0, 0, 0, 0, 0, 0) + bname
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lh), 0)
    bomb_apk = tmp_path / "hermes_bomb.apk"
    bomb_apk.write_bytes(lh + cd + eocd)
    res_bomb = worker.inspect_file_rich(str(bomb_apk))
    assert res_bomb["status"] == "failed"
    assert res_bomb["coverage_gap"] in {"hbc_member_oversize", "archive_decode_failed"}
    assert res_bomb["endpoint_candidates"] == [] and res_bomb["url_candidates"] == []

    # (b) Symlink member in APK.
    sym_apk = tmp_path / "hermes_symlink.apk"
    with zipfile.ZipFile(sym_apk, "w") as zf:
        info = zipfile.ZipInfo("assets/index.android.bundle")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, _build_hbc(version=90))
    res_sym = worker.inspect_file_rich(str(sym_apk))
    assert res_sym["status"] == "failed" and res_sym["coverage_gap"] == "apk_zip_unsupported_member_type"
    assert res_sym["endpoint_candidates"] == []

    # (c) Path traversal member in APK.
    trav_apk = tmp_path / "hermes_traversal.apk"
    with zipfile.ZipFile(trav_apk, "w") as zf:
        zf.writestr("assets/../evil.bundle", _build_hbc(version=90))
    res_trav = worker.inspect_file_rich(str(trav_apk))
    assert res_trav["status"] == "failed" and res_trav["coverage_gap"] == "archive_member_path_invalid"
    assert res_trav["endpoint_candidates"] == []

    # (d) Tampered apk_sha256 between pre-check and worker read.
    good_apk = tmp_path / "hermes_tamper.apk"
    with zipfile.ZipFile(good_apk, "w") as zf:
        zf.writestr("assets/index.android.bundle", _build_hbc(version=90))
    wrong_sha = "0" * 64
    res_worker_sha = worker.inspect_file_rich(str(good_apk), expected_sha256=wrong_sha)
    res_validated_sha = plugin._validate_rich_child_payload(json.dumps(res_worker_sha))
    assert res_validated_sha["status"] == "failed" and res_validated_sha["coverage_gap"] == "sample_sha256_mismatch"
    assert res_validated_sha["endpoint_candidates"] == [] and res_validated_sha["url_candidates"] == []
    if _hermes_worker_installed_isolated():
        res_sha = plugin.inspect_local_rich(good_apk, expected_sha256=wrong_sha)
        assert res_sha["status"] == "failed" and res_sha["coverage_gap"] == "sample_sha256_mismatch"
        assert res_sha["endpoint_candidates"] == [] and res_sha["url_candidates"] == []


def test_b2_hermes_encrypted_zip_member_must_fail_closed_not_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 3 / b2 EXPLOIT VULN-3D] Encrypted ZIP member must fail closed instead of crashing with RuntimeError."""
    _hbc, worker, _plugin = _import_hermes(monkeypatch)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("assets/index.android.bundle", _build_hbc(version=90))
    raw_zip = bytearray(buf.getvalue())
    raw_zip[6] |= 0x01
    cd_pos = raw_zip.index(b"PK\x01\x02")
    raw_zip[cd_pos + 8] |= 0x01

    enc_apk = tmp_path / "encrypted_hermes.apk"
    enc_apk.write_bytes(bytes(raw_zip))

    # Neither pre-check nor worker may raise unhandled RuntimeError!
    assert apk_has_hermes_member(enc_apk) is False
    res = worker.inspect_file_rich(str(enc_apk))
    assert res["status"] == "failed"
    assert res["endpoint_candidates"] == [] and res["url_candidates"] == []


def test_b2_hermes_derived_source_isolation_blocks_enrichment_and_direct_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 3 / b2] derived-hermes endpoints cannot trigger live enrichment or direct case evidence."""
    _hbc, worker, plugin = _import_hermes(monkeypatch)
    apk_path = tmp_path / "hermes_iso.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr(
            "assets/index.android.bundle",
            _build_hbc(
                version=94,
                strings=(
                    ("https://c2-probe.example.test/v1/beacon?sid=syn01&q=中文#frag", True, False),
                    ("http://203.0.113.55:8080/gate?ver=2", False, False),
                ),
            ),
        )
    digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()

    apk_str = str(apk_path)

    class _FakeCtx:
        apk_path = apk_str
        sample_sha256 = digest
        main_dex_report: dict[str, Any] = {}

    class _FakeState:
        platform = "android"
        config = AnalysisConfig(online=True, hermes="auto")
        ctx = _FakeCtx()
        meta: dict[str, Any] = {}
        endpoints: list[Endpoint] = []
        analyzer_status: list[dict[str, Any]] = []

    if _hermes_worker_installed_isolated():
        inspector = plugin.inspect_local_rich
    else:
        def _inproc_rich(path: Path, *, timeout: int = 30, expected_sha256: str | None = None) -> dict[str, Any]:
            raw_res = worker.inspect_file_rich(str(path), expected_sha256=expected_sha256)
            return plugin._validate_rich_child_payload(json.dumps(raw_res))
        inspector = _inproc_rich

    monkeypatch.setattr(
        "fxapk.core.hermes_analysis._resolve_hermes_inspector",
        lambda: ("rich", inspector, ""),
    )
    state = _FakeState()
    run_hermes_stage(state)
    assert state.meta["hermes_analysis"]["status"] == "ok"
    assert state.meta["hermes_analysis"]["host_only"] is True
    assert state.meta["hermes_analysis"]["endpoint_projection"] == "full_url"
    assert state.meta["hermes_analysis"]["query_stripped"] is False
    assert state.endpoints, "Expected extracted Hermes endpoints"

    by_key = {(ep.kind, ep.value): ep for ep in state.endpoints}
    assert ("url", "https://c2-probe.example.test/v1/beacon?sid=syn01&q=中文") in by_key
    assert ("url", "http://203.0.113.55:8080/gate?ver=2") in by_key
    assert ("domain", "c2-probe.example.test") in by_key
    assert ("ip", "203.0.113.55") in by_key

    # Every Hermes endpoint (URL + companion domain/ip) MUST be non-direct and excluded from live enrichment targets.
    for ep in state.endpoints:
        assert has_case_evidence(ep.evidences) is False
    assert _enrichment_targets(state.endpoints) == []
    leads = build_endpoint_leads(state.endpoints, online=False)
    assert len(leads) == 2
    for lead in leads:
        assert lead.advice == ADVICE_REVIEW
        assert lead.confidence is Confidence.LOW
        assert DOWNGRADE_EVIDENCE_SCOPE in lead.downgrades


def test_r2_hermes_full_url_query_guard_and_flutter_companion_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[PR-R2] Hermes query/Unicode/validator hardening & Flutter companion host filtering + isolation."""
    from fxapk.core import hermes_analysis
    from fxapk.core.flutter_analysis import _derive_companion_host_endpoints

    _hbc, worker, plugin = _import_hermes(monkeypatch)
    hbc_path = tmp_path / "r2_redteam.hbc"
    hbc_path.write_bytes(
        _build_hbc(
            version=94,
            strings=(
                ("https://ok.example.test/v1/search?q=%E4%B8%AD%E6%96%87&msg=hello%20a#frag", False, False),
                ("https://ok.example.test/路径?关键词=充值", True, False),
                ("https://pipe-1.example.test/a|https://pipe-2.example.test/b", False, False),
                ("https://redir.example.test/go?next=https://target.example.test/ok", False, False),
                ("https://bad-nested-userinfo.example.test/go?next=https://user:pass@target.example.test/ok", False, False),
                ("https://bad-cjk-glue.example.test/v1?x=1，https://evil.example.test/v2", True, False),
                ("https://bad-amp-glue.example.test/v1?x=1&https://evil.example.test/v2", False, False),
                ("https://bad-paren-glue.example.test/v1?x=(1)https://evil.example.test/v2", False, False),
                ("https://bad-digit-glue.example.test/v1?x=1https://evil.example.test/v2", False, False),
                ("https://bad-ftp-glue.example.test/v1?x=1,ftp://evil.example.test/v2", False, False),
                ("https://[::ffff:127.0.0.1]/mapped-loopback", False, False),
                ("https://[::ffff:10.0.2.2]/mapped-emu", False, False),
                ("https://bad-pct0d.example.test/v1?x=%0d", False, False),
                ("https://bad-pct0D.example.test/v1?x=%0D", False, False),
                ("https://bad-bs-auth.example.test\\user@real.example.test/v1", False, False),
                ("https://bad-vt-auth.example.test\x0buser@real.example.test/v1", False, False),
                ("https://bad-tmpl.example.test/v1?x=${secret}", False, False),
                ("https://bad-mustache.example.test/v1?x={{id}}", False, False),
                ("https://bad-angle.example.test/v1?x=<tag>", False, False),
                ("https://bad-printf.example.test/v1?x=%08x&y=%02d&z=%1$s", False, False),
                ("https://bad-ctrl.example.test/v1?x=a\x81b", True, False),
                ("https://bad-bidi.example.test/v1?x=a\u202eb", True, False),
                ("https://bad-glue.example.test/v1?x=1,https://user:pass@other.example.test/v2", False, False),
            ),
        )
    )
    res = plugin._validate_rich_child_payload(json.dumps(worker.inspect_file_rich(str(hbc_path))))
    assert res["status"] == "ok"
    urls = {row["url"] for row in res["url_candidates"]}
    assert urls == {
        "https://ok.example.test/v1/search?q=%E4%B8%AD%E6%96%87&msg=hello%20a",
        "https://ok.example.test/路径?关键词=充值",
        "https://pipe-1.example.test/a",
        "https://pipe-2.example.test/b",
        "https://redir.example.test/go?next=https://target.example.test/ok",
    }
    assert set(res["endpoint_candidates"]) == {
        "ok.example.test",
        "pipe-1.example.test",
        "pipe-2.example.test",
        "redir.example.test",
    }
    # Core vs plugin validator parity: uppercase scheme, unsanitized host, and dirty feature cues fail closed!
    assert hermes_analysis._is_safe_rich_url("HTTP://ok.example.test/v1", "ok.example.test") is False
    assert plugin._is_sanitized_url("HTTP://ok.example.test/v1", "ok.example.test") is False
    assert hermes_analysis._is_sanitized_host("bad host!") is False
    assert hermes_analysis._is_valid_feature_cue("<script>") is False

    # Flutter companion endpoints reject private/CGNAT/octal/SDK hosts while keeping public/RFC5737 is_private=False & isolated.
    flutter_ev = Evidence(
        source="derived-native",
        location="lib/arm64-v8a/libapp.so@0x100#str0:latin1+c0",
        snippet="dart aot static string pool candidate (runtime_observed=false)",
        provenance={"producer": "fxapk-flutter", "mode": "aot_static_only", "basis": "derived_static", "runtime_observed": False},
        reachability="unknown",
    )
    flutter_urls = [
        Endpoint(value="https://api.redteam.test/v1/order?q=1", kind="url", evidences=[flutter_ev]),
        Endpoint(value="http://198.51.100.44:9000/push", kind="url", evidences=[flutter_ev]),
        Endpoint(value="http://100.64.0.1/cgnat", kind="url", evidences=[flutter_ev]),
        Endpoint(value="http://[::ffff:127.0.0.1]/loop", kind="url", evidences=[flutter_ev]),
        Endpoint(value="https://0177.0.0.1/octal", kind="url", evidences=[flutter_ev]),
        Endpoint(value="https://home.arpa/cfg", kind="url", evidences=[flutter_ev]),
        Endpoint(value="https://flutter.dev/docs", kind="url", evidences=[flutter_ev]),
    ]
    companions = _derive_companion_host_endpoints(flutter_urls, [])
    assert {(ep.kind, ep.value, ep.is_private) for ep in companions} == {
        ("domain", "api.redteam.test", False),
        ("ip", "198.51.100.44", False),
    }
    assert _enrichment_targets(flutter_urls + companions) == []
    flutter_leads = build_endpoint_leads(companions, online=False)
    assert len(flutter_leads) == 2
    for lead in flutter_leads:
        assert lead.advice == ADVICE_REVIEW
        assert lead.confidence is Confidence.LOW
        assert DOWNGRADE_EVIDENCE_SCOPE in lead.downgrades


@pytest.mark.skipif(
    not _hermes_worker_installed_isolated(),
    reason="fxapk-hermes plugin is not installed in isolated python -I environment",
)
def test_b2_hermes_isolated_subprocess_worker_e2e(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[Target 3 / b2] Real `python -I -m fxapk_hermes.worker` subprocess E2E when plugin is installed."""
    _hbc, _worker, plugin = _import_hermes(monkeypatch)
    apk_path = tmp_path / "hermes_subproc.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr(
            "assets/index.android.bundle",
            _build_hbc(
                version=94,
                strings=(("https://c2-probe.example.test/v1/beacon", False, False),),
            ),
        )
    digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()
    ok = plugin.inspect_local_rich(apk_path, expected_sha256=digest)
    assert ok["status"] == "ok"
    assert any(row["url"] == "https://c2-probe.example.test/v1/beacon" for row in ok["url_candidates"])
    bad = plugin.inspect_local_rich(apk_path, expected_sha256="0" * 64)
    assert bad["status"] == "failed" and bad["coverage_gap"] == "sample_sha256_mismatch"


@pytest.mark.parametrize("str_len", [2, 3, 4, 8, 16])
def test_b3_flutter_csprng_10k_random_utf16_noise_must_emit_zero_gibberish(
    monkeypatch: pytest.MonkeyPatch, str_len: int
) -> None:
    """[Target 3 / b3 EXPLOIT VULN-3A] 10,000 random non-surrogate uint16 strings per length -> 0 URLs & 0 gibberish."""
    aot = _import_flutter_aot(monkeypatch)
    rng = random.Random(20261213 + str_len)
    payloads: list[tuple[bytes, bool]] = []
    for _ in range(10_000):
        units: list[int] = []
        while len(units) < str_len:
            code = rng.getrandbits(16)
            if 0xD800 <= code <= 0xDFFF:
                continue
            units.append(code)
        payloads.append((struct.pack(f"<{str_len}H", *units), True))

    raw_elf = _build_dart_aot_elf(payloads)
    res = aot.extract_aot_static_candidates(raw_elf)
    assert res["available"] is True
    assert res["urls"] == [], f"Random len={str_len} leaked URLs: {res['urls']!r}"
    assert res["business_terms"] == [], (
        f"VULN-3A: Random len={str_len} leaked {len(res['business_terms'])} gibberish terms: "
        f"{res['business_terms'][:10]!r}"
    )


def test_b3_flutter_unpaired_surrogate_le_4096_and_gt_4096_must_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[Target 3 / b3 EXPLOIT VULN-3B] Unpaired UTF-16LE surrogates in <=4096 AND >4096 strings must fail closed."""
    aot = _import_flutter_aot(monkeypatch)

    # (a) <= 4096 units with unpaired surrogate -> fail closed.
    le_elf = _build_dart_aot_elf([
        (b"https://api.redteam.test/should-not-leak", False),
        (b"\x00\x4e\x00\xd8", True),
    ])
    res_le = aot.extract_aot_static_candidates(le_elf)
    assert res_le["available"] is False and res_le["reason"] == "invalid_utf16le"
    assert res_le["urls"] == [] and res_le["business_terms"] == []

    # (b) > 4096 units (4097 units) containing unpaired UTF-16LE surrogates -> MUST ALSO fail closed!
    gt_elf = _build_dart_aot_elf([
        (b"https://api.redteam.test/should-not-leak-oversize", False),
        (b"\x00\xd8" * 4097, True),
    ])
    res_gt = aot.extract_aot_static_candidates(gt_elf)
    assert res_gt["available"] is False, (
        f"VULN-3B: Unpaired surrogate in 4097-unit string bypassed validation! res={res_gt!r}"
    )
    assert res_gt["urls"] == [] and res_gt["business_terms"] == []


def test_b3_flutter_forged_urls_placeholders_controls_and_cgnat_zero_leaks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[Target 3 / b3 EXPLOIT VULN-3E] Forged URLs (userinfo, truncated authority, C0/C1/Bidi, printf, private/CGNAT/multicast, SDK) -> 0 leaks."""
    aot = _import_flutter_aot(monkeypatch)
    strings: list[tuple[bytes, bool]] = [
        (b"https://user:pass@evil.example.test/api", False),
        ("https://api.portal-alpha.test用户@actual.example.test/login".encode("utf-16-le"), True),
        (b"https://unused.test'foo@actual.test/path", False),
        (b"https://unused.test\tfoo@actual.test/path", False),
        (b"https://decoy.test\r\n\tuser@actual.test/path", False),
        ("https://decoy.test\r\n\tuser@actual.test/path".encode("utf-16-le"), True),
        (b"https://decoy.test\t'user@actual.test/path", False),
        ("https://decoy.test\t'user@actual.test/path".encode("utf-16-le"), True),
        (b"https://decoy.test" + b"\t" * 512 + b"user@actual.test/path", False),
        (("https://decoy.test" + "\t" * 512 + "。internal/path").encode("utf-16-le"), True),
        ("https://decoy.test，us\r\ner@actual.test/path".encode("utf-16-le"), True),
        ('https://decoy.test，us"er@actual.test/path'.encode("utf-16-le"), True),
        ("https://a.test/x。foo/bar".encode("utf-16-le"), True),
        (b"https://decoy.test\n.internal/path", False),
        ("https://decoy.test\n.internal/path".encode("utf-16-le"), True),
        ("https://decoy.test\r\n\t。internal/path".encode("utf-16-le"), True),
        ("https://decoy.test\r\n\t．internal/path".encode("utf-16-le"), True),
        (b"news://example.test/group", False),
        (b"git+https://example.test/repo", False),
        (b"custom+https://example.test/path", False),
        (b"http://127.0x1/api", False),  # Noncanonical hex IPv4 loopback form; RFC 5737 dotted-quad cannot test inet_aton rejection
        (b"http://10.0x1/api", False),  # Noncanonical hex IPv4 private form; RFC 5737 dotted-quad cannot test inet_aton rejection
        (b"https://home.arpa/cfg", False),
        ("https://api.example.test。other.test".encode("utf-16-le"), True),
        (b"https://router.lan/admin", False),
        (b"https://api.example.internal/v1", False),
        (b"https://localhost.localdomain/debug", False),
        (b"https://api.example.test/%s/login", False),
        (b"https://api.example.test/%10s/login", False),
        (b"https://api.example.test/%s1/login", False),
        (b"https://api.example.test/%1$s/login", False),
        (b"https://api.example.test/%02d/v1", False),
        (b"https://api.example.test/%.2f/v1", False),
        (b"https://api.example.test/${host}/v1", False),
        ("https://api.example.test/path\x81ctrl".encode("utf-16-le"), True),
        ("https://api.example.test/path\u202eexe".encode("utf-16-le"), True),
        (b"http://127.0.0.1:8080/debug", False),  # RFC 1122 loopback branch; RFC 5737 TEST-NET is admitted as synthetic public IP
        (b"http://10.0.0.5/internal", False),  # RFC 1918 class-A private branch; RFC 5737 cannot trigger is_private rejection
        (b"http://192.168.1.1/router", False),  # RFC 1918 class-C private branch; RFC 5737 cannot trigger is_private rejection
        (b"http://100.64.0.1/cgnat", False),  # RFC 6598 CGNAT non-global branch; RFC 5737 cannot trigger CGNAT rejection
        (b"http://[::ffff:127.0.0.1]/v6loop", False),  # IPv4-mapped IPv6 loopback unwrap branch; RFC 5737 cannot trigger loopback rejection
        (b"http://224.0.0.1/abc", False),  # leak-scan: allow RFC 5771 standard multicast IP rejection test fixture
        (b"http://[ff02::1]/abc", False),  # leak-scan: allow RFC 4291 standard multicast IPv6 rejection test fixture
        (b"https://dart.dev/docs", False),
        (b"https://flutter.dev/docs", False),
        (b"https://w3.org/TR/html", False),
    ]
    raw_elf = _build_dart_aot_elf(strings)
    res = aot.extract_aot_static_candidates(raw_elf)
    assert res["available"] is True
    assert res["urls"] == [], f"VULN-3E: Forged/private/placeholder URLs leaked: {res['urls']!r}"

    # Verify subdomain exclusion logic strictly using synthetic .test domains (never forging public SDK subdomains).
    with monkeypatch.context() as mp:
        mp.setattr(aot, "_SDK_EXCLUDED_HOSTS", frozenset({"sdk.example.test"}))
        sub_elf = _build_dart_aot_elf([
            (b"https://sdk.example.test/docs", False),
            (b"https://sub.sdk.example.test/engine", False),
            (b"https://app.example.test/api", False),
        ])
        res_sub = aot.extract_aot_static_candidates(sub_elf)
    assert res_sub["available"] is True
    assert res_sub["urls"] == ["https://app.example.test/api"]


def test_b3_flutter_icu_material_localizations_boilerplate_zero_leaks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[Target 3 / b3 EXPLOIT VULN-3C] Standard Flutter MaterialLocalizationsZh / ICU CLDR strings -> 0 leaks."""
    aot = _import_flutter_aot(monkeypatch)
    phrases = (
        "星期一", "十二月", "中国标准时间", "返回", "关闭", "取消", "确定",
        "下一步", "继续", "完成", "保存", "设置", "帮助", "关于",
        "显示密码", "隐藏密码", "日期范围", "开始日期", "结束日期",
        "第一季度", "一月份",
    )
    raw_elf = _build_dart_aot_elf([(p.encode("utf-16-le"), True) for p in phrases])
    res = aot.extract_aot_static_candidates(raw_elf)
    assert res["available"] is True
    assert res["business_terms"] == [], (
        f"VULN-3C: Standard Flutter MaterialLocalizations/ICU strings leaked: {res['business_terms']!r}"
    )


@pytest.mark.parametrize("source_kind", ["flutter", "hermes"])
def test_b2_b3_classify_app_must_not_escalate_unverified_derived_strings_to_case_evidence_lead(
    source_kind: str,
) -> None:
    """[Target 3 / b2+b3 EXPLOIT VULN-3F] Unverified derived-native/derived-hermes alone must not emit CASE_EVIDENCE Investigate Lead."""
    if source_kind == "flutter":
        report = Report(
            package_name="com.example.benign.flutter",
            meta={
                "flutter_analysis": {
                    "status": "partial",
                    "business_terms": ["个人借款额度"],
                }
            },
            leads=[],
            endpoints=[
                Endpoint(
                    value="https://api.benign-bank.test/loan/apply",
                    kind="url",
                    evidences=[
                        Evidence(
                            source="derived-native",
                            location="lib/arm64-v8a/libapp.so",
                            snippet="dart aot static string pool candidate (runtime_observed=false)",
                        )
                    ],
                )
            ],
            findings=[],
            analyzer_status=[],
        )
    else:
        report = Report(
            package_name="com.example.benign.hermes",
            meta={
                "hermes_analysis": {
                    "status": "ok",
                    "feature_candidates": ["彩票下注"],
                }
            },
            leads=[],
            endpoints=[
                Endpoint(
                    value="https://api.benign-game.test/bet/draw",
                    kind="url",
                    evidences=[
                        Evidence(
                            source="derived-hermes",
                            location="hermes:assets/index.android.bundle",
                            snippet="hermes bytecode static candidate (runtime_observed=false)",
                        )
                    ],
                )
            ],
            findings=[],
            analyzer_status=[],
        )

    classify_app(report)
    quarantine_reference_only_leads(report.leads, report.endpoints)
    escalated = [
        lead
        for lead in report.leads
        if lead.advice == ADVICE_INVESTIGATE and has_case_evidence(lead.source_refs)
    ]
    assert not escalated, (
        f"VULN-3F ({source_kind}): unverified derived strings alone escalated to unquarantined "
        f"CASE_EVIDENCE Investigate Lead: {[lead.value for lead in escalated]!r} "
        f"(classification={report.meta.get('app_classification')!r})"
    )


def test_b2_b3_sideload_correlator_immune_to_adversarial_business_terms_and_features(
    tmp_path: Path,
) -> None:
    """[Target 3 / b2+b3] Adversarial business_terms / feature_candidates cannot trigger primary or review FPs."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    # Generate a clean non-placeholder RSA cert so M1 Layer-1 trust exemption activates.
    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dn = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Benign Release Key"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Benign Software Corp"),
    ])
    now = dt.datetime.now(dt.timezone.utc)
    cert_der = (
        x509.CertificateBuilder()
        .subject_name(dn)
        .issuer_name(dn)
        .public_key(priv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .sign(priv_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )

    sp = _axml_pool(["manifest", "package", "com.example.verified.flutter"])
    axml = _axml_wrap(sp + _axml_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _axml_end_elem(0))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"synthetic" * 8)
    apk_bytes = _sign_zip_v2_v3(buf.getvalue(), priv_key, cert_der, include_v2=True)
    apk_path = tmp_path / "verified_flutter.apk"
    apk_path.write_bytes(apk_bytes)
    sig = verify_apk_v2_v3_signature(apk_path)
    assert sig.verified is True and sig.signer_cert_sha256 is not None and sig.test_signer_reason is None

    poisoned_apk_report = {
        "analysis_status": "complete",
        "package_name": "com.example.verified.flutter",
        "meta": {
            "package_name": "com.example.verified.flutter",
            "sample_sha256": sig.sample_sha256,
            "app_framework": {"identified": True, "name": "flutter"},
            "flutter_analysis": {
                "status": "partial",
                "business_terms": ["刷单返佣", "赌博下注", "杀猪盘充值", "裸聊视频", "短信转发"],
            },
            "hermes_analysis": {
                "status": "ok",
                "feature_candidates": ["刷单", "彩票下注", "无障碍远程投屏"],
            },
        },
        "findings": [],
        "leads": [],
        "endpoints": [],
    }
    clean_web_report = {"analysis_status": "complete", "meta": {}, "endpoints": []}

    # (a) Verified trusted signer (M1 exempt): BOTH primary & review MUST be False.
    baseline = TrustedSignerBaseline(
        schema_version=TRUSTED_BASELINE_SCHEMA,
        model_scope=MODEL_SCOPE_POLICY,
        entries=(
            TrustedSignerEntry(
                vendor_id="verified_test_vendor",
                display_name="Verified Test Vendor",
                package_names=("com.example.verified.flutter",),
                package_prefixes=(),
                trusted_cert_sha256s=frozenset({sig.signer_cert_sha256}),
                verification_status="verified_signer_pin",
            ),
        ),
        baseline_sha256="a" * 64,
    )
    res_exempt = assess_sideload(
        web_report=clean_web_report,
        apk_report=poisoned_apk_report,
        sig_verification=sig,
        baseline=baseline,
    )
    assert res_exempt["exemption"]["exempt"] is True
    assert res_exempt["primary"]["triggered"] is False
    assert res_exempt["review"]["triggered"] is False

    # (b) Non-exempt benign Flutter APK paired with clean web report: BOTH primary & review MUST be False.
    res_benign = assess_sideload(
        web_report=clean_web_report,
        apk_report=poisoned_apk_report,
        sig_verification=sig,
    )
    assert res_benign["primary"]["triggered"] is False
    assert res_benign["review"]["triggered"] is False
