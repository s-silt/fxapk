"""Regression tests for Codex Astra 6.3 Slice B findings (PR-1 #1,#2,#3,#5 + PR-4 #7,#8,#15,#16,#17,#18)."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import sys
import time
import zipfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from fxapk.analyzers.native_fingerprint import _validate_elf_structure
from fxapk.core import dex_string_deobf, visibility as V
from fxapk.core.apk import load_apk
from fxapk.core.dex_string_deobf import DeobfBudget, deobfuscate_dex_bytes
from fxapk.core.models import AnalysisConfig
from fxapk.core.observations import occurrence_id
from fxapk.core.parser_limits import ParserLimits
from fxapk.core.parser_worker import snapshot_from_dict, snapshot_to_dict
from fxapk.core.snapshot import build_snapshot
from fxapk.dynamic import recovery
from tests.test_dex_string_deobf import (
    _ClassSpec,
    _MethodSpec,
    _MiniDexBuilder,
    _fill_array_words,
    _minimal_axml,
    _op_const4,
    _op_const16,
    _op_const_string,
    _op_fill_array_data,
    _op_invoke_static,
    _op_new_array,
    _xor_bytes,
)
from tests.test_native_fingerprint import _build_two_load_elf64
from tests.test_recovery_pipeline import elf as build_elf1, execute


def _op_if_lt(a: int, b: int, off: int) -> list[int]:
    return [0x34 | ((a & 0xF) << 8) | ((b & 0xF) << 12), off & 0xFFFF]


def _op_if_eqz(a: int, off: int) -> list[int]:
    return [0x38 | ((a & 0xFF) << 8), off & 0xFFFF]


def _op_goto(off: int) -> int:
    return 0x28 | ((off & 0xFF) << 8)


def _op_add_lit8(dst: int, src: int, lit: int) -> list[int]:
    return [0xD8 | ((dst & 0xFF) << 8), (src & 0xFF) | ((lit & 0xFF) << 8)]


def _op_xor_lit8(dst: int, src: int, lit: int) -> list[int]:
    return [0xDF | ((dst & 0xFF) << 8), (src & 0xFF) | ((lit & 0xFF) << 8)]


def _op_aget_byte(dst: int, arr: int, idx: int) -> list[int]:
    return [0x48 | ((dst & 0xFF) << 8), (arr & 0xFF) | ((idx & 0xFF) << 8)]


def _op_aput_byte(val: int, arr: int, idx: int) -> list[int]:
    return [0x4F | ((val & 0xFF) << 8), (arr & 0xFF) | ((idx & 0xFF) << 8)]


def _op_iget_object(dst: int, obj: int, fid: int) -> list[int]:
    return [0x54 | ((dst & 0xF) << 8) | ((obj & 0xF) << 12), fid & 0xFFFF]


def _op_const_wide16(dst: int, val: int) -> list[int]:
    return [0x16 | ((dst & 0xFF) << 8), val & 0xFFFF]


def _make_dex_buf(size: int) -> bytearray:
    buf = bytearray(size)
    buf[:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 32, 112)
    return buf


def _make_fake_adb(
    *,
    pagesize_out: str | None = "4096\n",
    pagesize_raises: bool = False,
    maps: str = "00001000-00002000 r--p 00000000 00:00 0 /synthetic.dex",
    proc: str = "com.example.rec",
    pid: int = 7,
    read_size: int = 4096,
):
    payload = base64.b64encode(_make_dex_buf(read_size)).decode("ascii")

    def fake_adb(_serial: str, command: str, _limit: int = 0) -> str:
        if "getconf PAGESIZE" in command:
            if pagesize_raises:
                raise ValueError("adb_command_failed")
            return pagesize_out or ""
        if command.endswith("cmdline"):
            return f"{proc}\x00"
        if command.endswith("stat"):
            return f"{pid} ({proc}) " + " ".join(["1"] * 20)
        if command.endswith("maps"):
            return maps
        if command.startswith("dd "):
            return payload
        return ""

    return fake_adb


def test_pr1_1_plan_page_size_validated_against_live_device(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """PR-1 #1: plan page_size=4096 cannot bypass a live 16 KiB device probe."""
    assert recovery.probe_device_page_size_info(None) == (4096, "fallback_default", "invalid_serial")
    assert recovery.probe_device_page_size_info("bad serial!") == (4096, "fallback_default", "invalid_serial")

    monkeypatch.setattr(recovery, "_adb", _make_fake_adb(pagesize_out="16384\n"))
    assert recovery.probe_device_page_size_info("DEV16K") == (16384, "probed", None)
    assert recovery.probe_device_page_size("DEV16K") == 16384

    maps_16k = "00004000-00008000 r--p 00000000 00:00 0 /data/local/tmp/t.dex"
    monkeypatch.setattr(recovery, "_adb", _make_fake_adb(pagesize_out="16384\n", maps=maps_16k, read_size=16384))

    bad_dir = tmp_path / "mismatch"
    bad_dir.mkdir()
    with pytest.raises(ValueError, match="runtime_page_size_mismatch"):
        recovery.capture(
            {
                "serial": "DEV16K",
                "process_name": "com.example.rec",
                "pid": 7,
                "backend": "proc_mem",
                "page_size": 4096,
                "ranges": [{"address": 0x5000, "size": 0x1000}],
            },
            bad_dir,
        )

    ok_dir = tmp_path / "matched"
    ok_dir.mkdir()
    receipt = recovery.capture(
        {
            "serial": "DEV16K",
            "process_name": "com.example.rec",
            "pid": 7,
            "backend": "proc_mem",
            "page_size": 16384,
            "ranges": [{"address": 0x4000, "size": 0x4000}],
        },
        ok_dir,
    )
    assert receipt["state"] == "ok"
    assert receipt["page_size"] == 16384
    assert receipt["page_size_source"] == "probed"
    assert receipt.get("page_size_probe_error") is None
    assert "page_size_probe_fallback" not in receipt["reason_codes"]


def test_pr1_2_probe_fallback_preserved_in_receipt_on_read_success(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-1 #2: malformed or failed getconf fallback stays recorded even after a successful read."""
    monkeypatch.setattr(recovery, "_adb", _make_fake_adb(pagesize_out="bogus\n"))
    assert recovery.probe_device_page_size_info("DEV1") == (4096, "fallback_default", "probe_empty_or_malformed")
    d1 = tmp_path / "malformed"
    d1.mkdir()
    r1 = recovery.capture(
        {
            "serial": "DEV1",
            "process_name": "com.example.rec",
            "pid": 7,
            "backend": "proc_mem",
            "map_name_contains": "synthetic.dex",
        },
        d1,
    )
    assert len(r1["dex_files"]) == 1
    assert r1["page_size"] == 4096
    assert r1["page_size_source"] == "fallback_default"
    assert r1["page_size_probe_error"] == "probe_empty_or_malformed"
    assert "page_size_probe_fallback" in r1["reason_codes"]
    assert r1["state"] == "partial"

    monkeypatch.setattr(recovery, "_adb", _make_fake_adb(pagesize_raises=True))
    assert recovery.probe_device_page_size_info("DEV1") == (4096, "fallback_default", "probe_failed")
    d2 = tmp_path / "plan_unverified"
    d2.mkdir()
    r2 = recovery.capture(
        {
            "serial": "DEV1",
            "process_name": "com.example.rec",
            "pid": 7,
            "backend": "proc_mem",
            "page_size": 4096,
            "map_name_contains": "synthetic.dex",
        },
        d2,
    )
    assert len(r2["dex_files"]) == 1
    assert r2["page_size"] == 4096
    assert r2["page_size_source"] == "plan_unverified"
    assert r2["page_size_probe_error"] == "probe_failed"
    assert "page_size_probe_fallback" in r2["reason_codes"]
    assert r2["state"] == "partial"


def test_pr1_3_elf_p_align_64k_and_2m_distinct_16k_pages_accepted() -> None:
    """PR-1 #3: congruent p_align=0x10000/0x200000 segments in distinct 16 KiB pages return (True, 4)."""
    elf_64k = _build_two_load_elf64(
        (5, 0x4000, 0x4000, 0x4000, 0x4000, 0x10000),
        (4, 0x8000, 0x8000, 0x4000, 0x4000, 0x10000),
    )
    assert _validate_elf_structure(elf_64k) == (True, 4)

    elf_2m = _build_two_load_elf64(
        (5, 0x4000, 0x4000, 0x4000, 0x4000, 0x200000),
        (4, 0x8000, 0x8000, 0x4000, 0x4000, 0x200000),
    )
    assert _validate_elf_structure(elf_2m) == (True, 4)

    elf_8k = _build_two_load_elf64(
        (5, 0x1000, 0x1000, 0x1000, 0x1000, 0x2000),
        (4, 0x2000, 0x2000, 0x1000, 0x1000, 0x2000),
    )
    assert _validate_elf_structure(elf_8k) == (True, 4)

    same_4k = _build_two_load_elf64(
        (5, 0x1000, 0x1000, 0x100, 0x100, 0x10000),
        (4, 0x1200, 0x1200, 0x100, 0x100, 0x10000),
    )
    assert _validate_elf_structure(same_4k) == (False, -1)

    bad_cong = _build_two_load_elf64(
        (5, 0x1000, 0x5000, 0x1000, 0x1000, 0x10000),
        (4, 0x8000, 0x8000, 0x1000, 0x1000, 0x10000),
    )
    assert _validate_elf_structure(bad_cong) == (False, 0)


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_pr1_5_emulate_elf_aligned_default_base_for_2mib_segment(tmp_path: Path) -> None:
    """PR-1 #5: omitted/None base rounds up to 2 MiB p_align; explicit misaligned base still fails."""
    pytest.importorskip("unicorn")
    pytest.importorskip("elftools")
    code = bytes.fromhex("0000018bc0035fd6")  # add x0, x0, x1; ret
    elf_2m = build_elf1(code, p_offset=0x1000, p_vaddr=0x201000, p_align=0x200000)
    vectors = [
        {"args": [2, 3], "expected_return": 5},
        {"args": [11, 4], "expected_return": 15},
    ]

    res_default = execute(elf_2m, {"format": "elf", "entry": 0x201000, "vectors": vectors}, tmp_path)
    assert res_default["state"] == "ok"
    assert all(row["output_matches"] for row in res_default["vectors"])

    res_none = execute(elf_2m, {"format": "elf", "base": None, "entry": 0x201000, "vectors": vectors}, tmp_path)
    assert res_none["state"] == "ok"

    bad = execute(elf_2m, {"format": "elf", "base": 0x100000, "entry": 0x201000, "vectors": vectors}, tmp_path)
    assert bad["state"] == "failed" and "emulation_code_alignment" in bad["reason_codes"]

    elf_huge = build_elf1(code, p_offset=0x1000, p_vaddr=0x1000, p_align=1 << 48)
    huge = execute(elf_huge, {"format": "elf", "entry": 0x1000, "vectors": vectors}, tmp_path)
    assert huge["state"] == "failed" and "emulation_code_alignment" in huge["reason_codes"]


def frozen_clock(monkeypatch: pytest.MonkeyPatch, now: float = 1000.0) -> None:
    """Pin the deobfuscator clock so functional assertions never depend on host speed."""
    monkeypatch.setattr(dex_string_deobf, "_now", lambda: now)


def _append_fill_payload(words: list[int], fill_pc: int, reg: int, payload: bytes) -> None:
    if len(words) & 1:
        words.append(0x0000)
    target = len(words)
    words[fill_pc : fill_pc + 3] = _op_fill_array_data(reg, target - fill_pc)
    words.extend(_fill_array_words(payload))


def test_pr4_7_inline_xor_requires_loop_and_matching_dest_array() -> None:
    """PR-4 #7: straight-line single-element XOR store must not fabricate whole-array URL."""
    secret = "https://noloop.example.test/api"
    key = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([key]))

    def _run_method(words_fn: Any, *, params: tuple[str, ...] = (), ins: int = 0) -> tuple[Any, ...]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/Inline;"
        b.add_type("[B")
        b.add_type("I")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", params, "V", 0x0009, 8, ins, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        spec.methods[0].words = words_fn(t_idx["[B"])
        recs, _ = deobfuscate_dex_bytes(b.build())
        return recs

    # 1) Single straight-line arr[0] ^= k; return -> empty
    def _single_const(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.extend([_op_const4(2, 0), *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), 0x338D, *_op_aput_byte(3, 0, 2), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run_method(_single_const) == ()

    # 2) Straight-line arr[p0] ^= k (unknown index, no loop) -> empty
    def _single_param(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.extend([*_op_aget_byte(3, 0, 7), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 7), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run_method(_single_param, params=("I",), ins=1) == ()

    # 3) Loop with constant unmodified index arr[0] ^= k -> empty
    def _const_idx_loop(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.append(_op_const4(2, 0))
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2)])
        w.append(_op_goto(lpc - len(w)))
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run_method(_const_idx_loop) == ()

    # 4) Loop storing into mismatched-length destination array -> empty
    def _bad_dest_len(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.extend([_op_const4(4, 4), *_op_new_array(5, 4, bt), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 5, 2), *_op_add_lit8(2, 2, 1)])
        w.extend(_op_if_lt(2, 1, lpc - len(w)))
        w.append(0x000E)
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run_method(_bad_dest_len) == ()

    # 5) Loop storing into same-length destination array -> recovers secret
    def _same_dest_len(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.extend([*_op_new_array(5, 1, bt), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 5, 2), *_op_add_lit8(2, 2, 1)])
        w.extend(_op_if_lt(2, 1, lpc - len(w)))
        w.append(0x000E)
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert {r.value for r in _run_method(_same_dest_len)} == {secret}

    # 6) Unrolled constant stores: full 0..len-1 emits; partial 0..len-2 does not
    short = "https://u.test"
    enc_s = _xor_bytes(short.encode("utf-8"), bytes([key]))

    def _unrolled(count: int):
        def _fn(bt: int) -> list[int]:
            w = [*_op_const16(1, len(enc_s)), *_op_new_array(0, 1, bt)]
            fpc = len(w)
            w.extend(_op_fill_array_data(0, 0))
            for i in range(count):
                w.extend([*_op_const16(2, i), *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2)])
            w.append(0x000E)
            _append_fill_payload(w, fpc, 0, enc_s)
            return w
        return _fn

    assert _run_method(_unrolled(len(enc_s) - 1)) == ()
    assert {r.value for r in _run_method(_unrolled(len(enc_s)))} == {short}


def test_pr4_8_b64_helper_requires_actual_xor() -> None:
    """PR-4 #8: 2-string Base64 helper with aget-byte and no XOR emits zero records."""
    secret = "https://noxor.example.test/v1"
    key = "KeyVal1"
    enc_b64 = base64.b64encode(_xor_bytes(secret.encode("utf-8"), key.encode("utf-8"))).decode("ascii")

    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/B64Only;"
    b64_cls = "Landroid/util/Base64;"
    b.add_type("Ljava/lang/String;")
    b.add_type("[B")
    b.add_type("I")
    b.add_string(enc_b64)
    b.add_string(key)
    b.add_method_ref(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")
    spec = _ClassSpec(
        desc=cls,
        methods=[
            _MethodSpec(cls, "fakeDec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;", 0x0009, 5, 2, 2),
            _MethodSpec(cls, "xorBytes", ("[B", "[B"), "Ljava/lang/String;", 0x0009, 5, 2, 0),
            _MethodSpec(cls, "wrapDec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;", 0x0009, 5, 2, 2),
            _MethodSpec(cls, "callFake", (), "V", 0x0009, 4, 0, 2),
            _MethodSpec(cls, "callWrap", (), "V", 0x0009, 4, 0, 2),
        ],
    )
    b.add_class(spec)
    s_idx, _t, _p, _f, m_idx = b.finalize_indices()
    m_b64 = m_idx[(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")]
    m_fake = m_idx[(cls, "fakeDec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")]
    m_xor = m_idx[(cls, "xorBytes", ("[B", "[B"), "Ljava/lang/String;")]
    m_wrap = m_idx[(cls, "wrapDec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")]

    spec.methods[0].words = [_op_const4(0, 0), *_op_invoke_static(m_b64, [3, 0]), 0x000C, *_op_aget_byte(1, 0, 2), 0x0011]
    spec.methods[1].words = [*_op_aget_byte(0, 3, 2), *_op_aget_byte(1, 4, 2), 0x0097, 0x0100, *_op_aput_byte(0, 3, 2), 0x0011]
    spec.methods[2].words = [_op_const4(0, 0), *_op_invoke_static(m_b64, [3, 0]), 0x000C, *_op_invoke_static(m_xor, [0, 4]), 0x0011]
    spec.methods[3].words = [*_op_const_string(0, s_idx[enc_b64]), *_op_const_string(1, s_idx[key]), *_op_invoke_static(m_fake, [0, 1]), 0x000E]
    spec.methods[4].words = [*_op_const_string(0, s_idx[enc_b64]), *_op_const_string(1, s_idx[key]), *_op_invoke_static(m_wrap, [0, 1]), 0x000E]

    recs, _ = deobfuscate_dex_bytes(b.build())
    assert [(r.value, r.locator["method_name"]) for r in recs] == [(secret, "callWrap")]


def test_pr4_15_deferred_confirmed_loop_enforces_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """PR-4 #15: deferred confirmed loop checks deadline per iteration and marks budget_exhausted."""
    payload = _xor_bytes(b"A" * 4096, b"\x5a")
    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/Big;"
    b.add_type("[B")
    spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "many", (), "V", 0x0009, 6, 0, 0)])
    b.add_class(spec)
    _s, t_idx, _p, _f, _m = b.finalize_indices()

    w = [*_op_const16(1, len(payload)), *_op_new_array(0, 1, t_idx["[B"])]
    fpc = len(w)
    w.extend(_op_fill_array_data(0, 0))
    for _ in range(64):
        w.extend([*_op_new_array(4, 1, t_idx["[B"]), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, 0x5A), *_op_aput_byte(3, 4, 2), *_op_add_lit8(2, 2, 1)])
        w.extend(_op_if_lt(2, 1, lpc - len(w)))
    w.append(0x000E)
    _append_fill_payload(w, fpc, 0, payload)
    spec.methods[0].words = w
    raw = b.build()

    cxor_calls = 0
    real_cxor = dex_string_deobf._cxor
    clock = {"t": 100.0}

    def counting_cxor(data: bytes | bytearray, key: bytes, cap: int) -> bytes:
        nonlocal cxor_calls
        cxor_calls += 1
        if cxor_calls >= 2:
            clock["t"] = 101.0
        return real_cxor(data, key, cap)

    monkeypatch.setattr(dex_string_deobf, "_cxor", counting_cxor)
    monkeypatch.setattr(dex_string_deobf.time, "monotonic", lambda: clock["t"])

    budget = DeobfBudget(max_wall_sec=0.01, max_code_units=4096)
    _recs, stats = deobfuscate_dex_bytes(raw, budget=budget)
    assert cxor_calls == 2
    assert stats["budget_exhausted"] is True
    assert budget.budget_exhausted is True


def test_pr4_16_visibility_partial_when_deobf_budget_exhausted() -> None:
    """PR-4 #16: deobf_budget_exhausted=True downgrades DEX visibility to partial with specific reason."""
    vis, why = V._dex_visibility({
        "dex_available": True,
        "dex_decode_visibility": {"status": "complete", "deobf_budget_exhausted": True},
    })
    assert vis == V.VIS_PARTIAL
    assert why == ["DEX 静态字节码反混淆预算触发（部分方法未完成扫描）；原始字符串池与已还原证据保留，见 dex_decode_visibility"]

    vis_ok, why_ok = V._dex_visibility({
        "dex_available": True,
        "dex_decode_visibility": {"status": "complete", "deobf_budget_exhausted": False},
    })
    assert vis_ok == V.VIS_COMPLETE
    assert why_ok == []

    vis_decode, why_decode = V._dex_visibility({
        "dex_available": True,
        "dex_decode_visibility": {"status": "partial", "deobf_budget_exhausted": True},
    })
    assert vis_decode == V.VIS_PARTIAL
    assert "DEX 字符串解码预算触发" in why_decode[0]


def _build_b64_call_dex(secret: str, *, overloaded: bool = False) -> bytes:
    key = "ProvKey5"
    enc_b64 = base64.b64encode(_xor_bytes(secret.encode("utf-8"), key.encode("utf-8"))).decode("ascii")
    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/Id;"
    b64_cls = "Landroid/util/Base64;"
    b.add_type("Ljava/lang/String;")
    b.add_type("[B")
    b.add_type("I")
    b.add_string(enc_b64)
    b.add_string(key)
    b.add_method_ref(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")
    methods = [
        _MethodSpec(cls, "dec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;", 0x0009, 5, 2, 2),
        _MethodSpec(cls, "foo", ("I",), "V", 0x0009, 4, 1, 2),
    ]
    if overloaded:
        methods.append(_MethodSpec(cls, "foo", ("Ljava/lang/String;",), "V", 0x0009, 4, 1, 2))
    spec = _ClassSpec(desc=cls, methods=methods)
    b.add_class(spec)
    s_idx, _t, _p, _f, m_idx = b.finalize_indices()
    m_b64 = m_idx[(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")]
    m_dec = m_idx[(cls, "dec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")]
    spec.methods[0].words = [_op_const4(0, 0), *_op_invoke_static(m_b64, [3, 0]), 0x000C, 0x0197, 0x0201, 0x0011]
    call_words = [*_op_const_string(0, s_idx[enc_b64]), *_op_const_string(1, s_idx[key]), *_op_invoke_static(m_dec, [0, 1]), 0x000E]
    spec.methods[1].words = list(call_words)
    if overloaded:
        spec.methods[2].words = list(call_words)
    return b.build()


def test_pr4_17_provenance_and_overloaded_method_identity(tmp_path: Path) -> None:
    """PR-4 #17: overloaded methods and same-basename main vs extra DEX keep distinct occurrence_ids."""
    secret = "https://overload.example.test/path"
    dex_ov = _build_b64_call_dex(secret, overloaded=True)
    recs, _ = deobfuscate_dex_bytes(
        dex_ov,
        dex_name="classes.dex",
        base_provenance={
            "extractor": "androguard-string-data-v1",
            "member_sha256": hashlib.sha256(dex_ov).hexdigest(),
            "source_kind": "main",
            "member_path": "classes.dex",
        },
    )
    assert len(recs) == 2
    assert {r.locator["method_proto"] for r in recs} == {"(I)V", "(Ljava/lang/String;)V"}
    assert len({r.locator["method_idx"] for r in recs}) == 2
    assert len({r.locator["code_offset"] for r in recs}) == 1
    assert all(r.provenance["extractor"] == "dex-string-deobf-v1" for r in recs)
    assert all(set(asdict(r)) == {"value", "provenance", "locator"} for r in recs)

    occ_ov = {
        occurrence_id({"source": "dex", "location": "classes.dex", "provenance": r.provenance, "locator": r.locator})
        for r in recs
    }
    assert len(occ_ov) == 2 and None not in occ_ov

    # End-to-end: main classes.dex + extra classes.dex with identical basename produce distinct occurrence_ids
    dex_bytes = _build_b64_call_dex(secret, overloaded=False)
    dex_sha = hashlib.sha256(dex_bytes).hexdigest()
    apk_path = tmp_path / "id.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", _minimal_axml("com.example.id"))
        zf.writestr("classes.dex", dex_bytes)
    extra_path = tmp_path / "classes.dex"
    extra_path.write_bytes(dex_bytes)

    ctx = load_apk(str(apk_path), AnalysisConfig(online=False), extra_dex=[str(extra_path)])
    try:
        deobf = [r for r in ctx.dex_string_records() if r.provenance.get("kind") == "dex_static_deobf"]
        assert len(deobf) == 2
        assert {r.provenance.get("source_kind") for r in deobf} == {"main", "extra"}
        assert all(r.provenance.get("member_sha256") == dex_sha for r in deobf)
        occs = {
            occurrence_id({"source": "dex", "location": "classes.dex", "provenance": r.provenance, "locator": r.locator})
            for r in deobf
        }
        assert len(occs) == 2

        snap = build_snapshot(ctx)
        payload = snapshot_to_dict(snap)
        payload["parser_limits"] = ParserLimits(timeout_sec=30, memory_bytes=256 * 1024 * 1024).to_dict()
        payload["declared_sizes"] = dict(snap.declared_sizes or {})
        payload["hiddenapi_relaxation"] = dict(snap.hiddenapi_relaxation or {})
        restored = snapshot_from_dict(payload)
        assert len([r for r in restored.dex_string_records() if r.provenance.get("kind") == "dex_static_deobf"]) == 2
    finally:
        ctx.release_heavy_state()


def test_pr4_18_invalidates_stale_registers_on_overwrite_and_join() -> None:
    """PR-4 #18: unmodeled writes, wide writes, and control-flow joins invalidate stale registers."""
    secret = "https://stale.example.test/secret"
    key = "StaleK88"
    enc_b64 = base64.b64encode(_xor_bytes(secret.encode("utf-8"), key.encode("utf-8"))).decode("ascii")

    def _run_case(body_fn: Any) -> tuple[Any, ...]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/Stale;"
        b64_cls = "Landroid/util/Base64;"
        b.add_type("Ljava/lang/String;")
        b.add_type("[B")
        b.add_type("I")
        b.add_string(enc_b64)
        b.add_string(key)
        b.add_string("other")
        b.add_method_ref(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")
        b.add_field(cls, "f", "Ljava/lang/String;")
        spec = _ClassSpec(
            desc=cls,
            methods=[
                _MethodSpec(cls, "dec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;", 0x0009, 6, 2, 2),
                _MethodSpec(cls, "run", (), "V", 0x0009, 6, 0, 2),
            ],
        )
        b.add_class(spec)
        s_idx, _t, _p, f_idx, m_idx = b.finalize_indices()
        m_b64 = m_idx[(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")]
        m_dec = m_idx[(cls, "dec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")]
        fid = f_idx[(cls, "f", "Ljava/lang/String;")]
        spec.methods[0].words = [_op_const4(0, 0), *_op_invoke_static(m_b64, [3, 0]), 0x000C, 0x0197, 0x0201, 0x0011]
        spec.methods[1].words = body_fn(s_idx[enc_b64], s_idx[key], s_idx["other"], fid, m_dec)
        recs, _ = deobfuscate_dex_bytes(b.build())
        return recs

    # 1) iget-object overwrites v0
    assert _run_case(lambda se, sk, _so, fid, md: [
        *_op_const_string(0, se), *_op_iget_object(0, 0, fid), *_op_const_string(1, sk), *_op_invoke_static(md, [0, 1]), 0x000E,
    ]) == ()

    # 2) const-wide/16 v0 overwrites (v0, v1) -> kills v1
    assert _run_case(lambda se, sk, _so, _fid, md: [
        *_op_const_string(1, se), *_op_const_wide16(0, 0), *_op_const_string(2, sk), *_op_invoke_static(md, [1, 2]), 0x000E,
    ]) == ()

    # 3) Forward join clears regs
    assert _run_case(lambda se, sk, _so, _fid, md: [
        *_op_const_string(0, se), *_op_const_string(1, sk), *_op_if_eqz(3, 3), 0x0000, *_op_invoke_static(md, [0, 1]), 0x000E,
    ]) == ()

    # 4) packed-switch target clears regs
    def _switch_case(se: int, sk: int, _so: int, _fid: int, md: int) -> list[int]:
        w = [*_op_const_string(0, se), *_op_const_string(1, sk)]
        sw_pc = len(w)
        w.extend([0x032B, 0, 0])  # packed-switch v3, :payload
        case_pc = len(w)
        w.extend([*_op_invoke_static(md, [0, 1]), 0x000E])
        if len(w) & 1:
            w.append(0x0000)
        p_pc = len(w)
        rel_p = (p_pc - sw_pc) & 0xFFFFFFFF
        w[sw_pc : sw_pc + 3] = [0x032B, rel_p & 0xFFFF, (rel_p >> 16) & 0xFFFF]
        rel_c = (case_pc - sw_pc) & 0xFFFFFFFF
        w.extend([0x0100, 1, 0, 0, rel_c & 0xFFFF, (rel_c >> 16) & 0xFFFF])
        return w

    assert _run_case(_switch_case) == ()

    # 5) Backward loop header clears loop-variant v0 overwritten later in loop
    def _loop_overwrite(se: int, sk: int, so: int, _fid: int, md: int) -> list[int]:
        w = [*_op_const_string(0, se), *_op_const_string(1, sk)]
        lpc = len(w)
        w.extend([*_op_invoke_static(md, [0, 1]), *_op_const_string(0, so)])
        w.extend(_op_if_lt(2, 3, lpc - len(w)))
        w.append(0x000E)
        return w

    assert _run_case(_loop_overwrite) == ()

    # 6) Unconditional goto clears regs before next instruction
    assert _run_case(lambda se, sk, _so, _fid, md: [
        *_op_const_string(0, se), *_op_const_string(1, sk), _op_goto(1), *_op_invoke_static(md, [0, 1]), 0x000E,
    ]) == ()


def _op_if_ge(a: int, b: int, off: int) -> list[int]:
    return [0x35 | ((a & 0xF) << 8) | ((b & 0xF) << 12), off & 0xFFFF]


def _op_array_length(dst: int, arr: int) -> int:
    return 0x21 | ((dst & 0xF) << 8) | ((arr & 0xF) << 12)


def _op_move_object(dst: int, src: int) -> int:
    return 0x07 | ((dst & 0xF) << 8) | ((src & 0xF) << 12)


def _op_rem_int(dst: int, a: int, b: int) -> list[int]:
    return [0x94 | ((dst & 0xFF) << 8), (a & 0xFF) | ((b & 0xFF) << 8)]


def _op_xor_int(dst: int, a: int, b: int) -> list[int]:
    return [0x97 | ((dst & 0xFF) << 8), (a & 0xFF) | ((b & 0xFF) << 8)]


def test_rereview_1_loop_coverage_verification() -> None:
    """Re-review #1 [P1]: require i=0, i+=1 (sole write), matching idx, exact bound, and rem-int for key array."""
    secret = "https://strict.example.test/ok"
    key = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([key]))
    mkey = b"K7x9Q2"
    menc = _xor_bytes(secret.encode("utf-8"), mkey)

    def _run(words_fn: Any, *, params: tuple[str, ...] = (), ins: int = 0) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/LoopChk;"
        b.add_type("[B")
        b.add_type("I")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", params, "V", 0x0009, 10, ins, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        spec.methods[0].words = words_fn(t_idx["[B"])
        recs, _ = deobfuscate_dex_bytes(b.build())
        return {r.value for r in recs}

    # 1) Alternating-byte loop (i += 2) -> rejected
    def _step2(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.append(_op_const4(2, 0))
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 2)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run(_step2) == set()

    # 2) Double i += 1 (effective step 2) -> rejected
    def _double_inc(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.append(_op_const4(2, 0))
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run(_double_inc) == set()

    # 3) Initialized i = 1 (not 0) -> rejected
    def _init1(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.append(_op_const4(2, 1))
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run(_init1) == set()

    # 4) Bound len - 1 -> rejected
    def _short_bound(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.extend([*_op_const16(4, len(enc) - 1), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 4, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run(_short_bound) == set()

    # 5) Inverted branch if-ge i, len, :loop -> rejected
    def _inverted(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.append(_op_const4(2, 0))
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_ge(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run(_inverted) == set()

    # 6) Extra inner branch skipping aput -> rejected
    def _skip_branch(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.append(_op_const4(2, 0))
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_if_eqz(9, 4), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run(_skip_branch, params=("I",), ins=1) == set()

    # 7) Second aput overwriting arr[i] = 0 inside loop -> rejected
    def _clobber_aput(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.extend([_op_const4(5, 0), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_aput_byte(5, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run(_clobber_aput) == set()

    # 8) Mismatched aget index (v2) vs aput index (v9) -> rejected
    def _mismatch_idx(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.append(_op_const4(2, 0))
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 9), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run(_mismatch_idx, params=("I",), ins=1) == set()

    # 9) Canonical d8 for-loop with array-length + head if-ge + goto -> accepted
    def _d8_for(bt: int) -> list[int]:
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.extend([_op_array_length(4, 0), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_if_ge(2, 4, 12), *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), 0x338D, *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([_op_goto(lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        return w

    assert _run(_d8_for) == {secret}

    # 10) Multi-byte key array with rem-int (idx % key_len) -> accepted; wrong mod or unrelated idx -> rejected
    def _multibyte(mode: str):
        def _fn(bt: int) -> list[int]:
            w = [*_op_const16(1, len(menc)), *_op_new_array(0, 1, bt)]
            fp0 = len(w)
            w.extend(_op_fill_array_data(0, 0))
            w.extend([*_op_const16(5, len(mkey)), *_op_new_array(4, 5, bt)])
            fp1 = len(w)
            w.extend(_op_fill_array_data(4, 0))
            w.extend([_op_array_length(6, 4) if mode == "ok" else _op_const4(6, len(mkey) - 1), _op_const4(2, 0)])
            lpc = len(w)
            if mode == "unrelated":
                w.extend([*_op_aget_byte(3, 0, 2), *_op_aget_byte(7, 4, 9)])
            else:
                w.extend([*_op_aget_byte(3, 0, 2), *_op_rem_int(7, 2, 6), *_op_aget_byte(7, 4, 7)])
            w.extend([*_op_xor_int(3, 3, 7), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
            w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
            _append_fill_payload(w, fp0, 0, menc)
            _append_fill_payload(w, fp1, 4, mkey)
            return w
        return _fn

    assert _run(_multibyte("ok")) == {secret}
    assert _run(_multibyte("bad_mod")) == set()
    assert _run(_multibyte("unrelated"), params=("I",), ins=1) == set()


def test_rereview_2_unrolled_and_alias_invalidation() -> None:
    """Re-review #2 [P1]: unmodeled invoke, escaping store, and aliased fill-array-data invalidate xwritten."""
    short = "https://a.test"
    key = 0x5A
    enc = _xor_bytes(short.encode("utf-8"), bytes([key]))
    zeros = b"\x00" * len(enc)
    mid_i = len(enc) // 2

    def _run(kind: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/Alias;"
        arr_cls = "Ljava/util/Arrays;"
        b.add_type("[B")
        b.add_type("B")
        b.add_type("[[B")
        b.add_method_ref(arr_cls, "fill", ("[B", "B"), "V")
        b.add_field(cls, "sf", "[B")
        b.add_field(cls, "inf", "[B")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 2)])
        b.add_class(spec)
        _s, t_idx, _p, f_idx, m_idx = b.finalize_indices()
        bt = t_idx["[B"]
        m_fill = m_idx[(arr_cls, "fill", ("[B", "B"), "V")]
        f_sf = f_idx[(cls, "sf", "[B")]
        f_inf = f_idx[(cls, "inf", "[B")]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fp0 = len(w)
        w.extend(_op_fill_array_data(0, 0))
        fp1: int | None = None
        if kind == "alias_fill_zero":
            w.append(_op_move_object(4, 0))
        elif kind == "alias_fill_ok":
            w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt), _op_move_object(4, 0)]
            fp0 = len(w)
            w.extend([*_op_fill_array_data(4, 0), _op_const4(2, 0)])
            lpc = len(w)
            w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
            w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
            _append_fill_payload(w, fp0, 4, enc)
            spec.methods[0].words = w
            return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}
        for i in range(mid_i):
            w.extend([*_op_const16(2, i), *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2)])
        if kind == "arrays_fill":
            w.extend([_op_const4(5, 0), *_op_invoke_static(m_fill, [0, 5])])
        elif kind == "alias_fill_zero":
            fp1 = len(w)
            w.extend(_op_fill_array_data(4, 0))
        elif kind == "sput":
            w.extend([0x0069, f_sf & 0xFFFF])
        elif kind == "iput":
            w.extend([0x505B, f_inf & 0xFFFF])
        elif kind == "aput_obj":
            w.extend([0x004D, 0x0506])
        for i in range(mid_i, len(enc)):
            w.extend([*_op_const16(2, i), *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2)])
        w.append(0x000E)
        _append_fill_payload(w, fp0, 0, enc)
        if fp1 is not None:
            _append_fill_payload(w, fp1, 4, zeros)
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("arrays_fill") == set()
    assert _run("alias_fill_zero") == set()
    assert _run("sput") == set()
    assert _run("iput") == set()
    assert _run("aput_obj") == set()
    assert _run("alias_fill_ok") == {short}


@pytest.mark.wallclock
def test_rereview_3_cfg_info_dense_overlapping_branches_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Re-review #3 [P1]: dense overlapping backward branches run in O(B log B) < 50ms and honor deadline."""
    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/Dense;"
    spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 4, 0, 0)])
    b.add_class(spec)
    b.finalize_indices()
    w = [_op_const4(0, 1)]
    for i in range(250):
        off = -min(len(w), 120 if i % 2 == 0 else 2)
        w.extend(_op_if_eqz(0, off))
    # xor + aput keep the method an inline-XOR candidate, so the dense CFG is really analysed.
    w.extend([*_op_xor_lit8(0, 0, 1), *_op_aput_byte(0, 1, 2), 0x000E])
    assert len(w) <= 512
    spec.methods[0].words = w
    raw = b.build()

    t0 = time.monotonic()
    recs, stats = deobfuscate_dex_bytes(raw)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    assert recs == ()
    assert elapsed_ms < 50.0
    assert stats["budget_exhausted"] is False
    assert stats["coverage_gaps"] == {}
    assert (stats["methods_attempted"], stats["methods_completed"]) == (1, 1)

    # Deadline expiring directly inside _cfg_info returns None and flags budget_exhausted=True
    cfg_calls = {"n": 0}

    def cfg_mono() -> float:
        cfg_calls["n"] += 1
        return 10.0 if cfg_calls["n"] == 1 else 20.0

    monkeypatch.setattr(dex_string_deobf.time, "monotonic", cfg_mono)
    assert dex_string_deobf._cfg_info(tuple(w), 10.5) is None
    assert cfg_calls["n"] == 2

    # Full call chain: method "a" recovers a string first; the dense method's CFG analysis then
    # processes 64 of its instructions before the clock, read again inside _cfg_info, has expired.
    secret = "https://dense.example.test/kept"
    plain = secret.encode("utf-8")
    key = bytes((i * 13 + 7) & 0xFF for i in range(len(plain)))
    enc = _xor_bytes(plain, key)
    b2 = _MiniDexBuilder()
    cls2 = "Lcom/example/obf/DenseAfter;"
    spec2 = _ClassSpec(desc=cls2, methods=[_MethodSpec(cls2, name, (), "V", 0x0009, 8, 0, 0) for name in ("a", "m")])
    b2.add_type("[B")
    b2.add_class(spec2)
    _s2, t_idx2, _p2, _f2, _m2 = b2.finalize_indices()
    bt = t_idx2["[B"]
    wa = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
    fp0 = len(wa)
    wa.extend([*_op_fill_array_data(0, 0), *_op_new_array(4, 1, bt)])
    fp1 = len(wa)
    wa.extend([*_op_fill_array_data(4, 0), *_op_new_array(6, 1, bt), _op_const4(2, 0)])
    lpc = len(wa)
    wa.extend([*_op_aget_byte(3, 0, 2), *_op_aget_byte(5, 4, 2), *_op_xor_int(3, 5, 3), *_op_aput_byte(3, 6, 2), *_op_add_lit8(2, 2, 1)])
    wa.extend(_op_if_lt(2, 1, lpc - len(wa)))
    wa.append(0x000E)
    _append_fill_payload(wa, fp0, 0, enc)
    _append_fill_payload(wa, fp1, 4, key)
    spec2.methods[0].words = wa
    spec2.methods[1].words = w
    raw2 = b2.build()

    dense = tuple(w)
    real_cfg_info, real_step_w = dex_string_deobf._cfg_info, dex_string_deobf._step_w
    n_instr, pc = 0, 0
    while pc < len(dense):
        pc, n_instr = pc + real_step_w(dense, pc), n_instr + 1
    st = {"in_dense": False, "reads": 0, "steps": 0, "expired": False}
    cfg_results: list[object] = []

    def clock() -> float:
        if st["in_dense"]:
            st["reads"] += 1
            st["expired"] = st["expired"] or st["reads"] >= 2
        return 20.0 if st["expired"] else 10.0

    def step_spy(words: tuple[int, ...], at: int) -> int:
        if st["in_dense"]:
            st["steps"] += 1
        return real_step_w(words, at)

    def cfg_spy(words: tuple[int, ...], dl: float) -> object:
        st["in_dense"] = words == dense
        try:
            out = real_cfg_info(words, dl)
        finally:
            st["in_dense"] = False
        if words == dense:
            cfg_results.append(out)
        return out

    monkeypatch.setattr(dex_string_deobf, "_now", clock)
    monkeypatch.setattr(dex_string_deobf, "_step_w", step_spy)
    monkeypatch.setattr(dex_string_deobf, "_cfg_info", cfg_spy)
    budget2 = DeobfBudget(max_wall_sec=0.5)
    recs2, stats2 = deobfuscate_dex_bytes(raw2, budget=budget2)
    assert cfg_results == [None]
    # First clock read at instruction 0 passed, the second (after 64 decoded instructions) expired.
    assert (st["reads"], st["steps"] - 1, n_instr) == (2, 64, 254)
    assert [r.value for r in recs2] == [secret]
    assert stats2["recovered_count"] == 1
    assert stats2["budget_exhausted"] is True
    assert budget2.budget_exhausted is True
    assert stats2["coverage_gaps"] == {"methods": {"wall_clock": 1}, "budget": {"wall_clock": 1}}
    assert budget2.gaps == stats2["coverage_gaps"]
    assert {k: stats2[k] for k in dex_string_deobf.METHOD_COUNT_KEYS} == {
        "methods_attempted": 2, "methods_completed": 1, "methods_skipped": 0,
        "methods_interrupted": 1, "methods_truncated": 0, "methods_not_reached": 0,
    }


def test_rereview_4_deobf_budget_preserves_stronger_dex_visibility() -> None:
    """Re-review #4 [P2]: deobf_budget_exhausted never overrides stub_only/opaque/unavailable."""
    exhausted = {"status": "complete", "deobf_budget_exhausted": True}
    a_stub = V.assess({"meta": {"dex_available": True, "is_hardened": True, "dex_decode_visibility": exhausted}})
    assert a_stub["sources"]["dex"]["visibility"] == V.VIS_STUB_ONLY
    assert any("unpack" in act for act in a_stub["next_actions"])

    vis_opaque, _ = V._dex_visibility({
        "dex_available": True, "dex_string_pool": {"suspicious": True}, "dex_decode_visibility": exhausted,
    })
    assert vis_opaque == V.VIS_OPAQUE

    vis_unavail, _ = V._dex_visibility({
        "dex_available": True, "dex_scanned": False, "dex_decode_visibility": exhausted,
    })
    assert vis_unavail == V.VIS_UNAVAILABLE

    vis_trunc, why_trunc = V._dex_visibility({
        "dex_available": True, "dex_strings_truncated": True, "dex_decode_visibility": exhausted,
    })
    assert vis_trunc == V.VIS_PARTIAL
    assert "截断" in why_trunc[0]


def test_rereview_5_short_candidates_skip_cap_and_65th_marks_exhausted(monkeypatch: pytest.MonkeyPatch) -> None:
    """Re-review #5 [P2]: 64 1-byte XOR writes do not exhaust confirmed cap; 65th eligible loop does."""
    secret = "https://cap.example.test/ok"
    key = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([key]))

    b1 = _MiniDexBuilder()
    cls = "Lcom/example/obf/Cap;"
    b1.add_type("[B")
    s1 = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 0)])
    b1.add_class(s1)
    _s, t1, _p, _f, _m = b1.finalize_indices()
    bt1 = t1["[B"]
    w1 = [_op_const4(4, 1), *_op_new_array(5, 4, bt1), _op_const4(6, 0)]
    for _ in range(64):
        w1.extend([*_op_aget_byte(7, 5, 6), *_op_xor_lit8(7, 7, key), *_op_aput_byte(7, 5, 6)])
    w1.extend([*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt1)])
    fpc = len(w1)
    w1.extend([*_op_fill_array_data(0, 0), _op_const4(2, 0)])
    lpc = len(w1)
    w1.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
    w1.extend([*_op_if_lt(2, 1, lpc - len(w1)), 0x000E])
    _append_fill_payload(w1, fpc, 0, enc)
    s1.methods[0].words = w1
    recs1, stats1 = deobfuscate_dex_bytes(b1.build())
    assert {r.value for r in recs1} == {secret}
    assert stats1["budget_exhausted"] is False

    b2 = _MiniDexBuilder()
    b2.add_type("[B")
    s2 = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 0)])
    b2.add_class(s2)
    _s, t2, _p, _f, _m = b2.finalize_indices()
    bt2 = t2["[B"]
    w2 = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt2)]
    fp2 = len(w2)
    w2.extend(_op_fill_array_data(0, 0))
    for _ in range(65):
        w2.extend([*_op_new_array(4, 1, bt2), _op_const4(2, 0)])
        lp2 = len(w2)
        w2.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 4, 2), *_op_add_lit8(2, 2, 1)])
        w2.extend(_op_if_lt(2, 1, lp2 - len(w2)))
    w2.append(0x000E)
    _append_fill_payload(w2, fp2, 0, enc)
    s2.methods[0].words = w2
    assert len(w2) > 512
    frozen_clock(monkeypatch)
    recs2, stats2 = deobfuscate_dex_bytes(b2.build())
    assert len(recs2) == 64
    assert stats2["budget_exhausted"] is True
    assert stats2["coverage_gaps"] == {"methods": {"inline_candidate_cap": 1}}


def test_rereview_6_recovery_persists_probe_fallback_before_ranges_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Re-review #6 [P2]: malformed probe + _ranges failure retains page_size_probe_fallback in capture.json."""
    maps_only_4k = "00001000-00002000 r--p 00000000 00:00 0 /data/user/0/com.example.rec/only4k.dex (deleted)"
    monkeypatch.setattr(recovery, "_adb", _make_fake_adb(pagesize_out="bogus\n", maps=maps_only_4k))
    cap_dir = tmp_path / "ranges_fail"
    cap_dir.mkdir()
    with pytest.raises(ValueError, match="no_candidate_memory_ranges"):
        recovery.capture(
            {
                "serial": "DEV1",
                "process_name": "com.example.rec",
                "pid": 7,
                "backend": "proc_mem",
                "page_size": 16384,
                "auto_select_maps": True,
            },
            cap_dir,
        )
    persisted = json.loads((cap_dir / "capture.json").read_text(encoding="utf-8"))
    assert persisted["state"] == "failed"
    assert persisted["page_size"] == 16384
    assert persisted["page_size_source"] == "plan_unverified"
    assert persisted["page_size_probe_error"] == "probe_empty_or_malformed"
    assert persisted["reason_codes"] == ["no_candidate_memory_ranges", "page_size_probe_fallback"]
    assert persisted["ranges"] == []


def test_rereview_7_next_actions_distinguishes_deobf_budget_from_truncation() -> None:
    """Re-review #7 [P3]: deobf-only partial DEX advises DeobfBudget rather than string truncation."""
    expected_advice = (
        "DEX 静态字节码反混淆触发预算上限（DeobfBudget，原始字符串池已完整读取）："
        "部分方法未完成静态反混淆扫描，可针对目标 DEX 单独提高 DeobfBudget 离线复核，或结合 JADX/运行时采集补全"
    )
    a_deobf = V.assess({
        "meta": {
            "dex_available": True,
            "dex_decode_visibility": {"status": "complete", "deobf_budget_exhausted": True},
        },
    })
    assert a_deobf["sources"]["dex"]["visibility"] == V.VIS_PARTIAL
    assert expected_advice in a_deobf["next_actions"]
    assert all("DEX 字符串被截断" not in act for act in a_deobf["next_actions"])

    a_trunc = V.assess({
        "meta": {
            "dex_available": True,
            "dex_strings_truncated": True,
            "dex_decode_visibility": {"status": "complete", "deobf_budget_exhausted": True},
        },
    })
    assert any("DEX 字符串被截断" in act for act in a_trunc["next_actions"])


def test_round3_1_const_index_key_array_mutation_rejected() -> None:
    """Round-3 #1 [P1]: constant-index key read from an array mutated inside the loop is rejected."""
    secret = "https://kdep.example.test/ok"
    kval = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([kval]))

    def _run(mutate: bool, via_move_cast: bool) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/KDep;"
        b.add_type("[B")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 9, 0, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        bt = t_idx["[B"]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fp0 = len(w)
        w.extend(_op_fill_array_data(0, 0))
        w.extend([_op_const4(4, 1), *_op_new_array(5, 4, bt)])
        fp1 = len(w)
        w.extend([*_op_fill_array_data(5, 0), _op_const4(6, 0), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(7, 5, 6), *_op_aget_byte(3, 0, 2)])
        if via_move_cast:
            w.extend([0x7801, 0x888D, *_op_xor_int(3, 3, 8)])  # move v8, v7; int-to-byte v8, v8
        else:
            w.extend(_op_xor_int(3, 3, 7))
        w.extend(_op_aput_byte(3, 0, 2))
        if mutate:
            w.extend(_op_aput_byte(6, 5, 6))  # key[0] = 0
        w.extend(_op_add_lit8(2, 2, 1))
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fp0, 0, enc)
        _append_fill_payload(w, fp1, 5, bytes([kval]))
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run(mutate=True, via_move_cast=False) == set()
    assert _run(mutate=True, via_move_cast=True) == set()
    assert _run(mutate=False, via_move_cast=True) == {secret}


def test_round3_2_loop_local_allocation_rejected() -> None:
    """Round-3 #2 [P1] + Round-6 #4 [P2]: loop-local new-array is rejected; static sget-object load is allowed."""
    secret = "https://alloc.example.test/ok"
    key = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([key]))

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/Alloc;"
        b.add_type("[B")
        b.add_field(cls, "src", "[B")
        spec = _ClassSpec(
            desc=cls,
            methods=[
                _MethodSpec(cls, "<clinit>", (), "V", 0x10008, 2, 0, 0),
                _MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 0),
            ],
        )
        b.add_class(spec)
        _s, t_idx, _p, f_idx, _m = b.finalize_indices()
        bt = t_idx["[B"]
        fid = f_idx[(cls, "src", "[B")]
        cw = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        cfp = len(cw)
        cw.extend([*_op_fill_array_data(0, 0), 0x0069, fid & 0xFFFF, 0x000E])
        _append_fill_payload(cw, cfp, 0, enc)
        spec.methods[0].words = cw
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        if mode != "local_dst":
            w.extend(_op_new_array(4, 1, bt))
        if mode == "preloop_sget_src":
            w.extend([0x0562, fid & 0xFFFF])
        w.append(_op_const4(2, 0))
        lpc = len(w)
        if mode == "local_dst":
            w.extend(_op_new_array(4, 1, bt))
        elif mode == "local_sget_src":
            w.extend([0x0562, fid & 0xFFFF])  # sget-object v5, src
        elif mode == "preloop_alias":
            w.append(_op_move_object(6, 4))
        src_r = 5 if mode in ("local_sget_src", "preloop_sget_src") else 0
        dst_r = 6 if mode == "preloop_alias" else 4
        w.extend([*_op_aget_byte(3, src_r, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, dst_r, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        spec.methods[1].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("local_dst") == set()
    assert _run("local_sget_src") == {secret}  # R6 #4: static load is not a loop-local allocation
    assert _run("preloop_sget_src") == {secret}
    assert _run("preloop_alias") == {secret}


def test_round3_3_equal_length_inplace_xor_both_operand_orders(monkeypatch: pytest.MonkeyPatch) -> None:
    """Round-3 #3 [P2]: equal-length key[i] ^ data[i] and data[i] ^ key[i] both decode; cap is not doubled."""
    secret = "https://eqord.example.test/ok"
    raw_s = secret.encode("utf-8")
    mkey = bytes((i * 13 + 7) & 0xFF for i in range(len(raw_s)))
    enc = _xor_bytes(raw_s, mkey)

    def _run(order: str, count: int = 1) -> tuple[set[str], bool]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/EqOrd;"
        b.add_type("[B")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        bt = t_idx["[B"]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fp0 = len(w)
        w.extend([*_op_fill_array_data(0, 0), *_op_new_array(4, 1, bt)])
        fp1 = len(w)
        w.extend(_op_fill_array_data(4, 0))
        for _ in range(count):
            dst_r = 0
            if order == "out_rev":
                w.extend(_op_new_array(6, 1, bt))
                dst_r = 6
            w.append(_op_const4(2, 0))
            lpc = len(w)
            w.extend([*_op_aget_byte(3, 0, 2), *_op_aget_byte(5, 4, 2)])
            if order == "fwd":
                w.extend(_op_xor_int(3, 3, 5))
            elif order in ("rev", "out_rev"):
                w.extend(_op_xor_int(3, 5, 3))
            else:
                w.extend(_op_xor_int(3, 3, 3))
            w.extend([*_op_aput_byte(3, dst_r, 2), *_op_add_lit8(2, 2, 1)])
            w.extend(_op_if_lt(2, 1, lpc - len(w)))
        w.append(0x000E)
        _append_fill_payload(w, fp0, 0, enc)
        _append_fill_payload(w, fp1, 4, mkey)
        spec.methods[0].words = w
        recs, stats = deobfuscate_dex_bytes(b.build())
        assert stats["coverage_gaps"] == {}
        assert len(recs) == (0 if order == "self" else count)
        return {r.value for r in recs}, bool(stats["budget_exhausted"])

    # Functional check on the production defaults; wall-clock behaviour lives in test_dex_deobf_coverage.
    frozen_clock(monkeypatch)
    assert _run("fwd") == ({secret}, False)
    assert _run("rev") == ({secret}, False)
    assert _run("self") == (set(), False)
    assert _run("out_rev", count=64) == ({secret}, False)


def test_round3_4_ambiguous_pagesize_probe_rejected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Round-3 #4 [P2]: multi-line or trailing-token PAGESIZE output falls back instead of claiming probed."""
    for raw_out in ("4096\n16384\n", "4096 16384", "16384 warning\n", "", "   \r\n"):
        monkeypatch.setattr(recovery, "_adb", _make_fake_adb(pagesize_out=raw_out))
        assert recovery.probe_device_page_size_info("DEV1") == (4096, "fallback_default", "probe_empty_or_malformed")

    monkeypatch.setattr(recovery, "_adb", _make_fake_adb(pagesize_out="4096\n16384\n"))
    out_dir = tmp_path / "ambig"
    out_dir.mkdir()
    receipt = recovery.capture(
        {"serial": "DEV1", "process_name": "com.example.rec", "pid": 7, "backend": "proc_mem", "map_name_contains": "synthetic.dex"},
        out_dir,
    )
    assert receipt["state"] == "partial"
    assert receipt["page_size_source"] == "fallback_default"
    assert receipt["page_size_probe_error"] == "probe_empty_or_malformed"
    assert "page_size_probe_fallback" in receipt["reason_codes"]


def test_round3_5_next_actions_requires_explicit_complete_status() -> None:
    """Round-3 #5 [P2]: omit full string-pool claim unless dex_decode_visibility.status == 'complete'."""
    neutral = "DEX 静态字节码反混淆触发预算上限（部分方法未完成扫描）；调大 DeobfBudget 或配合动态/JADX 复核"
    for decoded in ({"deobf_budget_exhausted": True}, {"status": "unknown", "deobf_budget_exhausted": True}, {"status": None, "deobf_budget_exhausted": True}):
        res = V.assess({"meta": {"dex_available": True, "dex_decode_visibility": decoded}})
        assert res["sources"]["dex"]["visibility"] == V.VIS_PARTIAL
        assert neutral in res["next_actions"]
        assert all("原始字符串池已完整读取" not in act and "DEX 字符串被截断" not in act for act in res["next_actions"])


def _append_char_payload(words: list[int], fill_pc: int, reg: int, chars: list[int]) -> None:
    if len(words) & 1:
        words.append(0x0000)
    target = len(words)
    words[fill_pc : fill_pc + 3] = _op_fill_array_data(reg, target - fill_pc)
    words.extend([0x0300, 2, len(chars) & 0xFFFF, (len(chars) >> 16) & 0xFFFF, *(c & 0xFFFF for c in chars)])


def test_round4_1_loop_carried_alias_write_and_fill_rejected() -> None:
    """Round-4 #1 [P1]: loop-carried killed alias aput/fill-array-data and unknown invoke reject loop."""
    secret = "https://r4alias.example.test/ok"
    key = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([key]))
    zeros = b"\x00" * len(enc)

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R4Alias;"
        evil = "Lcom/example/obf/Evil;"
        b.add_type("[B")
        b.add_method_ref(evil, "noop", (), "V")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 7, 0, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, m_idx = b.finalize_indices()
        m_noop = m_idx[(evil, "noop", (), "V")]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, t_idx["[B"])]
        fp0 = len(w)
        w.extend([*_op_fill_array_data(0, 0), _op_move_object(4, 0), _op_const4(5, 0), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2)])
        fp1: int | None = None
        if mode == "aput":
            w.extend([*_op_aput_byte(5, 4, 2), _op_move_object(4, 0)])
        elif mode == "fill":
            fp1 = len(w)
            w.extend([*_op_fill_array_data(4, 0), _op_move_object(4, 0)])
        elif mode == "invoke":
            w.extend(_op_invoke_static(m_noop, []))
        w.extend(_op_add_lit8(2, 2, 1))
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fp0, 0, enc)
        if fp1 is not None:
            _append_fill_payload(w, fp1, 4, zeros)
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("aput") == set()
    assert _run("fill") == set()
    assert _run("invoke") == set()
    assert _run("clean") == {secret}

    # Also verify a killed-alias write in a prior loop evicts the surviving array before a later clean loop
    b2 = _MiniDexBuilder()
    cls2 = "Lcom/example/obf/R4Post;"
    b2.add_type("[B")
    s2 = _ClassSpec(desc=cls2, methods=[_MethodSpec(cls2, "m", (), "V", 0x0009, 7, 0, 0)])
    b2.add_class(s2)
    _s2, t2, _p2, _f2, _m2 = b2.finalize_indices()
    w2 = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, t2["[B"])]
    fp2 = len(w2)
    w2.extend([*_op_fill_array_data(0, 0), _op_move_object(4, 0), _op_const4(5, 0), _op_const4(6, 1), _op_const4(2, 0)])
    lp1 = len(w2)
    w2.extend([*_op_aput_byte(5, 4, 2), _op_move_object(4, 0), *_op_add_lit8(2, 2, 1)])
    w2.extend([*_op_if_lt(2, 6, lp1 - len(w2)), _op_const4(2, 0)])
    lp2 = len(w2)
    w2.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
    w2.extend([*_op_if_lt(2, 1, lp2 - len(w2)), 0x000E])
    _append_fill_payload(w2, fp2, 0, enc)
    s2.methods[0].words = w2
    assert {r.value for r in deobfuscate_dex_bytes(b2.build())[0]} == set()


def test_round4_2_array_derived_bound_mutation_rejected() -> None:
    """Round-4 #2 [P1]: bound read inside loop from a mutated array is rejected; hoisted or immutable passes."""
    secret = "https://r4bnd.example.test/ok"
    key = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([key]))

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R4Bnd;"
        b.add_type("[B")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        bt = t_idx["[B"]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fp0 = len(w)
        w.extend([*_op_fill_array_data(0, 0), _op_const4(4, 1), *_op_new_array(5, 4, bt)])
        fp1 = len(w)
        w.extend([*_op_fill_array_data(5, 0), _op_const4(6, 0), _op_const4(2, 0)])
        if mode == "hoisted":
            w.extend(_op_aget_byte(7, 5, 6))
        lpc = len(w)
        if mode != "hoisted":
            w.extend(_op_aget_byte(7, 5, 6))
        if mode in ("mutated", "hoisted"):
            w.extend(_op_aput_byte(6, 5, 6))  # bounds[0] = 0
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 7, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fp0, 0, enc)
        _append_fill_payload(w, fp1, 5, bytes([len(enc)]))
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("mutated") == set()
    assert _run("hoisted") == {secret}
    assert _run("immutable") == {secret}


def test_round4_3_transitive_key_and_rem_dependencies_rejected() -> None:
    """Round-4 #3 [P1]: mutating selector in key[selector[0]] or divisor in key[i % mod[0]] rejects loop."""
    secret = "https://r4dep.example.test/ok"
    kval = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([kval]))
    mkey = b"K7x9Q2"
    menc = _xor_bytes(secret.encode("utf-8"), mkey)

    def _run_sel(mutate: bool) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R4Sel;"
        b.add_type("[B")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 10, 0, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        bt = t_idx["[B"]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fp0 = len(w)
        w.extend([*_op_fill_array_data(0, 0), _op_const4(4, 1), *_op_new_array(5, 4, bt)])
        fp1 = len(w)
        w.extend([*_op_fill_array_data(5, 0), _op_const4(6, 2), *_op_new_array(7, 6, bt)])
        fp2 = len(w)
        w.extend([*_op_fill_array_data(7, 0), _op_const4(8, 0), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(9, 5, 8), *_op_aget_byte(9, 7, 9), *_op_aget_byte(3, 0, 2), *_op_xor_int(3, 3, 9), *_op_aput_byte(3, 0, 2)])
        if mutate:
            w.extend(_op_aput_byte(4, 5, 8))  # selector[0] = 1
        w.extend(_op_add_lit8(2, 2, 1))
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fp0, 0, enc)
        _append_fill_payload(w, fp1, 5, bytes([0]))
        _append_fill_payload(w, fp2, 7, bytes([kval, 0]))
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run_sel(True) == set()
    assert _run_sel(False) == {secret}

    def _run_rem(mutate: bool) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R4Rem;"
        b.add_type("[B")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 10, 0, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        bt = t_idx["[B"]
        w = [*_op_const16(1, len(menc)), *_op_new_array(0, 1, bt)]
        fp0 = len(w)
        w.extend([*_op_fill_array_data(0, 0), *_op_const16(4, len(mkey)), *_op_new_array(5, 4, bt)])
        fp1 = len(w)
        w.extend([*_op_fill_array_data(5, 0), _op_const4(6, 1), *_op_new_array(7, 6, bt)])
        fp2 = len(w)
        w.extend([*_op_fill_array_data(7, 0), _op_const4(8, 0), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(9, 7, 8), *_op_rem_int(9, 2, 9), *_op_aget_byte(9, 5, 9), *_op_aget_byte(3, 0, 2), *_op_xor_int(3, 3, 9), *_op_aput_byte(3, 0, 2)])
        if mutate:
            w.extend(_op_aput_byte(6, 7, 8))  # mod_arr[0] = 1
        w.extend(_op_add_lit8(2, 2, 1))
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fp0, 0, menc)
        _append_fill_payload(w, fp1, 5, mkey)
        _append_fill_payload(w, fp2, 7, bytes([len(mkey)]))
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run_rem(True) == set()
    assert _run_rem(False) == {secret}


def test_round4_4_repeated_sget_object_identity_and_invalidation() -> None:
    """Round-4 #4 [P1]: repeated sget-object shares identity; clobber/escape/unknown call invalidates."""
    short = "https://s.test"
    key = 0x5A
    enc = _xor_bytes(short.encode("utf-8"), bytes([key]))
    mid_i = len(enc) // 2

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R4Sf;"
        evil = "Lcom/example/obf/Evil;"
        arr_cls = "Ljava/util/Arrays;"
        b.add_type("[B")
        b.add_type("B")
        b.add_field(cls, "A", "[B")
        b.add_method_ref(evil, "noop", (), "V")
        b.add_method_ref(arr_cls, "fill", ("[B", "B"), "V")
        spec = _ClassSpec(
            desc=cls,
            static_fields=[("A", "[B", 0x0009, enc)],
            methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 6, 0, 2)],
        )
        b.add_class(spec)
        _s, _t, _p, f_idx, m_idx = b.finalize_indices()
        fid = f_idx[(cls, "A", "[B")]
        m_noop = m_idx[(evil, "noop", (), "V")]
        m_fill = m_idx[(arr_cls, "fill", ("[B", "B"), "V")]
        w = [0x0062, fid & 0xFFFF, 0x0462, fid & 0xFFFF]  # v0 = A; v4 = A
        for i in range(mid_i):
            w.extend([*_op_const16(2, i), *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2)])
        if mode == "clobber":
            w.extend([_op_const4(5, 0), *_op_aput_byte(5, 4, 5)])
        elif mode == "fill":
            w.extend([_op_const4(5, 0), *_op_invoke_static(m_fill, [4, 5])])
        elif mode == "invoke":
            w.extend(_op_invoke_static(m_noop, []))
        for i in range(mid_i, len(enc)):
            w.extend([*_op_const16(2, i), *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2)])
        w.append(0x000E)
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("clobber") == set()
    assert _run("fill") == set()
    assert _run("invoke") == set()
    assert _run("clean") == {short}


def test_round4_5_sign_extended_int_to_byte_and_short() -> None:
    """Round-4 #5 [P2]: int-to-byte and int-to-short sign-extend; width-mismatched XOR cast is rejected."""
    secret = "https://r4sx.example.test/ok"

    def _run_char(mask: int, mode: str) -> set[str]:
        enc_c = [ord(c) ^ mask for c in secret]
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R4Sx;"
        b.add_type("[C")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        ct = t_idx["[C"]
        w = [*_op_const16(1, len(enc_c)), *_op_new_array(0, 1, ct)]
        fp0 = len(w)
        w.extend([*_op_fill_array_data(0, 0), _op_const4(4, 1), *_op_new_array(5, 4, ct)])
        fp1 = len(w)
        w.extend([*_op_fill_array_data(5, 0), _op_const4(6, 0), _op_const4(2, 0)])
        if mode == "short_cast":
            w.extend([0x0714, 0xFFFF, 0x0000, 0x778F])  # const v7, 0xFFFF; int-to-short v7, v7 -> -1
        else:
            w.extend([0x0749, 0x0605])  # aget-char v7, v5, v6 (255)
            if mode == "byte_cast":
                w.append(0x778D)  # int-to-byte v7, v7 -> -1
        lpc = len(w)
        w.extend([0x0349, 0x0200, *_op_xor_int(3, 3, 7)])  # aget-char v3, v0, v2; xor-int v3, v3, v7
        w.append(0x338D if mode == "bad_width_cast" else 0x338E)
        w.extend([0x0350, 0x0200, *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_char_payload(w, fp0, 0, enc_c)
        _append_char_payload(w, fp1, 5, [255])
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run_char(0xFF, "byte_cast") == set()
    assert _run_char(0xFFFF, "byte_cast") == {secret}
    assert _run_char(0xFF, "no_cast") == {secret}
    assert _run_char(0xFF, "short_cast") == set()
    assert _run_char(0xFFFF, "short_cast") == {secret}
    assert _run_char(0xFF, "bad_width_cast") == set()


def test_round5_1_sput_and_iput_inside_loop_rejected() -> None:
    """Round-5 #1 [P1]: sput* and iput* inside an inline XOR loop reject the candidate."""
    secret = "https://r5put.example.test/ok"
    kval = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([kval]))

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R5Put;"
        b.add_type("[B")
        b.add_type("I")
        b.add_field(cls, "inst", "I")
        spec = _ClassSpec(
            desc=cls,
            static_fields=[("A", "[B", 0x0009, bytes([kval]))],
            methods=[_MethodSpec(cls, "m", (), "V", 0x0001, 9, 1, 0, is_direct=False)],
        )
        b.add_class(spec)
        _s, t_idx, _p, f_idx, _m = b.finalize_indices()
        bt = t_idx["[B"]
        fa = f_idx[(cls, "A", "[B")]
        fi = f_idx[(cls, "inst", "I")]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend([*_op_fill_array_data(0, 0), _op_const4(4, 1), *_op_new_array(5, 4, bt), _op_const4(6, 0), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([0x0762, fa & 0xFFFF, *_op_aget_byte(7, 7, 6), *_op_aget_byte(3, 0, 2), *_op_xor_int(3, 3, 7), *_op_aput_byte(3, 0, 2)])
        if mode == "sput":
            w.extend([0x0569, fa & 0xFFFF])  # sput-object v5, A
        elif mode == "iput":
            w.extend([0x8659, fi & 0xFFFF])  # iput v6, v8, inst
        w.extend(_op_add_lit8(2, 2, 1))
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("sput") == set()
    assert _run("iput") == set()
    assert _run("clean") == {secret}


def test_round5_2_uncached_static_array_tainted_after_unknown_call() -> None:
    """Round-5 #2 [P1]: unknown call or impure helper taints uncached static byte[]; Object.<init> and pure xor_bb stay clean."""
    secret = "https://r5unc.example.test/ok"
    kval = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([kval]))

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R5Unc;"
        obj = "Ljava/lang/Object;"
        evil = "Lcom/example/obf/Evil;"
        b.add_type("[B")
        b.add_type("Ljava/lang/String;")
        b.add_method_ref(obj, "<init>", (), "V")
        b.add_method_ref(evil, "clearA", (), "V")
        spec = _ClassSpec(
            desc=cls,
            static_fields=[("A", "[B", 0x0009, bytes([kval]))],
            methods=[
                _MethodSpec(cls, "impureXor", ("[B", "[B"), "[B", 0x0009, 5, 2, 0),
                _MethodSpec(cls, "m", (), "V", 0x0001, 8, 1, 2, is_direct=False),
            ],
        )
        b.add_class(spec)
        _s, t_idx, _p, f_idx, m_idx = b.finalize_indices()
        bt = t_idx["[B"]
        fa = f_idx[(cls, "A", "[B")]
        m_obj = m_idx[(obj, "<init>", (), "V")]
        m_clear = m_idx[(evil, "clearA", (), "V")]
        m_imp = m_idx[(cls, "impureXor", ("[B", "[B"), "[B")]
        # impureXor matches xor_bb shape but reads sget-object A and zeroes A[0]
        spec.methods[0].words = [
            0x0062, fa & 0xFFFF, _op_const4(1, 0), *_op_aput_byte(1, 0, 1),
            *_op_aget_byte(0, 3, 1), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 3, 1), 0x0311,
        ]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend([*_op_fill_array_data(0, 0), _op_const4(4, 1), *_op_new_array(5, 4, bt), _op_const4(6, 0)])
        if mode == "unknown":
            w.extend(_op_invoke_static(m_clear, []))
        elif mode == "impure_helper":
            w.extend(_op_invoke_static(m_imp, [5, 5]))
        elif mode == "super":
            w.extend([0x1070, m_obj & 0xFFFF, 0x0007])  # invoke-direct {v7}, Object.<init>()V
        w.extend([0x0462, fa & 0xFFFF, *_op_aget_byte(4, 4, 6), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_int(3, 3, 4), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        spec.methods[1].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("unknown") == set()
    assert _run("impure_helper") == set()
    assert _run("super") == {secret}

    # Multi-call pure StringFog xor_bb reusing a static byte[] key remains intact
    s1, s2, skey = "https://r5a.example.test/1", "https://r5b.example.test/2", b"PureKey7"
    e1, e2 = _xor_bytes(s1.encode("utf-8"), skey), _xor_bytes(s2.encode("utf-8"), skey)
    b2 = _MiniDexBuilder()
    cls2 = "Lcom/example/obf/R5Multi;"
    b2.add_type("[B")
    spec2 = _ClassSpec(
        desc=cls2,
        static_fields=[("K", "[B", 0x0019, skey)],
        methods=[
            _MethodSpec(cls2, "dec", ("[B", "[B"), "[B", 0x0009, 5, 2, 0),
            _MethodSpec(cls2, "run", (), "V", 0x0009, 4, 0, 2),
        ],
    )
    b2.add_class(spec2)
    _s2, t2, _p2, f2, m2 = b2.finalize_indices()
    spec2.methods[0].words = [*_op_aget_byte(0, 3, 2), *_op_aget_byte(1, 4, 2), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 3, 2), 0x0311]
    w2 = [*_op_const16(1, len(e1)), *_op_new_array(0, 1, t2["[B"])]
    fp1 = len(w2)
    w2.extend([*_op_fill_array_data(0, 0), 0x0262, f2[(cls2, "K", "[B")] & 0xFFFF, *_op_invoke_static(m2[(cls2, "dec", ("[B", "[B"), "[B")], [0, 2])])
    w2.extend([*_op_const16(1, len(e2)), *_op_new_array(3, 1, t2["[B"])])
    fp2 = len(w2)
    w2.extend([*_op_fill_array_data(3, 0), *_op_invoke_static(m2[(cls2, "dec", ("[B", "[B"), "[B")], [3, 2]), 0x000E])
    _append_fill_payload(w2, fp1, 0, e1)
    _append_fill_payload(w2, fp2, 3, e2)
    spec2.methods[1].words = w2
    assert {r.value for r in deobfuscate_dex_bytes(b2.build())[0]} == {s1, s2}


def test_round5_3_back_edge_alias_after_unknown_write_evicts_array() -> None:
    """Round-5 #3 [P1]: alias established on a loop back edge after an unknown write evicts live arrays at loop_ends."""
    secret = "https://r5back.example.test/ok"
    key = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([key]))

    def _run(write_alias: bool) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R5Back;"
        b.add_type("[B")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        bt = t_idx["[B"]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fpc = len(w)
        w.extend([*_op_fill_array_data(0, 0), _op_const4(6, 2), *_op_new_array(4, 6, bt), _op_const4(5, 0), _op_const4(2, 0)])
        lp1 = len(w)
        if write_alias:
            w.extend(_op_aput_byte(5, 4, 2))  # alias[i] = 0 (alias starts as other, becomes data on back edge)
        w.extend([_op_move_object(4, 0), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 6, lp1 - len(w)), _op_const4(2, 0)])
        lp2 = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lp2 - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run(True) == set()
    assert _run(False) == {secret}


def test_round5_4_nested_loop_and_dirty_source_rejected() -> None:
    """Round-5 #4 [P1]: nested inline-XOR loops (dirty outer write or clean multi-pass) are rejected."""
    secret = "https://r5nest.example.test/ok"
    key = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([key]))

    def _run(dirty_outer: bool) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R5Nest;"
        b.add_type("[B")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, t_idx["[B"])]
        fpc = len(w)
        w.extend([*_op_fill_array_data(0, 0), _op_const4(4, 0), _op_const4(5, 2), _op_const4(6, 0)])
        outer_lp = len(w)
        if dirty_outer:
            w.extend(_op_aput_byte(6, 0, 4))  # data[j] = 0
        w.append(_op_const4(2, 0))
        inner_lp = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, inner_lp - len(w)), *_op_add_lit8(4, 4, 1)])
        w.extend([*_op_if_lt(4, 5, outer_lp - len(w)), 0x000E])
        _append_fill_payload(w, fpc, 0, enc)
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run(True) == set()
    assert _run(False) == set()


def test_round5_5_cloaking_fence_excludes_dex_static_deobf(tmp_path: Path) -> None:
    """Round-5 #5 [P2]: dex_static_deobf keeps full provenance but never triggers CloakingFenceAnalyzer or guard_invite."""
    from fxapk.analyzers.cloaking_fence import CloakingFenceAnalyzer
    from fxapk.core._m1_static_features import STATIC_SLOTS, static_presence

    token = "invite_required"
    key = 0x5A
    enc = _xor_bytes(token.encode("utf-8"), bytes([key]))
    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/R5Fence;"
    b.add_type("[B")
    spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 5, 0, 0)])
    b.add_class(spec)
    _s, t_idx, _p, _f, _m = b.finalize_indices()
    w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, t_idx["[B"])]
    fpc = len(w)
    w.extend([*_op_fill_array_data(0, 0), _op_const4(2, 0)])
    lpc = len(w)
    w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
    w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
    _append_fill_payload(w, fpc, 0, enc)
    spec.methods[0].words = w
    dex_bytes = b.build()
    assert token.encode("utf-8") not in dex_bytes

    apk_path = tmp_path / "r5_fence.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", _minimal_axml("com.example.r5fence"))
        zf.writestr("classes.dex", dex_bytes)
    extra_path = tmp_path / "extra.dex"
    extra_path.write_bytes(dex_bytes)

    ctx = load_apk(str(apk_path), AnalysisConfig(online=False), extra_dex=[str(extra_path)])
    try:
        deobf = [r for r in ctx.dex_string_records() if r.value == token and r.provenance.get("kind") == "dex_static_deobf"]
        assert {r.provenance.get("source_kind") for r in deobf} == {"main", "extra"}
        assert all({"member_resolution", "member_path", "member_sha256"} <= set(r.provenance) for r in deobf)
        res = CloakingFenceAnalyzer().analyze(ctx)
        assert "cloaking_fence" not in res.meta
        assert static_presence(res.meta)[STATIC_SLOTS.index("guard_invite")] is None
    finally:
        ctx.release_heavy_state()


def test_round6_1_dirty_array_args_rejected_by_xor_helper() -> None:
    """Round-6 #1 [P1]: dirty ciphertext or key array inside a loop is rejected before XOR helper decode."""
    secret = "https://r6dirty.example.test/ok"
    skey = b"DirtKey9"
    enc = _xor_bytes(secret.encode("utf-8"), skey)

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R6Dirty;"
        b.add_type("[B")
        spec = _ClassSpec(
            desc=cls,
            static_fields=[("K", "[B", 0x0019, skey)],
            methods=[
                _MethodSpec(cls, "dec", ("[B", "[B"), "[B", 0x0009, 5, 2, 0),
                _MethodSpec(cls, "decS", ("[B",), "[B", 0x0009, 5, 1, 0),
                _MethodSpec(cls, "run", (), "V", 0x0009, 7, 0, 2),
            ],
        )
        b.add_class(spec)
        _s, t_idx, _p, f_idx, m_idx = b.finalize_indices()
        bt = t_idx["[B"]
        m_dec = m_idx[(cls, "dec", ("[B", "[B"), "[B")]
        m_decs = m_idx[(cls, "decS", ("[B",), "[B")]
        spec.methods[0].words = [*_op_aget_byte(0, 3, 2), *_op_aget_byte(1, 4, 2), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 3, 2), 0x0311]
        spec.methods[1].words = [0x0162, f_idx[(cls, "K", "[B")] & 0xFFFF, *_op_aget_byte(0, 4, 2), *_op_aget_byte(3, 1, 2), *_op_xor_int(0, 0, 3), *_op_aput_byte(0, 4, 2), 0x0411]
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
        fp0 = len(w)
        w.extend([*_op_fill_array_data(0, 0), *_op_const16(4, len(skey)), *_op_new_array(3, 4, bt)])
        fp1 = len(w)
        w.extend([*_op_fill_array_data(3, 0), _op_const4(5, 0), _op_const4(6, 1), _op_const4(2, 0)])
        lpc = len(w)
        if mode == "dirty_data":
            w.extend([*_op_aput_byte(5, 0, 2), *_op_invoke_static(m_dec, [0, 3])])
        elif mode == "dirty_key":
            w.extend([*_op_aput_byte(5, 3, 2), *_op_invoke_static(m_dec, [0, 3])])
        elif mode == "dirty_static":
            w.extend([*_op_aput_byte(5, 0, 2), *_op_invoke_static(m_decs, [0])])
        else:
            w.extend(_op_invoke_static(m_dec, [0, 3]))
        w.extend(_op_add_lit8(2, 2, 1))
        w.extend([*_op_if_lt(2, 6, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fp0, 0, enc)
        _append_fill_payload(w, fp1, 3, skey)
        spec.methods[2].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("dirty_data") == set()
    assert _run("dirty_key") == set()
    assert _run("dirty_static") == set()
    assert _run("clean") == {secret}


def test_round6_2_key_mutating_xor_helper_not_retained() -> None:
    """Round-6 #2 [P1]: xor_bb helper that mutates key (directly, via alias, or via loop back edge) is rejected."""
    secret = "https://r6key.example.test/ok"
    k0 = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([k0 ^ 1]))
    dummy_plain = "FAKE"
    dummy = _xor_bytes(dummy_plain.encode("ascii"), bytes([k0]))

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R6Key;"
        b.add_type("[B")
        spec = _ClassSpec(
            desc=cls,
            methods=[
                _MethodSpec(cls, "dec", ("[B", "[B"), "[B", 0x0009, 6, 2, 0),
                _MethodSpec(cls, "run", (), "V", 0x0009, 8, 0, 2),
            ],
        )
        b.add_class(spec)
        _s, t_idx, _p, _f, m_idx = b.finalize_indices()
        bt = t_idx["[B"]
        m_dec = m_idx[(cls, "dec", ("[B", "[B"), "[B")]
        # p0 = v4, p1 = v5 (regs_sz=6, ins_sz=2)
        if mode == "direct":
            spec.methods[0].words = [_op_const4(2, 0), *_op_aget_byte(0, 4, 2), *_op_aget_byte(1, 5, 2), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 4, 2), *_op_aput_byte(2, 5, 2), 0x0411]
        elif mode == "alias":
            spec.methods[0].words = [_op_const4(2, 0), _op_move_object(3, 5), *_op_aget_byte(0, 4, 2), *_op_aget_byte(1, 5, 2), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 4, 2), *_op_aput_byte(2, 3, 2), 0x0411]
        elif mode == "loop_swap":
            hw = [_op_const4(2, 0), _op_move_object(3, 4)]
            hlp = len(hw)
            hw.extend([*_op_aget_byte(0, 4, 2), *_op_aget_byte(1, 5, 2), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 3, 2), _op_move_object(3, 5), *_op_add_lit8(2, 2, 1)])
            hw.extend([*_op_if_lt(2, 1, hlp - len(hw)), 0x0411])
            spec.methods[0].words = hw
        elif mode == "unknown_dst":
            spec.methods[0].words = [_op_const4(2, 0), _op_move_object(3, 4), _op_const4(3, 0), *_op_aget_byte(0, 4, 2), *_op_aget_byte(1, 5, 2), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 3, 2), 0x0411]
        elif mode == "fresh_out":
            spec.methods[0].words = [_op_const4(2, 0), *_op_new_array(3, 2, bt), *_op_aget_byte(0, 4, 2), *_op_aget_byte(1, 5, 2), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 3, 2), 0x0311]
        else:
            spec.methods[0].words = [_op_const4(2, 0), *_op_aget_byte(0, 4, 2), *_op_aget_byte(1, 5, 2), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 4, 2), 0x0411]
        w = [_op_const4(1, len(dummy)), *_op_new_array(0, 1, bt)]
        fp0 = len(w)
        w.extend([*_op_fill_array_data(0, 0), _op_const4(1, 1), *_op_new_array(4, 1, bt)])
        fp1 = len(w)
        w.extend([*_op_fill_array_data(4, 0), *_op_invoke_static(m_dec, [0, 4])])
        w.extend([*_op_const16(1, len(enc)), *_op_new_array(5, 1, bt)])
        fp2 = len(w)
        w.extend([*_op_fill_array_data(5, 0), _op_const4(6, 0), *_op_aget_byte(7, 4, 6), *_op_xor_lit8(7, 7, 1), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 5, 2), *_op_xor_int(3, 3, 7), *_op_aput_byte(3, 5, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
        _append_fill_payload(w, fp0, 0, dummy)
        _append_fill_payload(w, fp1, 4, bytes([k0]))
        _append_fill_payload(w, fp2, 5, enc)
        spec.methods[1].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("direct") == set()
    assert _run("alias") == set()
    assert _run("loop_swap") == set()
    assert _run("unknown_dst") == {dummy_plain}  # still xor_bb, but key_ro=False so key is not retained
    assert _run("fresh_out") == {dummy_plain, secret}
    assert _run("readonly") == {dummy_plain, secret}


def test_round6_3_unrolled_xor_cleared_on_conditional_branch() -> None:
    """Round-6 #3 [P1]: mutually exclusive guarded halves do not combine into full unrolled coverage."""
    short = "https://b.test"
    key = 0x5A
    enc = _xor_bytes(short.encode("utf-8"), bytes([key]))
    mid_i = len(enc) // 2

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R6Br;"
        b.add_type("[B")
        b.add_type("I")
        spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", ("I",), "V", 0x0009, 6, 1, 0)])
        b.add_class(spec)
        _s, t_idx, _p, _f, _m = b.finalize_indices()
        w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, t_idx["[B"])]
        fpc = len(w)
        w.extend(_op_fill_array_data(0, 0))
        b1 = len(w)
        w.extend(_op_if_eqz(5, 0))  # guard before first half
        for i in range(mid_i):
            w.extend([*_op_const16(2, i), *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2)])
        b2: int | None = None
        if mode == "disjoint":
            b2 = len(w)
            w.extend([0x0539, 0])  # if-nez v5, :done (contradicts if-eqz above)
        for i in range(mid_i, len(enc)):
            w.extend([*_op_const16(2, i), *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2)])
        done = len(w)
        w.append(0x000E)
        w[b1 : b1 + 2] = _op_if_eqz(5, done - b1)
        if b2 is not None:
            w[b2 : b2 + 2] = [0x0539, (done - b2) & 0xFFFF]
        _append_fill_payload(w, fpc, 0, enc)
        spec.methods[0].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("disjoint") == set()
    assert _run("single_guard") == {short}


def test_round6_4_sget_first_loaded_in_loop_recovers_while_move_result_rejected() -> None:
    """Round-6 #4 [P2]: in-place static array first loaded via sget-object inside loop is recovered; 0x0C getBytes is rejected."""
    secret = "https://r6sget.example.test/ok"
    key = 0x5A
    enc = _xor_bytes(secret.encode("utf-8"), bytes([key]))

    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/R6Sget;"
    b.add_type("[B")
    spec = _ClassSpec(
        desc=cls,
        static_fields=[("DATA", "[B", 0x0019, enc)],
        methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 5, 0, 0)],
    )
    b.add_class(spec)
    _s, _t, _p, f_idx, _m = b.finalize_indices()
    fd = f_idx[(cls, "DATA", "[B")]
    w = [*_op_const16(1, len(enc)), _op_const4(2, 0)]
    lpc = len(w)
    w.extend([0x0062, fd & 0xFFFF, *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
    w.extend([*_op_if_lt(2, 1, lpc - len(w)), 0x000E])
    spec.methods[0].words = w
    assert {r.value for r in deobfuscate_dex_bytes(b.build())[0]} == {secret}

    # Loop-local move-result-object (0x0C) from String.getBytes stays rejected
    b2 = _MiniDexBuilder()
    cls2 = "Lcom/example/obf/R6Gb;"
    s_cls = "Ljava/lang/String;"
    raw_enc_s = "https://r6gb.example.test/ok"
    b2.add_type("[B")
    b2.add_type(s_cls)
    b2.add_string(raw_enc_s)
    b2.add_method_ref(s_cls, "getBytes", (), "[B")
    spec2 = _ClassSpec(desc=cls2, methods=[_MethodSpec(cls2, "m", (), "V", 0x0009, 6, 0, 1)])
    b2.add_class(spec2)
    s2, _t2, _p2, _f2, m2 = b2.finalize_indices()
    m_gb = m2[(s_cls, "getBytes", (), "[B")]
    w2 = [*_op_const_string(4, s2[raw_enc_s]), *_op_const16(1, len(raw_enc_s)), _op_const4(2, 0)]
    lp2 = len(w2)
    w2.extend([0x106E, m_gb & 0xFFFF, 0x0004, 0x000C, *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, 0), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
    w2.extend([*_op_if_lt(2, 1, lp2 - len(w2)), 0x000E])
    spec2.methods[0].words = w2
    assert {r.value for r in deobfuscate_dex_bytes(b2.build())[0]} == set()


def test_r10_clinit_per_class_lifetime_and_pure_stdlib() -> None:
    """R10: bounded per-class <clinit> array lifetime, strict Base64 return type, and pure stdlib reads."""
    url_a, url_b = "https://a.example.test/ok", "https://b.example.test/ok"
    key = 0x5A
    enc_a = _xor_bytes(url_a.encode("utf-8"), bytes([key]))
    enc_b = _xor_bytes(url_b.encode("utf-8"), bytes([key]))

    def _run(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        cls = "Lcom/example/obf/R10Clinit;"
        evil = "Lcom/example/obf/Evil;"
        b64_cls = "Landroid/util/Base64;"
        jdec_cls = "Ljava/util/Base64$Decoder;"
        str_cls = "Ljava/lang/String;"
        b.add_type("[B")
        b.add_type("I")
        b.add_type(str_cls)
        b.add_field(cls, "A", "[B")
        b.add_field(cls, "B", "[B")
        b.add_method_ref(evil, "touch", (), "V")
        b.add_method_ref(b64_cls, "decode", ("[B", "I"), "[B")
        b.add_method_ref(jdec_cls, "decode", ("[B", "[B"), "I")
        b.add_method_ref(str_cls, "<init>", ("[B",), "V")
        init_sf = [("A", "[B", 0x0009, enc_a)] if mode in ("encoded_mut", "rebind_mut_old", "pure_enc") else []
        spec = _ClassSpec(
            desc=cls,
            static_fields=init_sf,
            methods=[
                _MethodSpec(cls, "<clinit>", (), "V", 0x10008, 7, 0, 3),
                _MethodSpec(cls, "run", (), "V", 0x0009, 6, 0, 0),
            ],
        )
        b.add_class(spec)
        _s, t_idx, _p, f_idx, m_idx = b.finalize_indices()
        bt, st = t_idx["[B"], t_idx[str_cls]
        fa, fb = f_idx[(cls, "A", "[B")], f_idx[(cls, "B", "[B")]
        m_touch = m_idx[(evil, "touch", (), "V")]
        m_b64 = m_idx[(b64_cls, "decode", ("[B", "I"), "[B")]
        m_jdec = m_idx[(jdec_cls, "decode", ("[B", "[B"), "I")]
        m_sinit = m_idx[(str_cls, "<init>", ("[B",), "V")]
        cw: list[int] = []
        cfp0 = cfp1 = None
        if mode == "encoded_mut":
            cw.extend([0x0062, fa & 0xFFFF, *_op_const16(1, 8), *_op_const16(2, enc_b[8]), *_op_aput_byte(2, 0, 1)])
        elif mode == "rebind_mut_old":
            cw.extend([0x0562, fa & 0xFFFF, *_op_const16(1, len(enc_b)), *_op_new_array(0, 1, bt)])
            cfp0 = len(cw)
            cw.extend([*_op_fill_array_data(0, 0), 0x0069, fa & 0xFFFF, *_op_const16(2, 8), *_op_const16(3, 0x11), *_op_aput_byte(3, 5, 2)])
        elif mode == "pure_enc":
            cw.extend([0x0062, fa & 0xFFFF, _op_const4(2, 0), *_op_invoke_static(m_b64, [0, 2]), 0x0322, st & 0xFFFF, 0x2070, m_sinit & 0xFFFF, 0x0003])
        elif mode == "b64_dst":
            cw.extend([*_op_const16(1, len(enc_a)), *_op_new_array(0, 1, bt)])
            cfp0 = len(cw)
            cw.extend([*_op_fill_array_data(0, 0), 0x306E, m_jdec & 0xFFFF, 0x0045, 0x0069, fa & 0xFFFF])
        else:
            cw.extend([*_op_const16(1, len(enc_a)), *_op_new_array(0, 1, bt)])
            cfp0 = len(cw)
            cw.extend([*_op_fill_array_data(0, 0), 0x0069, fa & 0xFFFF])
            if mode == "mut_a":
                cw.extend([*_op_const16(2, 8), *_op_const16(3, enc_b[8]), *_op_aput_byte(3, 0, 2)])
            elif mode == "pure_sput":
                cw.extend([_op_const4(2, 0), *_op_invoke_static(m_b64, [0, 2]), 0x0322, st & 0xFFFF, 0x2070, m_sinit & 0xFFFF, 0x0003])
            elif mode == "impure_repub":
                cw.extend([*_op_invoke_static(m_touch, []), 0x0069, fa & 0xFFFF])
            elif mode == "mut_sget_mut_repub":
                cw.extend([*_op_const16(2, 8), *_op_const16(3, 0x11), *_op_aput_byte(3, 0, 2), 0x0462, fa & 0xFFFF, *_op_const16(3, 0x22), *_op_aput_byte(3, 4, 2), 0x0069, fa & 0xFFFF])
            elif mode == "skipped_swap":
                cw.extend([*_op_const16(1, len(enc_b)), *_op_new_array(4, 1, bt)])
                cfp1 = len(cw)
                cw.extend([*_op_fill_array_data(4, 0), 0x0469, fb & 0xFFFF, 0x0032, 10, 0x0162, fa & 0xFFFF, 0x0262, fb & 0xFFFF, 0x0169, fb & 0xFFFF, 0x0269, fa & 0xFFFF])
        cw.append(0x000E)
        if cfp0 is not None:
            _append_fill_payload(cw, cfp0, 0, enc_b if mode == "rebind_mut_old" else enc_a)
        if cfp1 is not None:
            _append_fill_payload(cw, cfp1, 4, enc_b)
        spec.methods[0].words = cw
        w = [*_op_const16(1, len(enc_a)), _op_const4(2, 0)]
        lpc = len(w)
        w.extend([0x0062, fa & 0xFFFF, *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        w.extend(_op_if_lt(2, 1, lpc - len(w)))
        w.extend([*_op_const16(1, len(enc_b)), _op_const4(2, 0)])
        lp2 = len(w)
        w.extend([0x0462, fb & 0xFFFF, *_op_aget_byte(3, 4, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 4, 2), *_op_add_lit8(2, 2, 1)])
        w.extend([*_op_if_lt(2, 1, lp2 - len(w)), 0x000E])
        spec.methods[1].words = w
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run("mut_a") == set()
    assert _run("encoded_mut") == set()
    assert _run("rebind_mut_old") == {url_b}
    assert _run("pure_sput") == {url_a}
    assert _run("pure_enc") == {url_a}
    assert _run("impure_repub") == set()
    assert _run("mut_sget_mut_repub") == set()
    assert _run("b64_dst") == set()
    assert _run("skipped_swap") == set()

    # Cross-class isolation: Class 2 <clinit> _unk_write never wipes Class 1's clean static array
    b2 = _MiniDexBuilder()
    c1, c2 = "Lcom/example/obf/R10C1;", "Lcom/example/obf/R10C2;"
    b2.add_type("[B")
    s1 = _ClassSpec(desc=c1, static_fields=[("A", "[B", 0x0009, None)], methods=[_MethodSpec(c1, "<clinit>", (), "V", 0x10008, 3, 0, 0), _MethodSpec(c1, "run", (), "V", 0x0009, 5, 0, 0)])
    s2 = _ClassSpec(desc=c2, static_fields=[("B", "[B", 0x0009, None)], methods=[_MethodSpec(c2, "<clinit>", (), "V", 0x10008, 4, 0, 0), _MethodSpec(c2, "run", (), "V", 0x0009, 5, 0, 0)])
    b2.add_class(s1)
    b2.add_class(s2)
    _s2, t2, _p2, f2, _m2 = b2.finalize_indices()
    bt2, fa2, fb2 = t2["[B"], f2[(c1, "A", "[B")], f2[(c2, "B", "[B")]
    cw1 = [*_op_const16(1, len(enc_a)), *_op_new_array(0, 1, bt2)]
    fp1 = len(cw1)
    cw1.extend([*_op_fill_array_data(0, 0), 0x0069, fa2 & 0xFFFF, 0x000E])
    _append_fill_payload(cw1, fp1, 0, enc_a)
    s1.methods[0].words = cw1
    cw2 = [*_op_const16(1, len(enc_b)), *_op_new_array(0, 1, bt2)]
    fp2 = len(cw2)
    cw2.extend([*_op_fill_array_data(0, 0), 0x0069, fb2 & 0xFFFF, *_op_const16(2, 8), *_op_const16(3, 0), *_op_aput_byte(3, 0, 2), 0x000E])
    _append_fill_payload(cw2, fp2, 0, enc_b)
    s2.methods[0].words = cw2
    for sp, fid, enc_len in ((s1, fa2, len(enc_a)), (s2, fb2, len(enc_b))):
        rw = [*_op_const16(1, enc_len), _op_const4(2, 0)]
        lp = len(rw)
        rw.extend([0x0062, fid & 0xFFFF, *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        rw.extend([*_op_if_lt(2, 1, lp - len(rw)), 0x000E])
        sp.methods[1].words = rw
    assert {r.value for r in deobfuscate_dex_bytes(b2.build())[0]} == {url_a}


def test_r10_classify_helper_skips_non_helper_signatures_deterministically(monkeypatch: pytest.MonkeyPatch) -> None:
    """R10: 3,200 ()->String methods bypass _classify_helper deterministically (call_count == 2)."""
    u1, u2 = "https://h1.example.test/1", "https://h2.example.test/2"
    skey, b64_key = b"FastKey8", "B64Key88"
    e1 = _xor_bytes(u1.encode("utf-8"), skey)
    e2_b64 = base64.b64encode(_xor_bytes(u2.encode("utf-8"), b64_key.encode("utf-8"))).decode("ascii")
    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/R10Skip;"
    b64_cls = "Landroid/util/Base64;"
    b.add_type("[B")
    b.add_type("I")
    b.add_type("Ljava/lang/String;")
    b.add_string("stub")
    b.add_string(e2_b64)
    b.add_string(b64_key)
    b.add_method_ref(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")
    methods = [_MethodSpec(cls, f"s{i}", (), "Ljava/lang/String;", 0x0009, 2, 0, 0) for i in range(3200)]
    methods.append(_MethodSpec(cls, "decBytes", ("[B", "[B"), "[B", 0x0009, 5, 2, 0))
    methods.append(_MethodSpec(cls, "decB64", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;", 0x0009, 5, 2, 2))
    methods.append(_MethodSpec(cls, "run", (), "V", 0x0009, 5, 0, 2))
    spec = _ClassSpec(desc=cls, methods=methods)
    b.add_class(spec)
    s_idx, t_idx, _p, _f, m_idx = b.finalize_indices()
    stub_w = [*_op_const_string(0, s_idx["stub"]), 0x0011]
    for i in range(3200):
        spec.methods[i].words = stub_w
    spec.methods[3200].words = [*_op_aget_byte(0, 3, 2), *_op_aget_byte(1, 4, 2), *_op_xor_int(0, 0, 1), *_op_aput_byte(0, 3, 2), 0x0311]
    m_b64 = m_idx[(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")]
    spec.methods[3201].words = [_op_const4(0, 0), *_op_invoke_static(m_b64, [3, 0]), 0x000C, 0x0197, 0x0201, 0x0011]
    bt = t_idx["[B"]
    m_db = m_idx[(cls, "decBytes", ("[B", "[B"), "[B")]
    m_ds = m_idx[(cls, "decB64", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")]
    w = [*_op_const16(1, len(skey)), *_op_new_array(2, 1, bt)]
    fpk = len(w)
    w.extend([*_op_fill_array_data(2, 0), *_op_const16(1, len(e1)), *_op_new_array(0, 1, bt)])
    fp1 = len(w)
    w.extend([*_op_fill_array_data(0, 0), *_op_invoke_static(m_db, [0, 2])])
    w.extend([*_op_const_string(0, s_idx[e2_b64]), *_op_const_string(1, s_idx[b64_key]), *_op_invoke_static(m_ds, [0, 1]), 0x000E])
    _append_fill_payload(w, fpk, 2, skey)
    _append_fill_payload(w, fp1, 0, e1)
    spec.methods[3202].words = w

    call_count = 0
    real_classify = dex_string_deobf._classify_helper

    def counting_classify(*args: Any, **kwargs: Any) -> Any:
        nonlocal call_count
        call_count += 1
        return real_classify(*args, **kwargs)

    monkeypatch.setattr(dex_string_deobf, "_classify_helper", counting_classify)
    recs, stats = deobfuscate_dex_bytes(b.build(), budget=DeobfBudget(max_wall_sec=5.0))
    assert call_count == 2
    assert {r.value for r in recs} == {u1, u2}
    assert stats["budget_exhausted"] is False


def test_r12_sget_alias_taint_escaped_invalidation_and_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """R12: permanent sget alias taint, live/escaped cross-class invalidation, strict decode purity, O(1) drain."""
    key = 0x5A
    url_a, url_b, url_c = "https://a.example.test/ok", "https://b.example.test/ok", "https://c.example.test/ok"
    enc_a = _xor_bytes(url_a.encode("utf-8"), bytes([key]))
    enc_b = _xor_bytes(url_b.encode("utf-8"), bytes([key]))
    enc_c = _xor_bytes(url_c.encode("utf-8"), bytes([key]))

    def _loop_words(fid: int, enc_len: int) -> list[int]:
        rw = [*_op_const16(1, enc_len), _op_const4(2, 0)]
        lp = len(rw)
        rw.extend([0x0062, fid & 0xFFFF, *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        rw.extend([*_op_if_lt(2, 1, lp - len(rw)), 0x000E])
        return rw

    # (a) & (b) Two-class cross-<clinit> alias taint and live/escaped sget invalidation
    def _run_two_class(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        c1, c2 = "Lcom/example/obf/R12C1;", "Lcom/example/obf/R12C2;"
        evil, b64 = "Lcom/example/obf/Evil;", "Landroid/util/Base64;"
        b.add_type("[B")
        b.add_type("I")
        b.add_method_ref(evil, "touch", (), "V")
        b.add_method_ref(b64, "decode", ("[B", "I"), "[B")
        s1 = _ClassSpec(desc=c1, static_fields=[("A", "[B", 0x0009, None)], methods=[_MethodSpec(c1, "<clinit>", (), "V", 0x10008, 4, 0, 0), _MethodSpec(c1, "run", (), "V", 0x0009, 5, 0, 0)])
        s2 = _ClassSpec(desc=c2, static_fields=[("B", "[B", 0x0009, None)], methods=[_MethodSpec(c2, "<clinit>", (), "V", 0x10008, 4, 0, 2), _MethodSpec(c2, "run", (), "V", 0x0009, 5, 0, 0)])
        b.add_class(s1)
        b.add_class(s2)
        _, ti, _, fi, mi = b.finalize_indices()
        fa, fb = fi[(c1, "A", "[B")], fi[(c2, "B", "[B")]
        m_touch = mi[(evil, "touch", (), "V")]
        m_b64 = mi[(b64, "decode", ("[B", "I"), "[B")]
        cw1 = [*_op_const16(1, len(enc_a)), *_op_new_array(0, 1, ti["[B"])]
        fp1 = len(cw1)
        cw1.extend([*_op_fill_array_data(0, 0), 0x0069, fa & 0xFFFF, 0x000E])
        _append_fill_payload(cw1, fp1, 0, enc_a)
        s1.methods[0].words = cw1
        if mode == "repub_mut":
            cw2 = [
                0x0062, fa & 0xFFFF, *_op_const16(2, 8), *_op_const16(3, enc_b[8]), *_op_aput_byte(3, 0, 2),
                0x0162, fa & 0xFFFF, *_op_const16(3, enc_c[8]), *_op_aput_byte(3, 1, 2),
                0x0069, fb & 0xFFFF, 0x000E,
            ]
        elif mode == "impure_then_mut":
            cw2 = [0x0062, fa & 0xFFFF, *_op_invoke_static(m_touch, []), *_op_const16(2, 8), *_op_const16(3, enc_b[8]), *_op_aput_byte(3, 0, 2), 0x000E]
        elif mode == "join_then_mut":
            cw2 = [0x0062, fa & 0xFFFF, _op_const4(2, 0), *_op_if_eqz(2, 3), 0x0000, *_op_const16(2, 8), *_op_const16(3, enc_b[8]), *_op_aput_byte(3, 0, 2), 0x000E]
        elif mode == "pure_b64_then_mut":
            cw2 = [0x0062, fa & 0xFFFF, _op_const4(2, 0), *_op_invoke_static(m_b64, [0, 2]), *_op_const16(2, 8), *_op_const16(3, enc_b[8]), *_op_aput_byte(3, 0, 2), 0x000E]
        else:  # overwritten_before_impure
            cw2 = [0x0062, fa & 0xFFFF, 0x0121, _op_const4(0, 0), *_op_invoke_static(m_touch, []), 0x000E]
        s2.methods[0].words = cw2
        s1.methods[1].words = _loop_words(fa, len(enc_a))
        s2.methods[1].words = _loop_words(fb, len(enc_a))
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run_two_class("repub_mut") == set()
    assert _run_two_class("impure_then_mut") == set()
    assert _run_two_class("join_then_mut") == set()
    assert _run_two_class("pure_b64_then_mut") == set()
    assert _run_two_class("overwritten_before_impure") == {url_a}

    # (c) Strengthened b64_dst purity assertion + post-sput Base64$Decoder.decode([B[B)I invalidation
    assert dex_string_deobf._is_pure_stdlib_call(("Ljava/util/Base64$Decoder;", "decode", ("[B", "[B"), "I"), allow_str_init=True) is False
    assert dex_string_deobf._is_pure_stdlib_call(("Ljava/util/Base64$Decoder;", "decode", ("[B",), "[B"), allow_str_init=True) is True
    bc = _MiniDexBuilder()
    cls_c, jd = "Lcom/example/obf/R12B64;", "Ljava/util/Base64$Decoder;"
    bc.add_type("[B")
    bc.add_method_ref(jd, "decode", ("[B", "[B"), "I")
    sc = _ClassSpec(desc=cls_c, static_fields=[("KEY", "[B", 0x0009, None)], methods=[_MethodSpec(cls_c, "<clinit>", (), "V", 0x10008, 6, 0, 3), _MethodSpec(cls_c, "run", (), "V", 0x0009, 5, 0, 0)])
    bc.add_class(sc)
    _, tc, _, fc, mc = bc.finalize_indices()
    fk = fc[(cls_c, "KEY", "[B")]
    m_jd = mc[(jd, "decode", ("[B", "[B"), "I")]
    cwc = [*_op_const16(1, len(enc_a)), *_op_new_array(0, 1, tc["[B"])]
    fpc = len(cwc)
    cwc.extend([*_op_fill_array_data(0, 0), 0x0069, fk & 0xFFFF, _op_const4(3, 0), _op_const4(4, 0), _op_const4(5, 0), 0x306E, m_jd & 0xFFFF, 0x0345, 0x000E])
    _append_fill_payload(cwc, fpc, 0, enc_a)
    sc.methods[0].words = cwc
    sc.methods[1].words = _loop_words(fk, len(enc_a))
    assert {r.value for r in deobfuscate_dex_bytes(bc.build())[0]} == set()

    # (d) O(1) amortized sget_live drain: 50 methods x (32 sget-object + 32 unknown calls) + final URL recovery
    url_perf = "https://perf.example.test/ok"
    enc_p = _xor_bytes(url_perf.encode("utf-8"), bytes([key]))
    bp = _MiniDexBuilder()
    cls_p, evil_p = "Lcom/example/obf/R12Perf;", "Lcom/example/obf/Evil;"
    bp.add_type("[B")
    bp.add_method_ref(evil_p, "touch", (), "V")
    sfs = [(f"F{i:02d}", "[B", 0x0009, bytes([i, 1, 2, 3])) for i in range(32)]
    pmethods = [_MethodSpec(cls_p, f"m{i:02d}", (), "V", 0x0009, 32, 0, 0) for i in range(50)]
    pmethods.append(_MethodSpec(cls_p, "recover", (), "V", 0x0009, 5, 0, 0))
    sp = _ClassSpec(desc=cls_p, static_fields=sfs, methods=pmethods)
    bp.add_class(sp)
    _, tp, _, fp_map, mp = bp.finalize_indices()
    m_ev = mp[(evil_p, "touch", (), "V")]
    body: list[int] = []
    for i in range(32):
        body.extend([0x62 | (i << 8), fp_map[(cls_p, f"F{i:02d}", "[B")] & 0xFFFF])
    for _ in range(32):
        body.extend(_op_invoke_static(m_ev, []))
    body.append(0x000E)
    for i in range(50):
        sp.methods[i].words = body
    rw = [*_op_const16(1, len(enc_p)), *_op_new_array(0, 1, tp["[B"])]
    fpp = len(rw)
    rw.extend([*_op_fill_array_data(0, 0), _op_const4(2, 0)])
    lp = len(rw)
    rw.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
    rw.extend([*_op_if_lt(2, 1, lp - len(rw)), 0x000E])
    _append_fill_payload(rw, fpp, 0, enc_p)
    sp.methods[50].words = rw
    refs_calls = 0
    orig_refs = dex_string_deobf._refs

    def _counting_refs(*args: Any, **kwargs: Any) -> bool:
        nonlocal refs_calls
        refs_calls += 1
        return bool(orig_refs(*args, **kwargs))

    with monkeypatch.context() as mp_ctx:
        mp_ctx.setattr(dex_string_deobf, "_refs", _counting_refs)
        recs, stats = deobfuscate_dex_bytes(bp.build(), budget=DeobfBudget(max_wall_sec=5.0))
    assert refs_calls < 30_000, refs_calls
    assert stats["budget_exhausted"] is False
    assert {r.value for r in recs} == {url_perf}


def test_r13_unmaterialized_sget_provenance_and_single_pass_drain(monkeypatch: pytest.MonkeyPatch) -> None:
    """R13: per-register sget provenance across unmaterialized reads, pure consumers, return branches, and O(|regs|) drain."""
    key = 0x5A
    url_a, url_b, url_c = "https://a.example.test/ok", "https://b.example.test/ok", "https://c.example.test/ok"
    enc_a = _xor_bytes(url_a.encode("utf-8"), bytes([key]))
    enc_b = _xor_bytes(url_b.encode("utf-8"), bytes([key]))
    enc_c = _xor_bytes(url_c.encode("utf-8"), bytes([key]))

    def _op_aput(val: int, arr: int, idx: int) -> list[int]:
        return [0x4B | ((val & 0xFF) << 8), (arr & 0xFF) | ((idx & 0xFF) << 8)]

    def _loop_words(fid: int, enc_len: int) -> list[int]:
        rw = [*_op_const16(1, enc_len), _op_const4(2, 0)]
        lp = len(rw)
        rw.extend([0x0062, fid & 0xFFFF, *_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
        rw.extend([*_op_if_lt(2, 1, lp - len(rw)), 0x000E])
        return rw

    # (a) 3-class chain: C1 sets A & B; C2 invalidates A across impure call; C3 mutates A then loads B (unmaterialized)
    def _run_three_class(overwrite_b: bool) -> set[str]:
        b = _MiniDexBuilder()
        c1, c2, c3, evil = "Lcom/example/obf/R13C1;", "Lcom/example/obf/R13C2;", "Lcom/example/obf/R13C3;", "Lcom/example/obf/Evil;"
        b.add_type("[B")
        b.add_type("[I")
        b.add_method_ref(evil, "touch", (), "V")
        s1 = _ClassSpec(desc=c1, static_fields=[("A", "[B", 0x0009, None), ("B", "[B", 0x0009, None)], methods=[_MethodSpec(c1, "<clinit>", (), "V", 0x10008, 4, 0, 0), _MethodSpec(c1, "runA", (), "V", 0x0009, 5, 0, 0), _MethodSpec(c1, "runB", (), "V", 0x0009, 5, 0, 0)])
        s2 = _ClassSpec(desc=c2, methods=[_MethodSpec(c2, "<clinit>", (), "V", 0x10008, 2, 0, 0)])
        s3 = _ClassSpec(desc=c3, methods=[_MethodSpec(c3, "<clinit>", (), "V", 0x10008, 6, 0, 0)])
        for sp in (s1, s2, s3):
            b.add_class(sp)
        _, ti, _, fi, mi = b.finalize_indices()
        fa, fb, it, m_ev = fi[(c1, "A", "[B")], fi[(c1, "B", "[B")], ti["[I"], mi[(evil, "touch", (), "V")]
        cw1 = [*_op_const16(1, len(enc_a)), *_op_new_array(0, 1, ti["[B"])]
        fp1 = len(cw1)
        cw1.extend([*_op_fill_array_data(0, 0), 0x0069, fa & 0xFFFF, *_op_const16(1, len(enc_b)), *_op_new_array(2, 1, ti["[B"])])
        fp2 = len(cw1)
        cw1.extend([*_op_fill_array_data(2, 0), 0x0269, fb & 0xFFFF, 0x000E])
        _append_fill_payload(cw1, fp1, 0, enc_a)
        _append_fill_payload(cw1, fp2, 2, enc_b)
        s1.methods[0].words = cw1
        s1.methods[1].words = _loop_words(fa, len(enc_a))
        s1.methods[2].words = _loop_words(fb, len(enc_b))
        s2.methods[0].words = [0x0062, fa & 0xFFFF, *_op_invoke_static(m_ev, []), 0x000E]
        cw3 = [0x0062, fa & 0xFFFF, *_op_const16(2, 8), *_op_const16(3, enc_c[8]), *_op_aput_byte(3, 0, 2), 0x0162, fb & 0xFFFF]
        if overwrite_b:
            cw3.extend([_op_const4(1, 0), _op_const4(4, 1), *_op_new_array(2, 4, it), _op_const4(4, 0), _op_const4(5, 7), *_op_aput(5, 2, 4), 0x000E])
        else:
            cw3.extend([*_op_aput_byte(3, 1, 2), 0x000E])
        s3.methods[0].words = cw3
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run_three_class(overwrite_b=False) == set()
    assert _run_three_class(overwrite_b=True) == {url_b}

    # (b) & (c) Pure consumer + overwrite / direct mut / alias mut, and mutually exclusive return-void vs live outgoing branch
    def _run_two_class(mode: str) -> set[str]:
        b = _MiniDexBuilder()
        c1, c2, sc = "Lcom/example/obf/R13P1;", "Lcom/example/obf/R13P2;", "Ljava/lang/String;"
        b.add_type("[B")
        b.add_type("[I")
        b.add_type(sc)
        b.add_method_ref(sc, "<init>", ("[B",), "V")
        s1 = _ClassSpec(desc=c1, static_fields=[("A", "[B", 0x0009, None)], methods=[_MethodSpec(c1, "<clinit>", (), "V", 0x10008, 4, 0, 0), _MethodSpec(c1, "run", (), "V", 0x0009, 5, 0, 0)])
        s2 = _ClassSpec(desc=c2, methods=[_MethodSpec(c2, "<clinit>", (), "V", 0x10008, 6, 0, 2)])
        b.add_class(s1)
        b.add_class(s2)
        _, ti, _, fi, mi = b.finalize_indices()
        fa, it, st, m_si = fi[(c1, "A", "[B")], ti["[I"], ti[sc], mi[(sc, "<init>", ("[B",), "V")]
        cw1 = [*_op_const16(1, len(enc_a)), *_op_new_array(0, 1, ti["[B"])]
        fp1 = len(cw1)
        cw1.extend([*_op_fill_array_data(0, 0), 0x0069, fa & 0xFFFF, 0x000E])
        _append_fill_payload(cw1, fp1, 0, enc_a)
        s1.methods[0].words = cw1
        s1.methods[1].words = _loop_words(fa, len(enc_a))
        if mode == "pure_overwrite":
            cw2 = [0x0062, fa & 0xFFFF, 0x0322, st & 0xFFFF, 0x2070, m_si & 0xFFFF, 0x0003, _op_const4(4, 1), *_op_new_array(0, 4, it), _op_const4(4, 0), _op_const4(5, 7), *_op_aput(5, 0, 4), 0x000E]
        elif mode == "pure_mut":
            cw2 = [0x0062, fa & 0xFFFF, 0x0322, st & 0xFFFF, 0x2070, m_si & 0xFFFF, 0x0003, _op_const4(4, 0), _op_const4(5, 7), *_op_aput_byte(5, 0, 4), 0x000E]
        elif mode == "pure_alias_mut":
            cw2 = [0x0062, fa & 0xFFFF, 0x0107, 0x0322, st & 0xFFFF, 0x2070, m_si & 0xFFFF, 0x0003, _op_const4(0, 0), _op_const4(4, 0), _op_const4(5, 7), *_op_aput_byte(5, 1, 4), 0x000E]
        elif mode == "mutex_return":
            # if-eqz v5, +5 (jumps past sget[2]+ret[1] to L_else)
            cw2 = [*_op_if_eqz(5, 5), 0x0062, fa & 0xFFFF, 0x000E, _op_const4(4, 1), *_op_new_array(0, 4, it), _op_const4(4, 0), _op_const4(2, 1), *_op_aput(2, 0, 4), 0x000E]
        else:  # live_branch_mut: if-eqz v5, +4 (jumps past const4[1]+ret[1] to L_mut)
            cw2 = [0x0062, fa & 0xFFFF, *_op_if_eqz(5, 4), _op_const4(0, 0), 0x000E, *_op_const16(4, 8), _op_const4(2, 1), *_op_aput_byte(2, 0, 4), 0x000E]
        s2.methods[0].words = cw2
        return {r.value for r in deobfuscate_dex_bytes(b.build())[0]}

    assert _run_two_class("pure_overwrite") == {url_a}
    assert _run_two_class("pure_mut") == set()
    assert _run_two_class("pure_alias_mut") == set()
    assert _run_two_class("mutex_return") == {url_a}
    assert _run_two_class("live_branch_mut") == set()

    # (d) 100 methods x (126 sget-object + forward jump flow reset + 126 const + 1 unknown call) + final URL recovery
    url_perf = "https://perf13.example.test/ok"
    enc_p = _xor_bytes(url_perf.encode("utf-8"), bytes([key]))
    bp = _MiniDexBuilder()
    cls_p, evil_p = "Lcom/example/obf/R13Perf;", "Lcom/example/obf/Evil;"
    bp.add_type("[B")
    bp.add_method_ref(evil_p, "touch", (), "V")
    sfs = [(f"F{i:03d}", "[B", 0x0009, bytes([i, 1, 2, 3])) for i in range(126)]
    pmethods = [_MethodSpec(cls_p, f"m{i:03d}", (), "V", 0x0009, 128, 0, 0) for i in range(100)]
    pmethods.append(_MethodSpec(cls_p, "recover", (), "V", 0x0009, 5, 0, 0))
    sp = _ClassSpec(desc=cls_p, static_fields=sfs, methods=pmethods)
    bp.add_class(sp)
    _, tp, _, fp_map, mp = bp.finalize_indices()
    m_ev = mp[(evil_p, "touch", (), "V")]
    body: list[int] = []
    for i in range(126):
        body.extend([0x62 | (i << 8), fp_map[(cls_p, f"F{i:03d}", "[B")] & 0xFFFF])
    body.extend([*_op_if_eqz(0, 3), 0x0000])
    for i in range(126):
        body.extend(_op_const16(i, 1))
    body.extend([*_op_invoke_static(m_ev, []), 0x000E])
    for i in range(100):
        sp.methods[i].words = body
    rw = [*_op_const16(1, len(enc_p)), *_op_new_array(0, 1, tp["[B"])]
    fpp = len(rw)
    rw.extend([*_op_fill_array_data(0, 0), _op_const4(2, 0)])
    lp = len(rw)
    rw.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, key), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
    rw.extend([*_op_if_lt(2, 1, lp - len(rw)), 0x000E])
    _append_fill_payload(rw, fpp, 0, enc_p)
    sp.methods[100].words = rw
    refs_calls = 0
    orig_refs = dex_string_deobf._refs

    def _counting_refs(*args: Any, **kwargs: Any) -> bool:
        nonlocal refs_calls
        refs_calls += 1
        return bool(orig_refs(*args, **kwargs))

    with monkeypatch.context() as mp_ctx:
        mp_ctx.setattr(dex_string_deobf, "_refs", _counting_refs)
        recs, stats = deobfuscate_dex_bytes(bp.build(), budget=DeobfBudget(max_wall_sec=5.0))
    assert refs_calls <= 16, refs_calls
    assert stats["budget_exhausted"] is False
    assert {r.value for r in recs} == {url_perf}

