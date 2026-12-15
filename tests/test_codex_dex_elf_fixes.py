"""Regression tests for Codex Astra 6.3 Slice B findings (PR-1 #1,#2,#3,#5 + PR-4 #7,#8,#15,#16,#17,#18)."""

from __future__ import annotations

import base64
import hashlib
import struct
import sys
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
    w.append(_op_const4(2, 0))
    lpc = len(w)
    w.extend([*_op_aget_byte(3, 0, 2), *_op_xor_lit8(3, 3, 0x5A)])
    for _ in range(64):
        w.extend(_op_aput_byte(3, 0, 2))
    w.extend(_op_add_lit8(2, 2, 1))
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
