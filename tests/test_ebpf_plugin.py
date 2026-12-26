"""Offline ELF/APK uprobe offset locator plugin, gate, latency, and fail-closed contracts."""

from __future__ import annotations

import copy
import gc
import hashlib
import importlib
import json
import os
import random
import re
import socket
import statistics
import struct
import subprocess
import sys
import time
import tomllib
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from fxapk.plugins import registry
from fxapk.selfcheck import run_selfcheck

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_ROOT = ROOT / "plugins" / "fxapk-ebpf"
PLUGIN_SRC = PLUGIN_ROOT / "src"
TEXT_OFF = 0x1000

# Independent literal expectations (never imported from implementation constants).
LIT_WEIGHTS_FILE_SHA256 = "6705589a0034b4532e2c75abc209c962d1dfb0a52ce4795ca4e1cd1d374cabe7"
LIT_CANONICAL_PAYLOAD_SHA256 = "dca0fdd2607da6f6f625c5988114d811695a58324a61f58773e20624cc6d06c3"
LIT_STABLE_DIGEST = "86ec8e8f0b9eea78d0bae2e913589ac45bc27b8e1454f20bdc8098ca69538400"
LIT_ENTRYPOINT = "fxapk_ebpf.plugin:load_plugin"
LIT_TARGETS = (
    "ssl_crypto_x509_session_verify_cert_chain",
    "SSL_read",
    "SSL_write",
    "ssl_log_secret",
)


@pytest.fixture
def ebpf_modules(monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Any]:
    monkeypatch.syspath_prepend(str(PLUGIN_SRC))
    plugin_mod = importlib.import_module("fxapk_ebpf.plugin")
    locator_mod = importlib.import_module("fxapk_ebpf.uprobe_offset_locator")
    return plugin_mod, locator_mod


def _make_elf(
    abi: str,
    isa_mode: str,
    code: bytes,
    *,
    rodata_chunks: list[bytes] | None = None,
    extra_exec_va: int | None = None,
) -> bytes:
    text_off = TEXT_OFF
    text_va = 0x1000
    body = code
    ro_list = rodata_chunks or []
    phnum = 1 + (1 if extra_exec_va is not None else 0) + len(ro_list)
    if abi == "arm64-v8a":
        phdrs = [
            struct.pack("<IIQQQQQQ", 1, 5, text_off, text_va, text_va, len(body), len(body), 0x1000)
        ]
        if extra_exec_va is not None:
            phdrs.append(
                struct.pack(
                    "<IIQQQQQQ",
                    1,
                    5,
                    text_off,
                    extra_exec_va,
                    extra_exec_va,
                    len(body),
                    len(body),
                    0x1000,
                )
            )
        cur_off = ((text_off + len(body) + 0xFFF) // 0x1000) * 0x1000
        cur_va = max(cur_off, (extra_exec_va or 0) + ((len(body) + 0xFFF) // 0x1000) * 0x1000)
        tail_parts: list[tuple[int, bytes]] = []
        for chunk in ro_list:
            phdrs.append(
                struct.pack("<IIQQQQQQ", 1, 4, cur_off, cur_va, cur_va, len(chunk), len(chunk), 0x1000)
            )
            tail_parts.append((cur_off, chunk))
            cur_off = ((cur_off + len(chunk) + 0xFFF) // 0x1000) * 0x1000
            cur_va = cur_off
        ehdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack(
            "<HHIQQQIHHHHHH", 3, 183, 1, text_va, 64, 0, 0, 64, 56, phnum, 64, 0, 0
        )
    else:
        phdrs = [
            struct.pack("<IIIIIIII", 1, text_off, text_va, text_va, len(body), len(body), 5, 0x1000)
        ]
        if extra_exec_va is not None:
            phdrs.append(
                struct.pack(
                    "<IIIIIIII",
                    1,
                    text_off,
                    extra_exec_va,
                    extra_exec_va,
                    len(body),
                    len(body),
                    5,
                    0x1000,
                )
            )
        cur_off = ((text_off + len(body) + 0xFFF) // 0x1000) * 0x1000
        cur_va = max(cur_off, (extra_exec_va or 0) + ((len(body) + 0xFFF) // 0x1000) * 0x1000)
        tail_parts = []
        for chunk in ro_list:
            phdrs.append(
                struct.pack("<IIIIIIII", 1, cur_off, cur_va, cur_va, len(chunk), len(chunk), 4, 0x1000)
            )
            tail_parts.append((cur_off, chunk))
            cur_off = ((cur_off + len(chunk) + 0xFFF) // 0x1000) * 0x1000
            cur_va = cur_off
        ehdr = b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + struct.pack(
            "<HHIIIIIHHHHHH",
            3,
            40,
            1,
            text_va | (1 if isa_mode == "thumb" else 0),
            52,
            0,
            0x05000000,
            52,
            32,
            phnum,
            40,
            0,
            0,
        )
    ph_bytes = b"".join(phdrs)
    buf = bytearray(ehdr + ph_bytes + b"\x00" * (text_off - len(ehdr) - len(ph_bytes)) + body)
    for seg_off, chunk in tail_parts:
        if len(buf) < seg_off:
            buf.extend(b"\x00" * (seg_off - len(buf)))
        buf.extend(chunk)
    return bytes(buf)


def _arm64_pat_bytes(pat: list[list[int]], bounds: list[int]) -> bytes:
    sub_sp_bytes = 0
    for val, _mask, _w in pat[:8]:
        if (val & 0xFF8003FF) == 0xD10003FF:
            imm12 = (val >> 10) & 0xFFF
            sh = (val >> 22) & 1
            sub_sp_bytes += imm12 << (12 if sh else 0)
    rem_lo = max(0, bounds[0] - sub_sp_bytes)
    rem_hi = max(8, bounds[1] - sub_sp_bytes)
    frame8 = max(8, min(max(16, -(-rem_lo // 8) * 8), (rem_hi // 8) * 8, 512))
    imm7_8 = (-(frame8 // 8)) & 0x7F
    frame16 = max(16, min(max(16, -(-rem_lo // 16) * 16), (rem_hi // 16) * 16, 1024))
    imm7_16 = (-(frame16 // 16)) & 0x7F
    out: list[bytes] = []
    for val, _mask, _w in pat:
        if (val & 0xFFC003E0) in (0xA98003E0, 0x6D8003E0) and (val & 0x003F8000) == 0:
            val |= imm7_8 << 15
        elif (val & 0xFFC003E0) == 0xAD8003E0 and (val & 0x003F8000) == 0:
            val |= imm7_16 << 15
        out.append(struct.pack("<I", val))
    return b"".join(out)


def _pick_standalone_sig(sigs: list[dict[str, Any]]) -> dict[str, Any]:
    return next(
        (s for s in sigs if not s.get("callee_signatures") and not s.get("require_xref")),
        next((s for s in sigs if not s.get("callee_signatures")), sigs[0]),
    )


def _sig_to_func_bytes(sig: dict[str, Any], abi: str) -> bytes:
    isa = sig["isa_mode"]
    pat = sig["pattern"]
    if abi == "arm64-v8a":
        return _arm64_pat_bytes(pat, sig["stack_frame_bounds"]) + struct.pack("<I", 0xD65F03C0)
    if isa == "thumb":
        body = b"".join(
            struct.pack("<HH", (val >> 16) & 0xFFFF, val & 0xFFFF) if w == 4 else struct.pack("<H", val)
            for val, _mask, w in pat
        )
        return body + struct.pack("<H", 0x4770)
    body = b"".join(struct.pack("<I", val) for val, _mask, _w in pat)
    return body + struct.pack("<I", 0xE12FFF1E)


def _thumb_bl(disp: int) -> bytes:
    sign = (disp >> 24) & 1
    j1 = 1 ^ sign ^ ((disp >> 23) & 1)
    j2 = 1 ^ sign ^ ((disp >> 22) & 1)
    return struct.pack(
        "<HH",
        0xF000 | (sign << 10) | ((disp >> 12) & 1023),
        0xD000 | (j1 << 13) | (j2 << 11) | ((disp >> 1) & 2047),
    )


def _pack_all_targets_block(
    payload: dict[str, Any],
    abi: str,
    isa_mode: str,
    start_off_in_seg: int,
    *,
    rodata_base_va: int | None = None,
    rodata_anchor_offs: dict[str, int] | None = None,
) -> tuple[bytes, dict[str, int]]:
    align = 4 if (abi == "arm64-v8a" or isa_mode == "arm") else 2
    buf = bytearray()
    gt_offs: dict[str, int] = {}
    for t in LIT_TARGETS:
        tcfg = payload["abi_banks"][abi][t]
        sigs = [s for s in tcfg["signatures"] if s["isa_mode"] == isa_mode]
        if not sigs:
            continue
        while len(buf) % align != 0:
            buf.extend(b"\x00")
        gt_offs[t] = TEXT_OFF + start_off_in_seg + len(buf)
        sig = _pick_standalone_sig(sigs)
        func_b = _sig_to_func_bytes(sig, abi)
        if sig.get("require_xref") and rodata_base_va is not None and rodata_anchor_offs:
            anchors = tcfg.get("string_anchors") or []
            anc_rel = next((rodata_anchor_offs[a] for a in anchors if a in rodata_anchor_offs), None)
            if anc_rel is not None:
                tgt_va = rodata_base_va + anc_rel
                if abi == "arm64-v8a":
                    body_no_ret = func_b[:-4]
                    adrp_va = 0x1000 + start_off_in_seg + len(buf) + len(body_no_ret)
                    page_delta = (tgt_va >> 12) - (adrp_va >> 12)
                    adrp_w = (
                        0x90000009
                        | ((page_delta & 3) << 29)
                        | (((page_delta >> 2) & 0x7FFFF) << 5)
                    )
                    add_w = 0x91000129 | ((tgt_va & 0xFFF) << 10)
                    func_b = body_no_ret + struct.pack("<III", adrp_w, add_w, 0xD65F03C0)
                elif isa_mode == "arm":
                    body_no_ret = func_b[:-4]
                    ldr_va = 0x1000 + start_off_in_seg + len(buf) + len(body_no_ret)
                    delta = tgt_va - (ldr_va + 12)
                    func_b = body_no_ret + struct.pack("<IIIi", 0xE59F9004, 0xE08F9009, 0xE12FFF1E, delta)
                else:
                    body_no_ret = func_b[:-2]
                    if ((0x1000 + start_off_in_seg + len(buf) + len(body_no_ret)) & 3) != 0:
                        body_no_ret += struct.pack("<H", 0xBF00)
                    ldr_va = 0x1000 + start_off_in_seg + len(buf) + len(body_no_ret)
                    delta = tgt_va - (ldr_va + 8)
                    func_b = body_no_ret + struct.pack("<HHHHi", 0xF8DF, 0x9004, 0x44F9, 0x4770, delta)
        buf.extend(func_b)
    for file_offset in gt_offs.values():
        disp = file_offset - TEXT_OFF - start_off_in_seg - len(buf)
        if isa_mode == "arm64":
            buf.extend(struct.pack("<I", 0x94000000 | ((disp // 4) & 0x3FFFFFF)))
        elif isa_mode == "arm":
            buf.extend(struct.pack("<I", 0xEB000000 | (((disp - 8) // 4) & 0xFFFFFF)))
        else:
            buf.extend(_thumb_bl(disp - 4))
    return bytes(buf), gt_offs


def _make_arm64_alu_padding(nbytes: int, seed: int) -> bytes:
    """Deterministic non-branch ARM64 ALU filler matching compiled .text instruction density."""
    rng = random.Random(seed)
    palette = b"".join(
        struct.pack("<I", insn)
        for insn in (
            0x91000400 | (rng.randrange(31) << 5) | rng.randrange(31)
            for _ in range(1024)
        )
    )
    repeats, rem = divmod(nbytes, len(palette))
    return palette * repeats + palette[:rem]


def _build_positive_elf(
    payload: dict[str, Any],
    abi: str,
    isa_mode: str,
    *,
    prefix_bytes: int = 32 * 1024,
    tail_bytes: int = 32 * 1024,
    extra_ro_bytes: int = 0,
    realistic_code_padding: bool = False,
    seed: int = 20261204,
) -> tuple[bytes, dict[str, int]]:
    rng = random.Random(seed)
    ro_anchor_buf = bytearray()
    ro_anchor_offs: dict[str, int] = {}
    for abi_k in ("arm64-v8a", "armeabi-v7a"):
        for t_k in LIT_TARGETS:
            for anc_s in payload["abi_banks"][abi_k][t_k].get("string_anchors", ()):
                if anc_s not in ro_anchor_offs:
                    ro_anchor_offs[anc_s] = len(ro_anchor_buf)
                    ro_anchor_buf.extend(anc_s.encode("ascii") + b"\x00")

    if abi == "arm64-v8a":
        term = struct.pack("<I", 0xD65F03C0) + b"\x1f\x20\x03\xd5" * 3
    elif isa_mode == "thumb":
        term = struct.pack("<H", 0x4770) + b"\x00\xbf" * 7
    else:
        term = struct.pack("<I", 0xE12FFF1E) + b"\x00\xf0\x20\xe3" * 3
    if realistic_code_padding and abi == "arm64-v8a":
        prefix_pad = _make_arm64_alu_padding(prefix_bytes, seed)
        tail_pad = _make_arm64_alu_padding(tail_bytes, seed ^ 0x5A5A)
    else:
        prefix_pad = rng.randbytes(prefix_bytes)
        tail_pad = rng.randbytes(tail_bytes)
    prefix = prefix_pad + term

    probe_blk, _ = _pack_all_targets_block(
        payload,
        abi,
        isa_mode,
        len(prefix),
        rodata_base_va=0x200000,
        rodata_anchor_offs=ro_anchor_offs,
    )
    total_code_len = len(prefix) + len(probe_blk) + tail_bytes
    ro_va = ((TEXT_OFF + total_code_len + 0xFFF) // 0x1000) * 0x1000
    blk, gt_map = _pack_all_targets_block(
        payload,
        abi,
        isa_mode,
        len(prefix),
        rodata_base_va=ro_va,
        rodata_anchor_offs=ro_anchor_offs,
    )
    assert len(blk) == len(probe_blk)
    ro_payload = bytes(ro_anchor_buf) + (rng.randbytes(extra_ro_bytes) if extra_ro_bytes else b"")
    ro_chunks = [ro_payload] if ro_payload else None
    return _make_elf(abi, isa_mode, prefix + blk + tail_pad, rodata_chunks=ro_chunks), gt_map


def test_package_metadata_and_license_contract() -> None:
    pyproject = tomllib.loads((PLUGIN_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "setuptools>=77.0.3" in pyproject["build-system"]["requires"]
    project = pyproject["project"]
    assert project["name"] == "fxapk-ebpf"
    assert project["version"] == "0.1.0"
    assert project["requires-python"] == ">=3.11"
    assert project["license"] == "MIT"
    assert project["license-files"] == ["LICENSE"]
    assert project["dependencies"] == ["fxapk>=2.2.0,<3"]
    assert project["entry-points"]["fxapk.plugins"] == {"ebpf": LIT_ENTRYPOINT}
    assert pyproject["tool"]["setuptools"]["package-data"] == {
        "fxapk_ebpf": ["ssl_uprobe_signatures.v1.json"]
    }
    assert (PLUGIN_ROOT / "LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes()
    sdist_template = (PLUGIN_ROOT / ("MANIFEST" + ".in")).read_text(encoding="utf-8")
    assert "include LICENSE" in sdist_template
    assert "include README.md" in sdist_template
    assert "*.json" in sdist_template


def test_signatures_sha256_self_verification_and_tamper_rejection(
    tmp_path: Path, ebpf_modules: tuple[Any, Any],
) -> None:
    plugin_mod, _locator_mod = ebpf_modules
    weights_file = PLUGIN_SRC / "fxapk_ebpf" / "ssl_uprobe_signatures.v1.json"
    raw_bytes = weights_file.read_bytes()
    assert hashlib.sha256(raw_bytes).hexdigest() == LIT_WEIGHTS_FILE_SHA256

    locator = plugin_mod.load_verified_locator()
    assert locator.digest == LIT_CANONICAL_PAYLOAD_SHA256
    assert locator.stable_digest == LIT_STABLE_DIGEST

    # Flip one byte in a copied JSON file -> SHA-256 self-check must reject before trusting payload.
    tampered = tmp_path / "tampered_signatures.json"
    mutated = bytearray(raw_bytes)
    mutated[-2] ^= 0x01
    tampered.write_bytes(bytes(mutated))
    with pytest.raises(plugin_mod.EbpfPluginError, match="signatures_file_sha256_mismatch"):
        plugin_mod.load_verified_locator(signatures_path=tampered)


def test_cold_start_and_default_disabled_gate_in_fresh_process(tmp_path: Path) -> None:
    probe_script = r"""
import importlib.metadata
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, sys.argv[1])
sys.path.insert(0, sys.argv[2])

mode = sys.argv[3]
loaded = []

def load_ebpf():
    loaded.append("ebpf")
    from fxapk_ebpf.plugin import load_plugin
    return load_plugin

class Entries:
    def select(self, **kwargs):
        if kwargs.get("group") == "fxapk.plugins":
            return [SimpleNamespace(
                name="ebpf",
                value="fxapk_ebpf.plugin:load_plugin",
                dist=SimpleNamespace(metadata={"Name": "fxapk-ebpf"}),
                load=load_ebpf,
            )]
        return []

importlib.metadata.entry_points = lambda: Entries()

from fxapk import cli
from fxapk.core import dotenv
dotenv._candidate_paths = lambda _p: []

# Cold import of fxapk.cli must never touch fxapk_ebpf or uprobe_offset_locator.
assert "fxapk_ebpf" not in sys.modules
assert "fxapk_ebpf.uprobe_offset_locator" not in sys.modules

if mode == "disabled":
    sys.argv = ["fxapk", "ebpf", "--help"]
    rc = 0
    try:
        cli.main()
    except SystemExit as exc:
        rc = 0 if exc.code is None else int(exc.code)
    assert rc == 2, f"expected exit 2 when disabled, got {rc}"
    assert loaded == [], f"disabled plugin must not load: {loaded}"
    assert "fxapk_ebpf" not in sys.modules
    assert "fxapk_ebpf.uprobe_offset_locator" not in sys.modules
    print("disabled_ok")
elif mode == "flag_disabled":
    sys.argv = ["fxapk", "--disable-ebpf", "ebpf", "--help"]
    rc = 0
    try:
        cli.main()
    except SystemExit as exc:
        rc = 0 if exc.code is None else int(exc.code)
    assert rc == 2, f"expected exit 2 when flag-disabled, got {rc}"
    assert loaded == [], f"flag-disabled plugin must not load: {loaded}"
    assert "fxapk_ebpf" not in sys.modules
    assert "fxapk_ebpf.uprobe_offset_locator" not in sys.modules
    print("flag_disabled_ok")
elif mode == "enabled_help":
    sys.argv = ["fxapk", "ebpf", "--help"]
    rc = 0
    try:
        cli.main()
    except SystemExit as exc:
        rc = 0 if exc.code is None else int(exc.code)
    assert rc == 0, f"expected exit 0 on --help when enabled, got {rc}"
    assert loaded == ["ebpf"]
    # Even when enabled, --help must NOT eagerly load the heavy locator/weights!
    assert "fxapk_ebpf.uprobe_offset_locator" not in sys.modules
    print("enabled_lazy_ok")
"""
    base_env = {
        k: v
        for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH")
        if (v := os.environ.get(k)) is not None
    }
    for k in ("HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR"):
        base_env[k] = str(tmp_path)
    base_env["PYTHONDONTWRITEBYTECODE"] = "1"
    base_env["PYTHONNOUSERSITE"] = "1"
    base_env["NO_COLOR"] = "1"

    on_proc = subprocess.run(
        [sys.executable, "-B", "-c", probe_script, str(ROOT), str(PLUGIN_SRC), "enabled_help"],
        cwd=tmp_path,
        env=base_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert on_proc.returncode == 0, on_proc.stderr
    assert "enabled_lazy_ok" in on_proc.stdout
    assert "locate-offsets" in on_proc.stdout
    assert "capabilities" in on_proc.stdout

    for off_env in ({**base_env, "FXAPK_DISABLE_EBPF": "1"}, {**base_env, "FXAPK_ENABLE_EBPF": "0"}):
        off_proc = subprocess.run(
            [sys.executable, "-B", "-c", probe_script, str(ROOT), str(PLUGIN_SRC), "disabled"],
            cwd=tmp_path,
            env=off_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        assert off_proc.returncode == 0, off_proc.stderr
        assert "disabled_ok" in off_proc.stdout
        assert "No such command 'ebpf'" in off_proc.stderr

    flag_proc = subprocess.run(
        [sys.executable, "-B", "-c", probe_script, str(ROOT), str(PLUGIN_SRC), "flag_disabled"],
        cwd=tmp_path,
        env=base_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert flag_proc.returncode == 0, flag_proc.stderr
    assert "flag_disabled_ok" in flag_proc.stdout
    assert "No such command 'ebpf'" in flag_proc.stderr


@pytest.mark.parametrize(
    ("disable_val", "enable_val", "expect_ok"),
    [
        (None, None, True),
        (None, "1", True),
        (None, "true", True),
        (None, "0", False),
        ("1", None, False),
        ("1", "1", False),
    ],
)
def test_selfcheck_reports_ebpf_ok_by_default_and_disabled_on_opt_out(
    monkeypatch: pytest.MonkeyPatch,
    disable_val: str | None,
    enable_val: str | None,
    expect_ok: bool,
) -> None:
    def fail_load() -> None:
        raise AssertionError("selfcheck static inventory must never import plugin runtime")

    entry = SimpleNamespace(
        name="ebpf",
        value=LIT_ENTRYPOINT,
        dist=SimpleNamespace(metadata={"Name": "fxapk-ebpf"}),
        load=fail_load,
    )
    monkeypatch.setattr(registry, "_entry_points", lambda: [entry])
    monkeypatch.setattr("fxapk.selfcheck.build_version_component", lambda: {
        "name": "version", "category": "core", "status": "ok", "detail": "ok", "fix": "",
    })
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])
    monkeypatch.delenv("FXAPK_ENABLE_EBPF", raising=False)
    monkeypatch.delenv("FXAPK_DISABLE_EBPF", raising=False)
    if disable_val is not None:
        monkeypatch.setenv("FXAPK_DISABLE_EBPF", disable_val)
    if enable_val is not None:
        monkeypatch.setenv("FXAPK_ENABLE_EBPF", enable_val)

    res = run_selfcheck(online=False, probe_network=False, _static_inventory=True)
    ebpf_row = next(c for c in res["components"] if c["name"] == "plugin:ebpf")
    if expect_ok:
        assert ebpf_row["status"] == "ok"
        assert ebpf_row["fix"] == ""
    else:
        assert ebpf_row["status"] == "disabled"
        assert ebpf_row["detail"] == "ebpf_disabled"
        assert "FXAPK_DISABLE_EBPF=1" in ebpf_row["fix"]
        assert "不代表授权真机挂载" in ebpf_row["fix"]


def _build_enabled_cli_app(monkeypatch: pytest.MonkeyPatch, plugin_mod: Any) -> typer.Typer:
    entry = SimpleNamespace(
        name="ebpf",
        value=LIT_ENTRYPOINT,
        dist=SimpleNamespace(metadata={"Name": "fxapk-ebpf"}),
        load=lambda: plugin_mod.load_plugin,
    )
    monkeypatch.setattr(registry, "_entry_points", lambda: [entry])
    monkeypatch.setenv("FXAPK_ENABLE_EBPF", "1")
    app = typer.Typer(add_completion=False)

    @app.command("sentinel")
    def _sentinel() -> None:
        return None

    statuses = registry.register_plugin_clis(app)
    assert statuses == [{"name": "ebpf", "status": "ok", "reason": ""}]
    return app


def test_cli_capabilities_and_locate_offsets_across_abis_and_apk_member(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ebpf_modules: tuple[Any, Any],
) -> None:
    plugin_mod, _locator_mod = ebpf_modules

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("fxapk-ebpf must never touch network, subprocess, or adb")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)

    app = _build_enabled_cli_app(monkeypatch, plugin_mod)
    runner = CliRunner()

    cap_res = runner.invoke(app, ["ebpf", "capabilities"])
    assert cap_res.exit_code == 0, cap_res.output
    cap = json.loads(cap_res.stdout)
    assert cap["schema_version"] == "fxapk.ebpf_plugin_capabilities.v1"
    assert cap["status"] == "ok"
    assert cap["opt_in_env"] == "FXAPK_ENABLE_EBPF"
    assert cap["opt_in_enabled"] is True
    assert cap["live_attach_authorized"] is False
    assert cap["signatures_file_sha256"] == LIT_WEIGHTS_FILE_SHA256
    assert cap["signatures_digest"] == LIT_CANONICAL_PAYLOAD_SHA256
    assert cap["signatures_stable_digest"] == LIT_STABLE_DIGEST
    assert cap["forensic_boundary"] == {
        "offline_static_only": True,
        "adb_connected": False,
        "kernel_probe_attached": False,
        "bpf_program_loaded": False,
        "live_attach_authorized": False,
        "closure_status_elevated": False,
        "closure_evaluated": False,
    }
    assert cap["ebpf_ingest_capability"]["schema"] == "fxapk.ebpf-events.v1"
    assert cap["ebpf_ingest_capability"]["live_kernel_probe_supported"] is False

    payload = json.loads((PLUGIN_SRC / "fxapk_ebpf" / "ssl_uprobe_signatures.v1.json").read_text("utf-8"))

    # 1. ARM64 standalone stripped ELF
    arm64_elf, gt_arm64 = _build_positive_elf(payload, "arm64-v8a", "arm64")
    arm64_path = tmp_path / "libssl_arm64.so"
    arm64_path.write_bytes(arm64_elf)
    out_receipt = tmp_path / "out" / "arm64_receipt.json"

    loc_res = runner.invoke(app, ["ebpf", "locate-offsets", str(arm64_path), "--out", str(out_receipt)])
    assert loc_res.exit_code == 0, loc_res.output
    receipt = json.loads(loc_res.stdout)
    assert json.loads(out_receipt.read_text(encoding="utf-8")) == receipt
    assert receipt["schema_version"] == "fxapk.ebpf_uprobe_receipt.v1"
    assert receipt["status"] == "ok"
    assert receipt["abi"] == "arm64-v8a"
    assert receipt["elf_sha256"] == hashlib.sha256(arm64_elf).hexdigest()
    assert receipt["verified_target_count"] == 4
    for target in LIT_TARGETS:
        t_row = receipt["results"][target]
        assert t_row["status"] == "verified_candidate"
        assert t_row["insn_file_offset"] == gt_arm64[target]
        assert t_row["uprobe_register_offset"] == gt_arm64[target]
        assert t_row["isa_mode"] == "arm64"
    handoff = receipt["ebpf_ingest_handoff"]
    assert handoff["target_schema"] == "fxapk.ebpf-events.v1"
    assert handoff["runtime_source"] == "runtime-ebpf"
    assert handoff["required_runtime_variant"] == "original-runtime"
    assert handoff["default_ownership_posture"] == "unverified_exclusive_uid_ownership"
    assert handoff["closure_status_effect"] == "none"
    assert len(handoff["verified_uprobe_points"]) == 4
    assert handoff["unverified_targets"] == []

    # 2. ARMv7 Thumb stripped ELF inside a synthetic APK (verifies Thumb bit-0 separation!)
    thumb_elf, gt_thumb = _build_positive_elf(payload, "armeabi-v7a", "thumb", seed=901)
    apk_path = tmp_path / "sample.apk"
    member_name = "lib/armeabi-v7a/libcronet.so"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"synthetic")
        zf.writestr(member_name, thumb_elf)
    apk_sha = hashlib.sha256(apk_path.read_bytes()).hexdigest()

    apk_res = runner.invoke(app, ["ebpf", "locate-offsets", str(apk_path), "--member", member_name])
    assert apk_res.exit_code == 0, apk_res.output
    apk_receipt = json.loads(apk_res.stdout)
    assert apk_receipt["status"] == "ok"
    assert apk_receipt["abi"] == "armeabi-v7a"
    assert apk_receipt["source"] == {
        "kind": "apk_member",
        "apk_sha256": apk_sha,
        "apk_size_bytes": apk_path.stat().st_size,
        "member": member_name,
        "member_abi": "armeabi-v7a",
        "elf_sha256": hashlib.sha256(thumb_elf).hexdigest(),
        "elf_size_bytes": len(thumb_elf),
    }
    for target, exp_off in gt_thumb.items():
        t_row = apk_receipt["results"][target]
        assert t_row["status"] == "verified_candidate"
        assert t_row["isa_mode"] == "thumb"
        assert t_row["uprobe_register_offset"] == exp_off
        assert (t_row["elf_va"] & 1) == 0
        assert t_row["thumb_interwork_vaddr"] == (t_row["elf_va"] | 1)

    # 3. ARMv7 ARM32 stripped ELF
    arm32_elf, gt_arm32 = _build_positive_elf(payload, "armeabi-v7a", "arm", seed=902)
    arm32_path = tmp_path / "libssl_arm32.so"
    arm32_path.write_bytes(arm32_elf)
    arm32_res = runner.invoke(app, ["ebpf", "locate-offsets", str(arm32_path)])
    assert arm32_res.exit_code == 0, arm32_res.output
    arm32_receipt = json.loads(arm32_res.stdout)
    for target, exp_off in gt_arm32.items():
        assert arm32_receipt["results"][target]["status"] == "verified_candidate"
        assert arm32_receipt["results"][target]["uprobe_register_offset"] == exp_off
        assert arm32_receipt["results"][target]["isa_mode"] == "arm"


def test_offset_unverified_abstention_and_input_boundary_regressions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ebpf_modules: tuple[Any, Any],
) -> None:
    plugin_mod, _locator_mod = ebpf_modules
    app = _build_enabled_cli_app(monkeypatch, plugin_mod)
    runner = CliRunner()
    rng = random.Random(42)

    # 1. Negative random stripped ELF -> strict offset_unverified & exit 1, zero verified hooks
    neg_elf = _make_elf("arm64-v8a", "arm64", rng.randbytes(64 * 1024))
    neg_path = tmp_path / "negative.so"
    neg_path.write_bytes(neg_elf)
    neg_res = runner.invoke(app, ["ebpf", "locate-offsets", str(neg_path)])
    assert neg_res.exit_code == 1
    neg_receipt = json.loads(neg_res.stdout)
    assert neg_receipt["status"] == "offset_unverified"
    assert neg_receipt["verified_target_count"] == 0
    assert neg_receipt["ebpf_ingest_handoff"]["verified_uprobe_points"] == []
    for target in LIT_TARGETS:
        assert neg_receipt["results"][target]["status"] == "offset_unverified"
        assert "uprobe_register_offset" not in neg_receipt["results"][target]

    # 2. Ambiguous duplicate functions -> strict offset_unverified (ambiguous_multiple_candidates)
    payload = json.loads((PLUGIN_SRC / "fxapk_ebpf" / "ssl_uprobe_signatures.v1.json").read_text("utf-8"))
    blk1, _ = _pack_all_targets_block(payload, "arm64-v8a", "arm64", 16)
    sep = struct.pack("<I", 0xD65F03C0) + b"\x1f\x20\x03\xd5" * 3
    blk2, _ = _pack_all_targets_block(payload, "arm64-v8a", "arm64", 16 + len(blk1) + len(sep))
    dup_elf = _make_elf("arm64-v8a", "arm64", sep + blk1 + sep + blk2 + sep)
    dup_path = tmp_path / "ambiguous.so"
    dup_path.write_bytes(dup_elf)
    dup_res = runner.invoke(
        app,
        ["ebpf", "locate-offsets", str(dup_path), "--target", "SSL_read"],
    )
    assert dup_res.exit_code == 1
    dup_receipt = json.loads(dup_res.stdout)
    assert dup_receipt["status"] == "offset_unverified"
    assert dup_receipt["results"]["SSL_read"]["status"] == "offset_unverified"
    assert dup_receipt["results"]["SSL_read"]["reason"] == "ambiguous_multiple_candidates"

    # 3. Conflicting executable PT_LOAD mappings -> strict offset_unverified
    conflict_elf = _make_elf("arm64-v8a", "arm64", sep + blk1 + sep, extra_exec_va=0x9000)
    conflict_path = tmp_path / "conflict.so"
    conflict_path.write_bytes(conflict_elf)
    conf_res = runner.invoke(app, ["ebpf", "locate-offsets", str(conflict_path)])
    assert conf_res.exit_code == 1
    conf_receipt = json.loads(conf_res.stdout)
    assert conf_receipt["status"] == "offset_unverified"
    assert conf_receipt["reason"] == "conflicting_exec_mappings"

    # 4. APK without --member, traversal --member, unsupported ABI --member, ABI mismatch in APK
    apk_path = tmp_path / "mismatch.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("lib/armeabi-v7a/libwrong.so", neg_elf)  # arm64 ELF under armeabi-v7a path

    no_member = runner.invoke(app, ["ebpf", "locate-offsets", str(apk_path)])
    assert no_member.exit_code == 1
    assert json.loads(no_member.stdout)["reason"] == "apk_member_required"

    traversal = runner.invoke(
        app, ["ebpf", "locate-offsets", str(apk_path), "--member", "lib/arm64-v8a/../../evil.so"]
    )
    assert traversal.exit_code == 1
    assert json.loads(traversal.stdout)["reason"] == "invalid_member"

    x86_member = runner.invoke(
        app, ["ebpf", "locate-offsets", str(apk_path), "--member", "lib/x86_64/libssl.so"]
    )
    assert x86_member.exit_code == 1
    assert json.loads(x86_member.stdout)["reason"] == "unsupported_abi"

    abi_mismatch = runner.invoke(
        app, ["ebpf", "locate-offsets", str(apk_path), "--member", "lib/armeabi-v7a/libwrong.so"]
    )
    assert abi_mismatch.exit_code == 1
    assert json.loads(abi_mismatch.stdout)["reason"] == "abi_mismatch"

    # 5. Symlink input rejected fail-closed when platform supports symlinks
    link_path = tmp_path / "linked.so"
    try:
        link_path.symlink_to(neg_path)
    except OSError:
        pass
    else:
        sym_res = runner.invoke(app, ["ebpf", "locate-offsets", str(link_path)])
        assert sym_res.exit_code == 1
        assert json.loads(sym_res.stdout)["reason"] == "reparse_forbidden"

    # 6. Writerless POSIX FIFO rejected non-blocking (O_NONBLOCK guard) when mkfifo exists
    mkfifo = getattr(os, "mkfifo", None)
    if callable(mkfifo):
        fifo_path = tmp_path / "writerless_fifo.so"
        mkfifo(fifo_path)
        fifo_res = runner.invoke(app, ["ebpf", "locate-offsets", str(fifo_path)])
        assert fifo_res.exit_code == 1
        assert json.loads(fifo_res.stdout)["reason"] == "not_a_regular_file"


def test_multi_candidate_ambiguity_and_score_margin_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ebpf_modules: tuple[Any, Any],
) -> None:
    plugin_mod, locator_mod = ebpf_modules
    app = _build_enabled_cli_app(monkeypatch, plugin_mod)
    runner = CliRunner()
    payload = json.loads((PLUGIN_SRC / "fxapk_ebpf" / "ssl_uprobe_signatures.v1.json").read_text("utf-8"))
    sig = _pick_standalone_sig(payload["abi_banks"]["arm64-v8a"]["SSL_read"]["signatures"])
    func1 = _sig_to_func_bytes(sig, "arm64-v8a")

    # Mutate primary-anchor word at byte 32 (SXTW X3, W2 -> SXTW X4, W2) so candidate 2
    # misses pass 0's primary anchor and is only discoverable via pass 1's secondary anchor
    # with score 11/12 = 0.9167 (>= 0.85 threshold). Must still downgrade to offset_unverified!
    func2_arr = bytearray(func1)
    assert struct.unpack_from("<I", func2_arr, 32)[0] == 0x93407C03
    struct.pack_into("<I", func2_arr, 32, 0x93407C04)
    func2 = bytes(func2_arr)

    sep = struct.pack("<I", 0xD65F03C0) + b"\x1f\x20\x03\xd5" * 3
    code = bytearray(sep)
    off1 = len(code)
    code.extend(func1)
    code.extend(sep)
    off2 = len(code)
    code.extend(func2)
    code.extend(sep)
    for target_off in (off1, off2):
        disp = target_off - len(code)
        code.extend(struct.pack("<I", 0x94000000 | ((disp // 4) & 0x3FFFFFF)))

    sec_ambig_elf = _make_elf("arm64-v8a", "arm64", bytes(code))
    sec_ambig_path = tmp_path / "secondary_anchor_ambiguous.so"
    sec_ambig_path.write_bytes(sec_ambig_elf)

    cli_res = runner.invoke(
        app, ["ebpf", "locate-offsets", str(sec_ambig_path), "--target", "SSL_read"]
    )
    assert cli_res.exit_code == 1
    cli_receipt = json.loads(cli_res.stdout)
    assert cli_receipt["status"] == "offset_unverified"
    assert cli_receipt["verified_target_count"] == 0
    assert cli_receipt["ebpf_ingest_handoff"]["verified_uprobe_points"] == []
    ssl_read_res = cli_receipt["results"]["SSL_read"]
    assert ssl_read_res["status"] == "offset_unverified"
    assert ssl_read_res["reason"] == "ambiguous_multiple_candidates"
    assert ssl_read_res["candidate_count"] >= 2
    assert ssl_read_res["eligible_count"] >= 2
    assert "uprobe_register_offset" not in ssl_read_res

    # Insufficient score margin: candidate 1 >= threshold (0.90), candidate 2 < threshold (0.825),
    # diff 0.075 < min_ambiguity_margin (0.10) -> must force offset_unverified!
    margin_payload = copy.deepcopy(payload)
    ssl_read_bank = margin_payload["abi_banks"]["arm64-v8a"]["SSL_read"]
    base_sig = copy.deepcopy(sig)
    base_sig["weight"] = 0.90
    ssl_read_bank["min_score_threshold"] = 0.85
    ssl_read_bank["min_ambiguity_margin"] = 0.10
    ssl_read_bank["signatures"] = [base_sig]
    margin_payload["canonical_payload_sha256"] = locator_mod.canonical_json_sha256(margin_payload)
    margin_payload["fxapk_stable_digest"] = locator_mod.fxapk_stable_digest(margin_payload)
    margin_locator = locator_mod.UprobeOffsetLocator(margin_payload)
    margin_loc = margin_locator.locate_in_elf_bytes(sec_ambig_elf, targets=("SSL_read",))
    margin_res = margin_loc["results"]["SSL_read"]
    assert margin_res["status"] == "offset_unverified"
    assert margin_res["reason"] == "ambiguous_multiple_candidates"
    assert margin_res["eligible_count"] == 1
    assert margin_res["candidate_count"] == 2
    assert "uprobe_register_offset" not in margin_res

    # Overlapping executable + non-executable PT_LOAD segments at the same VA must fail closed
    ph_exec = struct.pack("<IIQQQQQQ", 1, 5, 0x1000, 0x1000, 0x1000, len(code), len(code), 0x1000)
    ph_ro_overlap = struct.pack("<IIQQQQQQ", 1, 4, 0x2000, 0x1000, 0x1000, 0x100, 0x100, 0x1000)
    ehdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack(
        "<HHIQQQIHHHHHH", 3, 183, 1, 0x1000, 64, 0, 0, 64, 56, 2, 64, 0, 0
    )
    hdr = ehdr + ph_exec + ph_ro_overlap
    overlap_buf = bytearray(hdr + b"\x00" * (0x1000 - len(hdr)) + bytes(code))
    if len(overlap_buf) < 0x2100:
        overlap_buf.extend(b"\x00" * (0x2100 - len(overlap_buf)))
    overlap_path = tmp_path / "exec_ro_va_overlap.so"
    overlap_path.write_bytes(bytes(overlap_buf))
    ov_res = runner.invoke(app, ["ebpf", "locate-offsets", str(overlap_path), "--target", "SSL_read"])
    assert ov_res.exit_code == 1
    ov_receipt = json.loads(ov_res.stdout)
    assert ov_receipt["status"] == "offset_unverified"
    assert ov_receipt["reason"] == "conflicting_exec_mappings"

    # Defense-in-depth: plugin layer must also downgrade any synthetic/mocked locator output
    # whose runner-up score violates min_ambiguity_margin.
    class _MarginViolatingLocator:
        digest = LIT_CANONICAL_PAYLOAD_SHA256
        stable_digest = LIT_STABLE_DIGEST

        def locate_in_elf_bytes(self, _data: bytes, *, targets: Any = None) -> dict[str, Any]:
            return {
                "status": "ok",
                "abi": "arm64-v8a",
                "elf_sha256": hashlib.sha256(sec_ambig_elf).hexdigest(),
                "signatures_digest": self.digest,
                "evidence_level": "heuristic_candidate",
                "results": {
                    "SSL_read": {
                        "status": "verified_candidate",
                        "evidence_level": "heuristic_candidate",
                        "elf_sha256": hashlib.sha256(sec_ambig_elf).hexdigest(),
                        "abi": "arm64-v8a",
                        "target": "SSL_read",
                        "elf_va": 0x1010,
                        "insn_file_offset": 0x1010,
                        "uprobe_register_offset": 0x1010,
                        "thumb_interwork_vaddr": 0x1010,
                        "isa_mode": "arm64",
                        "score": 0.90,
                        "candidate_count": 2,
                        "eligible_count": 1,
                        "runner_up_score": 0.84,
                        "min_score_threshold": 0.85,
                        "min_ambiguity_margin": 0.08,
                        "matched_signature_id": "synthetic_sig",
                    }
                },
            }

    monkeypatch.setattr(plugin_mod, "get_verified_locator", lambda: _MarginViolatingLocator())
    guarded_receipt = plugin_mod.locate_offsets(sec_ambig_path, targets=("SSL_read",))
    assert guarded_receipt["status"] == "offset_unverified"
    assert guarded_receipt["verified_target_count"] == 0
    assert guarded_receipt["ebpf_ingest_handoff"]["verified_uprobe_points"] == []
    assert guarded_receipt["results"]["SSL_read"]["status"] == "offset_unverified"
    assert guarded_receipt["results"]["SSL_read"]["reason"] == "ambiguous_multiple_candidates"
    assert "uprobe_register_offset" not in guarded_receipt["results"]["SSL_read"]


def test_2mib_stripped_elf_latency_under_15ms(ebpf_modules: tuple[Any, Any]) -> None:
    plugin_mod, _locator_mod = ebpf_modules
    locator = plugin_mod.get_verified_locator()
    payload = copy.deepcopy(
        json.loads((PLUGIN_SRC / "fxapk_ebpf" / "ssl_uprobe_signatures.v1.json").read_text("utf-8"))
    )

    # >= 2 MiB stripped ARM64 ELF (~2 MiB .text + 128 KiB .rodata) with all 4 targets
    elf_2mib, gt_2m = _build_positive_elf(
        payload,
        "arm64-v8a",
        "arm64",
        prefix_bytes=1024 * 1024,
        tail_bytes=1024 * 1024,
        extra_ro_bytes=128 * 1024,
        realistic_code_padding=True,
        seed=99,
    )
    assert len(elf_2mib) >= 2 * 1024 * 1024

    for _ in range(3):
        locator.locate_in_elf_bytes(elf_2mib)

    prev_trace = sys.gettrace()
    was_gc = gc.isenabled()
    gc.collect()
    gc.disable()
    if prev_trace is not None:
        sys.settrace(None)
    try:
        samples_ms: list[float] = []
        last: dict[str, Any] = {}
        for _ in range(21):
            t0 = time.perf_counter()
            last = locator.locate_in_elf_bytes(elf_2mib)
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        if prev_trace is not None:
            sys.settrace(prev_trace)
        if was_gc:
            gc.enable()

    assert last["status"] == "ok"
    for target in LIT_TARGETS:
        assert last["results"][target]["status"] == "verified_candidate"
        assert last["results"][target]["uprobe_register_offset"] == gt_2m[target]

    is_shared_ci = os.environ.get("CI", "").lower() == "true" or sys.platform == "darwin"
    budget_ms = 25.0 if is_shared_ci else 15.0
    median_ms = statistics.median(samples_ms)
    assert 0.0 < median_ms < budget_ms, (
        f"2 MiB scan median latency exceeded {budget_ms:.1f} ms: {median_ms:.3f} ms"
    )


def test_cli_ebpf_collect_list_argv_finally_teardown_and_plaintext_free_jsonl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ebpf_modules: tuple[Any, Any],
) -> None:
    """PR-R5：fxapk ebpf collect 走 list-argv + finally 强制卸载 uprobe_events，输出无明文 v1 JSONL。"""
    plugin_mod, _locator_mod = ebpf_modules
    from fxapk.core import device, proctree, tools
    from fxapk.dynamic.ebpf_ingest import EbpfCallerProvenance, ingest_ebpf_file
    from fxapk_ebpf import live_collector

    payload = json.loads((PLUGIN_SRC / "fxapk_ebpf" / "ssl_uprobe_signatures.v1.json").read_text("utf-8"))
    arm64_elf, _gt = _build_positive_elf(payload, "arm64-v8a", "arm64")
    apk_path = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("lib/arm64-v8a/libssl.so", arm64_elf)

    invocations: list[list[str]] = []
    registered_names: list[str] = []

    def fake_run_owned(argv: list[str], **_kwargs: Any) -> proctree.OwnedRun:
        invocations.append(list(argv))
        joined = " ".join(argv)
        reg_m = re.search(r"p:(fxapk_[0-9a-f]{12}_10234_\d+)", joined)
        if reg_m is not None and reg_m.group(1) not in registered_names:
            registered_names.append(reg_m.group(1))
        if "pm path" in joined:
            return proctree.OwnedRun(0, "package:/data/app/com.example.synthetic/base.apk\n", "", False, True, True, False, ())
        if "pidof com.example.synthetic" in joined:
            return proctree.OwnedRun(0, "1234 9999\n", "", False, True, True, False, ())
        if "/proc/1234/status" in joined:
            return proctree.OwnedRun(0, "Uid:\t10234\t10234\t10234\t10234\n", "", False, True, True, False, ())
        if "/proc/9999/status" in joined:
            return proctree.OwnedRun(0, "Uid:\t10555\t10555\t10555\t10555\n", "", False, True, True, False, ())
        if "test -w /sys/kernel/tracing/uprobe_events" in joined or "test -f " in joined:
            return proctree.OwnedRun(0, "ok\n", "", False, True, True, False, ())
        if "cat /proc/net/tcp" in joined and "tcp6" not in joined:
            line = (
                " 0: 0F02000A:B26E 0A6433C6:01BB 01 "
                "00000000:00000000 00:00000000 00000000 10234 0 99\n"
            )
            return proctree.OwnedRun(0, line, "", False, True, True, False, ())
        if "cat /sys/kernel/tracing/instances/fxapk_" in joined and "/trace" in joined:
            p0 = registered_names[0] if len(registered_names) > 0 else "fxapk_000000000000_10234_0"
            p1 = registered_names[1] if len(registered_names) > 1 else "fxapk_000000000000_10234_1"
            trace = (
                f"app-1234 [000] .... 100.000: {p0}: (0x1000) len=256\n"
                f"other-9999 [000] .... 100.200: {p0}: (0x1000) len=777\n"
                f"app-1234 [000] .... 100.500: {p1}: (0x1004) len=512\n"
            )
            return proctree.OwnedRun(0, trace, "", False, True, True, False, ())
        return proctree.OwnedRun(0, "", "", False, True, True, False, ())

    monkeypatch.setattr(tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(device, "probe_root_su_mode", lambda serial=None: "su_0_sh")
    monkeypatch.setattr(device, "resolve_package_uids", lambda pkg, serial=None: ("10234",))
    monkeypatch.setattr(live_collector, "run_owned", fake_run_owned)

    app = _build_enabled_cli_app(monkeypatch, plugin_mod)
    out_jsonl = tmp_path / "ebpf_events.jsonl"
    res = CliRunner().invoke(
        app,
        [
            "ebpf",
            "collect",
            "--serial",
            "DEV_EBPF_1",
            "--package",
            "com.example.synthetic",
            "--apk",
            str(apk_path),
            "--member",
            "lib/arm64-v8a/libssl.so",
            "--out",
            str(out_jsonl),
            "--duration",
            "1",
        ],
    )
    assert res.exit_code == 0, res.output
    receipt = json.loads(res.stdout)
    assert receipt["status"] == "ok"
    assert receipt["closure_status_effect"] == "none"
    assert receipt["trace_instance"].startswith("/sys/kernel/tracing/instances/fxapk_")
    assert receipt["gaps"] == []
    assert receipt["plaintext_free"] is True
    assert receipt["registered_probes"]
    assert set(receipt["registered_probes"]) == set(receipt["unregistered_probes"])
    assert receipt["event_count"] == 3
    # 非目标 UID PID 9999 命中被严格丢弃，绝不误贴到目标 UID 10234！
    assert receipt["dropped_non_target_pid_hits"] == 1
    assert out_jsonl.is_file()
    # 验证注册带 arm64 len=%x2 fetcharg 且注册/finally 卸载均使用 list-argv。
    joined_cmds = [" ".join(cmd) for cmd in invocations]
    assert all(isinstance(cmd, list) and cmd[0] == "adb" for cmd in invocations)
    assert any(f"mkdir {receipt['trace_instance']}" in c for c in joined_cmds)
    assert any(f"rmdir {receipt['trace_instance']}" in c for c in joined_cmds)
    assert not any(
        "/sys/kernel/tracing/trace " in c or c.rstrip("'\"").endswith("/sys/kernel/tracing/trace")
        or "/sys/kernel/tracing/tracing_on" in c
        for c in joined_cmds
    )
    rmdir_idx = next(i for i, c in enumerate(joined_cmds) if f"rmdir {receipt['trace_instance']}" in c)
    unreg_idx = next(i for i, c in enumerate(joined_cmds) if "-:fxapk_" in c)
    assert rmdir_idx < unreg_idx
    assert any("uprobe_events" in c and "p:fxapk_" in c and "len=%x2" in c for c in joined_cmds)
    assert any("uprobe_events" in c and "-:fxapk_" in c for c in joined_cmds)
    rows = [json.loads(line) for line in out_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert all(r.get("byte_length") != 777 for r in rows)
    tls_rows = [r for r in rows if r.get("event_type", "").startswith("tls_")]
    assert len(tls_rows) == 2
    assert tls_rows[1]["ts"] - tls_rows[0]["ts"] == pytest.approx(0.5, abs=1e-4)

    # 符号链接/重解析点祖先目录必须拒绝（reparse_forbidden），不得创建目录或写文件！
    bad_parent = tmp_path / "symlink_ancestor"
    monkeypatch.setattr(plugin_mod, "_is_reparse", lambda p: p == bad_parent)
    with pytest.raises(live_collector.LiveCollectorError, match="reparse_forbidden"):
        live_collector.collect_uprobe_events(
            serial="DEV_EBPF_1",
            package="com.example.synthetic",
            out=bad_parent / "sub" / "out.jsonl",
            duration=1,
        )
    assert not (bad_parent / "sub").exists()

    # 输出的 JSONL 必须无明文且可通过 ingest_ebpf_file 严格核验！
    raw = out_jsonl.read_bytes()
    prov = EbpfCallerProvenance(
        artifact_sha256=hashlib.sha256(raw).hexdigest(),
        sample_sha256="a" * 64,
        package_name="com.example.synthetic",
        target_uid=10234,
        capture_id="live-collect-test",
        window_start_ts=receipt["window_start_ts"] - 1.0,
        window_end_ts=receipt["window_end_ts"] + 1.0,
        runtime_variant="original-runtime",
        apk_identity_which="original",
        provenance_authority="signed_offline_ledger",
    )
    ingested = ingest_ebpf_file(out_jsonl, prov)
    assert ingested.status in ("attributed", "review_only")
    assert ingested.provenance_verified is True
    assert len(ingested.target_events) >= 3
    assert ingested.rejected_counts == {}

    # 即使中途采集抛异常，finally 仍必须卸载已注册的 uprobe_events！
    teardown_cmds: list[str] = []

    def boom_on_trace(argv: list[str], **_kwargs: Any) -> proctree.OwnedRun:
        joined = " ".join(argv)
        if "-:fxapk_" in joined:
            teardown_cmds.append(joined)
        if "cat /sys/kernel/tracing/instances/fxapk_" in joined and "/trace" in joined:
            raise RuntimeError("simulated_mid_capture_failure")
        return fake_run_owned(argv)

    monkeypatch.setattr(live_collector, "run_owned", boom_on_trace)
    with pytest.raises(RuntimeError, match="simulated_mid_capture_failure"):
        live_collector.collect_uprobe_events(
            serial="DEV_EBPF_1",
            package="com.example.synthetic",
            out=tmp_path / "fail.jsonl",
            apk=apk_path,
            member="lib/arm64-v8a/libssl.so",
            duration=1,
        )
    assert teardown_cmds, "中途异常也必须在 finally 卸载所有 fxapk_* uprobe_events"

    # Command timeout and rmdir/unregister failures are recorded in receipt["gaps"].
    def flaky_teardown(argv: list[str], **_kwargs: Any) -> proctree.OwnedRun:
        joined = " ".join(argv)
        if "cat /sys/kernel/tracing/instances/fxapk_" in joined and "/trace" in joined:
            return proctree.OwnedRun(-1, "", "timeout", True, True, True, False, ())
        if "rmdir /sys/kernel/tracing/instances/fxapk_" in joined:
            return proctree.OwnedRun(1, "", "Device or resource busy", False, True, True, False, ())
        if "-:fxapk_" in joined:
            return proctree.OwnedRun(1, "", "EBUSY", False, True, True, False, ())
        return fake_run_owned(argv)

    monkeypatch.setattr(live_collector, "run_owned", flaky_teardown)
    gap_receipt = live_collector.collect_uprobe_events(
        serial="DEV_EBPF_1",
        package="com.example.synthetic",
        out=tmp_path / "gaps.jsonl",
        apk=apk_path,
        member="lib/arm64-v8a/libssl.so",
        duration=1,
    )
    assert "command_timeout:trace_read" in gap_receipt["gaps"]
    assert "trace_read_failed" in gap_receipt["gaps"]
    assert any(g.startswith("instance_rmdir_failed:fxapk_") for g in gap_receipt["gaps"])
    assert any(g.startswith("uprobe_unregister_failed:fxapk_") for g in gap_receipt["gaps"])

    # Pre-probe timeout / read failures are recorded in gaps; timed-out mkdir/register that actually
    # took effect on device are verified by nonce and torn down in finally.
    pre_cmds: list[str] = []

    def timeout_mkdir_and_proc_fail(argv: list[str], **_kwargs: Any) -> proctree.OwnedRun:
        joined = " ".join(argv)
        pre_cmds.append(joined)
        if "mkdir /sys/kernel/tracing/instances/fxapk_" in joined:
            return proctree.OwnedRun(-1, "", "timeout", True, True, True, False, ())
        if "test -d /sys/kernel/tracing/instances/fxapk_" in joined:
            return proctree.OwnedRun(0, "exists\n", "", False, True, True, False, ())
        if "cat /proc/net/udp" in joined and "udp6" not in joined:
            return proctree.OwnedRun(1, "", "EACCES", False, True, True, False, ())
        if "/proc/9999/status" in joined:
            return proctree.OwnedRun(1, "", "ENOENT", False, True, True, False, ())
        return fake_run_owned(argv)

    monkeypatch.setattr(live_collector, "run_owned", timeout_mkdir_and_proc_fail)
    mk_receipt = live_collector.collect_uprobe_events(
        serial="DEV_EBPF_1",
        package="com.example.synthetic",
        out=tmp_path / "mk_timeout.jsonl",
        apk=apk_path,
        member="lib/arm64-v8a/libssl.so",
        duration=1,
    )
    assert "command_timeout:instance_mkdir" in mk_receipt["gaps"]
    assert "tracefs_instance_mkdir_failed" in mk_receipt["gaps"]
    assert "proc_net_read_failed:udp" in mk_receipt["gaps"]
    assert "proc_status_read_failed" in mk_receipt["gaps"]
    assert any("rmdir /sys/kernel/tracing/instances/fxapk_" in c for c in pre_cmds)

    reg_cmds: list[str] = []
    timed_out_probes: list[str] = []

    def timeout_register_still_present(argv: list[str], **_kwargs: Any) -> proctree.OwnedRun:
        joined = " ".join(argv)
        reg_cmds.append(joined)
        m = re.search(r"p:(fxapk_[0-9a-f]{12}_10234_0)\b", joined)
        if m is not None and "uprobe_events" in joined and m.group(1) not in timed_out_probes:
            timed_out_probes.append(m.group(1))
            return proctree.OwnedRun(-1, "", "timeout", True, True, True, False, ())
        if "cat /sys/kernel/tracing/uprobe_events" in joined:
            lines = "".join(f"p:uprobes/{p} /data/app/x/libssl.so:0x1000\n" for p in timed_out_probes)
            return proctree.OwnedRun(0, lines + "p:uprobes/other_run_probe /x:0x1\n", "", False, True, True, False, ())
        return fake_run_owned(argv)

    monkeypatch.setattr(live_collector, "run_owned", timeout_register_still_present)
    reg_receipt = live_collector.collect_uprobe_events(
        serial="DEV_EBPF_1",
        package="com.example.synthetic",
        out=tmp_path / "reg_timeout.jsonl",
        apk=apk_path,
        member="lib/arm64-v8a/libssl.so",
        duration=1,
    )
    assert timed_out_probes
    assert f"uprobe_register_failed:{timed_out_probes[0]}" in reg_receipt["gaps"]
    assert any(f"-:{timed_out_probes[0]}" in c for c in reg_cmds)
    assert not any("-:other_run_probe" in c for c in reg_cmds)

    # Out-of-window epoch timestamps are recorded in gaps without corrupting monotonic anchoring;
    # fetcharg registration fallback records uprobe_fetcharg_fallback:<probe> in gaps.
    fb_probes: list[str] = []

    def fetcharg_fail_and_oow_epoch(argv: list[str], **_kwargs: Any) -> proctree.OwnedRun:
        joined = " ".join(argv)
        m = re.search(r"p:(fxapk_[0-9a-f]{12}_10234_\d+)", joined)
        if m is not None and "uprobe_events" in joined and "len=%x2" in joined:
            if m.group(1) not in fb_probes:
                fb_probes.append(m.group(1))
            return proctree.OwnedRun(1, "", "unsupported fetcharg", False, True, True, False, ())
        if m is not None and "uprobe_events" in joined and m.group(1) not in fb_probes:
            fb_probes.append(m.group(1))
        if "cat /sys/kernel/tracing/instances/fxapk_" in joined and "/trace" in joined:
            p0 = fb_probes[0]
            trace = (
                f"app-1234 [000] .... 1500000000.000: {p0}: (0x1000)\n"
                f"AsyncTask #1-1234 [000] .... 200.000: {p0}: (0x1000)\n"
                f"AsyncTask #1-1234 [000] .... 200.250: {p0}: (0x1000)\n"
            )
            return proctree.OwnedRun(0, trace, "", False, True, True, False, ())
        return fake_run_owned(argv)

    monkeypatch.setattr(live_collector, "run_owned", fetcharg_fail_and_oow_epoch)
    fb_out = tmp_path / "fb_oow.jsonl"
    fb_receipt = live_collector.collect_uprobe_events(
        serial="DEV_EBPF_1",
        package="com.example.synthetic",
        out=fb_out,
        apk=apk_path,
        member="lib/arm64-v8a/libssl.so",
        duration=1,
    )
    assert "trace_timestamp_out_of_window" in fb_receipt["gaps"]
    assert any(g.startswith("uprobe_fetcharg_fallback:fxapk_") for g in fb_receipt["gaps"])
    assert fb_receipt["registered_probes"]
    fb_rows = [json.loads(line) for line in fb_out.read_text(encoding="utf-8").splitlines() if line.strip()]
    fb_tls = [r for r in fb_rows if r.get("event_type", "").startswith("tls_")]
    assert len(fb_tls) == 3
    assert fb_tls[2]["ts"] - fb_tls[1]["ts"] == pytest.approx(0.25, abs=1e-4)


def test_locate_offsets_16kb_p_align_congruent_nonzero_vaddr_offset(
    ebpf_modules: tuple[Any, Any],
) -> None:
    """16KB (p_align=0x4000) ELF with p_vaddr%0x4000==p_offset%0x4000==0x1240 yields exact vaddr->offset math."""
    plugin_mod, _locator_mod = ebpf_modules
    payload = json.loads(
        (PLUGIN_SRC / "fxapk_ebpf" / "ssl_uprobe_signatures.v1.json").read_text(encoding="utf-8")
    )
    text_off = 0x1240
    text_va = 0x5240  # text_va % 0x4000 == text_off % 0x4000 == 0x1240 != 0
    assert text_va % 0x4000 == text_off % 0x4000 == 0x1240

    ro_anchor_buf = bytearray()
    ro_anchor_offs: dict[str, int] = {}
    for t_k in LIT_TARGETS:
        for anc_s in payload["abi_banks"]["arm64-v8a"][t_k].get("string_anchors", ()):
            if anc_s not in ro_anchor_offs:
                ro_anchor_offs[anc_s] = len(ro_anchor_buf)
                ro_anchor_buf.extend(anc_s.encode("ascii") + b"\x00")

    term = struct.pack("<I", 0xD65F03C0) + b"\x1f\x20\x03\xd5" * 3
    prefix = _make_arm64_alu_padding(4096, 20261215) + term
    tail = _make_arm64_alu_padding(4096, 20261215 ^ 0x5A5A)

    def _pack_at_va(rodata_base_va: int) -> tuple[bytes, dict[str, int]]:
        buf = bytearray()
        rel_offs: dict[str, int] = {}
        for t in LIT_TARGETS:
            tcfg = payload["abi_banks"]["arm64-v8a"][t]
            sigs = [s for s in tcfg["signatures"] if s["isa_mode"] == "arm64"]
            if not sigs:
                continue
            rel_offs[t] = len(prefix) + len(buf)
            sig = _pick_standalone_sig(sigs)
            func_b = _sig_to_func_bytes(sig, "arm64-v8a")
            if sig.get("require_xref") and ro_anchor_offs:
                anchors = tcfg.get("string_anchors") or []
                anc_rel = next((ro_anchor_offs[a] for a in anchors if a in ro_anchor_offs), None)
                if anc_rel is not None:
                    tgt_va = rodata_base_va + anc_rel
                    body_no_ret = func_b[:-4]
                    adrp_va = text_va + len(prefix) + len(buf) + len(body_no_ret)
                    page_delta = (tgt_va >> 12) - (adrp_va >> 12)
                    adrp_w = (
                        0x90000009
                        | ((page_delta & 3) << 29)
                        | (((page_delta >> 2) & 0x7FFFF) << 5)
                    )
                    add_w = 0x91000129 | ((tgt_va & 0xFFF) << 10)
                    func_b = body_no_ret + struct.pack("<III", adrp_w, add_w, 0xD65F03C0)
            buf.extend(func_b)
        for rel_off in rel_offs.values():
            disp = rel_off - (len(prefix) + len(buf))
            buf.extend(struct.pack("<I", 0x94000000 | ((disp // 4) & 0x3FFFFFF)))
        return bytes(buf), rel_offs

    probe_blk, _ = _pack_at_va(0x200000)
    code_len = len(prefix) + len(probe_blk) + len(tail)
    ro_off = (((text_off + code_len) + 0x3FFF) // 0x4000) * 0x4000 + 0x1240
    ro_va = ro_off + 0x4000
    assert ro_va % 0x4000 == ro_off % 0x4000 == 0x1240
    blk, rel_offs = _pack_at_va(ro_va)
    code = prefix + blk + tail

    raw = bytearray(ro_off + len(ro_anchor_buf))
    raw[:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 3, 183, 1, text_va, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, text_off, text_va, text_va, len(code), len(code), 0x4000)
    struct.pack_into("<IIQQQQQQ", raw, 120, 1, 4, ro_off, ro_va, ro_va, len(ro_anchor_buf), len(ro_anchor_buf), 0x4000)
    raw[text_off : text_off + len(code)] = code
    raw[ro_off : ro_off + len(ro_anchor_buf)] = ro_anchor_buf

    locator = plugin_mod.load_verified_locator()
    res = locator.locate_in_elf_bytes(bytes(raw))
    assert res["status"] == "ok" and res["abi"] == "arm64-v8a"
    for target, rel_off in rel_offs.items():
        entry = res["results"][target]
        assert entry["status"] == "verified_candidate", f"{target} failed on 16KB ELF: {entry}"
        assert entry["insn_file_offset"] == text_off + rel_off
        assert entry["uprobe_register_offset"] == text_off + rel_off
        assert entry["elf_va"] == text_va + rel_off
        assert entry["elf_va"] - entry["uprobe_register_offset"] == 0x4000

    # Broken p_align=0x4000 congruence (text_va=0x5000 vs text_off=0x1240) must fail closed
    broken = bytearray(raw)
    struct.pack_into("<IIQQQQQQ", broken, 64, 1, 5, text_off, 0x5000, 0x5000, len(code), len(code), 0x4000)
    bad_res = locator.locate_in_elf_bytes(bytes(broken))
    assert bad_res["status"] == "invalid" and bad_res["reason"] == "invalid_pt_load_alignment"
