"""Tests for Root eCapture kernel-level zero-injection TLS/QUIC backend.

Covers:
- pcapng Decryption Secrets Block (DSB 0x0000000A, TLSK 0x544C534B) LE/BE/multi-section/truncated/oversize extraction
- tshark HTTP/3 + udp.dstport parsing and graceful fallback to http/http2 on older tshark
- capabilities.CAP_ECAPTURE & TLS_BACKENDS single-source contract + CLI --tls-backend validation
- libflutter.so / libcronet.so --libssl discovery, unsafe path rejection, extractNativeLibs=false degradation
- doctor informational eCapture probe (non-critical)
- mocked capture.run & auto.run end-to-end integration with DSB -> tls.keys -> tshark -> runtime-tls-decrypted -> merge
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import struct
import types
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.core import device
from fxapk.core.models import Report
from fxapk.dynamic import (
    STATUS_DONE,
    STATUS_ERROR,
    _pcap_wire,
    auto,
    capabilities,
    capability_probe,
    capture,
    doctor,
    merge,
    provision,
    tshark_backend,
)
from tests.conftest import gc_isolated_from_prior_heap


def _valid_arm64_elf(e_type: int = 3) -> bytes:
    """Build a minimal 36-byte ELF64 LE ET_EXEC/ET_DYN AArch64 header."""
    return b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", e_type, 183) + b"\x00" * 16


# ---------------------------------------------------------------------------
# Helpers: synthetic pcapng builder (LE & BE sections + DSB blocks)
# ---------------------------------------------------------------------------


def _pcapng_shb(endian: str = "<") -> bytes:
    magic = b"\x4d\x3c\x2b\x1a" if endian == "<" else b"\x1a\x2b\x3c\x4d"
    body = magic + struct.pack(endian + "HHq", 1, 0, -1)
    blen = 12 + len(body)
    return b"\x0a\x0d\x0d\x0a" + struct.pack(endian + "I", blen) + body + struct.pack(endian + "I", blen)


def _pcapng_dsb(secrets: bytes, *, endian: str = "<", secrets_type: int = 0x544C534B) -> bytes:
    pad = (-len(secrets)) & 3
    body = struct.pack(endian + "II", secrets_type, len(secrets)) + secrets + (b"\x00" * pad)
    blen = 12 + len(body)
    return struct.pack(endian + "II", 0x0000000A, blen) + body + struct.pack(endian + "I", blen)


def _pcapng_idb(endian: str = "<", linktype: int = 1) -> bytes:
    body = struct.pack(endian + "HHI", linktype, 0, 65535)
    blen = 12 + len(body)
    return struct.pack(endian + "II", 0x00000001, blen) + body + struct.pack(endian + "I", blen)


# ---------------------------------------------------------------------------
# 1. pcapng DSB TLSK extraction
# ---------------------------------------------------------------------------


def test_extract_pcapng_dsb_keylog_le_be_and_multisection(tmp_path: Path) -> None:
    line1 = b"CLIENT_RANDOM 11223344 aabbccdd\n"
    line2 = b"CLIENT_TRAFFIC_SECRET_0 55667788 eeff0011\n"
    wg_ignored = b"LOCAL_PRIVATE_KEY deadbeef\n"
    pcapng = (
        _pcapng_shb("<")
        + _pcapng_idb("<")
        + _pcapng_dsb(wg_ignored, endian="<", secrets_type=0x57474B4C)  # non-TLSK skipped
        + _pcapng_dsb(line1, endian="<")
        + _pcapng_shb(">")
        + _pcapng_dsb(line2, endian=">")
    )
    p = tmp_path / "multi.pcapng"
    p.write_bytes(pcapng)

    got = _pcap_wire.extract_pcapng_dsb_keylog(p)
    assert got == line1 + line2


def test_extract_pcapng_dsb_keylog_truncated_malformed_and_oversize_caps(tmp_path: Path) -> None:
    # Missing / classic pcap / non-pcapng
    assert _pcap_wire.extract_pcapng_dsb_keylog(tmp_path / "missing.pcapng") == b""
    classic = tmp_path / "classic.pcap"
    classic.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 40)
    assert _pcap_wire.extract_pcapng_dsb_keylog(classic) == b""

    # Valid first DSB followed by truncated second DSB -> keeps only verified first DSB
    k1 = b"CLIENT_RANDOM 01020304 05060708\n"
    k2 = b"SERVER_TRAFFIC_SECRET_0 aabbccdd 11223344\n"
    dsb2 = _pcapng_dsb(k2, endian="<")
    trunc = tmp_path / "trunc.pcapng"
    trunc.write_bytes(_pcapng_shb("<") + _pcapng_dsb(k1, endian="<") + dsb2[:-6])
    assert _pcap_wire.extract_pcapng_dsb_keylog(trunc) == k1

    # Bad trailing block length -> rejected cleanly
    bad_tail = bytearray(_pcapng_dsb(k1, endian="<"))
    bad_tail[-4:] = struct.pack("<I", 99999)
    bad = tmp_path / "badtail.pcapng"
    bad.write_bytes(_pcapng_shb("<") + bytes(bad_tail))
    assert _pcap_wire.extract_pcapng_dsb_keylog(bad) == b""

    # Oversize max_bytes cap enforced strictly without exceeding cap
    big_lines = b"".join(f"CLIENT_RANDOM {i:064x} {i:096x}\n".encode("ascii") for i in range(40))
    big = tmp_path / "big.pcapng"
    big.write_bytes(_pcapng_shb("<") + _pcapng_dsb(big_lines, endian="<"))
    capped = _pcap_wire.extract_pcapng_dsb_keylog(big, max_bytes=512)
    assert 0 < len(capped) <= 512
    assert capped.endswith(b"\n")
    assert _pcap_wire.extract_pcapng_dsb_keylog(big, max_bytes=0) == b""


# ---------------------------------------------------------------------------
# 2. tshark HTTP/3 + UDP dstport + graceful fallback to http/http2
# ---------------------------------------------------------------------------


def test_tshark_http3_parsing_and_decrypted_endpoints() -> None:
    # 15 columns: 0..9 H1+H2+ip.dst+tcp.dstport, 10..14 H3+udp.dstport
    h3_row = "\t".join([
        "", "", "", "", "", "", "", "", "198.51.100.77", "",
        "quic.api.example", "POST", "/v3/sync", "Cronet/120.0", "443",
    ])
    reqs = tshark_backend.parse_decrypted_fields(h3_row)
    assert len(reqs) == 1
    assert reqs[0].host == "quic.api.example"
    assert reqs[0].method == "POST"
    assert reqs[0].uri == "/v3/sync"
    assert reqs[0].user_agent == "Cronet/120.0"
    assert reqs[0].dst_ip == "198.51.100.77"
    assert reqs[0].dst_port == "443"

    eps = tshark_backend.decrypted_to_endpoints(reqs)
    assert len(eps) == 1
    assert eps[0].value == "quic.api.example"
    assert eps[0].is_cleartext is False
    assert eps[0].evidences[0].source == "runtime-tls-decrypted"
    assert "https://quic.api.example/v3/sync" in eps[0].evidences[0].snippet

    # HTTP/3 credential extraction
    cred_row = "\t".join([
        "", "", "", "", "", "", "", "", "", "",
        "quic.api.example", "POST", "/v3/login", "Bearer synth_tok_12345", "sid=abc",
    ])
    creds = tshark_backend.parse_decrypted_credentials(cred_row)
    assert len(creds) == 1
    assert creds[0]["url"] == "https://quic.api.example/v3/login"
    assert creds[0]["headers"]["Authorization"] == "Bearer synth_tok_12345"
    assert creds[0]["headers"]["Cookie"] == "sid=abc"


def test_tshark_http3_display_filter_graceful_fallback_to_h12(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(tshark_backend.tools.shutil, "which", lambda _n: "/usr/bin/tshark")
    kl = tmp_path / "tls.keys"
    kl.write_text("CLIENT_RANDOM aa bb\n", encoding="utf-8")
    calls: list[list[str]] = []
    h2_row = "\t".join(["", "h2.fallback.example", "", "GET", "", "/cfg", "", "okhttp/4.12", "198.51.100.88", "443"])

    def _fake_run(cmd: list[str], **kw: Any) -> Any:
        calls.append(list(cmd))
        joined = " ".join(cmd)
        if "http3.headers.method" in joined:
            return types.SimpleNamespace(returncode=2)  # older tshark rejects http3 filter
        kw["stdout"].write((h2_row + "\n").encode("utf-8"))
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(tshark_backend.subprocess, "run", _fake_run)
    reqs = tshark_backend.extract_decrypted_http("cap.pcapng", str(kl))
    assert len(reqs) == 1 and reqs[0].host == "h2.fallback.example"
    assert len(calls) == 2
    assert "http3.headers.method" in " ".join(calls[0])
    assert "http3.headers" not in " ".join(calls[1])
    assert "tls.keylog_file:" in " ".join(calls[1])


# ---------------------------------------------------------------------------
# 3. capabilities & CLI --tls-backend single-source contract
# ---------------------------------------------------------------------------


def test_capabilities_ecapture_token_not_stripped_as_offline_ebpf() -> None:
    assert capabilities.CAP_ECAPTURE == "ecapture"
    assert "ebpf" not in capabilities.CAP_ECAPTURE
    assert capabilities._is_offline_evidence_cap(capabilities.CAP_ECAPTURE) is False
    assert capabilities.TLS_BACKENDS == ("auto", "frida", "ecapture")
    assert capture._TLS_BACKENDS == frozenset(capabilities.TLS_BACKENDS)

    floor = {
        capabilities.CAP_ADB,
        capabilities.CAP_DEVICE,
        capabilities.CAP_DEVICE_TCPDUMP,
        capabilities.CAP_ROOT_CAPTURE,
    }
    plan = capabilities.resolve("floor-only", floor | {capabilities.CAP_ECAPTURE, capabilities.CAP_TSHARK})
    assert plan.ready is True
    assert plan.plaintext_best == "ecapture_tls"


@pytest.mark.parametrize("command", ["capture", "auto"])
def test_cli_rejects_invalid_tls_backend(command: str, tmp_path: Path) -> None:
    if command == "capture":
        target = "com.example.synthetic"
    else:
        apk = tmp_path / "synthetic.apk"
        apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
        target = str(apk)
    res = CliRunner().invoke(cli.app, [command, target, "--tls-backend", "bogus"])
    assert res.exit_code == 2
    assert "--tls-backend 取值非法" in res.output
    assert " / ".join(capabilities.TLS_BACKENDS) in res.output


def test_capture_run_rejects_invalid_tls_backend_before_device_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    def _boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("invalid tls_backend must fail before _detect_missing")

    monkeypatch.setattr(capture, "_detect_missing", _boom)
    res = capture.run("com.example.synthetic", out_dir=str(tmp_path), tls_backend="invalid")
    assert res["status"] == STATUS_ERROR
    assert "tls_backend" in res["reason"]


# ---------------------------------------------------------------------------
# 4. --libssl discovery, unsafe path rejection, extractNativeLibs=false
# ---------------------------------------------------------------------------


def test_validate_ecapture_libssl_path_rejects_unsafe_inputs() -> None:
    assert capture._validate_ecapture_libssl_path(
        "/data/app/~~abc==/com.example.app-xyz==/lib/arm64/libflutter.so"
    ) == "/data/app/~~abc==/com.example.app-xyz==/lib/arm64/libflutter.so"
    assert capture._validate_ecapture_libssl_path(
        "/data/app/com.example.app/lib/arm64-v8a/libcronet.120.0.so"
    ) == "/data/app/com.example.app/lib/arm64-v8a/libcronet.120.0.so"

    unsafe = [
        "",
        "relative/libflutter.so",
        "/data/app/../etc/passwd.so",
        "/data/app//lib/arm64/libflutter.so",
        "/data/app/lib/arm64/libflutter.so;id",
        "/data/app/lib/arm64/$(whoami).so",
        "/data/app/lib/arm64/`id`.so",
        "/data/app/lib/arm64/lib flutter.so",
        "/data/app/lib/arm64/libflutter.txt",
        "/" + "a" * 520 + ".so",
    ]
    for bad in unsafe:
        assert capture._validate_ecapture_libssl_path(bad) is None, f"should reject {bad!r}"


def test_discover_ecapture_libssl_flutter_cronet_and_unextracted(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1) Flutter bundled lib + verify shell quoting of ls -1 -- '<dir>'
    seen_ls_cmds: list[str] = []

    def _adb_flutter(args: list[str], serial: str | None = None) -> str | None:
        if args[:3] == ["shell", "pm", "path"]:
            return "package:/data/app/~~ab12==/com.example.flut-cd34==/base.apk\n"
        if len(args) == 2 and args[0] == "shell" and args[1].startswith("ls -1 -- "):
            seen_ls_cmds.append(args[1])
            if "/lib/arm64'" in args[1]:
                return "libapp.so\nlibflutter.so\n"
        return ""

    monkeypatch.setattr(capture, "_adb_capture", _adb_flutter)
    monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None: "")
    assert capture._discover_ecapture_libssl("com.example.flut", "dev1") == (
        "/data/app/~~ab12==/com.example.flut-cd34==/lib/arm64/libflutter.so"
    )
    assert any("ls -1 -- '/data/app/~~ab12==/com.example.flut-cd34==/lib/arm64'" == c for c in seen_ls_cmds)

    # 2) Cronet in arm64-v8a
    def _adb_cronet(args: list[str], serial: str | None = None) -> str | None:
        if args[:3] == ["shell", "pm", "path"]:
            return "package:/data/app/com.example.cro-1/base.apk\n"
        if len(args) == 2 and args[0] == "shell" and "/lib/arm64-v8a'" in args[1]:
            return "libcronet.121.0.so\n"
        return ""

    monkeypatch.setattr(capture, "_adb_capture", _adb_cronet)
    assert capture._discover_ecapture_libssl("com.example.cro", "dev1") == (
        "/data/app/com.example.cro-1/lib/arm64-v8a/libcronet.121.0.so"
    )

    # 3) extractNativeLibs="false" -> no lib/arm64* dir -> graceful ""
    def _adb_unextracted(args: list[str], serial: str | None = None) -> str | None:
        if args[:3] == ["shell", "pm", "path"]:
            return "package:/data/app/com.example.apklibs/base.apk\n"
        return ""

    monkeypatch.setattr(capture, "_adb_capture", _adb_unextracted)
    assert capture._discover_ecapture_libssl("com.example.apklibs", "dev1") == ""

    # 4) Malicious pm path, non-Android root, and '/' in ls token -> all rejected cleanly
    for bad_pm in ("package:/data/app/a;id/base.apk\n", "package:/tmp/evil/base.apk\n"):
        monkeypatch.setattr(
            capture, "_adb_capture",
            lambda args, serial=None, _pm=bad_pm: _pm if args[:3] == ["shell", "pm", "path"] else "libflutter.so\n",
        )
        assert capture._discover_ecapture_libssl("com.example.evil", "dev1") == ""

    monkeypatch.setattr(
        capture, "_adb_capture",
        lambda args, serial=None: (
            "package:/data/app/com.example.slash/base.apk\n"
            if args[:3] == ["shell", "pm", "path"]
            else "libflutter/../../evil.so\n"
        ),
    )
    assert capture._discover_ecapture_libssl("com.example.slash", "dev1") == ""


def test_arm64_elf_header_validation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Valid ET_DYN (3) & ET_EXEC (2) ELF64 LE AArch64 accepted
    arm64_dyn = tmp_path / "ecapture_arm64_dyn"
    arm64_dyn.write_bytes(_valid_arm64_elf(3))
    assert capture._is_valid_arm64_ecapture_bin(arm64_dyn) is True
    assert capability_probe.is_valid_arm64_ecapture_bin(arm64_dyn) is True

    arm64_exec = tmp_path / "ecapture_arm64_exec"
    arm64_exec.write_bytes(_valid_arm64_elf(2))
    assert capability_probe.is_valid_arm64_ecapture_bin(arm64_exec) is True

    # Finding #7: 4-byte stub, big-endian ELF, ET_REL (1), x86_64, ELF32, and symlink all rejected
    bad_cases = {
        "stub4": b"\x7fELF",
        "big_endian": b"\x7fELF\x02\x02\x01" + b"\x00" * 9 + struct.pack(">HH", 3, 183) + b"\x00" * 16,
        "et_rel": _valid_arm64_elf(1),
        "x86_64": b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 3, 62) + b"\x00" * 16,
        "elf32": b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 3, 183) + b"\x00" * 16,
        "not_elf": b"#!/bin/sh\necho hi\n",
    }
    for name, content in bad_cases.items():
        p = tmp_path / name
        p.write_bytes(content)
        assert capability_probe.is_valid_arm64_ecapture_bin(p) is False, f"should reject {name}"
        assert capture._is_valid_arm64_ecapture_bin(p) is False, f"should reject {name}"

    # Symlink rejected deterministically via lstat S_IFLNK
    real_lstat = os.lstat

    def _fake_lstat(path_arg: Any) -> Any:
        if Path(path_arg) == arm64_dyn:
            return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
        return real_lstat(path_arg)

    monkeypatch.setattr(capability_probe.os, "lstat", _fake_lstat)
    assert capability_probe.is_valid_arm64_ecapture_bin(arm64_dyn) is False


# ---------------------------------------------------------------------------
# 5. doctor informational eCapture probe (non-critical)
# ---------------------------------------------------------------------------


def test_doctor_ecapture_informational_and_non_critical(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert doctor._NAME_ECAPTURE not in doctor._CRITICAL
    assert doctor._NAME_ECAPTURE not in doctor._FLOOR_CRITICAL

    monkeypatch.delenv("FXAPK_ECAPTURE_BIN", raising=False)
    monkeypatch.delenv("FXAPK_ECAPTURE_SHA256", raising=False)
    monkeypatch.setattr(device, "has_device", lambda: True)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(doctor, "_device_is_rooted", lambda serial=None: True)
    seen_cmds: list[str] = []
    pinned = "a" * 64
    pinned_cmd = capability_probe.ecapture_remote_sha256_cmd(pinned)

    def _root_probe(cmd: str, serial: str | None = None) -> bool:
        seen_cmds.append(cmd)
        return cmd in (capability_probe.ECAPTURE_REMOTE_CHECK_CMD, pinned_cmd)

    monkeypatch.setattr(provision, "_adb_root_shell", _root_probe)
    # Unverified remote binary without FXAPK_ECAPTURE_BIN / FXAPK_ECAPTURE_SHA256 -> ok=False
    item_unverified = doctor._check_ecapture("dev1")
    assert item_unverified["ok"] is False
    assert "FXAPK_ECAPTURE_SHA256" in item_unverified["detail"]

    # Remote binary matching pinned FXAPK_ECAPTURE_SHA256 -> ok=True
    monkeypatch.setenv("FXAPK_ECAPTURE_SHA256", pinned)
    item_ok = doctor._check_ecapture("dev1")
    assert item_ok["ok"] is True and "/data/local/tmp/ecapture" in item_ok["detail"]
    assert any("sha256sum /data/local/tmp/ecapture" in c and pinned in c for c in seen_cmds)
    monkeypatch.delenv("FXAPK_ECAPTURE_SHA256", raising=False)

    # Absent on device, invalid 4-byte stub -> rejected (even if remote exists); valid ELF64 ARM64 -> ok=True
    ec_host = tmp_path / "ecapture"
    ec_host.write_bytes(b"\x7fELF")
    monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(ec_host))
    assert doctor._check_ecapture("dev1")["ok"] is False

    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: False)
    ec_host.write_bytes(_valid_arm64_elf(3))
    item_host = doctor._check_ecapture("dev1")
    assert item_host["ok"] is True and "FXAPK_ECAPTURE_BIN" in item_host["detail"]

    # Non-ARM64 device -> ok=False (informational)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "x86_64")
    item_x86 = doctor._check_ecapture("dev1")
    assert item_x86["ok"] is False and "ARM64" in item_x86["detail"]


# ---------------------------------------------------------------------------
# 6. Mocked capture.run & auto.run end-to-end integration
# ---------------------------------------------------------------------------


def test_capture_ecapture_mode_zero_frida_harvests_dsb_quic_endpoints_and_merges(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """--tls-backend ecapture: zero Frida hooks, DSB TLSK -> tls.keys -> tshark HTTP/3 -> runtime-tls-decrypted -> merge."""
    monkeypatch.setattr(device, "has_device", lambda: True)
    # Deliberately NO frida and NO mitmproxy -> ecapture mode must NOT skip!
    monkeypatch.setattr(device, "has_frida", lambda: False)
    monkeypatch.setattr(device, "has_mitmproxy", lambda: False)
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(capture.capability_probe, "probe_available", lambda serial=None: set())
    monkeypatch.setattr(capture, "_wait", lambda _s: None)
    monkeypatch.setattr(capture, "_check_frida_version_match", lambda serial=None, *, receipt: (True, ""))
    monkeypatch.setattr(capture, "_proxy_startup_notice", lambda serial=None: "")
    monkeypatch.setattr(capture, "_device_cleanup_serial", lambda serial=None: serial or "dev1")
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)

    class _NoopSampler:
        def __init__(self, *a: Any, **k: Any) -> None:
            pass

        def start(self) -> None:
            pass

        def stop(self) -> None:
            return None

    monkeypatch.setattr(capture, "_SocketSampler", _NoopSampler)

    def _forbid_frida(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("Frida must NEVER be invoked under --tls-backend ecapture")

    monkeypatch.setattr(capture, "_start_frida_session", _forbid_frida)
    monkeypatch.setattr(capture, "_start_frida_unpinning", _forbid_frida)

    # Mock ARM64 Root device with pinned /data/local/tmp/ecapture + UID 10234 + libflutter.so
    pinned = "c" * 64
    monkeypatch.delenv("FXAPK_ECAPTURE_BIN", raising=False)
    monkeypatch.setenv("FXAPK_ECAPTURE_SHA256", pinned)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10234",))
    monkeypatch.setattr(
        capture, "_discover_ecapture_libssl",
        lambda pkg, serial=None: "/data/app/com.example.flut/lib/arm64/libflutter.so",
    )
    # Synthetic pcapng with embedded DSB TLSK secrets pulled into .tmp
    keylog_line = b"CLIENT_TRAFFIC_SECRET_0 1122334455667788 aabbccddeeff0011\n"
    synthetic_pcapng = _pcapng_shb("<") + _pcapng_idb("<") + _pcapng_dsb(keylog_line, endian="<")
    synthetic_sha = hashlib.sha256(synthetic_pcapng).hexdigest()
    owner_probes = iter(["FXAPK_ECAP=owned\n", "FXAPK_ECAP=exited\n"])

    def _fake_root_capture(cmd: str, serial: str | None = None) -> str:
        if "FXAPK_SIZE=" in cmd:
            return f"FXAPK_SIZE={len(synthetic_pcapng)}\nFXAPK_SHA256={synthetic_sha}\n"
        return next(owner_probes, "FXAPK_ECAP=exited\n")

    monkeypatch.setattr(capture, "_adb_root_capture", _fake_root_capture)

    root_cmds: list[str] = []

    def _fake_root_shell(cmd: str, serial: str | None = None) -> bool:
        root_cmds.append(cmd)
        return True

    monkeypatch.setattr(provision, "_adb_root_shell", _fake_root_shell)

    def _fake_pull(remote: str, local_tmp: Path, serial: str | None = None) -> bool:
        assert local_tmp.name.endswith(".tmp")
        local_tmp.write_bytes(synthetic_pcapng)
        return True

    monkeypatch.setattr(capture, "_adb_pull_to", _fake_pull)

    # Mock tshark decrypting HTTP/3 over QUIC from ecapture.pcapng + extracted tls.keys
    monkeypatch.setattr(tshark_backend, "has_tshark", lambda: True)
    monkeypatch.setattr(tshark_backend, "extract_http", lambda pcap: [])
    monkeypatch.setattr(tshark_backend, "extract_decrypted_credentials", lambda pcap, kl: [])

    def _fake_decrypt_http(pcap_path: str, keylog_path: str) -> list[tshark_backend.HttpRequest]:
        assert Path(keylog_path).read_bytes().strip() == keylog_line.strip()
        return [
            tshark_backend.HttpRequest(
                host="c2.quic.example",
                method="POST",
                uri="/api/v3/report",
                user_agent="Cronet/121",
                dst_ip="198.51.100.90",
                dst_port="443",
            )
        ]

    monkeypatch.setattr(tshark_backend, "extract_decrypted_http", _fake_decrypt_http)

    res = capture.run(
        "com.example.flut",
        out_dir=str(tmp_path),
        duration=5,
        serial="dev1",
        mode="both",
        tls_backend="ecapture",
        android_ui=False,
        webview_cdp=False,
    )

    assert res["status"] == STATUS_DONE
    assert res["capture_signals"]["tls_backend"] == "ecapture"
    assert res["capture_signals"]["frida_instrumentation_requested"] is False
    assert res["capture_signals"]["ecapture_started"] is True
    assert res["capture_signals"]["ecapture_pulled"] is True
    assert res["capture_signals"]["ecapture_cleanup"] == "verified"
    assert res["capture_signals"]["ecapture_libssl"] == "/data/app/com.example.flut/lib/arm64/libflutter.so"

    # Verify launch command verified sha256, set umask 077, passed --uid 10234 and --libssl, and finally sent guarded kill -INT
    assert any("sha256sum /data/local/tmp/ecapture" in c and pinned in c for c in root_cmds)
    assert any("umask 077" in c and "--uid 10234" in c and "--libssl '/data/app/com.example.flut/lib/arm64/libflutter.so'" in c for c in root_cmds)
    assert any("kill -INT" in c and "pkill" not in c and "/proc/$pid/cmdline" in c for c in root_cmds)
    assert (tmp_path / "ecapture.pcapng").is_file()
    assert (tmp_path / "tls.keys").is_file()

    rr_path = tmp_path / "runtime_report.json"
    rr = json.loads(rr_path.read_text(encoding="utf-8"))
    assert any(
        ep["value"] == "c2.quic.example"
        and any(ev["source"] == "runtime-tls-decrypted" for ev in ep["evidences"])
        for ep in rr["endpoints"]
    )

    # Verify merge.py preserves runtime-tls-decrypted endpoint cleanly into main Report
    rep = Report(
        package_name="com.example.flut",
        meta={},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status={},
    )
    runtime_eps = merge.load_runtime_endpoints(str(rr_path))
    merge.merge_runtime_endpoints(rep, runtime_eps)
    merged = next(ep for ep in rep.endpoints if ep.value == "c2.quic.example")
    assert any(ev.source == "runtime-tls-decrypted" for ev in merged.evidences)


def test_capture_frida_backend_never_starts_ecapture(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """--tls-backend frida must never call _start_ecapture."""
    monkeypatch.setattr(device, "has_device", lambda: True)
    monkeypatch.setattr(device, "has_frida", lambda: True)
    monkeypatch.setattr(device, "has_mitmproxy", lambda: True)
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(capture.capability_probe, "probe_available", lambda serial=None: set())
    monkeypatch.setattr(capture, "_wait", lambda _s: None)
    monkeypatch.setattr(capture, "_check_frida_version_match", lambda serial=None, *, receipt: (True, ""))
    monkeypatch.setattr(capture, "_proxy_startup_notice", lambda serial=None: "")
    monkeypatch.setattr(capture, "_device_cleanup_serial", lambda serial=None: "dev1")
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: tmp_path / "floor.pcap")
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_start_frida_session", lambda *a, **k: (None, None))
    monkeypatch.setattr(capture, "_start_frida_unpinning", lambda *a, **k: None)

    class _NoopSampler:
        def __init__(self, *a: Any, **k: Any) -> None:
            pass

        def start(self) -> None:
            pass

        def stop(self) -> None:
            return None

    monkeypatch.setattr(capture, "_SocketSampler", _NoopSampler)

    def _forbid_ecapture(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("eCapture must not start under --tls-backend frida")

    monkeypatch.setattr(capture, "_start_ecapture", _forbid_ecapture)
    res = capture.run(
        "com.example.app", out_dir=str(tmp_path), duration=2,
        mode="floor-only", tls_backend="frida", android_ui=False, webview_cdp=False,
    )
    assert res["capture_signals"]["tls_backend"] == "frida"
    assert res["capture_signals"]["ecapture_started"] is False


def test_auto_forwards_tls_backend_to_capture_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """auto._run_capture forwards tls_backend to capture.run and auto.run rejects invalid tls_backend."""
    seen_kwargs: dict[str, Any] = {}

    def _fake_capture_run(pkg: str, *a: Any, **kw: Any) -> dict[str, Any]:
        seen_kwargs.update(kw)
        return {"status": STATUS_DONE, "reason": "ok", "report_paths": [], "artifacts": [], "playbook": []}

    monkeypatch.setattr(capture, "run", _fake_capture_run)
    step, _path = auto._run_capture(
        "com.example.app",
        out_dir=str(tmp_path),
        has_device=True,
        serial="dev1",
        duration=5,
        on_progress=None,
        confirm=None,
        tls_backend="ecapture",
    )
    assert step["status"] == "done"
    assert seen_kwargs["tls_backend"] == "ecapture"

    bad = auto.run("nonexistent.apk", out_dir=str(tmp_path), tls_backend="bogus")
    assert bad["status"] == "failed"
    assert any("tls_backend" in s["detail"] for s in bad["steps"])


def test_cli_capture_and_auto_forward_tls_backend(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """CLI --tls-backend ecapture forwards to capture.run and auto.run."""
    cap_kw: dict[str, Any] = {}
    auto_kw: dict[str, Any] = {}

    def _fake_cap(pkg: str, *a: Any, **kw: Any) -> dict[str, Any]:
        cap_kw.update(kw)
        return {"status": STATUS_DONE, "reason": "ok", "report_paths": [], "artifacts": [], "playbook": []}

    def _fake_auto(apk_path: str, *a: Any, **kw: Any) -> dict[str, Any]:
        auto_kw.update(kw)
        return {
            "status": "complete",
            "closure": {"status": "complete"},
            "steps": [],
            "report_paths": [],
            "package_name": "com.example.app",
            "out_dir": str(tmp_path),
            "report_delivery": {"status": "ok"},
        }

    monkeypatch.setattr(capture, "run", _fake_cap)
    monkeypatch.setattr(auto, "run", _fake_auto)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: False)
    monkeypatch.setattr(cli, "_cleanup_adb_quiet", lambda _o: None)

    res1 = CliRunner().invoke(
        cli.app, ["capture", "com.example.app", "--out", str(tmp_path), "--tls-backend", "ecapture"],
    )
    assert res1.exit_code == 0, res1.output
    assert cap_kw["tls_backend"] == "ecapture"

    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    res2 = CliRunner().invoke(
        cli.app, ["auto", str(apk), "--out", str(tmp_path), "--tls-backend", "ecapture"],
    )
    assert res2.exit_code == 0, res2.output
    assert auto_kw["tls_backend"] == "ecapture"


# ---------------------------------------------------------------------------
# 7. Red-Team Regression Tests (Findings #4, #5, #6, #9, #10)
# ---------------------------------------------------------------------------


def test_pass_tag_shell_metacharacters_and_traversal_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Finding #4: unsafe pass_tag rejected before any device probe or root shell invocation."""
    def _forbid(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("unsafe pass_tag must be rejected before adb/root shell")

    monkeypatch.setattr(capture, "_detect_missing", _forbid)
    monkeypatch.setattr(provision, "_adb_root_shell", _forbid)

    for bad_tag in ("pass1;id", "../evil", "$(whoami)", "a b", "x" * 40):
        res = capture.run("com.example.app", out_dir=str(tmp_path), pass_tag=bad_tag)
        assert res["status"] == STATUS_ERROR and "pass_tag" in res["reason"]
        assert capture._start_ecapture("com.example.app", tmp_path, "dev1", pass_tag=bad_tag) is None
        assert capture._start_floor_pcap("com.example.app", tmp_path, "dev1", pass_tag=bad_tag) is None


def test_ecapture_start_failure_cleanup_and_stop_escalation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Finding #5: failed start cleans up remote PID/files; stop escalates TERM -> KILL before rm pidfile."""
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(capture, "_find_or_push_ecapture", lambda serial=None, **_k: "/data/local/tmp/ecapture")
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10001",))
    monkeypatch.setattr(capture, "_discover_ecapture_libssl", lambda pkg, serial=None: "")
    monkeypatch.setattr(capture, "_wait", lambda _s: None)

    # 1) Launch returns False -> cleanup signals, re-probes exit, then runs rm -f
    cmds: list[str] = []

    def _fail_launch(cmd: str, serial: str | None = None) -> bool:
        cmds.append(cmd)
        return "nohup" not in cmd

    monkeypatch.setattr(provision, "_adb_root_shell", _fail_launch)
    monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None: "FXAPK_ECAP=exited\n")
    assert capture._start_ecapture("com.example.app", tmp_path, "dev1", pass_tag="pass1") is None
    assert len(cmds) == 3
    assert "umask 077" in cmds[0]
    m_pcap = re.search(r"'(/data/local/tmp/fxapk_ecap_pass1_[0-9a-f]{16}\.pcapng)'", cmds[0])
    assert m_pcap is not None, cmds[0]
    pcap_path = m_pcap.group(1)
    pid_path = pcap_path[:-len(".pcapng")] + ".pid"
    assert "tr '\\0' ' ' < /proc/$pid/cmdline" in cmds[1]
    assert f"grep -F -- '{pcap_path}'" in cmds[1]
    assert "pkill" not in cmds[1]
    assert cmds[1].endswith("; true")
    assert "kill -KILL" in cmds[1]
    assert "rm -f" not in cmds[1]
    assert cmds[2].startswith('[ "$(id -u)" = 0 ] || exit 1;')
    assert not cmds[2].endswith("; true")
    assert f"rm -f -- '{pid_path}' '{pcap_path}'" in cmds[2]
    assert f"[ ! -e '{pid_path}' ]" in cmds[2] and f"[ ! -e '{pcap_path}' ]" in cmds[2]

    # 2) _stop_ecapture escalates kill -TERM -> kill -KILL, re-probes exited, then root-verified deletes pidfile
    stop_cmds: list[str] = []
    stop_probes = iter(["FXAPK_ECAP=owned\n", "FXAPK_ECAP=exited\n"])
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (stop_cmds.append(cmd), True)[1])
    monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None: next(stop_probes))
    monkeypatch.setattr(capture, "_adb_pull_to", lambda remote, local_tmp, serial=None: False)
    monkeypatch.setattr(capture, "_adb_root_stream_file", lambda remote, local_tmp, serial=None: False)
    handle = capture._EcaptureHandle(
        remote_pcapng="/data/local/tmp/fxapk_ecap_pass2_0123456789abcdef.pcapng",
        pid_path="/data/local/tmp/fxapk_ecap_pass2_0123456789abcdef.pid",
        serial="dev1",
    )
    capture._stop_ecapture(handle, tmp_path)
    idx_int = next(i for i, c in enumerate(stop_cmds) if "kill -INT" in c)
    idx_esc = next(i for i, c in enumerate(stop_cmds) if "kill -TERM" in c and "kill -KILL" in c)
    idx_rm = next(i for i, c in enumerate(stop_cmds) if f"rm -f -- '{handle.pid_path}'" in c)
    assert idx_int < idx_esc < idx_rm
    assert all("pkill" not in c and "chmod 644" not in c and "chmod 0644" not in c for c in stop_cmds)
    assert stop_cmds[idx_int].endswith("; true") and stop_cmds[idx_esc].endswith("; true")
    assert stop_cmds[idx_rm].startswith('[ "$(id -u)" = 0 ] || exit 1;')
    assert not stop_cmds[idx_rm].endswith("; true")
    assert f"[ ! -e '{handle.pid_path}' ]" in stop_cmds[idx_rm]


def test_dsb_and_keylog_reject_symlinks_short_shb_and_unverified_oversize_dsb(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Finding #6: reject symlink pcapng/tls.keys, SHB blen<28, and truncated/bad-tail oversize DSB."""
    key_line = b"CLIENT_RANDOM 11223344 aabbccdd\n"
    good_pcap = tmp_path / "good.pcapng"
    good_pcap.write_bytes(_pcapng_shb("<") + _pcapng_dsb(key_line, endian="<"))

    # 1) SHB with blen < 28 (e.g. 16 bytes) must be rejected
    bad_shb = b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 16) + b"\x4d\x3c\x2b\x1a" + struct.pack("<I", 16)
    short_shb_file = tmp_path / "short_shb.pcapng"
    short_shb_file.write_bytes(bad_shb + _pcapng_dsb(key_line, endian="<"))
    assert _pcap_wire.extract_pcapng_dsb_keylog(short_shb_file) == b""

    # 2) Oversize DSB whose trailing blen is truncated/corrupted must emit b"" (zero unverified lines)
    big_lines = b"".join(f"CLIENT_RANDOM {i:064x} {i:096x}\n".encode("ascii") for i in range(20))
    big_dsb = bytearray(_pcapng_dsb(big_lines, endian="<"))
    big_dsb[-4:] = struct.pack("<I", 12345)  # corrupt trailing blen
    bad_over = tmp_path / "bad_oversize.pcapng"
    bad_over.write_bytes(_pcapng_shb("<") + bytes(big_dsb))
    assert _pcap_wire.extract_pcapng_dsb_keylog(bad_over, max_bytes=256) == b""

    trunc_over = tmp_path / "trunc_oversize.pcapng"
    trunc_over.write_bytes(_pcapng_shb("<") + bytes(big_dsb[:-10]))
    assert _pcap_wire.extract_pcapng_dsb_keylog(trunc_over, max_bytes=256) == b""

    # 3) Symlink pcapng rejected by extract_pcapng_dsb_keylog
    real_lstat = os.lstat

    def _symlink_pcap_lstat(p: Any) -> Any:
        if Path(p) == good_pcap:
            return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
        return real_lstat(p)

    monkeypatch.setattr(_pcap_wire.os, "lstat", _symlink_pcap_lstat)
    assert _pcap_wire.extract_pcapng_dsb_keylog(good_pcap) == b""

    # 4) Symlink tls.keys rejected by _append_tls_keylog
    dest = tmp_path / "tls.keys"
    dest.write_bytes(b"OLD\n")

    def _symlink_key_lstat(p: Any) -> Any:
        if Path(p) == dest:
            return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
        return real_lstat(p)

    monkeypatch.setattr(capture.os, "lstat", _symlink_key_lstat)
    assert capture._append_tls_keylog(tmp_path, key_line) is None
    assert dest.read_bytes() == b"OLD\n"


def test_mitm_only_skips_ecapture_and_pass2_antidetect_coexists_with_ecapture(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Finding #9: mitm-only never starts eCapture; Pass-2 ecapture+antidetect runs Frida shim without TLS unpinning."""
    monkeypatch.setattr(device, "has_device", lambda: True)
    monkeypatch.setattr(device, "has_frida", lambda: True)
    monkeypatch.setattr(device, "has_mitmproxy", lambda: True)
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(capture.capability_probe, "probe_available", lambda serial=None: set())
    monkeypatch.setattr(capture, "_wait", lambda _s: None)
    monkeypatch.setattr(capture, "_check_frida_version_match", lambda serial=None, *, receipt: (True, ""))
    monkeypatch.setattr(capture, "_proxy_startup_notice", lambda serial=None: "")
    monkeypatch.setattr(capture, "_device_cleanup_serial", lambda serial=None: "dev1")
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (False, {}))
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(provision, "ensure_mitm_ca", lambda *a, **k: {"ok": True})

    class _NoopSampler:
        def __init__(self, *a: Any, **k: Any) -> None:
            pass

        def start(self) -> None:
            pass

        def stop(self) -> None:
            return None

    monkeypatch.setattr(capture, "_SocketSampler", _NoopSampler)

    # 1) mode="mitm-only" skips eCapture for both tls_backend="auto" and "ecapture"
    def _forbid_ec(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("eCapture must not start under mode='mitm-only'")

    monkeypatch.setattr(capture, "_start_ecapture", _forbid_ec)
    monkeypatch.setattr(capture, "_start_frida_session", lambda *a, **k: (None, None))
    monkeypatch.setattr(capture, "_start_frida_unpinning", lambda *a, **k: None)
    for tb in ("auto", "ecapture"):
        r = capture.run(
            "com.example.app", out_dir=str(tmp_path / tb), duration=1,
            mode="mitm-only", tls_backend=tb, android_ui=False, webview_cdp=False,
        )
        assert r["capture_signals"]["ecapture_started"] is False

    # 2) Pass-2: tls_backend="ecapture" + allow_behavior_modification=True + antidetect="both"
    ec_started: list[bool] = []
    frida_calls: list[dict[str, Any]] = []

    def _record_ec(*a: Any, **k: Any) -> capture._EcaptureHandle:
        ec_started.append(True)
        return capture._EcaptureHandle("/data/local/tmp/fxapk_ecapture.pcapng", "/data/local/tmp/fxapk_ecapture.pid", "dev1")

    def _record_frida(*a: Any, **k: Any) -> tuple[None, None]:
        frida_calls.append(dict(k))
        return None, None

    def _forbid_unpin(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("_start_frida_unpinning must not run under tls_backend='ecapture'")

    monkeypatch.setattr(capture, "_start_ecapture", _record_ec)
    monkeypatch.setattr(capture, "_stop_ecapture", lambda h, out: (None, None))
    monkeypatch.setattr(capture, "_start_frida_session", _record_frida)
    monkeypatch.setattr(capture, "_start_frida_unpinning", _forbid_unpin)

    res_p2 = capture.run(
        "com.example.app", out_dir=str(tmp_path / "pass2"), duration=1,
        mode="both", tls_backend="ecapture", allow_behavior_modification=True,
        antidetect="both", pass_tag="pass2", android_ui=False, webview_cdp=False,
    )
    assert res_p2["capture_signals"]["ecapture_started"] is True
    assert ec_started == [True]
    assert len(frida_calls) == 1
    assert frida_calls[0]["allow_behavior_modification"] is True
    assert frida_calls[0]["antidetect"] == "both"
    assert frida_calls[0]["enable_tls_unpinning"] is False


def test_doctor_run_reuses_probed_device_abi_and_root_without_redundant_spawns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding #10: doctor._run_impl passes has_device/abi/rooted into _check_ecapture without re-probing adb."""
    D = doctor
    monkeypatch.setattr(D, "_check_device", lambda s=None: D._item(D._NAME_DEVICE, True, "在线设备：dev1（共 1 台）"))
    monkeypatch.setattr(D, "_check_root", lambda s=None: D._item(D._NAME_ROOT, True, "本次探测输出含 uid=0"))
    monkeypatch.setattr(D, "_check_device_tcpdump", lambda s=None: D._item(D._NAME_DEVICE_TCPDUMP, True, ""))
    monkeypatch.setattr(D, "_check_abi", lambda s=None: D._item(D._NAME_ABI, True, "设备 ABI：arm64-v8a"))
    monkeypatch.setattr(D, "_check_host_frida", lambda: (D._item(D._NAME_HOST_FRIDA, True, ""), "16.5.0"))
    monkeypatch.setattr(D, "_check_frida_server", lambda *a, **k: (D._item(D._NAME_FRIDA_SERVER, True, ""), D._item(D._NAME_DEVICE_NETWORK, True, "")))
    monkeypatch.setattr(D, "_check_mitmproxy", lambda: D._item(D._NAME_MITMPROXY, True, ""))
    monkeypatch.setattr(D, "_check_ca", lambda *a, **k: D._item(D._NAME_CA, True, ""))
    monkeypatch.setattr(D, "_check_pcap_capabilities", lambda: [])

    # None of these should be called again by _check_ecapture!
    pinned = "b" * 64
    monkeypatch.delenv("FXAPK_ECAPTURE_BIN", raising=False)
    monkeypatch.setenv("FXAPK_ECAPTURE_SHA256", pinned)
    monkeypatch.setattr(device, "has_device", lambda: (_ for _ in ()).throw(AssertionError("redundant has_device")))
    monkeypatch.setattr(provision, "device_abi", lambda s=None: (_ for _ in ()).throw(AssertionError("redundant device_abi")))
    monkeypatch.setattr(D, "_device_is_rooted", lambda s=None: (_ for _ in ()).throw(AssertionError("redundant _device_is_rooted")))
    monkeypatch.setattr(
        provision, "_adb_root_shell",
        lambda cmd, serial=None: cmd == capability_probe.ecapture_remote_sha256_cmd(pinned),
    )

    res = D.run(profile="full", auto_fix=False)
    ec_item = next(it for it in res["items"] if it["name"] == D._NAME_ECAPTURE)
    assert ec_item["ok"] is True


# ---------------------------------------------------------------------------
# 8. Codex Astra 6.3 PR-4 regression tests (#1..#6, #9..#14)
# ---------------------------------------------------------------------------


def test_ecapture_uid_fail_closed_and_pid_narrowing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-4 #1: 0 UIDs or ambiguous >1 UIDs must fail closed; active PID can narrow."""
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(capture, "_find_or_push_ecapture", lambda serial=None, **_k: "/data/local/tmp/ecapture")
    monkeypatch.setattr(capture, "_discover_ecapture_libssl", lambda pkg, serial=None: "")
    launched: list[str] = []
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (launched.append(cmd), True)[1])

    # 0 UIDs -> fail closed, zero launch
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ())
    rec0: dict[str, Any] = {}
    assert capture._start_ecapture("com.example.app", tmp_path, "dev1", receipt=rec0) is None
    assert rec0["reason"] == "target_uid_unresolved" and "warning" in rec0
    assert launched == []

    # 2 UIDs, no PID and pidof returns empty -> fail closed, NEVER pick uids[0]
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10100", "99910100"))
    monkeypatch.setattr(capture, "_adb_capture", lambda args, serial=None: "")
    rec2: dict[str, Any] = {}
    assert capture._start_ecapture("com.example.app", tmp_path, "dev1", receipt=rec2) is None
    assert rec2["reason"] == "target_uid_ambiguous"
    assert rec2["candidate_uids"] == ["10100", "99910100"]
    assert launched == []

    # 2 UIDs, active PID points to unrelated UID -> still fail closed
    monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None: "Uid:\t2000\t2000\t2000\t2000\n")
    rec_bad: dict[str, Any] = {}
    assert capture._start_ecapture("com.example.app", tmp_path, "dev1", observed_pid=4321, receipt=rec_bad) is None
    assert rec_bad["reason"] == "target_uid_ambiguous"
    assert launched == []

    # 2 UIDs, active PID resolves to 99910100 -> succeeds with --uid 99910100
    monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None: "Uid:\t99910100\t99910100\n")
    h = capture._start_ecapture("com.example.app", tmp_path, "dev1", observed_pid=4321)
    assert h is not None and h.uid == "99910100"
    assert any("--uid 99910100" in c for c in launched)


def test_ecapture_trusted_binary_identity_precedence_and_verification(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-4 #2: FXAPK_ECAPTURE_BIN overrides unverified remote & checks sha256; else FXAPK_ECAPTURE_SHA256 required."""
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.delenv("FXAPK_ECAPTURE_BIN", raising=False)
    monkeypatch.delenv("FXAPK_ECAPTURE_SHA256", raising=False)

    # Priority 2 without SHA256: pre-existing executable /data/local/tmp/ecapture is rejected
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: cmd == capability_probe.ECAPTURE_REMOTE_CHECK_CMD)
    rec: dict[str, Any] = {}
    assert capture._find_or_push_ecapture("dev1", receipt=rec) is None
    assert rec["reason"] == "unverified_binary"
    assert "FXAPK_ECAPTURE_BIN" in rec["warning"] and "FXAPK_ECAPTURE_SHA256" in rec["warning"]

    # Invalid FXAPK_ECAPTURE_SHA256 (not 64-hex) -> rejected
    monkeypatch.setenv("FXAPK_ECAPTURE_SHA256", "not-a-sha256")
    rec_inv: dict[str, Any] = {}
    assert capture._find_or_push_ecapture("dev1", receipt=rec_inv) is None
    assert rec_inv["reason"] == "invalid_ecapture_sha256"
    monkeypatch.delenv("FXAPK_ECAPTURE_SHA256", raising=False)

    # Priority 1: FXAPK_ECAPTURE_BIN uploads to .upload, seals as root-owned 0700 per-run path, leaves shared path untouched
    host_bin = tmp_path / "ecapture_arm64"
    elf_bytes = _valid_arm64_elf(3) + b"\x90" * 32
    host_bin.write_bytes(elf_bytes)
    host_sha = hashlib.sha256(elf_bytes).hexdigest()
    monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(host_bin))

    pushed: list[list[str]] = []
    root_log: list[str] = []

    def _fake_adb(args: list[str], serial: str | None = None) -> bool:
        pushed.append(list(args))
        return True

    def _fake_root(cmd: str, serial: str | None = None) -> bool:
        root_log.append(cmd)
        return True

    monkeypatch.setattr(capture, "_adb", _fake_adb)
    monkeypatch.setattr(provision, "_adb_root_shell", _fake_root)
    rec_ok: dict[str, Any] = {}
    run_bin = capture._find_or_push_ecapture("dev1", receipt=rec_ok)
    assert run_bin is not None
    assert re.fullmatch(r"/data/local/tmp/fxapk_ecap_bin_default_[0-9a-f]{16}", run_bin)
    assert rec_ok["verified_sha256"] == host_sha and rec_ok["remote_bin"] == run_bin
    assert pushed == [["push", str(host_bin), f"{run_bin}.upload"]]
    assert any("set -C; cat --" in c and "chown 0:0" in c and "chmod 0700" in c for c in root_log)
    assert any(cmd == capability_probe.ecapture_remote_sha256_cmd(host_sha, run_bin) for cmd in root_log)
    assert all("/data/local/tmp/ecapture" not in c for c in root_log)

    # Rejects attempts to target the shared mutable path directly
    rec_shared: dict[str, Any] = {}
    assert capture._find_or_push_ecapture("dev1", receipt=rec_shared, remote_bin="/data/local/tmp/ecapture") is None
    assert rec_shared["reason"] == "invalid_remote_bin"

    # Per-run sha256sum mismatch -> rejected, ONLY per-run files removed (without '; true'), shared path untouched
    removed: list[str] = []
    mm_uploads: list[str] = []
    monkeypatch.setattr(capture, "_adb", lambda args, serial=None: (mm_uploads.append(args[2]), True)[1])

    def _fail_verify(cmd: str, serial: str | None = None) -> bool:
        if "sha256sum" in cmd:
            return False
        if "rm -f --" in cmd and "set -C" not in cmd:
            removed.append(cmd)
        return True

    monkeypatch.setattr(provision, "_adb_root_shell", _fail_verify)
    rec_mm: dict[str, Any] = {}
    assert capture._find_or_push_ecapture("dev1", receipt=rec_mm) is None
    assert rec_mm["reason"] == "remote_sha256_mismatch"
    assert len(mm_uploads) == 1
    assert any(mm_uploads[0] in c and not c.endswith("; true") and "[ ! -e" in c for c in removed)
    assert all("/data/local/tmp/ecapture" not in c for c in removed)


def test_auto_pass1_bypass_skips_when_frida_instrumentation_not_requested(tmp_path: Path) -> None:
    """PR-4 #3: explicit ecapture (frida_instrumentation_requested=False) does not trigger false Pass-2 bypass."""
    healthy_ecap = {
        "endpoint_total": 3,
        "capture_signals": {
            "frida_instrumentation_requested": False,
            "hook_ready_status": "none",
            "frida_retreated": False,
            "quality": {"business_candidate_count": 2, "target_attributed_count": 1},
        },
    }
    suggests, _ = auto._evaluate_pass1_bypass(STATUS_DONE, healthy_ecap, three_rounds=False, round_records=[])
    assert suggests is False

    # Same payload with frida_instrumentation_requested=True (or omitted) triggers bypass recommendation
    with_frida = {**healthy_ecap, "capture_signals": {**healthy_ecap["capture_signals"], "frida_instrumentation_requested": True}}
    assert auto._evaluate_pass1_bypass(STATUS_DONE, with_frida, three_rounds=False, round_records=[])[0] is True

    # Three-round probe round (both done and error) respects frida_instrumentation_requested=False
    probe_report = tmp_path / "probe_rr.json"
    probe_report.write_text(json.dumps(healthy_ecap), encoding="utf-8")
    for p_status in (STATUS_DONE, STATUS_ERROR):
        s3, _ = auto._evaluate_pass1_bypass(
            STATUS_DONE, healthy_ecap, three_rounds=True,
            round_records=[{"kind": "probe", "status": p_status, "runtime_report_path": str(probe_report)}],
        )
        assert s3 is False


def test_capture_early_mitm_exit_does_not_raise_unbound_local(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-4 #4: early mitmdump exit with frida=True returns structured error instead of UnboundLocalError."""
    monkeypatch.setattr(capture, "_proxy_startup_notice", lambda serial=None: "")
    monkeypatch.setattr(capture, "_device_cleanup_serial", lambda serial=None: "dev1")
    monkeypatch.setattr(provision, "ensure_mitm_ca", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(capture, "_check_frida_version_match", lambda serial=None, *, receipt: (True, ""))
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (True, {}))
    monkeypatch.setattr(capture, "_adb_reverse", lambda serial=None: True)
    monkeypatch.setattr(capture, "_reverse_destination", lambda serial=None: (True, f"tcp:{capture._PROXY_PORT}"))
    monkeypatch.setattr(capture, "_adb_remove_reverse", lambda serial=None: "removed")
    monkeypatch.setattr(capture, "_read_proc_stderr", lambda proc: "port in use")
    monkeypatch.setattr(capture, "_terminate", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_start_mitmdump", lambda flows_file: types.SimpleNamespace(poll=lambda: 1))

    res = capture._capture(
        "com.example.app", tmp_path, 5, "dev1",
        mitm=True, floor=False, frida=True, ecapture=False, tls_backend="frida", webview_cdp=False,
    )
    assert res["status"] == STATUS_ERROR
    assert res["capture_signals"]["tls_unpinning_requested"] is True
    assert res["capture_signals"]["frida_instrumentation_requested"] is True


def test_ecapture_stop_unverified_cleanup_and_0600_stream_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-4 #5 & #6: missing/mismatched PID reports unverified cleanup with zero kills; pull fallback streams via exec-out."""
    monkeypatch.setattr(capture, "_wait", lambda _s: None)
    monkeypatch.setattr(capture, "_adb_pull_to", lambda remote, tmp, serial=None: False)

    orig_stream = capture._adb_root_stream_file
    for state_name in ("missing", "mismatched"):
        cmds: list[str] = []
        monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None, _s=state_name: f"FXAPK_ECAP={_s}\n")
        monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None, _c=cmds: (_c.append(cmd), True)[1])
        monkeypatch.setattr(capture, "_adb_root_stream_file", lambda remote, tmp, serial=None: False)
        h = capture._EcaptureHandle(
            remote_pcapng="/data/local/tmp/fxapk_ecap_default_abcdef0123456789.pcapng",
            pid_path="/data/local/tmp/fxapk_ecap_default_abcdef0123456789.pid",
            serial="dev1",
        )
        assert capture._stop_ecapture(h, tmp_path / state_name) == (None, None)
        assert h.cleanup_verified is False
        assert h.cleanup_warnings
        assert not any("kill " in c or "pkill" in c or "chmod 644" in c or "rm -f" in c for c in cmds)
        assert any(h.pid_path in w for w in h.cleanup_warnings)

    # Pull fails -> root exec-out streams secret-bearing pcapng without chmod 644, verified via size+sha256
    monkeypatch.setattr(capture, "_adb_root_stream_file", orig_stream)
    out_stream = tmp_path / "stream_ok"
    out_stream.mkdir()
    key_line = b"CLIENT_RANDOM 1122 3344\n"
    blob = _pcapng_shb("<") + _pcapng_idb("<") + _pcapng_dsb(key_line, endian="<")
    blob_sha = hashlib.sha256(blob).hexdigest()
    stream_cmds: list[list[str]] = []
    root_cmds: list[str] = []
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(device, "probe_root_su_mode", lambda serial=None: "su_0_sh")
    monkeypatch.setattr(
        capture, "_adb_root_capture",
        lambda cmd, serial=None: (
            f"FXAPK_SIZE={len(blob)}\nFXAPK_SHA256={blob_sha}\n"
            if "FXAPK_SIZE=" in cmd
            else "FXAPK_ECAP=exited\n"
        ),
    )
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (root_cmds.append(cmd), True)[1])

    def _fake_subproc_run(args: list[str], **kw: Any) -> Any:
        stream_cmds.append(list(args))
        kw["stdout"].write(blob)
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(capture.subprocess, "run", _fake_subproc_run)
    h_ok = capture._EcaptureHandle(
        remote_pcapng="/data/local/tmp/fxapk_ecap_default_1111222233334444.pcapng",
        pid_path="/data/local/tmp/fxapk_ecap_default_1111222233334444.pid",
        serial="dev1",
    )
    local_pcap, keylog_path = capture._stop_ecapture(h_ok, out_stream)
    assert local_pcap == out_stream / "ecapture.pcapng" and local_pcap.read_bytes() == blob
    assert keylog_path == out_stream / "tls.keys"
    assert h_ok.cleanup_verified is True
    assert stream_cmds and "exec-out" in stream_cmds[0] and "cat --" in " ".join(stream_cmds[0])
    assert all("chmod" not in c for c in root_cmds)


def test_tshark_decrypt_filters_require_tls_or_quic_transport(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-4 #7: decrypted HTTP/credential filters require (tls || quic) && ... and cleartext excludes them."""
    monkeypatch.setattr(tshark_backend.tools.shutil, "which", lambda _n: "/usr/bin/tshark")
    kl = tmp_path / "tls.keys"
    kl.write_text("CLIENT_RANDOM aa bb\n", encoding="utf-8")
    filters: list[str] = []

    def _fake_run(cmd: list[str], **kw: Any) -> Any:
        filters.append(cmd[cmd.index("-Y") + 1])
        return types.SimpleNamespace(returncode=2)  # trigger H1/H2 and ssl fallbacks too

    monkeypatch.setattr(tshark_backend.subprocess, "run", _fake_run)
    tshark_backend.extract_http("cap.pcapng")
    assert filters[0] == "http.request && !(tls || quic)"

    filters.clear()
    tshark_backend.extract_decrypted_http("cap.pcapng", str(kl))
    assert filters[0].startswith("(tls || quic) && (")
    assert filters[1].startswith("tls && (")
    assert filters[2].startswith("ssl && (")

    filters.clear()
    tshark_backend.extract_decrypted_credentials("cap.pcapng", str(kl))
    assert filters[0].startswith("(tls || quic) && (")
    assert filters[1].startswith("tls && (")
    assert filters[2].startswith("ssl && (")


def test_append_tls_keylog_preserves_existing_file_when_full_or_oversize(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-4 #8: existing tls.keys >= limit or without room for a full new line stays untouched with warning."""
    monkeypatch.setattr(capture, "_TLS_KEYLOG_MAX_BYTES", 64)
    dest = tmp_path / "tls.keys"

    # Oversize existing (> limit) -> untouched
    oversize = b"CLIENT_RANDOM " + b"a" * 80 + b"\n"
    dest.write_bytes(oversize)
    rec_over: dict[str, Any] = {}
    assert capture._append_tls_keylog(tmp_path, b"CLIENT_RANDOM 1 2\n", receipt=rec_over) is None
    assert dest.read_bytes() == oversize
    assert rec_over["status"] == "capacity_full" and rec_over["truncated"] is True

    # Exact limit -> untouched
    exact = b"x" * 63 + b"\n"
    dest.write_bytes(exact)
    rec_eq: dict[str, Any] = {}
    assert capture._append_tls_keylog(tmp_path, b"CLIENT_RANDOM 1 2\n", receipt=rec_eq) is None
    assert dest.read_bytes() == exact
    assert rec_eq["status"] == "capacity_full"

    # Nearly full (no room for a single new line) -> untouched
    near = b"y" * 58 + b"\n"
    dest.write_bytes(near)
    rec_near: dict[str, Any] = {}
    assert capture._append_tls_keylog(tmp_path, b"CLIENT_RANDOM 1 2\n", receipt=rec_near) is None
    assert dest.read_bytes() == near
    assert rec_near["status"] == "capacity_full"

    # Partial fit: 1st line fits, 2nd dropped -> preserves existing + 1st line, reports truncated
    base = b"CLIENT_RANDOM 0 0\n"  # 18 bytes
    line1 = b"CLIENT_RANDOM 1 1\n"  # 18 bytes (total 36 <= 64)
    line2 = b"CLIENT_RANDOM " + b"z" * 40 + b"\n"  # 55 bytes (would exceed 64)
    dest.write_bytes(base)
    rec_part: dict[str, Any] = {}
    assert capture._append_tls_keylog(tmp_path, line1 + line2, receipt=rec_part) == dest
    assert dest.read_bytes() == base + line1
    assert rec_part["status"] == "truncated" and rec_part["truncated"] is True


def test_ecapture_serial_pinning_and_unique_per_run_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-4 #9 & #10: eCapture declines unresolved serial, pins cleanup_serial, and uses unique per-run nonce."""
    # Direct unresolved serial -> fail closed
    rec: dict[str, Any] = {}
    assert capture._start_ecapture("com.example.app", tmp_path, None, receipt=rec) is None
    assert rec["reason"] == "serial_unresolved"

    pb: list[str] = []
    warns: list[str] = []
    rec_m: dict[str, Any] = {}
    assert capture._maybe_start_ecapture(
        "com.example.app", tmp_path, None,
        pass_tag="", observed_pid=None, tls_backend="ecapture",
        playbook=pb, warnings=warns, receipt=rec_m,
    ) is None
    assert rec_m["reason"] == "serial_unresolved" and warns

    # Unique per-run paths for repeated starts with same pass_tag
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(capture, "_find_or_push_ecapture", lambda serial=None, **_k: "/data/local/tmp/ecapture")
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10042",))
    monkeypatch.setattr(capture, "_discover_ecapture_libssl", lambda pkg, serial=None: "")
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: True)
    h1 = capture._start_ecapture("com.example.app", tmp_path, "resolved-dev", pass_tag="pass1")
    h2 = capture._start_ecapture("com.example.app", tmp_path, "resolved-dev", pass_tag="pass1")
    assert h1 is not None and h2 is not None
    assert h1.serial == "resolved-dev" and h2.serial == "resolved-dev"
    assert h1.remote_pcapng != h2.remote_pcapng
    assert h1.pid_path != h2.pid_path
    assert re.fullmatch(r"/data/local/tmp/fxapk_ecap_pass1_[0-9a-f]{16}\.pcapng", h1.remote_pcapng)

    # _capture(serial=None) forwards resolved cleanup_serial into _maybe_start_ecapture
    seen_serials: list[str | None] = []
    monkeypatch.setattr(capture, "_proxy_startup_notice", lambda serial=None: "")
    monkeypatch.setattr(capture, "_device_cleanup_serial", lambda serial=None: "pinned-99")
    monkeypatch.setattr(capture, "_check_frida_version_match", lambda serial=None, *, receipt: (True, ""))
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_wait", lambda _s: None)
    monkeypatch.setattr(capture, "_SocketSampler", lambda *a, **k: types.SimpleNamespace(start=lambda: None, stop=lambda: None))
    monkeypatch.setattr(capture, "_start_ecapture", lambda pkg, out, ser=None, **k: (seen_serials.append(ser), None)[1])
    out_pin = tmp_path / "pin_wire"
    out_pin.mkdir()
    capture._capture("com.example.app", out_pin, 1, None, mitm=False, floor=False, frida=False, ecapture=True, tls_backend="ecapture", webview_cdp=False)
    assert seen_serials == ["pinned-99"]


def test_ecapture_only_flows_reconciled_and_credentials_deduplicated(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-4 #11 & #12: eCapture-only flows merge without double-counting; overlapping decrypted creds count once."""
    from fxapk.dynamic import pcap_ingest

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    shared_out = pcap_ingest.Flow("tcp", "10.0.0.5", 50000, "198.51.100.1", 443, packets=5, bytes_=500, payload_bytes=200, first_ts=10.0, last_ts=12.0)
    shared_out_ec = pcap_ingest.Flow("tcp", "10.0.0.5", 50000, "198.51.100.1", 443, packets=5, bytes_=500, payload_bytes=200, first_ts=9.0, last_ts=13.0, sni={"shared.example.test"})
    ec_only_out = pcap_ingest.Flow("tcp", "10.0.0.5", 50001, "198.51.100.2", 443, packets=3, bytes_=300, payload_bytes=120, first_ts=11.0, last_ts=12.0)
    ec_only_in = pcap_ingest.Flow("tcp", "198.51.100.2", 443, "10.0.0.5", 50001, packets=4, bytes_=400, payload_bytes=240, first_ts=11.5, last_ts=12.5)

    floor_sum = pcap_ingest.PcapSummary(flows=[shared_out], parse_status="ok")
    ec_sum = pcap_ingest.PcapSummary(flows=[shared_out_ec, ec_only_out, ec_only_in], parse_status="ok")
    merged = capture._merge_pcap_summaries(floor_sum, ec_sum)
    assert sum(f.packets for f in merged.flows) == 12  # 5 (not 10!) + 3 + 4
    remotes = {f"{r.proto}/{r.ip}:{r.port}": r for r in pcap_ingest.remote_endpoints(merged)}
    assert "tcp/198.51.100.1:443" in remotes and remotes["tcp/198.51.100.1:443"].sni == {"shared.example.test"}
    assert "tcp/198.51.100.2:443" in remotes and remotes["tcp/198.51.100.2:443"].state == pcap_ingest.STATE_ESTABLISHED

    # Failed floor summary still preserves parse_status while including eCapture-only flows
    failed_merged = capture._merge_pcap_summaries(pcap_ingest.PcapSummary(flows=[], parse_status="parse_error"), ec_sum)
    assert failed_merged.parse_status == "parse_error"
    assert len(failed_merged.flows) == 3

    # UID attribution denies eCapture-only 198.51.100.2 -> downgraded to runtime-derived
    eps = pcap_ingest.to_runtime_endpoints(merged)
    app_attr = {
        "tcp/198.51.100.1:443": {"is_target_app": True, "attribution": "confirmed"},
        "tcp/198.51.100.2:443": {"is_target_app": False, "attribution": "other_uid"},
    }
    capture._annotate_runtime_endpoints(eps, merged, app_attr)
    ep2 = next(e for e in eps if e.value == "198.51.100.2")
    assert ep2.evidences[0].source == pcap_ingest.RUNTIME_UNATTRIBUTED_SOURCE

    qual = capture._build_capture_quality(merged, [], app_attr, channel_ready=True)
    assert qual["packet_count"] == 12
    assert qual["target_attributed_count"] == 1

    # Decrypted credential overlap dedup across floor.pcap and ecapture.pcapng (requires packet-level meta + overlap)
    meta_a = {"epoch": 1700000100.95, "transport": "tcp", "src_ip": "10.0.0.5", "dst_ip": "198.51.100.1", "src_port": 50000, "dst_port": 443}
    meta_a_ec = {"epoch": 1700000101.05, "transport": "tcp", "src_ip": "10.0.0.5", "dst_ip": "198.51.100.1", "src_port": 50000, "dst_port": 443}
    meta_b = {"epoch": 1700000102.0, "transport": "tcp", "src_ip": "10.0.0.5", "dst_ip": "198.51.100.1", "src_port": 50000, "dst_port": 443}
    req_a = {
        "source": "tls-decrypted", "url": "https://api.example.test/login", "method": "POST",
        "headers": {"Authorization": "Bearer synth_tok_alpha_0001"}, "_capture_meta": meta_a,
    }
    req_a_ec = {**req_a, "_capture_meta": meta_a_ec}
    req_b = {
        "source": "tls-decrypted", "url": "https://api.example.test/login", "method": "POST",
        "headers": {"Authorization": "Bearer synth_tok_beta_0002"}, "_capture_meta": meta_b,
    }
    by_pcap = {
        str(tmp_path / "floor.pcap"): [req_a, req_a],
        str(tmp_path / "ecapture.pcapng"): [req_a_ec, req_a_ec, req_b],
    }
    fake_tshark = types.SimpleNamespace(extract_decrypted_credentials=lambda p, _kl: by_pcap[p])
    events: list[dict[str, Any]] = []
    committed: dict[str, list[tuple[float, tuple[float, float] | None]]] = {}
    c1 = capture._collect_decrypted_credentials(
        tmp_path / "floor.pcap", tmp_path / "tls.keys", events, committed, fake_tshark,
        file_window=(1700000090.0, 1700000110.0),
    )
    c2 = capture._collect_decrypted_credentials(
        tmp_path / "ecapture.pcapng", tmp_path / "tls.keys", events, committed, fake_tshark,
        file_window=(1700000095.0, 1700000115.0),
    )
    assert (c1, c2) == (2, 1)
    assert len(events) == 3
    assert all("_capture_meta" not in ev for ev in events)


# ---------------------------------------------------------------------------
# 9. Codex Astra 6.3 Slice C re-review regressions (Items 1, 3, 4, 5, 8, 9, 10, 11)
# ---------------------------------------------------------------------------


def test_bidirectional_evidence_requires_same_attributed_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Re-review #1: cross-port inbound-only floor + outbound-only eCapture never promotes partial to complete."""
    from fxapk.dynamic import pcap_ingest, socket_attr

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    entry_50000 = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=50000,
        remote_ip="198.51.100.1", remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=1234, first_ts=10.0, last_ts=12.0,
    )
    table = socket_attr.UidSockets(
        entries=[entry_50000],
        by_remote={("198.51.100.1", 443): [entry_50000]},
        by_conn={("tcp", 50000, "198.51.100.1", 443): [entry_50000]},
        target_uid=10100,
    )

    # A) Exact Codex repro: floor inbound-only port 50500 + eCapture outbound-only port 50000
    floor_sum = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.1", 443, "10.0.0.5", 50500, packets=2, payload_bytes=120, first_ts=10.0, last_ts=11.0),
    ])
    ec_sum = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50000, "198.51.100.1", 443, packets=2, payload_bytes=100, first_ts=10.5, last_ts=11.5),
    ])
    merged = capture._merge_pcap_summaries(floor_sum, ec_sum)
    app_attr = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(merged), table)
    q_with_tbl = capture._build_capture_quality(merged, [], app_attr, channel_ready=True, snapshot_table=table)
    q_no_tbl = capture._build_capture_quality(merged, [], app_attr, channel_ready=True)
    assert q_with_tbl["dynamic_status"] == "partial" and q_with_tbl["bidirectional_floor_count"] == 0
    assert q_no_tbl["dynamic_status"] == "partial" and q_no_tbl["bidirectional_floor_count"] == 0
    assert q_with_tbl["bidirectional_target_count"] == 0

    # B) Unattributed bidirectional port 50500 + target outbound-only port 50000 -> rejected when snapshot_table given
    floor_bidir_50500 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50500, "198.51.100.1", 443, packets=1, payload_bytes=50, first_ts=10.0, last_ts=10.5),
        pcap_ingest.Flow("tcp", "198.51.100.1", 443, "10.0.0.5", 50500, packets=2, payload_bytes=120, first_ts=10.5, last_ts=11.0),
    ])
    merged_b = capture._merge_pcap_summaries(floor_bidir_50500, ec_sum)
    attr_b = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(merged_b), table)
    q_b = capture._build_capture_quality(merged_b, [], attr_b, channel_ready=True, snapshot_table=table)
    assert q_b["dynamic_status"] == "partial" and q_b["bidirectional_floor_count"] == 0

    # C) Cross-file split (port 50000 out in eCapture + port 50000 in in floor) is NEVER stitched -> partial
    floor_in_50000 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.1", 443, "10.0.0.5", 50000, packets=2, payload_bytes=120, first_ts=10.6, last_ts=11.6),
    ])
    merged_c = capture._merge_pcap_summaries(floor_in_50000, ec_sum)
    attr_c = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(merged_c), table)
    q_c = capture._build_capture_quality(merged_c, [], attr_c, channel_ready=True, snapshot_table=table)
    assert q_c["dynamic_status"] == "partial" and q_c["bidirectional_floor_count"] == 0

    # D) Same-file bidirectional (both out and in inside eCapture on port 50000) -> complete
    ec_bidir_50000 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50000, "198.51.100.1", 443, packets=2, payload_bytes=100, first_ts=10.5, last_ts=11.5),
        pcap_ingest.Flow("tcp", "198.51.100.1", 443, "10.0.0.5", 50000, packets=2, payload_bytes=120, first_ts=10.6, last_ts=11.6),
    ])
    merged_d = capture._merge_pcap_summaries(floor_sum, ec_bidir_50000)
    attr_d = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(merged_d), table)
    q_d = capture._build_capture_quality(merged_d, [], attr_d, channel_ready=True, snapshot_table=table)
    assert q_d["dynamic_status"] == "complete" and q_d["bidirectional_floor_count"] == 1


def test_ecapture_stop_retains_pidfile_when_exit_unverified_and_rejects_incomplete_pull(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Re-review #3 & #4: re-probe termination after escalation; verify length/sha256 before replace/delete."""
    monkeypatch.setattr(capture, "_wait", lambda _s: None)
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(capture, "_adb_pull_to", lambda remote, tmp, serial=None: False)

    # A) Process remains owned after escalation -> cleanup_verified=False, pidfile & remote pcapng kept
    cmds_alive: list[str] = []
    probes_alive = iter(["FXAPK_ECAP=owned\n", "FXAPK_ECAP=owned\n"])
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (cmds_alive.append(cmd), True)[1])
    monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None: next(probes_alive))
    monkeypatch.setattr(capture, "_adb_root_stream_file", lambda remote, tmp, serial=None: False)
    h_alive = capture._EcaptureHandle(
        remote_pcapng="/data/local/tmp/fxapk_ecap_default_aaaa1111bbbb2222.pcapng",
        pid_path="/data/local/tmp/fxapk_ecap_default_aaaa1111bbbb2222.pid",
        serial="dev1",
    )
    assert capture._stop_ecapture(h_alive, tmp_path / "alive") == (None, None)
    assert h_alive.cleanup_verified is False
    assert not any("rm -f" in c for c in cmds_alive)
    assert any(h_alive.pid_path in w for w in h_alive.cleanup_warnings)

    # A2) Process stays alive even though pull succeeds -> remote pcapng & pidfile MUST still be retained
    out_alive_pull = tmp_path / "alive_pull"
    out_alive_pull.mkdir()
    full_blob = _pcapng_shb("<") + _pcapng_idb("<") + _pcapng_dsb(b"CLIENT_RANDOM 11 22\n", endian="<")
    full_sha = hashlib.sha256(full_blob).hexdigest()
    cmds_ap: list[str] = []
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (cmds_ap.append(cmd), True)[1])
    monkeypatch.setattr(
        capture, "_adb_root_stream_file",
        lambda remote, tmp, serial=None: (tmp.write_bytes(full_blob), True)[1],
    )
    monkeypatch.setattr(
        capture, "_adb_root_capture",
        lambda cmd, serial=None: (
            f"FXAPK_SIZE={len(full_blob)}\nFXAPK_SHA256={full_sha}\n"
            if "FXAPK_SIZE=" in cmd
            else "FXAPK_ECAP=owned\n"
        ),
    )
    h_ap = capture._EcaptureHandle(
        remote_pcapng="/data/local/tmp/fxapk_ecap_default_aaaa9999bbbb8888.pcapng",
        pid_path="/data/local/tmp/fxapk_ecap_default_aaaa9999bbbb8888.pid",
        serial="dev1",
    )
    got_ap, _ = capture._stop_ecapture(h_ap, out_alive_pull)
    assert got_ap == out_alive_pull / "ecapture.pcapng" and h_ap.cleanup_verified is False
    assert not any("rm -f" in c for c in cmds_ap)

    # B) Truncated exec-out stream with valid SHB header -> rejected, existing local & remote untouched
    out_trunc = tmp_path / "trunc"
    out_trunc.mkdir()
    existing_local = out_trunc / "ecapture.pcapng"
    existing_local.write_bytes(b"PRIOR_LOCAL_CAPTURE")
    truncated_blob = _pcapng_shb("<")  # 28 bytes, passes _floor_pcap_valid!
    assert len(truncated_blob) < len(full_blob)
    cmds_trunc: list[str] = []
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (cmds_trunc.append(cmd), True)[1])
    monkeypatch.setattr(
        capture, "_adb_root_stream_file",
        lambda remote, tmp, serial=None: (tmp.write_bytes(truncated_blob), True)[1],
    )
    monkeypatch.setattr(
        capture, "_adb_root_capture",
        lambda cmd, serial=None: (
            f"FXAPK_SIZE={len(full_blob)}\nFXAPK_SHA256={hashlib.sha256(full_blob).hexdigest()}\n"
            if "FXAPK_SIZE=" in cmd
            else "FXAPK_ECAP=exited\n"
        ),
    )
    h_trunc = capture._EcaptureHandle(
        remote_pcapng="/data/local/tmp/fxapk_ecap_default_cccc3333dddd4444.pcapng",
        pid_path="/data/local/tmp/fxapk_ecap_default_cccc3333dddd4444.pid",
        serial="dev1",
    )
    assert capture._stop_ecapture(h_trunc, out_trunc) == (None, None)
    assert existing_local.read_bytes() == b"PRIOR_LOCAL_CAPTURE"
    assert not any(h_trunc.remote_pcapng in c for c in cmds_trunc)
    assert any("长度/SHA-256" in w for w in h_trunc.cleanup_warnings)

    # C) Unconfirmable remote integrity (neither size nor sha256) -> fail closed
    cmds_none: list[str] = []
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (cmds_none.append(cmd), True)[1])
    monkeypatch.setattr(
        capture, "_adb_root_stream_file",
        lambda remote, tmp, serial=None: (tmp.write_bytes(full_blob), True)[1],
    )
    monkeypatch.setattr(
        capture, "_adb_root_capture",
        lambda cmd, serial=None: "" if "FXAPK_SIZE=" in cmd else "FXAPK_ECAP=exited\n",
    )
    assert capture._stop_ecapture(h_trunc, out_trunc) == (None, None)
    assert not any(h_trunc.remote_pcapng in c for c in cmds_none)

    # D) Size-only fallback (sha256sum unavailable) with exact length -> accepted
    monkeypatch.setattr(
        capture, "_adb_root_capture",
        lambda cmd, serial=None: (
            f"FXAPK_SIZE={len(full_blob)}\n" if "FXAPK_SIZE=" in cmd else "FXAPK_ECAP=exited\n"
        ),
    )
    got_local, _ = capture._stop_ecapture(h_trunc, out_trunc)
    assert got_local == existing_local and got_local.read_bytes() == full_blob


def test_ecapture_preserves_existing_binary_on_push_failure_and_startup_cleanup_unverified(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Re-review #3 & #5: failed push/chmod/mv preserves /data/local/tmp/ecapture; unverified launch cleanup retains pid."""
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.delenv("FXAPK_ECAPTURE_SHA256", raising=False)
    host_bin = tmp_path / "ecapture_new"
    host_bin.write_bytes(_valid_arm64_elf(3) + b"\x01" * 16)
    monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(host_bin))

    cmds: list[str] = []
    monkeypatch.setattr(capture, "_adb", lambda args, serial=None: False)
    monkeypatch.setattr(
        provision, "_adb_root_shell",
        lambda cmd, serial=None: (cmds.append(cmd), "sha256sum" not in cmd)[1],
    )
    rec: dict[str, Any] = {}
    assert capture._find_or_push_ecapture("dev1", receipt=rec) is None
    assert rec["reason"] == "push_failed"
    assert not any("/data/local/tmp/ecapture" in c for c in cmds)

    # Startup failure where post-cleanup probe still reports owned -> receipt records cleanup_verified=False, no rm
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(capture, "_find_or_push_ecapture", lambda serial=None, **_k: "/data/local/tmp/ecapture")
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10001",))
    monkeypatch.setattr(capture, "_discover_ecapture_libssl", lambda pkg, serial=None: "")
    start_cmds: list[str] = []
    monkeypatch.setattr(
        provision, "_adb_root_shell",
        lambda cmd, serial=None: (start_cmds.append(cmd), "nohup" not in cmd)[1],
    )
    monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None: "FXAPK_ECAP=owned\n")
    srec: dict[str, Any] = {}
    assert capture._start_ecapture("com.example.app", tmp_path, "dev1", receipt=srec) is None
    assert srec["reason"] == "launch_failed" and srec["cleanup_verified"] is False
    assert srec["pid_path"].endswith(".pid")
    assert not any("rm -f" in c and "nohup" not in c for c in start_cmds)


def test_ecapture_live_pidof_disambiguation_and_cred_overlap_guards(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Re-review #8 & #9: unique live pidof+cmdline narrows multi-UID; creds without proven overlap stay separate."""
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(capture, "_find_or_push_ecapture", lambda serial=None, **_k: "/data/local/tmp/ecapture")
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10100", "99910100"))
    monkeypatch.setattr(capture, "_discover_ecapture_libssl", lambda pkg, serial=None: "")
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: True)

    # 1) Multiple PIDs -> fail closed
    monkeypatch.setattr(capture, "_adb_capture", lambda args, serial=None: "1234 5678\n")
    assert capture._start_ecapture("com.example.app", tmp_path, "dev1") is None

    # 2) Single PID whose cmdline is wrong -> fail closed
    monkeypatch.setattr(capture, "_adb_capture", lambda args, serial=None: "1234\n")
    monkeypatch.setattr(
        capture, "_adb_root_capture",
        lambda cmd, serial=None: "com.other.app\x00" if "cmdline" in cmd else "Uid:\t99910100\n",
    )
    assert capture._start_ecapture("com.example.app", tmp_path, "dev1") is None

    # 3) Single PID whose cmdline matches package -> narrows to 99910100
    monkeypatch.setattr(
        capture, "_adb_root_capture",
        lambda cmd, serial=None: "com.example.app\x00" if "cmdline" in cmd else "Uid:\t99910100\n",
    )
    h = capture._start_ecapture("com.example.app", tmp_path, "dev1")
    assert h is not None and h.uid == "99910100"

    # 4) Credential TSV with 9 appended meta cols (19-col H12 and 24-col H3)
    h12_meta = "\t".join([
        "api.example.test", "", "GET", "", "/poll", "", "Bearer synth_tok_1", "", "", "",
        "1700000200.25", "10.0.0.5", "", "198.51.100.9", "", "51234", "", "443", "",
    ])
    parsed = tshark_backend.parse_decrypted_credentials(h12_meta)
    assert len(parsed) == 1
    assert parsed[0]["_capture_meta"] == {
        "epoch": 1700000200.25, "transport": "tcp", "src_ip": "10.0.0.5",
        "dst_ip": "198.51.100.9", "src_port": 51234, "dst_port": 443,
    }
    h3_meta = "\t".join([
        "", "", "", "", "", "", "", "", "", "",
        "q.example.test", "POST", "/h3", "Bearer synth_tok_2", "",
        "1700000201.5", "", "2001:db8::5", "", "2001:db8::9", "", "51236", "", "443",
    ])
    parsed_h3 = tshark_backend.parse_decrypted_credentials(h3_meta)
    assert len(parsed_h3) == 1 and parsed_h3[0]["_capture_meta"] == {
        "epoch": 1700000201.5, "transport": "udp", "src_ip": "2001:db8::5",
        "dst_ip": "2001:db8::9", "src_port": 51236, "dst_port": 443,
    }
    # Ambiguous dual TCP+UDP tunnel row clears transport/ports (fail closed -> never deduped)
    ambig_meta = "\t".join([
        "api.example.test", "", "GET", "", "/poll", "", "Bearer synth_tok_1", "", "", "",
        "1700000200.25", "10.0.0.5", "", "198.51.100.9", "", "51234", "51234", "443", "443",
    ])
    parsed_ambig = tshark_backend.parse_decrypted_credentials(ambig_meta)
    assert len(parsed_ambig) == 1 and parsed_ambig[0]["_capture_meta"]["transport"] == ""

    base_req = parsed[0]
    far_req = {**base_req, "_capture_meta": {**base_req["_capture_meta"], "epoch": 1700000210.0}}
    diff_port = {**base_req, "_capture_meta": {**base_req["_capture_meta"], "src_port": 51235}}
    diff_proto = {**base_req, "_capture_meta": {**base_req["_capture_meta"], "transport": "udp"}}
    diff_src_ip = {**base_req, "_capture_meta": {**base_req["_capture_meta"], "src_ip": "10.0.0.99"}}
    missing_proto = {**base_req, "_capture_meta": {k: v for k, v in base_req["_capture_meta"].items() if k != "transport"}}
    no_meta = {k: v for k, v in base_req.items() if k != "_capture_meta"}

    for label, r1, r2, w1, w2 in (
        ("non_overlapping_epoch", base_req, far_req, (1700000190.0, 1700000220.0), (1700000190.0, 1700000220.0)),
        ("different_src_port", base_req, diff_port, (1700000190.0, 1700000220.0), (1700000190.0, 1700000220.0)),
        ("different_transport", base_req, diff_proto, (1700000190.0, 1700000220.0), (1700000190.0, 1700000220.0)),
        ("different_src_ip", base_req, diff_src_ip, (1700000190.0, 1700000220.0), (1700000190.0, 1700000220.0)),
        ("missing_transport", base_req, missing_proto, (1700000190.0, 1700000220.0), (1700000190.0, 1700000220.0)),
        ("disjoint_windows", base_req, {**base_req, "_capture_meta": {**base_req["_capture_meta"], "epoch": 1700000200.8}}, (1700000190.0, 1700000200.3), (1700000200.7, 1700000210.0)),
        ("missing_meta", no_meta, no_meta, (1700000190.0, 1700000220.0), (1700000190.0, 1700000220.0)),
    ):
        ev_list: list[dict[str, Any]] = []
        obs: dict[str, list[tuple[float, tuple[float, float] | None]]] = {}
        mapping = {str(tmp_path / "f1.pcap"): [r1], str(tmp_path / "f2.pcapng"): [r2]}
        tmod = types.SimpleNamespace(extract_decrypted_credentials=lambda p, _kl, _m=mapping: _m[p])
        capture._collect_decrypted_credentials(tmp_path / "f1.pcap", tmp_path / "tls.keys", ev_list, obs, tmod, file_window=w1)
        capture._collect_decrypted_credentials(tmp_path / "f2.pcapng", tmp_path / "tls.keys", ev_list, obs, tmod, file_window=w2)
        assert len(ev_list) == 2, f"expected separate events for {label}"


def test_run_tshark_http_legacy_filter_fallback_and_separate_ecapture_parse_status(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Re-review #10 & #11: older tshark plaintext filter falls back to ssl; eCapture parse failure spares floor status."""
    from fxapk.dynamic import pcap_ingest

    monkeypatch.setattr(tshark_backend.tools.shutil, "which", lambda _n: "/usr/bin/tshark")
    seen_filters: list[str] = []
    http_row = "plain.example.test\tGET\t/cfg\tua\t198.51.100.7\t80\n"

    def _legacy_tshark(cmd: list[str], **kw: Any) -> Any:
        flt = cmd[cmd.index("-Y") + 1]
        seen_filters.append(flt)
        if flt == "http.request && !ssl":
            kw["stdout"].write(http_row.encode("utf-8"))
            return types.SimpleNamespace(returncode=0)
        return types.SimpleNamespace(returncode=2)

    monkeypatch.setattr(tshark_backend.subprocess, "run", _legacy_tshark)
    reqs = tshark_backend.extract_http("cap.pcap")
    assert [r.host for r in reqs] == ["plain.example.test"]
    assert seen_filters == [
        "http.request && !(tls || quic)",
        "http.request && !(ssl || quic)",
        "http.request && !ssl",
    ]

    # Floor ok + eCapture parse_error -> _merge_pcap_summaries keeps floor parse_status="ok"
    ok_floor = pcap_ingest.PcapSummary(flows=[], parse_status="ok")
    bad_ec = pcap_ingest.PcapSummary(flows=[], parse_status="parse_error", error="corrupt")
    merged = capture._merge_pcap_summaries(ok_floor, bad_ec)
    assert merged.parse_status == "ok"

    # End-to-end _ingest_ecapture_pcapng + _finalize_socket_snapshot_status keeps floor ok & emits warning
    ec_file = tmp_path / "ecapture.pcapng"
    ec_file.write_bytes(_pcapng_shb("<"))
    monkeypatch.setattr(pcap_ingest, "parse_pcap", lambda _p: bad_ec)
    pb: list[str] = []
    warns: list[str] = []
    combined, ec_sum, ec_status = capture._ingest_ecapture_pcapng(ec_file, [], pb, warns, ok_floor)
    assert combined.parse_status == "ok" and ec_sum is bad_ec and ec_status == "parse_error"
    assert warns and any("parse_error" in w for w in warns)
    snap = {"status": "no_target_match"}
    capture._finalize_socket_snapshot_status(snap, ok_floor, attribution_failed=False)
    assert snap["status"] == "no_target_match"
    qual = capture._build_capture_quality(combined, [], {}, channel_ready=True, floor_parse_status="ok")
    assert qual["floor_parse_status"] == "ok"


# ---------------------------------------------------------------------------
# 10. Codex Astra 6.3 Slice C R3 regressions (Items 1, 2, 3, 4)
# ---------------------------------------------------------------------------


def test_r3_reused_tuple_separation_and_connection_level_uid_for_probable_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3 #1 & #2: no cross-file/disjoint-interval stitching; probable remote-only match rejected when port differs."""
    from fxapk.dynamic import pcap_ingest, socket_attr

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))

    # 1) Non-overlapping identical 5-tuples stay separate in _merge_pcap_summaries (not widened to 10..221)
    f_early = pcap_ingest.Flow("tcp", "10.0.0.5", 50000, "198.51.100.1", 443, packets=3, payload_bytes=100, first_ts=10.0, last_ts=11.0)
    f_late = pcap_ingest.Flow("tcp", "10.0.0.5", 50000, "198.51.100.1", 443, packets=4, payload_bytes=150, first_ts=220.0, last_ts=221.0)
    merged_disjoint = capture._merge_pcap_summaries(
        pcap_ingest.PcapSummary(flows=[f_early]), pcap_ingest.PcapSummary(flows=[f_late]),
    )
    assert len(merged_disjoint.flows) == 2
    assert sum(f.packets for f in merged_disjoint.flows) == 7
    assert (merged_disjoint.flows[0].first_ts, merged_disjoint.flows[0].last_ts) == (10.0, 11.0)
    assert (merged_disjoint.flows[1].first_ts, merged_disjoint.flows[1].last_ts) == (220.0, 221.0)

    # 2) Exact Codex R3 #2 repro: out-only floor 10..11 + in-only eCapture 220..221 with early socket 10..12 -> partial
    e_early = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=50000,
        remote_ip="198.51.100.1", remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=10.0, last_ts=12.0,
    )
    tbl_early = socket_attr.UidSockets(
        entries=[e_early],
        by_remote={("198.51.100.1", 443): [e_early]},
        by_conn={("tcp", 50000, "198.51.100.1", 443): [e_early]},
        target_uid=10100,
    )
    f_late_in = pcap_ingest.Flow("tcp", "198.51.100.1", 443, "10.0.0.5", 50000, packets=2, payload_bytes=120, first_ts=220.0, last_ts=221.0)
    merged_reuse = capture._merge_pcap_summaries(
        pcap_ingest.PcapSummary(flows=[f_early]), pcap_ingest.PcapSummary(flows=[f_late_in]),
    )
    attr_reuse = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(merged_reuse), tbl_early)
    q_reuse = capture._build_capture_quality(merged_reuse, [], attr_reuse, channel_ready=True, snapshot_table=tbl_early)
    assert q_reuse["dynamic_status"] == "partial" and q_reuse["bidirectional_floor_count"] == 0
    # Even if a caller strips _fxapk_source_summaries, per-direction timestamp conflict rejects it
    bare_reuse = pcap_ingest.PcapSummary(flows=[f_early, f_late_in])
    q_bare = capture._build_capture_quality(bare_reuse, [], attr_reuse, channel_ready=True, snapshot_table=tbl_early)
    assert q_bare["dynamic_status"] == "partial" and q_bare["bidirectional_floor_count"] == 0

    # 3) Exact Codex R3 #1 repro: sole target socket on port 50100 at t=10, eCapture-only bidir on port 50000 at t=20 -> partial
    e_50100 = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=50100,
        remote_ip="198.51.100.2", remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=10.0, last_ts=10.0,
    )
    tbl_50100 = socket_attr.UidSockets(
        entries=[e_50100],
        by_remote={("198.51.100.2", 443): [e_50100]},
        by_conn={("tcp", 50100, "198.51.100.2", 443): [e_50100]},
        target_uid=10100,
    )
    ec_50000 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50000, "198.51.100.2", 443, packets=2, payload_bytes=80, first_ts=20.0, last_ts=20.5),
        pcap_ingest.Flow("tcp", "198.51.100.2", 443, "10.0.0.5", 50000, packets=2, payload_bytes=90, first_ts=20.2, last_ts=20.8),
    ])
    attr_prob = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(ec_50000), tbl_50100)
    assert attr_prob["tcp/198.51.100.2:443"]["attribution"] == "probable"
    q_prob = capture._build_capture_quality(ec_50000, [], attr_prob, channel_ready=True, snapshot_table=tbl_50100)
    assert q_prob["dynamic_status"] == "partial" and q_prob["bidirectional_floor_count"] == 0


def test_r3_per_run_ecapture_binary_and_root_verified_removal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """R3 #3 & #4: concurrent runs use distinct root-owned 0700 binaries; failed removal marks cleanup unverified."""
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10042",))
    monkeypatch.setattr(capture, "_discover_ecapture_libssl", lambda pkg, serial=None: "")
    monkeypatch.setattr(capture, "_wait", lambda _s: None)
    monkeypatch.delenv("FXAPK_ECAPTURE_BIN", raising=False)
    pinned = "d" * 64
    monkeypatch.setenv("FXAPK_ECAPTURE_SHA256", pinned)

    # 1) Pre-installed verified binary is copied to per-run 0700 path, re-verified on launch, never deletes shared binary
    cmds: list[str] = []
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (cmds.append(cmd), True)[1])
    h1 = capture._start_ecapture("com.example.app", tmp_path, "dev1", pass_tag="p1")
    h2 = capture._start_ecapture("com.example.app", tmp_path, "dev1", pass_tag="p1")
    assert h1 is not None and h2 is not None
    assert h1.bin_path != h2.bin_path
    assert re.fullmatch(r"/data/local/tmp/fxapk_ecap_bin_p1_[0-9a-f]{16}", h1.bin_path)
    assert any("chown 0:0" in c and "chmod 0700" in c and h1.bin_path in c and "/data/local/tmp/ecapture" in c for c in cmds)
    launch1 = next(c for c in cmds if "nohup" in c and h1.bin_path in c)
    assert f"sha256sum {h1.bin_path}" in launch1
    assert not any(re.search(r"rm\s+-f\b[^;&|]*/data/local/tmp/ecapture(?:'|\s|$)", c) for c in cmds)

    # 2) Ambiguous UID after staging cleans up the per-run binary cleanly (no '; true')
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ())
    amb_cmds: list[str] = []
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (amb_cmds.append(cmd), True)[1])
    rec_amb: dict[str, Any] = {}
    assert capture._start_ecapture("com.example.app", tmp_path, "dev1", pass_tag="p2", receipt=rec_amb) is None
    assert rec_amb["reason"] == "target_uid_unresolved"
    assert any(
        "rm -f --" in c and "fxapk_ecap_bin_p2_" in c and not c.endswith("; true") and "[ ! -e" in c
        for c in amb_cmds
    )

    # 3) Post-pull removal returns False -> cleanup_verified=False, recovery paths & warning populated
    out_rm = tmp_path / "rm_fail"
    out_rm.mkdir()
    blob = _pcapng_shb("<") + _pcapng_idb("<")
    blob_sha = hashlib.sha256(blob).hexdigest()
    monkeypatch.setattr(capture, "_adb_pull_to", lambda remote, tmp, serial=None: (tmp.write_bytes(blob), True)[1])
    monkeypatch.setattr(
        capture, "_adb_root_capture",
        lambda cmd, serial=None: (
            f"FXAPK_SIZE={len(blob)}\nFXAPK_SHA256={blob_sha}\n"
            if "FXAPK_SIZE=" in cmd
            else "FXAPK_ECAP=exited\n"
        ),
    )
    rm_seen: list[str] = []

    def _fail_rm(cmd: str, serial: str | None = None) -> bool:
        rm_seen.append(cmd)
        return "rm -f --" not in cmd

    monkeypatch.setattr(provision, "_adb_root_shell", _fail_rm)
    h_rm = capture._EcaptureHandle(
        remote_pcapng="/data/local/tmp/fxapk_ecap_p1_1111222233334444.pcapng",
        pid_path="/data/local/tmp/fxapk_ecap_p1_1111222233334444.pid",
        serial="dev1",
        bin_path="/data/local/tmp/fxapk_ecap_bin_p1_1111222233334444",
    )
    local_p, _ = capture._stop_ecapture(h_rm, out_rm)
    assert local_p == out_rm / "ecapture.pcapng"
    assert h_rm.cleanup_verified is False
    assert h_rm.cleanup_warnings
    assert len(rm_seen) == 1
    assert rm_seen[0].startswith('[ "$(id -u)" = 0 ] || exit 1;')
    assert not rm_seen[0].endswith("; true")
    for p in (h_rm.remote_pcapng, h_rm.pid_path, h_rm.bin_path):
        assert f"[ ! -e '{p}' ]" in rm_seen[0]
    sigs: dict[str, Any] = {}
    capture._attach_ecapture_signals(sigs, h_rm, {})
    assert sigs["ecapture_cleanup"] == "unverified"
    assert sigs["ecapture_cleanup_recovery"] == {
        "pid_path": h_rm.pid_path,
        "remote_pcapng": h_rm.remote_pcapng,
        "remote_bin": h_rm.bin_path,
    }


# ---------------------------------------------------------------------------
# 11. Codex Astra 6.3 Slice C R4 regressions (Items 1, 4, 5, 6, 7)
# ---------------------------------------------------------------------------


def test_r4_bidirectional_uid_requires_matching_canonical_local_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4 #1: multihomed local IP mismatch stays partial; IPv4-mapped IPv6 and %zone match canonical IP."""
    from fxapk.dynamic import pcap_ingest, socket_attr

    monkeypatch.setattr(
        pcap_ingest, "_ip_public",
        lambda ip: ip.startswith(("198.51.100.", "2001:db8:99:")),
    )

    # Exact Codex R4 #1 repro: empty floor, bidir eCapture on 10.0.0.5, target socket on 10.0.0.6 -> partial
    e_other_lip = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.6", local_port=50000,
        remote_ip="198.51.100.31", remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=10.0, last_ts=12.0,
    )
    tbl_other = socket_attr.UidSockets(
        entries=[e_other_lip],
        by_remote={("198.51.100.31", 443): [e_other_lip]},
        by_conn={("tcp", 50000, "198.51.100.31", 443): [e_other_lip]},
        target_uid=10100,
    )
    ec_v4 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50000, "198.51.100.31", 443, packets=2, payload_bytes=80, first_ts=10.0, last_ts=11.0),
        pcap_ingest.Flow("tcp", "198.51.100.31", 443, "10.0.0.5", 50000, packets=2, payload_bytes=90, first_ts=10.2, last_ts=11.2),
    ])
    empty_floor = pcap_ingest.PcapSummary(flows=[])
    merged = capture._merge_pcap_summaries(empty_floor, ec_v4)
    attr_v4 = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(merged), tbl_other)
    q_miss = capture._build_capture_quality(merged, [], attr_v4, channel_ready=True, snapshot_table=tbl_other)
    assert q_miss["dynamic_status"] == "partial" and q_miss["bidirectional_floor_count"] == 0

    # Stale matching local IP + fresh wrong local IP must NOT combine across entries
    e_stale_match = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=50000,
        remote_ip="198.51.100.31", remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=1.0, last_ts=2.0,
    )
    tbl_split = socket_attr.UidSockets(
        entries=[e_stale_match, e_other_lip],
        by_remote={("198.51.100.31", 443): [e_stale_match, e_other_lip]},
        by_conn={("tcp", 50000, "198.51.100.31", 443): [e_stale_match, e_other_lip]},
        target_uid=10100,
    )
    q_split = capture._build_capture_quality(merged, [], attr_v4, channel_ready=True, snapshot_table=tbl_split)
    assert q_split["dynamic_status"] == "partial" and q_split["bidirectional_floor_count"] == 0

    # Wildcard local_ip (0.0.0.0) must NOT confirm a specific local interface
    e_wild = socket_attr.SocketEntry(
        proto="udp", local_ip="0.0.0.0", local_port=50001,
        remote_ip="198.51.100.31", remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=10.0, last_ts=12.0,
    )
    tbl_wild = socket_attr.UidSockets(
        entries=[e_wild],
        by_remote={("198.51.100.31", 443): [e_wild]},
        by_conn={("udp", 50001, "198.51.100.31", 443): [e_wild]},
        target_uid=10100,
    )
    ec_udp = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("udp", "10.0.0.5", 50001, "198.51.100.31", 443, packets=2, payload_bytes=80, first_ts=10.0, last_ts=11.0),
        pcap_ingest.Flow("udp", "198.51.100.31", 443, "10.0.0.5", 50001, packets=2, payload_bytes=90, first_ts=10.2, last_ts=11.2),
    ])
    attr_udp = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(ec_udp), tbl_wild)
    assert capture._build_capture_quality(ec_udp, [], attr_udp, channel_ready=True, snapshot_table=tbl_wild)["dynamic_status"] == "partial"

    # IPv4-mapped IPv6 socket (::ffff:10.0.0.5) matches IPv4 flow (10.0.0.5) -> complete
    e_mapped = socket_attr.SocketEntry(
        proto="tcp6", local_ip="::ffff:10.0.0.5", local_port=50000,
        remote_ip="198.51.100.31", remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=10.0, last_ts=12.0,
    )
    tbl_mapped = socket_attr.UidSockets(
        entries=[e_mapped],
        by_remote={("198.51.100.31", 443): [e_mapped]},
        by_conn={("tcp", 50000, "198.51.100.31", 443): [e_mapped]},
        target_uid=10100,
    )
    attr_mapped = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(merged), tbl_mapped)
    q_mapped = capture._build_capture_quality(merged, [], attr_mapped, channel_ready=True, snapshot_table=tbl_mapped)
    assert q_mapped["dynamic_status"] == "complete" and q_mapped["bidirectional_floor_count"] == 1

    # Link-local IPv6 zone suffix (%wlan0) matches bare fe80::1 -> complete
    e_v6 = socket_attr.SocketEntry(
        proto="tcp6", local_ip="fe80::1%wlan0", local_port=50002,
        remote_ip="2001:db8:99::1", remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=10.0, last_ts=12.0,
    )
    tbl_v6 = socket_attr.UidSockets(
        entries=[e_v6],
        by_remote={("2001:db8:99::1", 443): [e_v6]},
        by_conn={("tcp", 50002, "2001:db8:99::1", 443): [e_v6]},
        target_uid=10100,
    )
    ec_v6 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "fe80::1", 50002, "2001:db8:99::1", 443, packets=2, payload_bytes=80, first_ts=10.0, last_ts=11.0),
        pcap_ingest.Flow("tcp", "2001:db8:99::1", 443, "fe80::1%wlan0", 50002, packets=2, payload_bytes=90, first_ts=10.2, last_ts=11.2),
    ])
    attr_v6 = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(ec_v6), tbl_v6)
    q_v6 = capture._build_capture_quality(ec_v6, [], attr_v6, channel_ready=True, snapshot_table=tbl_v6)
    assert q_v6["dynamic_status"] == "complete" and q_v6["bidirectional_floor_count"] == 1


def test_r4_ingest_ecapture_merges_existing_endpoint_evidence_without_stitching(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """R4 #4: existing floor endpoint gains eCapture bidir evidence & JA4S; denied carrier is pruned; no cross-file stitch."""
    from fxapk.dynamic import pcap_ingest

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    ec_file = tmp_path / "ecapture.pcapng"
    ec_file.write_bytes(_pcapng_shb("<"))
    fp_s = "t1302h2_1301_aabbccddeeff"

    floor_out = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50100, "198.51.100.40", 443, packets=2, payload_bytes=100, first_ts=10.0, last_ts=11.0),
    ])
    ec_bidir = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50100, "198.51.100.40", 443, packets=2, payload_bytes=100, first_ts=10.0, last_ts=11.0),
        pcap_ingest.Flow("tcp", "198.51.100.40", 443, "10.0.0.5", 50100, packets=3, payload_bytes=240, first_ts=10.1, last_ts=11.1, ja4s={fp_s}),
    ])
    eps = pcap_ingest.to_runtime_endpoints(floor_out)
    assert len(eps) == 1 and "in=0B" in eps[0].evidences[0].snippet and "tls" not in eps[0].enrichment
    monkeypatch.setattr(pcap_ingest, "parse_pcap", lambda _p: ec_bidir)
    pb: list[str] = []
    warns: list[str] = []
    combined, _, _ = capture._ingest_ecapture_pcapng(ec_file, eps, pb, warns, floor_out)
    ip_eps = [ep for ep in eps if ep.kind == "ip" and ep.value == "198.51.100.40"]
    assert len(ip_eps) == 1
    assert any("in=240B" in ev.snippet and "state=established" in ev.snippet for ev in ip_eps[0].evidences)
    assert any(fp_s in (ev.provenance or {}).get("passive_ja4s", []) for ev in ip_eps[0].evidences)
    assert ip_eps[0].enrichment.get("tls", {}).get("ja4s") == fp_s

    # Denied carrier still gets its merged passive JA4S stripped by _annotate_runtime_endpoints
    capture._annotate_runtime_endpoints(
        eps, combined, {"tcp/198.51.100.40:443": {"is_target_app": False, "attribution": "confirmed"}},
    )
    assert "tls" not in ip_eps[0].enrichment
    assert all("passive_ja4s" not in (ev.provenance or {}) for ev in ip_eps[0].evidences)

    # Distinct floor vs eCapture observations with same snippet stay separately tagged for provenance;
    # same-source provenance-only upgrade merges in place without duplicating the evidence.
    eps_same = pcap_ingest.to_runtime_endpoints(pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50100, "198.51.100.40", 443, packets=2, payload_bytes=100, first_ts=10.0, last_ts=11.0),
        pcap_ingest.Flow("tcp", "198.51.100.40", 443, "10.0.0.5", 50100, packets=3, payload_bytes=240, first_ts=10.1, last_ts=11.1),
    ]))
    capture._ingest_ecapture_pcapng(ec_file, eps_same, [], [], floor_out)
    assert len(eps_same) == 1 and len(eps_same[0].evidences) == 2
    assert {(ev.provenance or {}).get("capture_source") for ev in eps_same[0].evidences} == {"floor", "ecapture"}
    ec_ev = next(ev for ev in eps_same[0].evidences if (ev.provenance or {}).get("capture_source") == "ecapture")
    assert fp_s in (ec_ev.provenance or {}).get("passive_ja4s", [])
    eps_same_src = pcap_ingest.to_runtime_endpoints(pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50100, "198.51.100.40", 443, packets=2, payload_bytes=100, first_ts=10.0, last_ts=11.0),
        pcap_ingest.Flow("tcp", "198.51.100.40", 443, "10.0.0.5", 50100, packets=3, payload_bytes=240, first_ts=10.1, last_ts=11.1),
    ]))
    capture._tag_pcap_evidence_source(eps_same_src, "ecapture")
    capture._ingest_ecapture_pcapng(ec_file, eps_same_src, [], [], floor_out)
    assert len(eps_same_src) == 1 and len(eps_same_src[0].evidences) == 1
    assert fp_s in (eps_same_src[0].evidences[0].provenance or {}).get("passive_ja4s", [])

    # Disjoint cross-file one-way flows must NOT fabricate state=established on the endpoint evidence
    ec_late_in = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.40", 443, "10.0.0.5", 50100, packets=2, payload_bytes=120, first_ts=220.0, last_ts=221.0),
    ])
    eps_disj = pcap_ingest.to_runtime_endpoints(floor_out)
    monkeypatch.setattr(pcap_ingest, "parse_pcap", lambda _p: ec_late_in)
    capture._ingest_ecapture_pcapng(ec_file, eps_disj, [], [], floor_out)
    assert len(eps_disj) == 1
    assert not any("state=established" in ev.snippet for ev in eps_disj[0].evidences)


def test_r4_stop_ecapture_reports_retained_remote_pcap_on_transfer_or_replace_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """R4 #5: verified stop + pid/bin removed + pull/replace failure reports retained (not verified) with remote_pcapng."""
    monkeypatch.setattr(capture, "_wait", lambda _s: None)
    monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None: "FXAPK_ECAP=exited\n")
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: True)

    def _make_handle(tag: str) -> capture._EcaptureHandle:
        return capture._EcaptureHandle(
            remote_pcapng=f"/data/local/tmp/fxapk_ecap_{tag}_0123456789abcdef.pcapng",
            pid_path=f"/data/local/tmp/fxapk_ecap_{tag}_0123456789abcdef.pid",
            serial="dev1",
            bin_path=f"/data/local/tmp/fxapk_ecap_bin_{tag}_0123456789abcdef",
        )

    # A) Pull failure (non-integrity) -> retained, pid/bin omitted from recovery, warning emitted
    monkeypatch.setattr(capture, "_pull_and_verify_ecapture", lambda h, tmp: (False, False))
    h_pull = _make_handle("pull")
    assert capture._stop_ecapture(h_pull, tmp_path) == (None, None)
    assert h_pull.cleanup_verified is False
    assert any(h_pull.remote_pcapng in w for w in h_pull.cleanup_warnings)
    sigs_pull: dict[str, Any] = {}
    capture._attach_ecapture_signals(sigs_pull, h_pull, {})
    assert sigs_pull["ecapture_cleanup"] == "retained"
    assert sigs_pull["ecapture_cleanup_recovery"] == {
        "remote_pcapng": h_pull.remote_pcapng,
        "reason": "pull_failed",
    }

    # B) Local os.replace OSError -> retained, remote_pcapng reported
    monkeypatch.setattr(capture, "_pull_and_verify_ecapture", lambda h, tmp: (tmp.write_bytes(b"ok"), (True, False))[1])
    monkeypatch.setattr(os, "replace", lambda _s, _d: (_ for _ in ()).throw(OSError("disk full")))
    h_rep = _make_handle("rep")
    assert capture._stop_ecapture(h_rep, tmp_path) == (None, None)
    assert h_rep.cleanup_verified is False
    assert any(h_rep.remote_pcapng in w for w in h_rep.cleanup_warnings)
    sigs_rep: dict[str, Any] = {}
    capture._attach_ecapture_signals(sigs_rep, h_rep, {})
    assert sigs_rep["ecapture_cleanup"] == "retained"
    assert sigs_rep["ecapture_cleanup_recovery"]["remote_pcapng"] == h_rep.remote_pcapng
    assert sigs_rep["ecapture_cleanup_recovery"]["reason"] == "local_replace_failed"
    assert "pid_path" not in sigs_rep["ecapture_cleanup_recovery"]
    assert "remote_bin" not in sigs_rep["ecapture_cleanup_recovery"]

    # C) Pull failure + non-pcap removal failure -> unverified with all 3 paths
    monkeypatch.setattr(capture, "_pull_and_verify_ecapture", lambda h, tmp: (False, True))
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: False)
    h_both = _make_handle("both")
    assert capture._stop_ecapture(h_both, tmp_path) == (None, None)
    assert h_both.cleanup_verified is False
    sigs_both: dict[str, Any] = {}
    capture._attach_ecapture_signals(sigs_both, h_both, {})
    assert sigs_both["ecapture_cleanup"] == "unverified"
    rec_both = sigs_both["ecapture_cleanup_recovery"]
    assert rec_both["pid_path"] == h_both.pid_path
    assert rec_both["remote_pcapng"] == h_both.remote_pcapng
    assert rec_both["remote_bin"] == h_both.bin_path
    assert rec_both["reason"] == "pull_integrity_failed"


def test_r4_root_check_before_host_upload_and_accurate_outstanding_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """R4 #6: non-rooted device never uploads .upload; mid-flight failure removes via shell or reports actual leftover."""
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.delenv("FXAPK_ECAPTURE_SHA256", raising=False)
    host_bin = tmp_path / "ecapture_host"
    host_bin.write_bytes(_valid_arm64_elf(3) + b"\x02" * 16)
    monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(host_bin))

    # A) Non-rooted device -> zero adb push call, reason=root_required
    adb_calls: list[list[str]] = []
    monkeypatch.setattr(capture, "_adb", lambda args, serial=None: (adb_calls.append(list(args)), True)[1])
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: False)
    rec_noroot: dict[str, Any] = {}
    assert capture._find_or_push_ecapture("dev1", receipt=rec_noroot) is None
    assert rec_noroot["reason"] == "root_required"
    assert not any(c and c[0] == "push" for c in adb_calls)

    # B) Root passes check, push succeeds, seal & root-rm fail, shell-rm removes .upload -> clean
    target_bin = "/data/local/tmp/fxapk_ecap_bin_p1_abcdef0123456789"
    upload_tmp = f"{target_bin}.upload"
    shell_rm_calls: list[str] = []

    def _adb_clean(args: list[str], serial: str | None = None) -> bool:
        if args and args[0] == "shell":
            shell_rm_calls.append(args[1])
        return True

    monkeypatch.setattr(capture, "_adb", _adb_clean)
    monkeypatch.setattr(
        provision, "_adb_root_shell",
        lambda cmd, serial=None: cmd == '[ "$(id -u)" = 0 ]',
    )
    rec_clean: dict[str, Any] = {}
    assert capture._find_or_push_ecapture("dev1", receipt=rec_clean, remote_bin=target_bin) is None
    assert rec_clean["reason"] == "stage_failed"
    assert "cleanup_verified" not in rec_clean
    assert any(upload_tmp in c for c in shell_rm_calls)

    # C) Root passes check, push succeeds, seal & root-rm fail, shell-rm deletes nothing for .upload (target absent)
    def _adb_stuck_upload(args: list[str], serial: str | None = None) -> bool:
        if args and args[0] == "push":
            return True
        if args and args[0] == "shell":
            return upload_tmp not in args[1]
        return False

    monkeypatch.setattr(capture, "_adb", _adb_stuck_upload)
    rec_stuck: dict[str, Any] = {}
    assert capture._find_or_push_ecapture("dev1", receipt=rec_stuck, remote_bin=target_bin) is None
    assert rec_stuck["cleanup_verified"] is False
    assert rec_stuck["outstanding_paths"] == [upload_tmp]
    assert rec_stuck["remote_upload"] == upload_tmp
    assert "remote_bin" not in rec_stuck
    sigs_stuck: dict[str, Any] = {}
    capture._attach_ecapture_signals(sigs_stuck, None, rec_stuck)
    assert sigs_stuck["ecapture_cleanup"] == "unverified"
    assert sigs_stuck["ecapture_cleanup_recovery"]["outstanding_paths"] == [upload_tmp]
    assert sigs_stuck["ecapture_cleanup_recovery"]["remote_upload"] == upload_tmp
    assert "remote_bin" not in sigs_stuck["ecapture_cleanup_recovery"]


def test_r4_credential_dedup_requires_both_timestamps_inside_shared_window(tmp_path: Path) -> None:
    """R4 #7: polls outside [max(a_lo,b_lo), min(a_hi,b_hi)] or with missing file_window stay separate."""
    def _req(epoch: float) -> dict[str, Any]:
        return {
            "source": "tls-decrypted",
            "url": "https://poll.example.test/status",
            "method": "GET",
            "headers": {"Authorization": "Bearer synth_tok_poll_0001"},
            "_capture_meta": {
                "epoch": epoch, "transport": "tcp",
                "src_ip": "10.0.0.5", "dst_ip": "198.51.100.55",
                "src_port": 52000, "dst_port": 443,
            },
        }

    def _run(e1: float, e2: float, w1: tuple[float, float] | None, w2: tuple[float, float] | None) -> int:
        ev_list: list[dict[str, Any]] = []
        obs: dict[str, list[tuple[float, tuple[float, float] | None]]] = {}
        mapping = {str(tmp_path / "a.pcap"): [_req(e1)], str(tmp_path / "b.pcapng"): [_req(e2)]}
        tmod = types.SimpleNamespace(extract_decrypted_credentials=lambda p, _kl: mapping[p])
        capture._collect_decrypted_credentials(tmp_path / "a.pcap", tmp_path / "tls.keys", ev_list, obs, tmod, file_window=w1)
        capture._collect_decrypted_credentials(tmp_path / "b.pcapng", tmp_path / "tls.keys", ev_list, obs, tmod, file_window=w2)
        return len(ev_list)

    # Exact Codex R4 #7 repro: windows [90, 100.4] & [100.3, 110], shared [100.3, 100.4], polls 100.2 & 100.7 -> 2
    assert _run(100.2, 100.7, (90.0, 100.4), (100.3, 110.0)) == 2
    # Only one inside shared window -> 2
    assert _run(100.35, 100.7, (90.0, 100.4), (100.3, 110.0)) == 2
    # Missing file_window -> 2 (fail closed)
    assert _run(100.32, 100.38, None, (100.3, 110.0)) == 2
    assert _run(100.32, 100.38, (90.0, 100.4), None) == 2
    # Both inside shared window & within 1s -> deduplicated to 1
    assert _run(100.32, 100.38, (90.0, 100.4), (100.3, 110.0)) == 1


# ---------------------------------------------------------------------------
# 12. Codex Astra 6.3 Slice C R5 regressions (Items 1, 2, 4, 5, 8)
# ---------------------------------------------------------------------------


def _build_raw_tcp_pcap(frames: list[tuple[float, str, int, str, int, int, bytes]]) -> bytes:
    """Build a minimal LINKTYPE_RAW (101) IPv4/TCP pcap for connection-instance tests."""
    import socket as _sock
    import struct as _struct

    out = bytearray(_struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    for ts, src, sport, dst, dport, flags, app in frames:
        ip_hdr = _struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 40 + len(app), 0, 0, 64, 6, 0,
            _sock.inet_aton(src), _sock.inet_aton(dst),
        )
        tcp_hdr = _struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, flags, 65535, 0, 0)
        pkt = ip_hdr + tcp_hdr + app
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        out += _struct.pack("<IIII", sec, usec, len(pkt), len(pkt)) + pkt
    return bytes(out)


def test_r5_per_file_uid_attribution_does_not_bridge_disjoint_windows_or_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R5 #1: disjoint floor/eCapture intervals never bridge a gap socket; SNI attribution stays per-source."""
    from fxapk.core.models import Endpoint
    from fxapk.dynamic import pcap_ingest, socket_attr

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    rip = "198.51.100.80"
    e_target = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=50000,
        remote_ip=rip, remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=100.0, last_ts=101.0,
    )
    e_other = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=59999,
        remote_ip=rip, remote_port=443, state="established",
        uid=10200, process="com.example.other", pid=222, first_ts=5.0, last_ts=250.0,
    )
    tbl = socket_attr.UidSockets(
        entries=[e_target, e_other],
        by_remote={(rip, 443): [e_target, e_other]},
        by_conn={
            ("tcp", 50000, rip, 443): [e_target],
            ("tcp", 59999, rip, 443): [e_other],
        },
        target_uid=10100,
    )
    floor_s = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50000, rip, 443, packets=2, payload_bytes=80, first_ts=10.0, last_ts=11.0, sni={"gap.example.test"}),
    ])
    ec_s = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50000, rip, 443, packets=2, payload_bytes=80, first_ts=220.0, last_ts=221.0, sni={"gap.example.test"}),
    ])
    combined = capture._merge_pcap_summaries(floor_s, ec_s)
    # Sanity: legacy merged remote_endpoints would have collapsed [10, 221] into a false confirmed match
    merged_naive = socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(combined), tbl)
    assert merged_naive[f"tcp/{rip}:443"]["attribution"] == "confirmed"

    # Per-file independent attribution rejects bridging the gap -> ambiguous (not target), MITM stays partial
    labeled = (("floor", floor_s), ("ecapture", ec_s))
    pcap_attr, per_src = capture._attribute_pcap_sources(labeled, tbl)
    assert pcap_attr[f"tcp/{rip}:443"]["is_target_app"] is not True
    mitm_dom = Endpoint(kind="domain", value="gap.example.test", enrichment={"runtime": {"mitm_response_seen": True}})
    qual = capture._build_capture_quality(
        combined, [mitm_dom], pcap_attr, channel_ready=True,
        snapshot_table=tbl, labeled_sources=labeled, source_attrs=per_src,
    )
    assert qual["dynamic_status"] == "partial" and qual["bidirectional_mitm_attributed_count"] == 0

    # Cross-source SNI isolation: denied floor SNI 'a' must NOT inherit target verdict from eCapture SNI 'b' on same carrier
    f_sni = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 51000, rip, 443, packets=2, payload_bytes=80, first_ts=10.0, last_ts=11.0, sni={"a.example.test"}),
    ])
    e_sni = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 51001, rip, 443, packets=2, payload_bytes=80, first_ts=20.0, last_ts=21.0, sni={"b.example.test"}),
    ])
    src_attrs = {
        "floor": {f"tcp/{rip}:443": {"is_target_app": False, "attribution": "confirmed"}},
        "ecapture": {f"tcp/{rip}:443": {"is_target_app": True, "attribution": "confirmed"}},
    }
    merged_attr = capture._merge_per_source_attributions(list(src_attrs.values()))
    assert merged_attr[f"tcp/{rip}:443"]["is_target_app"] is True
    ep_a = pcap_ingest.to_runtime_endpoints(f_sni)[1]
    capture._tag_pcap_evidence_source([ep_a], "floor")
    ep_b = pcap_ingest.to_runtime_endpoints(e_sni)[1]
    capture._tag_pcap_evidence_source([ep_b], "ecapture")
    labeled_sni = (("floor", f_sni), ("ecapture", e_sni))
    comb_sni = capture._merge_pcap_summaries(f_sni, e_sni)
    capture._annotate_runtime_endpoints([ep_a, ep_b], comb_sni, merged_attr, source_summaries=labeled_sni, source_attrs=src_attrs)
    assert ep_a.enrichment["runtime"]["target_attributed"] is False
    assert ep_a.evidences[0].source == "runtime-derived"
    assert ep_b.enrichment["runtime"]["target_attributed"] is True
    assert ep_b.evidences[0].source == "runtime-pcap"
    mitm_a = Endpoint(kind="domain", value="a.example.test", enrichment={"runtime": {"mitm_response_seen": True}})
    q_sni = capture._build_capture_quality(
        comb_sni, [mitm_a], merged_attr, channel_ready=True,
        labeled_sources=labeled_sni, source_attrs=src_attrs,
    )
    assert q_sni["bidirectional_mitm_attributed_count"] == 0 and q_sni["dynamic_status"] == "partial"


def test_r5_tcp_payload_epochs_reject_control_packet_extension_and_tuple_reuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R5 #2: reused TCP 5-tuple with old out payload + new control ACK + new in payload stays partial."""
    from fxapk.dynamic import pcap_ingest, socket_attr

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    cli, srv = "10.0.0.5", "198.51.100.81"
    SYN, SYNACK, ACK, PSHACK, FINACK = 0x02, 0x12, 0x10, 0x18, 0x11

    e_tgt = socket_attr.SocketEntry(
        proto="tcp", local_ip=cli, local_port=50000,
        remote_ip=srv, remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=100.0, last_ts=101.0,
    )
    tbl = socket_attr.UidSockets(
        entries=[e_tgt],
        by_remote={(srv, 443): [e_tgt]},
        by_conn={("tcp", 50000, srv, 443): [e_tgt]},
        target_uid=10100,
    )
    attr = {f"tcp/{srv}:443": {"is_target_app": True, "attribution": "confirmed"}}

    # A) Old out payload (t=11) + FIN + new SYN (t=100) + 0-byte out ACK (t=100.2) + new in payload (t=100.3) -> partial
    reuse_raw = _build_raw_tcp_pcap([
        (10.0, cli, 50000, srv, 443, SYN, b""),
        (10.1, cli, 50000, srv, 443, SYN, b""),  # SYN retransmit before payload must stay gen 0
        (10.2, srv, 443, cli, 50000, SYNACK, b""),
        (11.0, cli, 50000, srv, 443, PSHACK, b"old-out"),
        (12.0, cli, 50000, srv, 443, FINACK, b""),
        (100.0, cli, 50000, srv, 443, SYN, b""),
        (100.1, srv, 443, cli, 50000, SYNACK, b""),
        (100.2, cli, 50000, srv, 443, ACK, b""),
        (100.3, srv, 443, cli, 50000, PSHACK, b"new-in"),
    ])
    ec_reuse = pcap_ingest.parse_pcap_bytes(reuse_raw)
    f_out = next(f for f in ec_reuse.flows if f.src_ip == cli)
    f_in = next(f for f in ec_reuse.flows if f.src_ip == srv)
    assert f_out.last_ts == 100.2 and f_out.payload_last_ts == 11.0
    assert f_out.payload_epochs == [(0, 11.0, 11.0)]
    assert f_in.payload_epochs == [(1, 100.3, 100.3)]
    merged = capture._merge_pcap_summaries(pcap_ingest.PcapSummary(flows=[]), ec_reuse)
    q_reuse = capture._build_capture_quality(merged, [], attr, channel_ready=True, snapshot_table=tbl)
    assert q_reuse["dynamic_status"] == "partial" and q_reuse["bidirectional_floor_count"] == 0

    # B) Missed SYN on reused connection (FIN then SYN+ACK within tolerance window) -> still splits conn_gen -> partial
    missed_syn_raw = _build_raw_tcp_pcap([
        (99.0, cli, 50000, srv, 443, PSHACK, b"old-out"),
        (99.5, cli, 50000, srv, 443, FINACK, b""),
        (100.0, srv, 443, cli, 50000, SYNACK, b""),
        (100.2, srv, 443, cli, 50000, PSHACK, b"new-in"),
    ])
    ec_missed = pcap_ingest.parse_pcap_bytes(missed_syn_raw)
    q_missed = capture._build_capture_quality(ec_missed, [], attr, channel_ready=True, snapshot_table=tbl)
    assert q_missed["dynamic_status"] == "partial" and q_missed["bidirectional_floor_count"] == 0

    # C) Legitimate bidirectional payload in same conn_gen (with initial SYN retransmit) -> complete
    ok_raw = _build_raw_tcp_pcap([
        (100.0, cli, 50000, srv, 443, SYN, b""),
        (100.05, cli, 50000, srv, 443, SYN, b""),
        (100.1, srv, 443, cli, 50000, SYNACK, b""),
        (100.2, cli, 50000, srv, 443, PSHACK, b"req"),
        (100.3, srv, 443, cli, 50000, PSHACK, b"resp"),
    ])
    ec_ok = pcap_ingest.parse_pcap_bytes(ok_raw)
    q_ok = capture._build_capture_quality(ec_ok, [], attr, channel_ready=True, snapshot_table=tbl)
    assert q_ok["dynamic_status"] == "complete" and q_ok["bidirectional_floor_count"] == 1

    # D) Overflow beyond 16 payload epochs fails closed when only epoch 17 overlaps the socket
    frames_ov: list[tuple[float, str, int, str, int, int, bytes]] = []
    for gen in range(18):
        t0 = 10.0 + gen * 5.0
        if gen == 17:
            t0 = 100.0
        frames_ov.extend([
            (t0, cli, 50000, srv, 443, SYN, b""),
            (t0 + 0.1, srv, 443, cli, 50000, SYNACK, b""),
            (t0 + 0.2, cli, 50000, srv, 443, PSHACK, b"q"),
            (t0 + 0.3, srv, 443, cli, 50000, PSHACK, b"r"),
            (t0 + 0.4, cli, 50000, srv, 443, FINACK, b""),
        ])
    ec_ov = pcap_ingest.parse_pcap_bytes(_build_raw_tcp_pcap(frames_ov))
    assert any(f.epochs_overflow for f in ec_ov.flows)
    q_ov = capture._build_capture_quality(ec_ov, [], attr, channel_ready=True, snapshot_table=tbl)
    assert q_ov["dynamic_status"] == "partial" and q_ov["bidirectional_floor_count"] == 0


def test_r5_provenance_pruning_per_source_and_order_independent_sni_masquerade(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """R5 #4 & #5: denied floor record never gains eCapture fingerprints; SNI_MASQUERADE_KEY is order-independent."""
    from fxapk.core.models import SNI_MASQUERADE_KEY
    from fxapk.dynamic import pcap_ingest

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    ec_file = tmp_path / "ecapture.pcapng"
    ec_file.write_bytes(_pcapng_shb("<"))
    rip = "198.51.100.82"
    fp_bad = "t1302h2_1301_bad000000001"
    fp_good = "t1302h2_1301_900d00000002"
    fp_shared = "t1302h2_1301_5a5a00000003"

    floor_s = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", rip, 443, "10.0.0.5", 52001, packets=2, payload_bytes=100, first_ts=10.0, last_ts=11.0, ja4s={fp_bad, fp_shared}),
    ])
    ec_s = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", rip, 8443, "10.0.0.5", 52002, packets=2, payload_bytes=100, first_ts=20.0, last_ts=21.0, ja4s={fp_good, fp_shared}),
    ])
    eps = pcap_ingest.to_runtime_endpoints(floor_s)
    monkeypatch.setattr(pcap_ingest, "parse_pcap", lambda _p: ec_s)
    combined, _, _ = capture._ingest_ecapture_pcapng(ec_file, eps, [], [], floor_s)
    src_attrs = {
        "floor": {f"tcp/{rip}:443": {"is_target_app": False, "attribution": "confirmed"}},
        "ecapture": {f"tcp/{rip}:8443": {"is_target_app": True, "attribution": "confirmed"}},
    }
    merged_attr = capture._merge_per_source_attributions(list(src_attrs.values()))
    capture._annotate_runtime_endpoints(
        eps, combined, merged_attr,
        source_summaries=(("floor", floor_s), ("ecapture", ec_s)),
        source_attrs=src_attrs,
    )
    ip_ep = next(ep for ep in eps if ep.kind == "ip" and ep.value == rip)
    assert ip_ep.enrichment["tls"]["ja4s_values"] == sorted([fp_good, fp_shared])
    ev_floor = next(ev for ev in ip_ep.evidences if (ev.provenance or {}).get("capture_source") == "floor")
    ev_ec = next(ev for ev in ip_ep.evidences if (ev.provenance or {}).get("capture_source") == "ecapture")
    assert "passive_ja4s" not in (ev_floor.provenance or {})
    assert ev_floor.source == "runtime-derived"
    assert (ev_ec.provenance or {}).get("passive_ja4s") == sorted([fp_good, fp_shared])
    assert ev_ec.source == "runtime-pcap"

    # R5 #5: SNI_MASQUERADE_KEY identical regardless of floor->ecapture vs ecapture->floor order
    ip_m = "198.51.100.83"
    s_a = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow("tcp", "10.0.0.5", 53001, ip_m, 30135, packets=2, payload_bytes=60, first_ts=1.0, last_ts=2.0, sni={"std.example.test", "both.example.test"}),
        ],
        dns_queries={"masq.example.test"},
    )
    s_b = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow("tcp", "10.0.0.5", 53002, ip_m, 30135, packets=2, payload_bytes=60, first_ts=3.0, last_ts=4.0, sni={"masq.example.test"}),
            pcap_ingest.Flow("tcp", "10.0.0.5", 53003, ip_m, 443, packets=2, payload_bytes=60, first_ts=3.0, last_ts=4.0, sni={"std.example.test"}),
            pcap_ingest.Flow("tcp", "10.0.0.5", 53004, ip_m, 40000, packets=2, payload_bytes=60, first_ts=3.0, last_ts=4.0, sni={"both.example.test"}),
        ],
    )

    def _merge_order(first: Any, second: Any) -> dict[str, Any]:
        out_eps = pcap_ingest.to_runtime_endpoints(first)
        monkeypatch.setattr(pcap_ingest, "parse_pcap", lambda _p, _s=second: _s)
        capture._ingest_ecapture_pcapng(ec_file, out_eps, [], [], first)
        return {
            ep.value: ep.enrichment.get(SNI_MASQUERADE_KEY)
            for ep in out_eps
            if ep.kind == "domain"
        }

    res_ab = _merge_order(s_a, s_b)
    res_ba = _merge_order(s_b, s_a)
    assert res_ab == res_ba == {
        "masq.example.test": {"carriers": [f"{ip_m}:30135/tcp"]},
        "std.example.test": None,
        "both.example.test": {"carriers": [f"{ip_m}:30135/tcp", f"{ip_m}:40000/tcp"]},
    }


def test_r5_ecapture_parse_failure_propagates_through_gates_merge_and_readiness(tmp_path: Path) -> None:
    """R5 #8: eCapture-only parse failure survives merge_capture_quality and triggers packet_capture_parse_incomplete."""
    from fxapk.core.closure.gates import evaluate_capture_quality
    from fxapk.core.models import Report
    from fxapk.dynamic import capture_plan, merge, pcap_ingest

    # Non-eCapture baseline omits ecapture_parse_status key (preserves exact 17-key contract)
    base_q = evaluate_capture_quality({})
    assert "ecapture_parse_status" not in base_q and len(base_q) == 17

    # No floor file + eCapture parse_error
    bad_ec = pcap_ingest.PcapSummary(flows=[], parse_status="parse_error", error="corrupt")
    q = capture._build_capture_quality(
        bad_ec, [], {}, channel_ready=True,
        floor_parse_status="absent", ecapture_parse_status="parse_error",
    )
    assert q["dynamic_status"] == "failed"
    assert q["floor_parse_status"] == "absent"
    assert q["ecapture_parse_status"] == "parse_error"
    assert q["reason"] == "ecapture pcapng parse failed (parse_error); empty result does not imply zero traffic"

    rt_path = tmp_path / "runtime_report.json"
    rt_path.write_text(json.dumps({
        "capture_signals": {"quality": q, "ecapture_parse_status": "parse_error"},
    }), encoding="utf-8")
    rep = Report(package_name="app.example.test", leads=[], endpoints=[], findings=[], analyzer_status={}, meta={})
    norm = merge.merge_capture_quality(rep, str(rt_path))
    assert norm["dynamic_status"] == "failed"
    assert norm["floor_parse_status"] == "absent"
    assert norm["ecapture_parse_status"] == "parse_error"
    assert norm["reason"] == "ecapture pcapng parse failed (parse_error); empty result does not imply zero traffic"
    readiness = capture_plan.capture_evidence_readiness(rep)
    assert "packet_capture_parse_incomplete" in readiness["gaps"]

    # Floor ok + eCapture parse_error keeps floor_parse_status="ok" and still records gap
    q_ok_floor = capture._build_capture_quality(
        pcap_ingest.PcapSummary(flows=[], parse_status="ok"), [], {}, channel_ready=True,
        floor_parse_status="ok", ecapture_parse_status="truncated",
    )
    assert q_ok_floor["floor_parse_status"] == "ok"
    assert q_ok_floor["ecapture_parse_status"] == "truncated"
    assert "packet_capture_parse_incomplete" in capture_plan.capture_evidence_readiness(
        {"meta": {"capture_quality": q_ok_floor}},
    )["gaps"]


# ---------------------------------------------------------------------------
# 13. Codex Astra 6.3 Slice C R6 regressions (Items 1 & 2)
# ---------------------------------------------------------------------------


def test_r6_mitm_bridge_requires_confirmed_attribution_and_matching_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R6 #1 & #2: MITM bridge rejects probable attribution, mismatched local IP, and UDP/TCP mismatch."""
    from fxapk.core.models import Endpoint
    from fxapk.dynamic import pcap_ingest, socket_attr

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    rip = "198.51.100.88"

    # A) _collect_flow_endpoints records mitm_transport_peers & mitm_transports only on responded flows (keeping mitm_peers)
    collector: dict[str, Endpoint] = {}
    silent_udp = types.SimpleNamespace(
        request=types.SimpleNamespace(pretty_url="https://bridge.example.test/q", url="https://bridge.example.test/q", pretty_host="bridge.example.test", host="bridge.example.test", scheme="https"),
        server_conn=types.SimpleNamespace(peername=(rip, 443), transport_protocol="udp"),
        response=None,
    )
    ok_tcp = types.SimpleNamespace(
        request=types.SimpleNamespace(pretty_url="https://bridge.example.test/r", url="https://bridge.example.test/r", pretty_host="bridge.example.test", host="bridge.example.test", scheme="https"),
        server_conn=types.SimpleNamespace(peername=(rip, 443), transport_protocol="tcp"),
        response=types.SimpleNamespace(status_code=200),
    )
    capture._collect_flow_endpoints(silent_udp, "loc", collector)
    capture._collect_flow_endpoints(ok_tcp, "loc", collector)
    ip_rt = collector[rip].enrichment["runtime"]
    dom_rt = collector["bridge.example.test"].enrichment["runtime"]
    assert ip_rt["mitm_peers"] == [f"{rip}:443"]
    assert ip_rt["mitm_transport_peers"] == [f"tcp/{rip}:443"]
    assert ip_rt["mitm_transports"] == ["tcp"]
    assert dom_rt["mitm_transports"] == ["tcp"]

    # B) R6 #1: probable attribution (different local port & non-overlapping time window) must NOT produce complete
    e_other_port = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=59000,
        remote_ip=rip, remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=200.0, last_ts=201.0,
    )
    tbl_prob = socket_attr.UidSockets(
        entries=[e_other_port],
        by_remote={(rip, 443): [e_other_port]},
        by_conn={("tcp", 59000, rip, 443): [e_other_port]},
        target_uid=10100,
    )
    ec_oneway = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50000, rip, 443, packets=2, payload_bytes=80, first_ts=10.0, last_ts=11.0, sni={"bridge.example.test"}),
    ])
    empty_floor = pcap_ingest.PcapSummary(flows=[])
    labeled_prob = (("floor", empty_floor), ("ecapture", ec_oneway))
    merged_prob = capture._merge_pcap_summaries(empty_floor, ec_oneway)
    attr_prob, per_prob = capture._attribute_pcap_sources(labeled_prob, tbl_prob)
    assert attr_prob[f"tcp/{rip}:443"]["attribution"] == "probable"
    q_prob = capture._build_capture_quality(
        merged_prob, [collector[rip], collector["bridge.example.test"]], attr_prob,
        channel_ready=True, snapshot_table=tbl_prob, labeled_sources=labeled_prob, source_attrs=per_prob,
    )
    assert q_prob["bidirectional_mitm_attributed_count"] == 0 and q_prob["dynamic_status"] == "partial"

    # C) R6 #1 with snapshot_table: confirmed attr on wrong local_ip is also rejected
    e_wrong_lip = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.6", local_port=50000,
        remote_ip=rip, remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=10.0, last_ts=11.0,
    )
    tbl_wrong_lip = socket_attr.UidSockets(
        entries=[e_wrong_lip],
        by_remote={(rip, 443): [e_wrong_lip]},
        by_conn={("tcp", 50000, rip, 443): [e_wrong_lip]},
        target_uid=10100,
    )
    attr_wl, per_wl = capture._attribute_pcap_sources(labeled_prob, tbl_wrong_lip)
    q_wl = capture._build_capture_quality(
        merged_prob, [collector[rip]], attr_wl,
        channel_ready=True, snapshot_table=tbl_wrong_lip, labeled_sources=labeled_prob, source_attrs=per_wl,
    )
    assert q_wl["bidirectional_mitm_attributed_count"] == 0 and q_wl["dynamic_status"] == "partial"

    # D) R6 #2: confirmed target UDP/443 + other-UID TCP/443 must NOT authorize TCP MITM response (IP or domain)
    e_udp_tgt = socket_attr.SocketEntry(
        proto="udp", local_ip="10.0.0.5", local_port=50100,
        remote_ip=rip, remote_port=443, state="established",
        uid=10100, process="com.example.app", pid=111, first_ts=10.0, last_ts=12.0,
    )
    e_tcp_other = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=50200,
        remote_ip=rip, remote_port=443, state="established",
        uid=10200, process="com.example.other", pid=222, first_ts=10.0, last_ts=12.0,
    )
    tbl_proto = socket_attr.UidSockets(
        entries=[e_udp_tgt, e_tcp_other],
        by_remote={(rip, 443): [e_udp_tgt, e_tcp_other]},
        by_conn={
            ("udp", 50100, rip, 443): [e_udp_tgt],
            ("tcp", 50200, rip, 443): [e_tcp_other],
        },
        target_uid=10100,
    )
    floor_tcp = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "10.0.0.5", 50200, rip, 443, packets=2, payload_bytes=80, first_ts=10.0, last_ts=11.0, sni={"bridge.example.test"}),
    ])
    ec_udp = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("udp", "10.0.0.5", 50100, rip, 443, packets=2, payload_bytes=80, first_ts=10.0, last_ts=11.0, sni={"bridge.example.test"}),
    ])
    labeled_proto = (("floor", floor_tcp), ("ecapture", ec_udp))
    merged_proto = capture._merge_pcap_summaries(floor_tcp, ec_udp)
    attr_proto, per_proto = capture._attribute_pcap_sources(labeled_proto, tbl_proto)
    q_proto = capture._build_capture_quality(
        merged_proto, [collector[rip], collector["bridge.example.test"]], attr_proto,
        channel_ready=True, snapshot_table=tbl_proto, labeled_sources=labeled_proto, source_attrs=per_proto,
    )
    assert q_proto["bidirectional_mitm_attributed_count"] == 0 and q_proto["dynamic_status"] == "partial"

    # Legacy MITM fixture lacking mitm_transport_peers defaults to TCP -> also rejected against UDP/443
    legacy_mitm = Endpoint(kind="ip", value=rip, enrichment={"runtime": {"mitm_response_seen": True, "mitm_peers": [f"{rip}:443"]}})
    q_leg = capture._build_capture_quality(
        ec_udp, [legacy_mitm], {f"udp/{rip}:443": {"is_target_app": True, "attribution": "confirmed"}},
        channel_ready=True,
    )
    assert q_leg["bidirectional_mitm_attributed_count"] == 0 and q_leg["dynamic_status"] == "partial"

    # Matching UDP MITM response DOES authorize against confirmed UDP/443 -> complete
    udp_collector: dict[str, Endpoint] = {}
    ok_udp = types.SimpleNamespace(
        request=types.SimpleNamespace(pretty_url="https://bridge.example.test/h3", url="https://bridge.example.test/h3", pretty_host="bridge.example.test", host="bridge.example.test", scheme="https"),
        server_conn=types.SimpleNamespace(peername=(rip, 443), transport_protocol="udp"),
        response=types.SimpleNamespace(status_code=200),
    )
    capture._collect_flow_endpoints(ok_udp, "loc", udp_collector)
    q_udp_ok = capture._build_capture_quality(
        merged_proto, [udp_collector[rip]], attr_proto,
        channel_ready=True, snapshot_table=tbl_proto, labeled_sources=labeled_proto, source_attrs=per_proto,
    )
    assert q_udp_ok["bidirectional_mitm_attributed_count"] == 1 and q_udp_ok["dynamic_status"] == "complete"


def test_r7_mitm_bridge_indexes_flows_once_and_skips_non_candidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R7 #5: 2,000 confirmed flows + 1 matching MITM peer only validates the single candidate (no O(R*F) rescan)."""
    from fxapk.core.models import Endpoint
    from fxapk.dynamic import pcap_ingest, socket_attr

    n_flows = 2000
    flows = []
    entries = []
    by_remote: dict[tuple[str, int], list[socket_attr.SocketEntry]] = {}
    by_conn: dict[tuple[str, int, str, int], list[socket_attr.SocketEntry]] = {}
    source_attr: dict[str, dict[str, object]] = {}
    for i in range(n_flows):
        rip = f"198.51.100.{(i % 250) + 1}"
        rport = 4000 + (i // 250)
        lport = 40000 + i
        flows.append(pcap_ingest.Flow("tcp", "10.0.0.5", lport, rip, rport, packets=1, payload_bytes=64, first_ts=10.0, last_ts=11.0))
        entry = socket_attr.SocketEntry(
            proto="tcp", local_ip="10.0.0.5", local_port=lport,
            remote_ip=rip, remote_port=rport, state="established",
            uid=10100, process="app.example.test", pid=111, first_ts=9.0, last_ts=12.0,
        )
        entries.append(entry)
        by_remote[(rip, rport)] = [entry]
        by_conn[("tcp", lport, rip, rport)] = [entry]
        source_attr[f"tcp/{rip}:{rport}"] = {"is_target_app": True, "attribution": "confirmed"}
    target_rip = "198.51.100.10"
    target_rport = 4005
    summary = pcap_ingest.PcapSummary(flows=flows, parse_status="ok")
    tbl = socket_attr.UidSockets(entries=entries, by_remote=by_remote, by_conn=by_conn, target_uid=10100)
    mitm_ep = Endpoint(
        kind="ip",
        value=target_rip,
        enrichment={"runtime": {
            "mitm_response_seen": True,
            "mitm_peers": [f"{target_rip}:{target_rport}"],
            "mitm_transport_peers": [f"tcp/{target_rip}:{target_rport}"],
        }},
    )
    index_calls = 0
    check_calls = 0
    orig_index = capture._index_flows_by_remote
    orig_check = capture._source_confirmed_mitm_flows

    def _spy_index(*args, **kwargs):
        nonlocal index_calls
        index_calls += 1
        return orig_index(*args, **kwargs)

    def _spy_check(*args, **kwargs):
        nonlocal check_calls
        check_calls += 1
        return orig_check(*args, **kwargs)

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    monkeypatch.setattr(capture, "_index_flows_by_remote", _spy_index)
    monkeypatch.setattr(capture, "_source_confirmed_mitm_flows", _spy_check)

    q = capture._build_capture_quality(
        summary, [mitm_ep], source_attr,
        channel_ready=True, snapshot_table=tbl,
        labeled_sources=(("floor", summary),), source_attrs={"floor": source_attr},
    )
    assert q["bidirectional_mitm_attributed_count"] == 1
    assert q["dynamic_status"] == "complete"
    assert index_calls == 1
    assert check_calls == 1

    # No responded MITM candidates -> exits early without indexing or validating any flow
    q_none = capture._count_per_source_mitm_attributed(
        [], (("floor", summary),), {"floor": source_attr}, snapshot_table=tbl,
    )
    assert q_none == 0 and index_calls == 1 and check_calls == 1


@pytest.mark.wallclock
def test_r10_mitm_sni_bridge_gates_reused_generations_and_scales_linearly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R10: prevent multi-generation TCP/UDP SNI bleed and verify O(N) by_conn + repeated-SNI skip on 2,000 flows."""
    import time

    from fxapk.core.models import Endpoint
    from fxapk.dynamic import pcap_ingest, socket_attr

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    rip = "198.51.100.44"
    gen1_mitm = Endpoint(
        kind="domain",
        value="gen1.example.test",
        enrichment={"runtime": {"mitm_response_seen": True, "mitm_transports": ["tcp"]}},
    )
    reused_tcp = pcap_ingest.Flow(
        "tcp", "10.0.0.5", 50100, rip, 443,
        packets=4, payload_bytes=200, first_ts=11.0, last_ts=101.0,
        sni={"gen1.example.test", "gen2.example.test"},
        payload_first_ts=11.0, payload_last_ts=101.0,
        payload_epochs=[(0, 11.0, 11.0), (1, 101.0, 101.0)],
    )
    summ_tcp = pcap_ingest.PcapSummary(flows=[reused_tcp], parse_status="ok")
    e_gen2 = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=50100,
        remote_ip=rip, remote_port=443, state="established",
        uid=10100, process="app.example.test", pid=111, first_ts=100.0, last_ts=105.0,
    )
    tbl_gen2 = socket_attr.UidSockets(
        entries=[e_gen2], by_remote={(rip, 443): [e_gen2]},
        by_conn={("tcp", 50100, rip, 443): [e_gen2]}, target_uid=10100,
    )
    attr_tcp = {f"tcp/{rip}:443": {"is_target_app": True, "attribution": "confirmed"}}

    # (a) Only gen2 [100, 105] confirmed -> gen1.example.test must NOT bridge
    q_partial = capture._build_capture_quality(
        summ_tcp, [gen1_mitm], attr_tcp, channel_ready=True, snapshot_table=tbl_gen2,
        labeled_sources=(("floor", summ_tcp),), source_attrs={"floor": attr_tcp},
    )
    assert q_partial["bidirectional_mitm_attributed_count"] == 0
    assert q_partial["dynamic_status"] != "complete"

    # (b) Both gen1 [10, 15] and gen2 [100, 105] confirmed -> gen1.example.test bridges
    e_gen1 = socket_attr.SocketEntry(
        proto="tcp", local_ip="10.0.0.5", local_port=50100,
        remote_ip=rip, remote_port=443, state="established",
        uid=10100, process="app.example.test", pid=111, first_ts=10.0, last_ts=15.0,
    )
    tbl_both = socket_attr.UidSockets(
        entries=[e_gen1, e_gen2], by_remote={(rip, 443): [e_gen1, e_gen2]},
        by_conn={("tcp", 50100, rip, 443): [e_gen1, e_gen2]}, target_uid=10100,
    )
    q_both = capture._build_capture_quality(
        summ_tcp, [gen1_mitm], attr_tcp, channel_ready=True, snapshot_table=tbl_both,
        labeled_sources=(("floor", summ_tcp),), source_attrs={"floor": attr_tcp},
    )
    assert q_both["bidirectional_mitm_attributed_count"] == 1
    assert q_both["dynamic_status"] == "complete"

    # (c) Reused UDP 5-tuple with 2 QUIC SNIs in one merged window -> declined; single-SNI UDP -> confirmed
    q1_mitm = Endpoint(
        kind="domain",
        value="q1.example.test",
        enrichment={"runtime": {"mitm_response_seen": True, "mitm_transports": ["udp"]}},
    )
    e_udp = socket_attr.SocketEntry(
        proto="udp", local_ip="10.0.0.5", local_port=50200,
        remote_ip=rip, remote_port=443, state="established",
        uid=10100, process="app.example.test", pid=111, first_ts=9.0, last_ts=13.0,
    )
    tbl_udp = socket_attr.UidSockets(
        entries=[e_udp], by_remote={(rip, 443): [e_udp]},
        by_conn={("udp", 50200, rip, 443): [e_udp]}, target_uid=10100,
    )
    attr_udp = {f"udp/{rip}:443": {"is_target_app": True, "attribution": "confirmed"}}
    udp_multi = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow(
            "udp", "10.0.0.5", 50200, rip, 443,
            packets=2, payload_bytes=120, first_ts=10.0, last_ts=12.0,
            sni={"q1.example.test", "q2.example.test"},
            payload_first_ts=10.0, payload_last_ts=12.0, payload_epochs=[(0, 10.0, 12.0)],
        ),
    ], parse_status="ok")
    q_udp_ambig = capture._build_capture_quality(
        udp_multi, [q1_mitm], attr_udp, channel_ready=True, snapshot_table=tbl_udp,
        labeled_sources=(("floor", udp_multi),), source_attrs={"floor": attr_udp},
    )
    assert q_udp_ambig["bidirectional_mitm_attributed_count"] == 0
    assert q_udp_ambig["dynamic_status"] != "complete"

    udp_single = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow(
            "udp", "10.0.0.5", 50200, rip, 443,
            packets=2, payload_bytes=120, first_ts=10.0, last_ts=12.0,
            sni={"q1.example.test"},
            payload_first_ts=10.0, payload_last_ts=12.0, payload_epochs=[(0, 10.0, 12.0)],
        ),
    ], parse_status="ok")
    q_udp_ok = capture._build_capture_quality(
        udp_single, [q1_mitm], attr_udp, channel_ready=True, snapshot_table=tbl_udp,
        labeled_sources=(("floor", udp_single),), source_attrs={"floor": attr_udp},
    )
    assert q_udp_ok["bidirectional_mitm_attributed_count"] == 1
    assert q_udp_ok["dynamic_status"] == "complete"

    # (d) 2,000 TLS flows sharing one remote IP:443 and SNI (all-target + 1,999-unconfirmed-then-target) stay linear
    n_flows = 2000
    hot_rip = "198.51.100.45"
    hot_mitm = Endpoint(
        kind="domain",
        value="hot.example.test",
        enrichment={"runtime": {"mitm_response_seen": True, "mitm_transports": ["tcp"]}},
    )
    hot_flows = [
        pcap_ingest.Flow(
            "tcp", "10.0.0.5", 40000 + i, hot_rip, 443,
            packets=1, payload_bytes=64, first_ts=10.0, last_ts=11.0,
            sni={"hot.example.test"},
            payload_first_ts=10.0, payload_last_ts=11.0, payload_epochs=[(0, 10.0, 11.0)],
        )
        for i in range(n_flows)
    ]
    hot_summary = pcap_ingest.PcapSummary(flows=hot_flows, parse_status="ok")
    hot_attr = {f"tcp/{hot_rip}:443": {"is_target_app": True, "attribution": "confirmed"}}
    for mode in ("all_target", "last_target"):
        entries: list[socket_attr.SocketEntry] = []
        by_conn: dict[tuple[str, int, str, int], list[socket_attr.SocketEntry]] = {}
        for i in range(n_flows):
            uid = 10100 if (mode == "all_target" or i == n_flows - 1) else 10200
            ent = socket_attr.SocketEntry(
                proto="tcp", local_ip="10.0.0.5", local_port=40000 + i,
                remote_ip=hot_rip, remote_port=443, state="established",
                uid=uid, process="app.example.test" if uid == 10100 else "other.example.test",
                pid=111 if uid == 10100 else 222, first_ts=9.0, last_ts=12.0,
            )
            entries.append(ent)
            by_conn[("tcp", 40000 + i, hot_rip, 443)] = [ent]
        tbl_hot = socket_attr.UidSockets(
            entries=entries, by_remote={(hot_rip, 443): entries}, by_conn=by_conn, target_uid=10100,
        )
        with gc_isolated_from_prior_heap():
            t0 = time.perf_counter()
            q_hot = capture._build_capture_quality(
                hot_summary, [hot_mitm], hot_attr, channel_ready=True, snapshot_table=tbl_hot,
                labeled_sources=(("floor", hot_summary),), source_attrs={"floor": hot_attr},
            )
            elapsed = time.perf_counter() - t0
        assert q_hot["bidirectional_mitm_attributed_count"] == 1, mode
        assert q_hot["dynamic_status"] == "complete", mode
        assert elapsed < 0.5, f"{mode} took {elapsed:.3f}s"
