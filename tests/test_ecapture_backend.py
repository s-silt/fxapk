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

import json
import os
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

    monkeypatch.setattr(device, "has_device", lambda: True)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(doctor, "_device_is_rooted", lambda serial=None: True)
    seen_cmds: list[str] = []

    def _root_probe(cmd: str, serial: str | None = None) -> bool:
        seen_cmds.append(cmd)
        return cmd == capability_probe.ECAPTURE_REMOTE_CHECK_CMD

    monkeypatch.setattr(provision, "_adb_root_shell", _root_probe)
    item_ok = doctor._check_ecapture("dev1")
    assert item_ok["ok"] is True and "/data/local/tmp/ecapture" in item_ok["detail"]
    assert seen_cmds and '[ "$(id -u)" = 0 ] && test -x /data/local/tmp/ecapture' in seen_cmds[0]

    # Absent on device, invalid 4-byte stub -> rejected; valid ELF64 ARM64 -> ok=True
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: False)
    ec_host = tmp_path / "ecapture"
    ec_host.write_bytes(b"\x7fELF")
    monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(ec_host))
    assert doctor._check_ecapture("dev1")["ok"] is False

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
    monkeypatch.setattr(capture, "_check_frida_version_match", lambda serial=None: (True, ""))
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

    # Mock ARM64 Root device with /data/local/tmp/ecapture + UID 10234 + libflutter.so
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10234",))
    monkeypatch.setattr(
        capture, "_discover_ecapture_libssl",
        lambda pkg, serial=None: "/data/app/com.example.flut/lib/arm64/libflutter.so",
    )

    root_cmds: list[str] = []

    def _fake_root_shell(cmd: str, serial: str | None = None) -> bool:
        root_cmds.append(cmd)
        return True

    monkeypatch.setattr(provision, "_adb_root_shell", _fake_root_shell)

    # Synthetic pcapng with embedded DSB TLSK secrets pulled into .tmp
    keylog_line = b"CLIENT_TRAFFIC_SECRET_0 1122334455667788 aabbccddeeff0011\n"
    synthetic_pcapng = _pcapng_shb("<") + _pcapng_idb("<") + _pcapng_dsb(keylog_line, endian="<")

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
    assert res["capture_signals"]["ecapture_started"] is True
    assert res["capture_signals"]["ecapture_pulled"] is True
    assert res["capture_signals"]["ecapture_libssl"] == "/data/app/com.example.flut/lib/arm64/libflutter.so"

    # Verify launch command passed --uid 10234 and --libssl, and finally sent kill -INT
    assert any("--uid 10234" in c and "--libssl '/data/app/com.example.flut/lib/arm64/libflutter.so'" in c for c in root_cmds)
    assert any("kill -INT" in c for c in root_cmds)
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
    monkeypatch.setattr(capture, "_check_frida_version_match", lambda serial=None: (True, ""))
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
    monkeypatch.setattr(capture, "_find_or_push_ecapture", lambda serial=None: "/data/local/tmp/ecapture")
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10001",))
    monkeypatch.setattr(capture, "_discover_ecapture_libssl", lambda pkg, serial=None: "")
    monkeypatch.setattr(capture, "_wait", lambda _s: None)

    # 1) Launch returns False -> cleanup invoked with kill -INT/TERM/KILL + rm -f
    cmds: list[str] = []

    def _fail_launch(cmd: str, serial: str | None = None) -> bool:
        cmds.append(cmd)
        return "nohup" not in cmd

    monkeypatch.setattr(provision, "_adb_root_shell", _fail_launch)
    assert capture._start_ecapture("com.example.app", tmp_path, "dev1", pass_tag="pass1") is None
    assert len(cmds) == 2
    assert "'/data/local/tmp/fxapk_ecapture.pcapng.pass1'" in cmds[0]
    assert "kill -KILL" in cmds[1] and "rm -f '/data/local/tmp/fxapk_ecapture.pid.pass1' '/data/local/tmp/fxapk_ecapture.pcapng.pass1'" in cmds[1]

    # 2) _stop_ecapture escalates kill -TERM -> kill -KILL before deleting pidfile
    stop_cmds: list[str] = []
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: (stop_cmds.append(cmd), True)[1])
    monkeypatch.setattr(capture, "_adb_pull_to", lambda remote, local_tmp, serial=None: False)
    handle = capture._EcaptureHandle(
        remote_pcapng="/data/local/tmp/fxapk_ecapture.pcapng.pass2",
        pid_path="/data/local/tmp/fxapk_ecapture.pid.pass2",
        serial="dev1",
    )
    capture._stop_ecapture(handle, tmp_path)
    idx_int = next(i for i, c in enumerate(stop_cmds) if "kill -INT" in c)
    idx_esc = next(i for i, c in enumerate(stop_cmds) if "kill -TERM" in c and "kill -KILL" in c)
    idx_rm = next(i for i, c in enumerate(stop_cmds) if "rm -f '/data/local/tmp/fxapk_ecapture.pid.pass2'" in c)
    assert idx_int < idx_esc < idx_rm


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
    monkeypatch.setattr(capture, "_check_frida_version_match", lambda serial=None: (True, ""))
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
    monkeypatch.setattr(device, "has_device", lambda: (_ for _ in ()).throw(AssertionError("redundant has_device")))
    monkeypatch.setattr(provision, "device_abi", lambda s=None: (_ for _ in ()).throw(AssertionError("redundant device_abi")))
    monkeypatch.setattr(D, "_device_is_rooted", lambda s=None: (_ for _ in ()).throw(AssertionError("redundant _device_is_rooted")))
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: cmd == capability_probe.ECAPTURE_REMOTE_CHECK_CMD)

    res = D.run(profile="full", auto_fix=False)
    ec_item = next(it for it in res["items"] if it["name"] == D._NAME_ECAPTURE)
    assert ec_item["ok"] is True
