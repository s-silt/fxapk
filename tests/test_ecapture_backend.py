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
    capture,
    doctor,
    merge,
    provision,
    tshark_backend,
)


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
    # 1) Flutter bundled lib
    def _adb_flutter(args: list[str], serial: str | None = None) -> str | None:
        if args[:3] == ["shell", "pm", "path"]:
            return "package:/data/app/~~ab12==/com.example.flut-cd34==/base.apk\n"
        if args[:2] == ["shell", "ls"] and args[2].endswith("/lib/arm64"):
            return "libapp.so\nlibflutter.so\n"
        return ""

    monkeypatch.setattr(capture, "_adb_capture", _adb_flutter)
    monkeypatch.setattr(capture, "_adb_root_capture", lambda cmd, serial=None: "")
    assert capture._discover_ecapture_libssl("com.example.flut", "dev1") == (
        "/data/app/~~ab12==/com.example.flut-cd34==/lib/arm64/libflutter.so"
    )

    # 2) Cronet in arm64-v8a
    def _adb_cronet(args: list[str], serial: str | None = None) -> str | None:
        if args[:3] == ["shell", "pm", "path"]:
            return "package:/data/app/com.example.cro-1/base.apk\n"
        if args[:2] == ["shell", "ls"] and args[2].endswith("/lib/arm64-v8a"):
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

    # 4) Malicious pm path with shell metacharacter -> rejected cleanly
    monkeypatch.setattr(
        capture, "_adb_capture",
        lambda args, serial=None: "package:/data/app/a;id/base.apk\n" if args[:3] == ["shell", "pm", "path"] else "libflutter.so",
    )
    assert capture._discover_ecapture_libssl("com.example.evil", "dev1") == ""


def test_arm64_elf_header_validation(tmp_path: Path) -> None:
    arm64_bin = tmp_path / "ecapture_arm64"
    # ELF64 LE + e_machine=183 (EM_AARCH64)
    arm64_bin.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + struct.pack("<H", 183) + b"\x00" * 16)
    assert capture._is_valid_arm64_ecapture_bin(arm64_bin) is True

    x64_bin = tmp_path / "ecapture_x64"
    x64_bin.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + struct.pack("<H", 62) + b"\x00" * 16)
    assert capture._is_valid_arm64_ecapture_bin(x64_bin) is False

    txt = tmp_path / "not_elf"
    txt.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    assert capture._is_valid_arm64_ecapture_bin(txt) is False


# ---------------------------------------------------------------------------
# 5. doctor informational eCapture probe (non-critical)
# ---------------------------------------------------------------------------


def test_doctor_ecapture_informational_and_non_critical(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert doctor._NAME_ECAPTURE not in doctor._CRITICAL
    assert doctor._NAME_ECAPTURE not in doctor._FLOOR_CRITICAL

    monkeypatch.setattr(device, "has_device", lambda: True)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(doctor, "_device_is_rooted", lambda serial=None: True)
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: "test -x /data/local/tmp/ecapture" in cmd)
    item_ok = doctor._check_ecapture("dev1")
    assert item_ok["ok"] is True and "/data/local/tmp/ecapture" in item_ok["detail"]

    # Absent on device, host FXAPK_ECAPTURE_BIN configured -> ok=True
    monkeypatch.setattr(provision, "_adb_root_shell", lambda cmd, serial=None: False)
    ec_host = tmp_path / "ecapture"
    ec_host.write_bytes(b"\x7fELF")
    monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(ec_host))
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
