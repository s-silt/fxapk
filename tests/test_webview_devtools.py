"""PR-R5: Root target-UID WebView DevTools CDP -> #341 dual-plane sideload tests."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import struct
import threading
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import device, proctree, tools, web_supplement_runtime
from fxapk.core.models import Report
from fxapk.dynamic import webview_devtools
from fxapk.report import digest as report_digest

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _run_cdp_http_and_ws_server(
    response_payload: dict[str, Any],
    *,
    ws_path: str,
) -> tuple[int, threading.Event, threading.Thread, list[str]]:
    """Single-port raw loopback server serving both HTTP GET /json and RFC-6455 WebSocket upgrade.

    Avoids ``http.server.HTTPServer`` (whose ``server_bind`` calls ``socket.getfqdn("127.0.0.1")``,
    stalling ~5s in macOS mDNSResponder reverse-DNS lookup on CI runners) and exercises the unpatched
    same-port ``validate_loopback_ws_url`` and ``cdp_eval_loopback_dom`` paths directly.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = int(srv.getsockname()[1])
    srv.listen(4)
    stop_event = threading.Event()
    seen: list[str] = []

    def _recv_n(conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            part = conn.recv(n - len(buf))
            if not part:
                raise EOFError("ws_short_read")
            buf.extend(part)
        return bytes(buf)

    def _serve() -> None:
        served_ws = False
        try:
            srv.settimeout(0.5)
            deadline = 30
            waited = 0
            while not stop_event.is_set() and not served_ws and waited < deadline:
                try:
                    conn, _addr = srv.accept()
                except TimeoutError:
                    waited += 1
                    continue
                with conn:
                    conn.settimeout(15.0)
                    req = b""
                    while b"\r\n\r\n" not in req:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        req += chunk
                    if b"\r\n\r\n" not in req:
                        continue
                    text = req.decode("latin-1", errors="replace")
                    lines = text.splitlines()
                    if not lines:
                        continue
                    seen.append(lines[0])
                    hdrs = {
                        line.split(":", 1)[0].strip().lower(): line.split(":", 1)[1].strip()
                        for line in lines[1:]
                        if ":" in line
                    }
                    if hdrs.get("upgrade", "").lower() != "websocket":
                        body = json.dumps([
                            {
                                "type": "page",
                                "url": "https://landing.example.test/download",
                                "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}{ws_path}",
                            },
                            {
                                "type": "page",
                                "url": "https://evil.example.test/off-host",
                                "webSocketDebuggerUrl": "ws://198.51.100.99:9222/devtools/page/BAD",
                            },
                        ]).encode("utf-8")
                        resp = (
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/json\r\n"
                            f"Content-Length: {len(body)}\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode("ascii") + body
                        conn.sendall(resp)
                        continue

                    assert ws_path in lines[0]
                    accept = base64.b64encode(
                        hashlib.sha1((hdrs["sec-websocket-key"] + _WS_GUID).encode("ascii")).digest()
                    ).decode("ascii")
                    conn.sendall(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode("ascii")
                    )
                    head = _recv_n(conn, 2)
                    assert len(head) == 2 and (head[1] & 0x80) != 0
                    length = head[1] & 0x7F
                    if length == 126:
                        length = struct.unpack("!H", _recv_n(conn, 2))[0]
                    elif length == 127:
                        length = struct.unpack("!Q", _recv_n(conn, 8))[0]
                    mask = _recv_n(conn, 4)
                    body = _recv_n(conn, length)
                    unmasked = bytes(b ^ mask[i % 4] for i, b in enumerate(body))
                    req_json = json.loads(unmasked.decode("utf-8"))
                    seen.append(str(req_json.get("method")))

                    msg = json.dumps({
                        "id": req_json["id"],
                        "result": {"result": {"value": json.dumps(response_payload)}},
                    }).encode("utf-8")
                    if len(msg) < 126:
                        frame = bytes([0x81, len(msg)]) + msg
                    elif len(msg) < 65536:
                        frame = bytes([0x81, 126]) + struct.pack("!H", len(msg)) + msg
                    else:
                        frame = bytes([0x81, 127]) + struct.pack("!Q", len(msg)) + msg
                    conn.sendall(frame)
                    served_ws = True
                    try:
                        conn.shutdown(socket.SHUT_WR)
                        while conn.recv(256):
                            pass
                    except OSError:
                        pass
        finally:
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return port, stop_event, t, seen


def test_discover_sockets_enforces_target_uid_and_rejects_chrome() -> None:
    """PR-R5：/proc/net/unix 扫描严格按目标 UID + cmdline 过滤，拒绝 Chrome 与非目标 UID。"""
    unix_dump = (
        "00000000: 00000002 00000000 00010000 0001 01 1001 @webview_devtools_remote_2001\n"
        "00000000: 00000002 00000000 00010000 0001 01 1002 @webview_devtools_remote_2002\n"
        "00000000: 00000002 00000000 00010000 0001 01 1003 @webview_devtools_remote_2003\n"
        "00000000: 00000002 00000000 00010000 0001 01 1004 @chrome_devtools_remote\n"
    )
    pids = webview_devtools.find_webview_devtools_pids(unix_dump)
    assert pids == [2001, 2002, 2003]

    ok_target, uid_t, cmd_t = webview_devtools.verify_target_webview_pid(
        2001,
        "com.example.target",
        {"10234"},
        status_text="Uid:\t10234\t10234\t10234\t10234\n",
        cmdline_text="com.example.target:web\x00",
    )
    assert ok_target is True and uid_t == "10234" and cmd_t == "com.example.target:web"

    ok_uid_mismatch, _, _ = webview_devtools.verify_target_webview_pid(
        2002,
        "com.example.target",
        {"10234"},
        status_text="Uid:\t10999\t10999\t10999\t10999\n",
        cmdline_text="com.example.target\x00",
    )
    assert ok_uid_mismatch is False

    ok_chrome, _, _ = webview_devtools.verify_target_webview_pid(
        2003,
        "com.example.target",
        {"10234"},
        status_text="Uid:\t10234\t10234\t10234\t10234\n",
        cmdline_text="com.android.chrome\x00",
    )
    assert ok_chrome is False


def test_ws_url_validator_rejects_non_loopback_and_wrong_port() -> None:
    assert webview_devtools.validate_loopback_ws_url("ws://127.0.0.1:41234/devtools/page/1", 41234) == "/devtools/page/1"
    assert webview_devtools.validate_loopback_ws_url("ws://198.51.100.10:41234/devtools/page/1", 41234) is None
    assert webview_devtools.validate_loopback_ws_url("ws://127.0.0.1:9999/devtools/page/1", 41234) is None
    assert webview_devtools.validate_loopback_ws_url("wss://127.0.0.1:41234/devtools/page/1", 41234) is None


def test_capture_webview_cdp_loopback_teardown_and_dual_plane_sideload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-R5 端到端：本地 RFC-6455 loopback DOM 抓取（<=256 KiB）+ finally 拆除 adb forward
    -> web_supplement_runtime.apply_verified -> WebSideloadSurfaceAnalyzer -> sideload_assessment -> digest。"""
    big_html = (
        "<html><head><title>Synthetic Download</title></head><body>"
        '<a href="https://dl.example.test/release/app-release.apk">下载安卓版</a>'
        '<script>var API_BASE = "https://api.example.test/v1";</script>'
        + ("A" * (webview_devtools.MAX_DOM_BYTES + 4096))
        + "</body></html>"
    )
    ws_path = "/devtools/page/SYN1"
    cdp_port, stop_event, cdp_thread, ws_seen = _run_cdp_http_and_ws_server(
        {"href": "https://landing.example.test/download", "html": big_html},
        ws_path=ws_path,
    )

    adb_cmds: list[list[str]] = []

    def fake_run_owned(argv: list[str], **_kw: Any) -> proctree.OwnedRun:
        adb_cmds.append(list(argv))
        joined = " ".join(argv)
        if "forward" in argv and "--remove" not in argv:
            return proctree.OwnedRun(0, f"{cdp_port}\n", "", False, True, True, False, ())
        if "/proc/net/unix" in joined:
            return proctree.OwnedRun(
                0,
                "00000000: 00000002 00000000 00010000 0001 01 1001 @webview_devtools_remote_2001\n"
                "00000000: 00000002 00000000 00010000 0001 01 1002 @webview_devtools_remote_2003\n",
                "",
                False,
                True,
                True,
                False,
                (),
            )
        if "/proc/2001/status" in joined:
            return proctree.OwnedRun(0, "Uid:\t10234\t10234\t10234\t10234\n", "", False, True, True, False, ())
        if "/proc/2001/cmdline" in joined:
            return proctree.OwnedRun(0, "com.example.target\x00", "", False, True, True, False, ())
        if "/proc/2003/status" in joined:
            return proctree.OwnedRun(0, "Uid:\t10234\t10234\t10234\t10234\n", "", False, True, True, False, ())
        if "/proc/2003/cmdline" in joined:
            return proctree.OwnedRun(0, "com.android.chrome\x00", "", False, True, True, False, ())
        return proctree.OwnedRun(0, "", "", False, True, True, False, ())

    monkeypatch.setattr(tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(device, "probe_root_su_mode", lambda serial=None: "su_0_sh")
    monkeypatch.setattr(device, "resolve_package_uids", lambda pkg, serial=None, pid=None: ("10234",))
    monkeypatch.setattr(webview_devtools, "run_owned", fake_run_owned)

    try:
        cap = webview_devtools.capture_target_webview_dom(
            "com.example.target",
            serial="DEV_CDP_1",
            out_dir=tmp_path / "cdp_out",
        )
    finally:
        stop_event.set()
        cdp_thread.join(timeout=3.0)

    assert cap["status"] == "ok", f"cap={cap} ws_seen={ws_seen}"
    assert len(cap["pages"]) == 1
    assert cap["pages"][0]["pid"] == 2001
    assert "Runtime.evaluate" in ws_seen
    # Verify adb forward --remove always ran in finally!
    assert any("forward" in c and "--remove" in c and f"tcp:{cdp_port}" in c for c in adb_cmds)

    verified = cap["verified"]
    assert verified["provider"] == "fxapk-webview-cdp"
    dom_path = Path(cap["pages"][0]["local_path"])
    assert dom_path.stat().st_size <= webview_devtools.MAX_DOM_BYTES

    # Feed into #341 web_supplement_runtime -> WebSideloadSurfaceAnalyzer -> sideload_assessment -> digest!
    report = Report(
        package_name="com.example.target",
        meta={"sample_sha256": "a" * 64},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    receipt = web_supplement_runtime.apply_verified(
        report,
        verified,
        publish_dir=str(tmp_path / "publish"),
        material_dir=str(tmp_path / "material"),
        live_cdp=True,
    )
    assert receipt["status"] == "executed"
    assert "sideload_assessment" in report.meta
    assert isinstance(report.meta["sideload_assessment"], dict)
    assert "attribution" in report.meta["sideload_assessment"]
    assert "primary" in report.meta["sideload_assessment"]
    assert "review" in report.meta["sideload_assessment"]
    assert "web.dropper_direct_apk_trigger" in report.meta["sideload_assessment"].get("active_feature_names", [])
    from fxapk.report import json as report_json

    dig = report_digest.build_digest(report_json._to_jsonable(report))
    assert "sideload_assessment" in dig
    assert dig["sideload_assessment"]["attribution"] == report.meta["sideload_assessment"]["attribution"]
    assert dig["sideload_assessment"]["primary"] == report.meta["sideload_assessment"]["primary"]
    assert dig["sideload_assessment"]["review"] == report.meta["sideload_assessment"]["review"]


def _start_custom_ws_server(handler_fn: Any) -> tuple[int, threading.Thread]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = int(srv.getsockname()[1])
    srv.listen(1)

    def _serve() -> None:
        try:
            srv.settimeout(5.0)
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(5.0)
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = conn.recv(1024)
                    if not chunk:
                        return
                    req += chunk
                hdrs = {
                    line.split(":", 1)[0].strip().lower(): line.split(":", 1)[1].strip()
                    for line in req.decode("latin-1", errors="replace").splitlines()[1:]
                    if ":" in line
                }
                accept = base64.b64encode(
                    hashlib.sha1((hdrs["sec-websocket-key"] + _WS_GUID).encode("ascii")).digest()
                ).decode("ascii")
                handshake = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                handler_fn(conn, handshake)
        finally:
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return port, t


def test_ws_preserves_trailing_bytes_after_101_handshake() -> None:
    """PR-R5 红队 #3：101 升级响应与首帧同包到达时，必须保留尾部字节不丢帧。"""
    msg = json.dumps({
        "id": 1,
        "result": {"result": {"value": json.dumps({"href": "https://a.example.test", "html": "<html>ok</html>"})}},
    }).encode("utf-8")
    frame = bytes([0x81, len(msg)]) + msg

    def _send_coalesced(conn: socket.socket, handshake: bytes) -> None:
        # 故意把 101 响应头与首个 WS 响应帧合并在同一次 sendall 发出
        conn.sendall(handshake + frame)
        try:
            conn.recv(1024)
        except OSError:
            return

    port, t = _start_custom_ws_server(_send_coalesced)
    try:
        res = webview_devtools.cdp_eval_loopback_dom(port, "/devtools/page/COALESCE", timeout=3.0)
        assert res == ("https://a.example.test", b"<html>ok</html>")
    finally:
        t.join(timeout=3.0)


def test_ws_rejects_reserved_opcode_and_bounds_ping_flood_dos() -> None:
    """PR-R5 红队 #3：拒绝保留 opcode 并封顶 PING 帧洪泛 DoS。"""
    def _send_reserved(conn: socket.socket, handshake: bytes) -> None:
        conn.sendall(handshake)
        conn.recv(1024)
        conn.sendall(bytes([0x83, 0x00]))  # opcode 0x3 reserved

    port1, t1 = _start_custom_ws_server(_send_reserved)
    try:
        with pytest.raises(ValueError, match="ws_reserved_opcode"):
            webview_devtools.cdp_eval_loopback_dom(port1, "/devtools/page/RES", timeout=3.0)
    finally:
        t1.join(timeout=3.0)

    def _send_ping_flood(conn: socket.socket, handshake: bytes) -> None:
        conn.sendall(handshake)
        conn.recv(1024)
        # 连续发送超过 MAX_WS_FRAMES_PER_MSG 的 PING 帧，并保持连接等待客户端主动断开（避免 Windows RST）
        conn.sendall(bytes([0x89, 0x00]) * (webview_devtools.MAX_WS_FRAMES_PER_MSG + 4))
        conn.settimeout(1.0)
        try:
            while conn.recv(1024):
                pass
        except OSError:
            return

    port2, t2 = _start_custom_ws_server(_send_ping_flood)
    try:
        with pytest.raises(ValueError, match="ws_frame_limit_exceeded"):
            webview_devtools.cdp_eval_loopback_dom(port2, "/devtools/page/PING", timeout=3.0)
    finally:
        t2.join(timeout=3.0)


def test_capture_webview_cdp_fails_closed_on_write_conflict_and_symlink(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """PR-R5 红队 #3：写冲突或 symlink 目录必须 fail-closed 且仍拆除 adb forward。"""
    # 1) symlink out_dir / snap_dir 拒绝
    out_sym = tmp_path / "sym_out"
    monkeypatch.setattr(tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(device, "probe_root_su_mode", lambda serial=None: "su_0_sh")
    monkeypatch.setattr(device, "resolve_package_uids", lambda pkg, serial=None, pid=None: ("10234",))
    monkeypatch.setattr(
        webview_devtools,
        "_run_root_shell",
        lambda adb_base, mode, cmd, **_k: (
            (True, "0: 0 0 0 0 0 1 @webview_devtools_remote_2001\n") if "/proc/net/unix" in cmd
            else (True, "Uid:\t10234\n") if "/status" in cmd
            else (True, "com.example.target\x00")
        ),
    )
    monkeypatch.setattr(webview_devtools, "_has_symlink_ancestor", lambda p: True)
    sym_res = webview_devtools.capture_target_webview_dom("com.example.target", serial="DEV1", out_dir=out_sym)
    assert sym_res["status"] == "failed" and sym_res["reason"] == "webview_cdp_symlink_forbidden"

    # 2) atomic_create_bytes 返回 False（已存在文件冲突）→ fail-closed 且仍跑 adb forward --remove
    monkeypatch.setattr(webview_devtools, "_has_symlink_ancestor", lambda p: False)
    out_conflict = tmp_path / "conflict_out"
    (out_conflict / "webview_cdp").mkdir(parents=True)
    (out_conflict / "webview_cdp" / "page_1.html").write_bytes(b"preexisting")

    adb_cmds: list[list[str]] = []

    def fake_run_owned(argv: list[str], **_k: Any) -> proctree.OwnedRun:
        adb_cmds.append(list(argv))
        if "forward" in argv and "--remove" not in argv:
            return proctree.OwnedRun(0, "45123\n", "", False, True, True, False, ())
        return proctree.OwnedRun(0, "", "", False, True, True, False, ())

    monkeypatch.setattr(webview_devtools, "run_owned", fake_run_owned)
    monkeypatch.setattr(
        webview_devtools,
        "_http_get_loopback_json",
        lambda port, path="/json", timeout=5.0: [{"type": "page", "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/page/1"}],
    )
    monkeypatch.setattr(
        webview_devtools,
        "cdp_eval_loopback_dom",
        lambda port, ws_path, timeout=5.0: ("https://x.example.test", b"<html>new</html>"),
    )
    res = webview_devtools.capture_target_webview_dom("com.example.target", serial="DEV1", out_dir=out_conflict)
    assert res["status"] == "failed" and res["reason"] == "webview_cdp_write_conflict"
    assert (out_conflict / "webview_cdp" / "page_1.html").read_bytes() == b"preexisting"
    assert any("forward" in c and "--remove" in c and "tcp:45123" in c for c in adb_cmds)
