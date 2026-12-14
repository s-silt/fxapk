"""Root target-UID WebView DevTools (CDP) bounded DOM capture for dual-plane (#341) sideload correlation.

Security and forensic controls:
- Reads ``/proc/net/unix`` via ``proctree.run_owned`` root shell to find ``@webview_devtools_remote_<pid>``.
- Enforces strict **target-UID ownership**: ``/proc/<pid>/status`` real UID must be in
  ``device.resolve_package_uids(package, serial)`` AND ``/proc/<pid>/cmdline`` must equal ``package``
  or start with ``package + ":"`` (strictly rejecting Chrome, system browsers, and unrelated UIDs).
- Creates an ephemeral ``adb forward tcp:0 localabstract:webview_devtools_remote_<pid>`` with
  guaranteed ``finally: adb forward --remove tcp:<port>``.
- Queries strictly loopback ``http://127.0.0.1:<port>/json`` (``<= 4`` pages), validates every
  ``webSocketDebuggerUrl`` is strictly ``ws://127.0.0.1:<port>/devtools/...``, and captures bounded
  (``<= 256 KiB``) ``location.href`` + ``document.documentElement.outerHTML`` over a minimal stdlib
  RFC-6455 loopback client.
- Writes snapshots atomically via ``atomic_create_bytes`` and builds a verified bundle with
  ``provider="fxapk-webview-cdp"`` for ``web_supplement`` / ``WebSideloadSurfaceAnalyzer``.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import os
import re
import socket
import struct
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fxapk.core import device, tools
from fxapk.core.atomic import atomic_create_bytes
from fxapk.core.proctree import run_owned

logger = logging.getLogger(__name__)

WEBVIEW_CDP_PROVIDER = "fxapk-webview-cdp"
MAX_WEBVIEW_PAGES = 4
MAX_DOM_BYTES = 256 * 1024
MAX_JSON_LIST_BYTES = 512 * 1024
MAX_WS_FRAME_BYTES = 512 * 1024
MAX_WS_FRAMES_PER_MSG = 64
_ALLOWED_WS_OPCODES = frozenset({0x0, 0x1, 0x2, 0x8, 0x9, 0xA})
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_WEBVIEW_UNIX_RE = re.compile(r"@webview_devtools_remote_(\d+)\b")
_WS_PATH_RE = re.compile(r"^/devtools/[A-Za-z0-9._:/%?&=+-]{1,256}$")


def _adb_base(serial: str | None) -> list[str] | None:
    adb = tools.adb_path()
    if not adb:
        return None
    if serial is not None:
        if not isinstance(serial, str) or not _SERIAL_RE.fullmatch(serial):
            return None
        return [adb, "-s", serial]
    return [adb]


def _run_root_shell(
    adb_base: list[str],
    root_mode: str,
    cmd: str,
    *,
    timeout: float = 8.0,
    max_stdout: int = 262144,
) -> tuple[bool, str]:
    remote = device.root_shell_command(cmd, root_mode)
    res = run_owned(
        [*adb_base, "shell", remote],
        timeout=timeout,
        max_stdout_bytes=max_stdout,
        max_stderr_bytes=65536,
    )
    ok = (
        res.returncode == 0
        and not res.timed_out
        and not res.reason_codes
        and res.ownership_complete
        and res.termination_complete
        and not res.forced_tree_kill
    )
    return ok, res.stdout or ""


def find_webview_devtools_pids(raw_proc_net_unix: str) -> list[int]:
    """Extract strictly numeric PIDs from ``@webview_devtools_remote_<pid>`` lines."""
    pids: list[int] = []
    seen: set[int] = set()
    for match in _WEBVIEW_UNIX_RE.finditer(raw_proc_net_unix):
        pid = int(match.group(1))
        if 0 < pid <= 2**31 - 1 and pid not in seen:
            seen.add(pid)
            pids.append(pid)
    return pids


def verify_target_webview_pid(
    pid: int,
    package: str,
    target_uids: set[str],
    *,
    status_text: str,
    cmdline_text: str,
) -> tuple[bool, str | None, str]:
    """Enforce strict target-UID AND package/package:* cmdline ownership (rejects Chrome/browsers)."""
    if not target_uids or not device.is_valid_package(package):
        return False, None, ""
    uid_match = re.search(r"^Uid:\s*(\d+)", status_text, re.MULTILINE)
    if uid_match is None:
        return False, None, ""
    uid_str = uid_match.group(1)
    if uid_str not in target_uids:
        return False, uid_str, ""
    cmdline = cmdline_text.split("\x00", 1)[0].strip()
    if cmdline != package and not cmdline.startswith(package + ":"):
        return False, uid_str, cmdline
    return True, uid_str, cmdline


def validate_loopback_ws_url(ws_url: object, expected_port: int) -> str | None:
    """Validate that a CDP WebSocket URL targets strictly ``ws://127.0.0.1:<expected_port>/devtools/...``."""
    if not isinstance(ws_url, str) or not ws_url or len(ws_url) > 512:
        return None
    try:
        parsed = urlsplit(ws_url)
    except ValueError:
        return None
    if parsed.scheme != "ws":
        return None
    if parsed.hostname != "127.0.0.1" or parsed.port != expected_port:
        return None
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        return None
    path_and_q = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    if not _WS_PATH_RE.fullmatch(path_and_q):
        return None
    return path_and_q


def _http_get_loopback_json(port: int, path: str = "/json", *, timeout: float = 5.0) -> list[dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}", "Connection": "close"})
        resp = conn.getresponse()
        if resp.status != 200:
            return []
        raw = resp.read(MAX_JSON_LIST_BYTES + 1)
        if len(raw) > MAX_JSON_LIST_BYTES:
            return []
    finally:
        conn.close()
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    return [item for item in parsed if isinstance(item, dict)]


def _has_symlink_ancestor(path: Path) -> bool:
    current = path
    for _ in range(64):
        try:
            if current.is_symlink():
                return True
        except OSError:
            return True
        if current.parent == current:
            return False
        current = current.parent
    return True


def _recv_exact(
    sock: socket.socket,
    n: int,
    *,
    deadline: float,
    buf: bytearray,
) -> bytes:
    if n <= 0:
        return b""
    out = bytearray()
    if buf:
        take = min(n, len(buf))
        out.extend(buf[:take])
        del buf[:take]
    while len(out) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("ws_deadline_exceeded")
        sock.settimeout(max(0.05, remaining))
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ConnectionError("ws_eof")
        out.extend(chunk)
    return bytes(out)


def _ws_send_frame(sock: socket.socket, opcode: int, payload: bytes) -> None:
    mask_key = os.urandom(4)
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _ws_recv_message(
    sock: socket.socket,
    *,
    deadline: float,
    buf: bytearray,
    max_bytes: int = MAX_WS_FRAME_BYTES,
    max_frames: int = MAX_WS_FRAMES_PER_MSG,
) -> str | None:
    fragments = bytearray()
    for _ in range(max_frames):
        if time.monotonic() >= deadline:
            raise TimeoutError("ws_deadline_exceeded")
        hdr = _recv_exact(sock, 2, deadline=deadline, buf=buf)
        fin = bool(hdr[0] & 0x80)
        opcode = hdr[0] & 0x0F
        if opcode not in _ALLOWED_WS_OPCODES:
            raise ValueError("ws_reserved_opcode")
        masked = bool(hdr[1] & 0x80)
        length = hdr[1] & 0x7F
        if opcode >= 0x8 and (not fin or length > 125):
            raise ValueError("ws_invalid_control_frame")
        if length == 126:
            length = struct.unpack("!H", _recv_exact(sock, 2, deadline=deadline, buf=buf))[0]
        elif length == 127:
            length = struct.unpack("!Q", _recv_exact(sock, 8, deadline=deadline, buf=buf))[0]
        if length > max_bytes or len(fragments) + length > max_bytes:
            raise ValueError("ws_frame_oversize")
        mask_key = _recv_exact(sock, 4, deadline=deadline, buf=buf) if masked else b""
        payload = _recv_exact(sock, length, deadline=deadline, buf=buf) if length else b""
        if masked:
            payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        if opcode == 0x8:  # CLOSE
            return None
        if opcode == 0x9:  # PING -> reply PONG
            _ws_send_frame(sock, 0xA, payload[:125])
            continue
        if opcode == 0xA:  # PONG
            continue
        fragments.extend(payload)
        if fin:
            return fragments.decode("utf-8", errors="replace")
    raise ValueError("ws_frame_limit_exceeded")


def cdp_eval_loopback_dom(port: int, ws_path: str, *, timeout: float = 5.0) -> tuple[str, bytes] | None:
    """Connect over loopback RFC-6455 WebSocket and evaluate bounded ``location.href`` + ``outerHTML``."""
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = base64.b64encode(
        hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
    ).decode("ascii")

    deadline = time.monotonic() + float(timeout)
    sock = socket.create_connection(("127.0.0.1", port), timeout=max(0.05, float(timeout)))
    try:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        req = (
            f"GET {ws_path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))

        raw_hdr = bytearray()
        while b"\r\n\r\n" not in raw_hdr:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(max(0.05, remaining))
            chunk = sock.recv(1024)
            if not chunk:
                return None
            raw_hdr.extend(chunk)
            if len(raw_hdr) > 16384:
                return None
        hdr_part, leftover = raw_hdr.split(b"\r\n\r\n", 1)
        buf = bytearray(leftover)
        hdr_text = hdr_part.decode("latin-1", errors="replace")
        hdr_lines = hdr_text.splitlines()
        if not hdr_lines or " 101 " not in hdr_lines[0]:
            return None
        headers = {
            line.split(":", 1)[0].strip().lower(): line.split(":", 1)[1].strip()
            for line in hdr_lines[1:]
            if ":" in line
        }
        if headers.get("sec-websocket-accept") != expected_accept:
            return None

        expr = (
            "JSON.stringify({"
            "href: String((window.location && window.location.href) || ''),"
            f"html: String((document.documentElement && document.documentElement.outerHTML) || '').slice(0, {MAX_DOM_BYTES})"
            "})"
        )
        cmd = json.dumps({
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {"expression": expr, "returnByValue": True},
        })
        _ws_send_frame(sock, 0x1, cmd.encode("utf-8"))

        for _ in range(32):
            if time.monotonic() >= deadline:
                break
            msg = _ws_recv_message(sock, deadline=deadline, buf=buf, max_frames=MAX_WS_FRAMES_PER_MSG)
            if msg is None:
                break
            try:
                resp = json.loads(msg)
            except ValueError:
                logger.debug("[webview-cdp] 跳过非 JSON WebSocket 帧")
                continue
            if not isinstance(resp, dict) or resp.get("id") != 1:
                continue
            res_obj = resp.get("result")
            inner = res_obj.get("result") if isinstance(res_obj, dict) else None
            val = inner.get("value") if isinstance(inner, dict) else None
            if not isinstance(val, str):
                return None
            try:
                parsed = json.loads(val)
            except ValueError:
                return None
            if not isinstance(parsed, dict):
                return None
            href = str(parsed.get("href") or "").strip()[:2048]
            html_str = str(parsed.get("html") or "")
            html_bytes = html_str.encode("utf-8", errors="replace")[:MAX_DOM_BYTES]
            return href, html_bytes
        return None
    finally:
        try:
            sock.close()
        except OSError:
            logger.debug("[webview-cdp] 关闭本地 WebSocket 失败", exc_info=True)


def capture_target_webview_dom(
    package: str,
    *,
    serial: str | None = None,
    out_dir: str | Path,
    pid: int | None = None,
    max_pages: int = MAX_WEBVIEW_PAGES,
) -> dict[str, Any]:
    """Discover target-UID WebView DevTools sockets, capture bounded DOM snapshots, and build verified bundle."""
    if not device.is_valid_package(package):
        return {"status": "failed", "reason": "invalid_package", "provider": WEBVIEW_CDP_PROVIDER, "pages": []}
    adb_base = _adb_base(serial)
    if adb_base is None:
        return {"status": "skipped", "reason": "adb_unavailable", "provider": WEBVIEW_CDP_PROVIDER, "pages": []}

    root_mode = device.probe_root_su_mode(serial)
    if root_mode is None:
        return {"status": "skipped", "reason": "root_unavailable", "provider": WEBVIEW_CDP_PROVIDER, "pages": []}

    target_uids = set(device.resolve_package_uids(package, serial, pid=pid))
    if not target_uids:
        return {"status": "skipped", "reason": "target_uid_unresolved", "provider": WEBVIEW_CDP_PROVIDER, "pages": []}

    ok_unix, unix_out = _run_root_shell(adb_base, root_mode, "cat /proc/net/unix", timeout=8.0)
    if not ok_unix or not unix_out:
        return {"status": "skipped", "reason": "proc_net_unix_unreadable", "provider": WEBVIEW_CDP_PROVIDER, "pages": []}

    candidate_pids = find_webview_devtools_pids(unix_out)
    if not candidate_pids:
        return {"status": "skipped", "reason": "no_target_webview_socket", "provider": WEBVIEW_CDP_PROVIDER, "pages": []}

    # Prefer explicit observed PID when present, while STILL strictly checking UID + cmdline.
    if type(pid) is int and pid in candidate_pids:
        candidate_pids = [pid] + [p for p in candidate_pids if p != pid]

    verified_pids: list[tuple[int, str, str]] = []
    for cand_pid in candidate_pids:
        ok_st, st_out = _run_root_shell(adb_base, root_mode, f"cat /proc/{cand_pid}/status", timeout=5.0)
        ok_cmd, cmd_out = _run_root_shell(adb_base, root_mode, f"cat /proc/{cand_pid}/cmdline", timeout=5.0)
        if not (ok_st and ok_cmd):
            continue
        owned, uid_str, cmdline = verify_target_webview_pid(
            cand_pid, package, target_uids, status_text=st_out, cmdline_text=cmd_out,
        )
        if owned and uid_str is not None:
            verified_pids.append((cand_pid, uid_str, cmdline))

    if not verified_pids:
        return {
            "status": "skipped",
            "reason": "webview_socket_not_owned_by_target_uid",
            "provider": WEBVIEW_CDP_PROVIDER,
            "pages": [],
        }

    cap_pages = max(1, min(int(max_pages), MAX_WEBVIEW_PAGES))
    out_root = Path(out_dir)
    snap_dir = out_root / "webview_cdp"
    if _has_symlink_ancestor(out_root) or _has_symlink_ancestor(snap_dir):
        return {
            "status": "failed",
            "reason": "webview_cdp_symlink_forbidden",
            "provider": WEBVIEW_CDP_PROVIDER,
            "pages": [],
        }
    snap_dir.mkdir(parents=True, exist_ok=True)
    if _has_symlink_ancestor(snap_dir):
        return {
            "status": "failed",
            "reason": "webview_cdp_symlink_forbidden",
            "provider": WEBVIEW_CDP_PROVIDER,
            "pages": [],
        }
    pages: list[dict[str, Any]] = []
    copies: dict[str, bytes] = {}
    requests: list[dict[str, Any]] = []
    write_conflict = False

    for target_pid, uid_str, cmdline in verified_pids:
        if len(pages) >= cap_pages:
            break
        fwd = run_owned(
            [*adb_base, "forward", "tcp:0", f"localabstract:webview_devtools_remote_{target_pid}"],
            timeout=10.0,
            max_stdout_bytes=4096,
            max_stderr_bytes=4096,
        )
        port_text = (fwd.stdout or "").strip()
        if fwd.returncode != 0 or not port_text.isdigit():
            logger.debug("[webview-cdp] adb forward 失败 pid=%d", target_pid)
            continue
        local_port = int(port_text)
        if not 1 <= local_port <= 65535:
            continue
        try:
            targets = _http_get_loopback_json(local_port, "/json", timeout=5.0)
            page_targets = [t for t in targets if t.get("type") == "page"] or targets
            for target in page_targets:
                if len(pages) >= cap_pages:
                    break
                ws_path = validate_loopback_ws_url(target.get("webSocketDebuggerUrl"), local_port)
                if ws_path is None:
                    continue
                try:
                    captured = cdp_eval_loopback_dom(local_port, ws_path, timeout=5.0)
                except Exception:
                    logger.debug("[webview-cdp] 读取页面 DOM 失败 pid=%d", target_pid, exc_info=True)
                    continue
                if captured is None:
                    continue
                href, html_bytes = captured
                if not html_bytes:
                    continue
                idx = len(pages) + 1
                rel_name = f"pages/page_{idx}.html"
                local_file = snap_dir / f"page_{idx}.html"
                if not atomic_create_bytes(local_file, html_bytes):
                    write_conflict = True
                    break
                page_sha = hashlib.sha256(html_bytes).hexdigest()
                copies[rel_name] = html_bytes
                page_url = href or str(target.get("url") or "")
                pages.append({
                    "index": idx,
                    "pid": target_pid,
                    "uid": int(uid_str),
                    "process_name": cmdline,
                    "url": page_url,
                    "relative_path": rel_name,
                    "local_path": str(local_file),
                    "sha256": page_sha,
                    "size_bytes": len(html_bytes),
                })
                if page_url and page_url.startswith(("http://", "https://")):
                    requests.append({
                        "url": page_url,
                        "original_ref": f"webview_cdp/{rel_name}",
                    })
        finally:
            run_owned(
                [*adb_base, "forward", "--remove", f"tcp:{local_port}"],
                timeout=5.0,
                max_stdout_bytes=4096,
                max_stderr_bytes=4096,
            )
        if write_conflict:
            return {
                "status": "failed",
                "reason": "webview_cdp_write_conflict",
                "provider": WEBVIEW_CDP_PROVIDER,
                "pages": [],
            }

    if not pages:
        return {
            "status": "skipped",
            "reason": "no_webview_dom_captured",
            "provider": WEBVIEW_CDP_PROVIDER,
            "pages": [],
        }

    obs_doc = {
        "schema_version": "fxapk.webview-cdp.v1",
        "provider": WEBVIEW_CDP_PROVIDER,
        "package_name": package,
        "pages": pages,
        "requests": requests,
        "coverage": {"status": "partial", "gaps": []},
    }
    obs_bytes = (json.dumps(obs_doc, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    raw_sha = hashlib.sha256(obs_bytes).hexdigest()
    copies["observation.json"] = obs_bytes
    if not atomic_create_bytes(snap_dir / "observation.json", obs_bytes):
        return {
            "status": "failed",
            "reason": "webview_cdp_write_conflict",
            "provider": WEBVIEW_CDP_PROVIDER,
            "pages": [],
        }

    verified_bundle = {
        "provider": WEBVIEW_CDP_PROVIDER,
        "raw_sha": raw_sha,
        "receipt": obs_doc,
        "copies": copies,
    }
    return {
        "status": "ok",
        "reason": "captured",
        "provider": WEBVIEW_CDP_PROVIDER,
        "raw_sha256": raw_sha,
        "pages": pages,
        "verified": verified_bundle,
    }


__all__ = [
    "MAX_DOM_BYTES",
    "MAX_WEBVIEW_PAGES",
    "WEBVIEW_CDP_PROVIDER",
    "capture_target_webview_dom",
    "cdp_eval_loopback_dom",
    "find_webview_devtools_pids",
    "validate_loopback_ws_url",
    "verify_target_webview_pid",
]
