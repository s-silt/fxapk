"""tshark 可选深度后端：用 Wireshark 的 ``tshark`` 从 pcap 抽 pcap_ingest（纯 stdlib）抓不到的深度信号。

首个信号 = **明文 HTTP**（Host / URL / method / UA）：涉诈 App 常用明文 HTTP 下发配置、上报设备信息，
而 pcap_ingest 只抽 IP:port / TLS SNI / DNS / QUIC，不解 HTTP。tshark 的 HTTP dissector 远强于手搓，且
``-T fields`` 的 TSV 输出格式稳定、可离线 mock 测。

★tshark 是**可选外部工具**（非 Python 依赖）：不在 PATH → 静默禁用（保住模块"零依赖 / 零环境"），
运行超时 / 出错 / 输出畸形 → 降级为空。绝不抛。
"""

from __future__ import annotations

import ipaddress
import logging
import math
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fxapk.core import tools
from fxapk.core.models import Endpoint, Evidence

logger = logging.getLogger(__name__)

_SOURCE = "runtime-tshark"
_SOURCE_DECRYPTED = "runtime-tls-decrypted"  # P2：NSS TLS Key Log 解密还原的应用层
_TSHARK_TIMEOUT = 60.0  # tshark 子进程超时（秒）：大 pcap 给足但有上限
_MAX_OUTPUT = 4 * 1024 * 1024  # tshark stdout 上限（防超大 pcap 撑内存）
_MAX_REQUESTS = 5000  # 解析记录数上限
_MAX_ENDPOINTS = 500  # 产出端点数上限

#: tshark ``-T fields`` 抽取字段（顺序即 TSV 列序；默认 TAB 分隔）。
_HTTP_FIELDS = (
    "http.host",
    "http.request.method",
    "http.request.uri",
    "http.user_agent",
    "ip.dst",
    "tcp.dstport",
)

#: P2 解密路径字段：HTTP/1.1 + HTTP/2（10 列基线）与 HTTP/3 + UDP（15 列扩展）。
#: 保持前 10 列与既有契约逐列一致，解析时同时兼容 10 列（旧版 tshark 回退）与 15 列（现代 HTTP/3）。
_DECRYPT_FIELDS_H12 = (
    "http.host",                # 0  HTTP/1.1 Host
    "http2.headers.authority",  # 1  HTTP/2 :authority
    "http.request.method",      # 2
    "http2.headers.method",     # 3  :method
    "http.request.uri",         # 4
    "http2.headers.path",       # 5  :path
    "http.user_agent",          # 6
    "http2.headers.user_agent", # 7
    "ip.dst",                   # 8
    "tcp.dstport",              # 9
)
_DECRYPT_FIELDS = _DECRYPT_FIELDS_H12 + (
    "http3.headers.authority",  # 10 HTTP/3 :authority
    "http3.headers.method",     # 11 HTTP/3 :method
    "http3.headers.path",       # 12 HTTP/3 :path
    "http3.headers.user_agent", # 13 HTTP/3 user-agent
    "udp.dstport",              # 14 QUIC/UDP dstport
)

#: NSS Key Log 行标签（RFC-ish 事实标准；用于校验 tls.keys 确是 keylog 而非任意文件）。
_NSS_KEYLOG_LABELS = frozenset({
    "CLIENT_RANDOM",
    "CLIENT_EARLY_TRAFFIC_SECRET",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EARLY_EXPORTER_SECRET",
    "EXPORTER_SECRET",
})


@dataclass
class HttpRequest:
    """tshark 从 pcap 解出的一条明文 HTTP 请求。"""

    host: str
    method: str = ""
    uri: str = ""
    user_agent: str = ""
    dst_ip: str = ""
    dst_port: str = ""
    observed_at: float | None = None


def has_tshark() -> bool:
    """PATH 上是否有 tshark（可选深度后端；缺则静默禁用）。"""
    return bool(tools.executable_path("tshark"))


_HTTP_FILTERS = (
    "http.request && !(tls || quic)",
    "http.request && !(ssl || quic)",
    "http.request && !ssl",
)


def run_tshark_http(pcap_path: str, timeout: float = _TSHARK_TIMEOUT) -> str | None:
    """跑 ``tshark -Y http.request -T fields ...`` 抽明文 HTTP 请求 → TSV 文本。tshark 缺/超时/出错 → None。

    ``-E occurrence=f``：同帧多值字段只取首次（否则 tshark 逗号聚合会让 host="a,b"）。stdout 落临时文件、
    只读回 _MAX_OUTPUT 字节（内存有界，绝不 OOM）；UTF-8 解码（tshark 全平台输出 UTF-8，errors=replace 永不抛）；
    达上限即丢拦腰截断的末行（防半截假域名）。旧版 tshark 不认 ``tls``/``quic`` 时逐级回退 ``ssl`` 过滤器。
    """
    text, _, _ = _query_http(pcap_path, timeout, _HTTP_FIELDS)
    return text


def _query_http(
    pcap_path: str, timeout: float, fields: tuple[str, ...],
) -> tuple[str | None, list[int], list[str]]:
    bin_ = tools.executable_path("tshark")
    if not bin_:
        return None, [], ["tool_unavailable"]
    codes: list[int] = []
    gaps: list[str] = []
    raw = b""
    last_rc = 0
    for idx, display_filter in enumerate(_HTTP_FILTERS):
        cmd = [bin_, "-n", "-r", str(pcap_path), "-Y", display_filter, "-T", "fields", "-E", "occurrence=f"]
        for f in fields:
            cmd += ["-e", f]
        try:
            with tempfile.TemporaryFile() as tmp:
                proc = subprocess.run(
                    cmd,
                    stdout=tmp,
                    stderr=subprocess.DEVNULL,
                    timeout=timeout,
                    check=False,
                    creationflags=(subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0),
                )
                last_rc = proc.returncode
                codes.append(last_rc)
                tmp.seek(0)
                raw = tmp.read(_MAX_OUTPUT + 1)
        except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
            logger.warning("[tshark] 运行超时/失败（降级为空）", exc_info=True)
            return None, codes, ["timeout" if isinstance(exc, subprocess.TimeoutExpired) else "process_error"]
        if last_rc == 0 or raw:
            break
        if idx + 1 < len(_HTTP_FILTERS):
            logger.warning(
                "[tshark] 明文 HTTP 过滤器 %r 非零退出(%s)且空产出，回退试 %r（疑似旧版 tshark）",
                display_filter, last_rc, _HTTP_FILTERS[idx + 1],
            )
    if last_rc != 0:
        logger.warning("[tshark] 非零退出码 %s（降级继续；可能坏 pcap / 不支持的格式）", last_rc)
        gaps.append("nonzero_exit")
        if not raw:
            return None, codes, gaps
    if len(raw) > _MAX_OUTPUT:
        gaps.append("output_limit")
        raw = raw[:raw.rfind(b"\n", 0, _MAX_OUTPUT) + 1]
    text = raw.decode("utf-8", "replace")
    return text, codes, gaps


def inspect_http(pcap_path: str, timeout: float = _TSHARK_TIMEOUT) -> tuple[list[HttpRequest], dict[str, Any]]:
    fields = (*_HTTP_FIELDS, "frame.time_epoch")
    text, codes, gaps = _query_http(pcap_path, timeout, fields)
    rows: list[HttpRequest] = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        if len(rows) >= _MAX_REQUESTS:
            gaps.append("request_limit")
            break
        cols = line.split("\t")
        if not cols[0].strip():
            gaps.append("missing_host")
            continue
        if len(cols) != len(fields):
            gaps.append("field_count")
            rows.extend(parse_http_fields("\t".join(cols[:2])))
            continue
        row = parse_http_fields("\t".join(cols[:-1]))[0]
        if not row.method or not row.uri:
            gaps.append("missing_request_field")
        try:
            stamp = float(cols[-1])
        except ValueError:
            stamp = math.nan
        if math.isfinite(stamp) and stamp >= 0:
            row.observed_at = stamp
        else:
            gaps.append("invalid_time")
        rows.append(row)
    if len({v for row in rows if (v := _normalize_host(row.host)[0])}) > _MAX_ENDPOINTS:
        gaps.append("endpoint_limit")
    if text is None:
        status = "unavailable" if "tool_unavailable" in gaps else "failed"
    else:
        status = "partial" if gaps else ("ok" if rows else "empty")
    return rows, {
        "status": status, "exit_codes": codes, "gaps": sorted(set(gaps)), "requests": len(rows),
    }


def parse_http_fields(text: str) -> list[HttpRequest]:
    """解析 tshark ``-T fields`` 的 TSV（每行一请求、列序见 _HTTP_FIELDS，缺字段留空）→ HttpRequest 列表。绝不抛。"""
    out: list[HttpRequest] = []
    if not isinstance(text, str):
        return out
    n = len(_HTTP_FIELDS)
    for line in text.splitlines():
        if len(out) >= _MAX_REQUESTS:
            break
        if not line.strip():
            continue
        cols = line.split("\t")
        host = cols[0].strip() if cols else ""
        if not host:  # 非 HTTP / tshark 没解出 host → 跳过
            continue
        method = cols[1].strip() if len(cols) > 1 else ""
        # ★tshark -T fields 不转义字段值里的 tab：URI/UA 内嵌 tab 会致列溢出、后续列错位。列数≠预期时，
        #   uri/ua/ip/port 一律不可信 → 置空（host 最左、method 受 dissector 方法名约束，仍可信保留）。
        uri = ua = dst_ip = dst_port = ""
        if len(cols) == n:
            uri, ua, dst_ip, dst_port = cols[2].strip(), cols[3].strip(), cols[4].strip(), cols[5].strip()
            try:  # dst_ip 须合法 IP、dst_port 须纯数字，否则置空（防污染证据）
                ipaddress.ip_address(dst_ip)
            except ValueError:
                dst_ip = ""
            if not dst_port.isdigit():
                dst_port = ""
        out.append(HttpRequest(host=host, method=method, uri=uri, user_agent=ua, dst_ip=dst_ip, dst_port=dst_port))
    return out


def extract_http(pcap_path: str) -> list[HttpRequest]:
    """跑 tshark 抽 pcap 的明文 HTTP 请求。tshark 缺/失败 → 空列表。绝不抛。"""
    text = run_tshark_http(pcap_path)
    if text is None:
        return []
    return parse_http_fields(text)


# ---------------------------------------------------------------------------
# P2：NSS TLS Key Log 解密——用授权插桩落下的 tls.keys 解密 floor.pcap 的 TLS，
#     抽出加密应用层（HTTP/1.1-over-TLS + HTTP/2）的真实业务后端。
#     ★门控：仅当 keylog 文件显式存在且确是 NSS Key Log 时才解密——密钥出自授权设备/App 插桩，
#       其存在即授权信号；消费端只用已获得的 keylog 解自己抓的 pcap（与 Wireshark 同性质）。
# ---------------------------------------------------------------------------
def _looks_like_keylog(keylog_path: Path) -> bool:
    """前 200 行内出现任一 NSS Key Log 标签（CLIENT_RANDOM 等）→ True。避免把任意文件当 keylog 喂给 tshark。"""
    try:
        with open(keylog_path, encoding="utf-8", errors="replace") as fh:
            for _ in range(200):
                line = fh.readline(4096)  # ★每行封顶 4096B：防病态单行大文件（无换行）readline 全量入内存 OOM
                if not line:
                    break
                if line.split(" ", 1)[0].strip() in _NSS_KEYLOG_LABELS:
                    return True
    except OSError:
        logger.debug("[tshark] 读 keylog 失败（按非 keylog 处理）", exc_info=True)
    return False


_DECRYPT_FILTER_H12 = "tls && (http.request || http2.headers.method)"
_DECRYPT_FILTER_SSL = "ssl && (http.request || http2.headers.method)"
_DECRYPT_FILTER = "(tls || quic) && (http.request || http2.headers.method || http3.headers.method)"

#: 凭据抽取 display filter：只取经 TLS/QUIC 加密传输且带 Authorization/Cookie 的解密请求（含 HTTP/3），
#: 防止明文 80 端口 HTTP 被误标为 runtime-tls-decrypted / https 证据。
_CRED_FILTER_H12 = (
    "tls && (http.authorization || http.cookie "
    "|| http2.headers.authorization || http2.headers.cookie)"
)
_CRED_FILTER_SSL = (
    "ssl && (http.authorization || http.cookie "
    "|| http2.headers.authorization || http2.headers.cookie)"
)
_CRED_FILTER = (
    "(tls || quic) && (http.authorization || http.cookie "
    "|| http2.headers.authorization || http2.headers.cookie "
    "|| http3.headers.authorization || http3.headers.cookie)"
)
#: 凭据字段：前 10 列为 h1/h2（向后兼容），后 5 列扩展 HTTP/3。列序即 TSV 列序。
_CRED_FIELDS_H12 = (
    "http.host",                    # 0
    "http2.headers.authority",      # 1
    "http.request.method",          # 2
    "http2.headers.method",         # 3
    "http.request.uri",             # 4
    "http2.headers.path",           # 5
    "http.authorization",           # 6
    "http2.headers.authorization",  # 7
    "http.cookie",                  # 8
    "http2.headers.cookie",         # 9
)
_CRED_FIELDS = _CRED_FIELDS_H12 + (
    "http3.headers.authority",      # 10
    "http3.headers.method",         # 11
    "http3.headers.path",           # 12
    "http3.headers.authorization",  # 13
    "http3.headers.cookie",         # 14
)
#: 凭据包级关联元数据（9 列；与 10/15 列基线相加为 19/24 列，零列数冲突），仅用于跨文件重叠去重，不落盘。
_CRED_META_FIELDS = (
    "frame.time_epoch",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "tcp.srcport",
    "udp.srcport",
    "tcp.dstport",
    "udp.dstport",
)
_CRED_QUERY_FIELDS_H12 = _CRED_FIELDS_H12 + _CRED_META_FIELDS
_CRED_QUERY_FIELDS = _CRED_FIELDS + _CRED_META_FIELDS


def _run_tshark_decrypt(
    pcap_path: str,
    keylog_path: str,
    display_filter: str,
    fields: tuple[str, ...],
    timeout: float,
    *,
    fallback_filter: str | None = None,
    fallback_fields: tuple[str, ...] | None = None,
    ssl_filter: str | None = None,
) -> str | None:
    """keylog 门控 + http3→http/http2 与 tls→ssl 回退，用指定 filter/fields 解密抽取 → TSV 或 None。

    keylog 校验：文件存在、非空、且确含 NSS 标签才放行（门控：无密钥不动 TLS）。内存/超时/截断防护见 _run_decrypt_once。
    """
    bin_ = tools.executable_path("tshark")
    if not bin_:
        return None
    kp = Path(keylog_path)
    try:
        if not kp.is_file() or kp.stat().st_size == 0 or not _looks_like_keylog(kp):
            return None
    except OSError:
        return None
    # ★-o pref 值用正斜杠：tshark 在 Windows 上对反斜杠的 pref 值可能解析异常（-r 是普通文件参数、反斜杠无碍）。
    keylog_arg = kp.as_posix()
    # 先试 tls.keylog_file + 完整 filter（含 http3）；若旧版 tshark 不认 http3 filter（非零退出且空产出），
    # 优雅降级为 http/http2；仍非零且空产出再回退试 ssl.keylog_file（Wireshark <3.0）。
    rc, raw = _run_decrypt_once(bin_, pcap_path, "tls.keylog_file", keylog_arg, timeout, display_filter, fields)
    if rc is None:
        return None  # 超时/子进程失败 → 降级为空
    if rc != 0 and not raw and fallback_filter and fallback_fields:
        logger.warning("[tshark] 含 http3 解密过滤器非零且空产出，回退试 http/http2（疑似旧版 tshark）")
        rc_h12, raw_h12 = _run_decrypt_once(
            bin_, pcap_path, "tls.keylog_file", keylog_arg, timeout, fallback_filter, fallback_fields,
        )
        if rc_h12 is None:
            return None
        if rc_h12 == 0 or raw_h12:
            rc, raw = rc_h12, raw_h12
    if rc != 0 and not raw:
        logger.warning("[tshark] tls.keylog_file 非零且空产出，回退试 ssl.keylog_file（疑似 Wireshark <3.0）")
        fb_filter = ssl_filter or fallback_filter or display_filter
        fb_fields = fallback_fields or fields
        rc2, raw2 = _run_decrypt_once(bin_, pcap_path, "ssl.keylog_file", keylog_arg, timeout, fb_filter, fb_fields)
        if rc2 is not None and raw2:
            rc, raw = rc2, raw2
    if rc != 0:
        logger.warning("[tshark] 解密路径非零退出码 %s（降级继续）", rc)
    text = raw.decode("utf-8", "replace")
    if len(raw) >= _MAX_OUTPUT:  # 达上限 = 可能被截断 → 丢拦腰末行
        text = text[: text.rfind("\n") + 1]
    return text


def run_tshark_decrypt(pcap_path: str, keylog_path: str, timeout: float = _TSHARK_TIMEOUT) -> str | None:
    """用 NSS Key Log 解密 pcap 的 TLS/QUIC，抽解密后 HTTP/1.1+HTTP/2+HTTP/3 请求 → TSV。"""
    return _run_tshark_decrypt(
        pcap_path, keylog_path, _DECRYPT_FILTER, _DECRYPT_FIELDS, timeout,
        fallback_filter=_DECRYPT_FILTER_H12, fallback_fields=_DECRYPT_FIELDS_H12,
        ssl_filter=_DECRYPT_FILTER_SSL,
    )


def run_tshark_decrypt_creds(pcap_path: str, keylog_path: str, timeout: float = _TSHARK_TIMEOUT) -> str | None:
    """用 NSS Key Log 解密抽带 Authorization/Cookie 的 HTTP/1.1+HTTP/2+HTTP/3 请求（含包级关联列）→ TSV。"""
    return _run_tshark_decrypt(
        pcap_path, keylog_path, _CRED_FILTER, _CRED_QUERY_FIELDS, timeout,
        fallback_filter=_CRED_FILTER_H12, fallback_fields=_CRED_QUERY_FIELDS_H12,
        ssl_filter=_CRED_FILTER_SSL,
    )


def _run_decrypt_once(
    bin_: str, pcap_path: str, pref_name: str, keylog_arg: str, timeout: float,
    display_filter: str, fields: tuple[str, ...],
) -> tuple[int | None, bytes]:
    """跑一次解密 tshark（``-o <pref_name>:<keylog> -Y <filter> -e <fields...>``）→ (returncode, raw_bytes)；
    超时/OSError → (None, b"")。stdout 落临时文件、读侧封顶 _MAX_OUTPUT（内存有界）。绝不抛。"""
    cmd = [
        bin_, "-r", str(pcap_path),
        "-o", f"{pref_name}:{keylog_arg}",
        "-Y", display_filter,
        "-T", "fields", "-E", "occurrence=f",
    ]
    for f in fields:
        cmd += ["-e", f]
    try:
        with tempfile.TemporaryFile() as tmp:
            proc = subprocess.run(
                cmd,
                stdout=tmp,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
                creationflags=(subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0),
            )
            tmp.seek(0)
            return proc.returncode, tmp.read(_MAX_OUTPUT)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        logger.warning("[tshark] 解密运行超时/失败（降级为空）", exc_info=True)
        return None, b""


def _col(cols: list[str], i: int) -> str:
    """安全取第 i 列并 strip；越界 → ""（防 tab 溢出/短行 IndexError）。"""
    return cols[i].strip() if i < len(cols) else ""


def parse_decrypted_fields(text: str) -> list[HttpRequest]:
    """解析解密 TSV（兼容 15 列 H1+H2+H3 与 10 列 H1+H2）→ HttpRequest 列表。绝不抛。"""
    out: list[HttpRequest] = []
    if not isinstance(text, str):
        return out
    n_h3 = len(_DECRYPT_FIELDS)
    n_h12 = len(_DECRYPT_FIELDS_H12)
    for line in text.splitlines():
        if len(out) >= _MAX_REQUESTS:
            break
        if not line.strip():
            continue
        cols = line.split("\t")
        is_h3 = len(cols) == n_h3
        is_h12 = len(cols) == n_h12
        host = _col(cols, 0) or _col(cols, 1) or (_col(cols, 10) if is_h3 else "")
        if not host:  # 无 host/authority → 非请求或未解出 → 跳过
            continue
        method = _col(cols, 2) or _col(cols, 3) or (_col(cols, 11) if is_h3 else "")
        # tab 溢出防护同明文路径：列数≠预期时只信最左的 host/method（主机名/方法名不含 tab），其余置空。
        uri = ua = dst_ip = dst_port = ""
        if is_h3 or is_h12:
            uri = _col(cols, 4) or _col(cols, 5) or (_col(cols, 12) if is_h3 else "")
            ua = _col(cols, 6) or _col(cols, 7) or (_col(cols, 13) if is_h3 else "")
            dst_ip = _col(cols, 8)
            dst_port = _col(cols, 9) or (_col(cols, 14) if is_h3 else "")
            try:
                ipaddress.ip_address(dst_ip)
            except ValueError:
                dst_ip = ""
            if not dst_port.isdigit():
                dst_port = ""
        out.append(HttpRequest(host=host, method=method, uri=uri, user_agent=ua, dst_ip=dst_ip, dst_port=dst_port))
    return out


def extract_decrypted_http(pcap_path: str, keylog_path: str) -> list[HttpRequest]:
    """用 keylog 解密 pcap 抽 HTTP/1.1+HTTP/2 请求。tshark 缺 / keylog 无效 / 失败 → 空列表。绝不抛。"""
    text = run_tshark_decrypt(pcap_path, keylog_path)
    if text is None:
        return []
    return parse_decrypted_fields(text)


def _parse_cred_capture_meta(cols: list[str], offset: int) -> dict[str, Any] | None:
    """解析追加的 9 列包级关联元数据（epoch/transport/src_ip/dst_ip/src_port/dst_port）；全无效时返回 None。"""
    epoch: float | None = None
    raw_epoch = _col(cols, offset)
    if raw_epoch:
        try:
            val = float(raw_epoch)
            if math.isfinite(val) and val > 0:
                epoch = val
        except ValueError:
            epoch = None

    def _norm_ip(v4: str, v6: str) -> str:
        if v4 and v6:
            return ""  # 隧道嵌套双栈存在歧义，fail-closed 不猜
        raw_ip = v4 or v6
        if not raw_ip:
            return ""
        try:
            return str(ipaddress.ip_address(raw_ip))
        except ValueError:
            return ""

    def _one_port(raw_p: str) -> int | None:
        if raw_p.isdigit():
            p = int(raw_p)
            if 0 < p <= 65535:
                return p
        return None

    src_ip = _norm_ip(_col(cols, offset + 1), _col(cols, offset + 2))
    dst_ip = _norm_ip(_col(cols, offset + 3), _col(cols, offset + 4))
    tcp_sp = _one_port(_col(cols, offset + 5))
    udp_sp = _one_port(_col(cols, offset + 6))
    tcp_dp = _one_port(_col(cols, offset + 7))
    udp_dp = _one_port(_col(cols, offset + 8))
    has_tcp = tcp_sp is not None or tcp_dp is not None
    has_udp = udp_sp is not None or udp_dp is not None
    if has_tcp and has_udp:
        transport, src_port, dst_port = "", None, None
    elif has_tcp:
        transport, src_port, dst_port = "tcp", tcp_sp, tcp_dp
    elif has_udp:
        transport, src_port, dst_port = "udp", udp_sp, udp_dp
    else:
        transport, src_port, dst_port = "", None, None
    if epoch is None and not transport and not src_ip and not dst_ip and src_port is None and dst_port is None:
        return None
    return {
        "epoch": epoch,
        "transport": transport,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
    }


def parse_decrypted_credentials(text: str) -> list[dict[str, Any]]:
    """解析凭据 TSV（兼容 10/15 列基线与 19/24 列含包级关联元数据）→ **未脱敏** raw credential payload 列表。绝不抛。

    ★脱敏不在此做（本模块不依赖 cryptohook）：caller（capture）须对每条 payload 调
    ``cryptohook.normalize_credential_event`` 脱敏后再落库/落报告，绝不把明文 token 写进 runtime_report.json。
    headers 只收 Authorization / Cookie（登录态/token）；无凭据头的行丢弃。
    """
    out: list[dict[str, Any]] = []
    if not isinstance(text, str):
        return out
    n_h3 = len(_CRED_FIELDS)
    n_h12 = len(_CRED_FIELDS_H12)
    n_h3_meta = len(_CRED_QUERY_FIELDS)
    n_h12_meta = len(_CRED_QUERY_FIELDS_H12)
    for line in text.splitlines():
        if len(out) >= _MAX_REQUESTS:
            break
        if not line.strip():
            continue
        cols = line.split("\t")
        ncols = len(cols)
        is_h3 = ncols in (n_h3, n_h3_meta)
        is_h12 = ncols in (n_h12, n_h12_meta)
        if not (is_h3 or is_h12):  # 列数≠预期（tab 溢出，凭据头值不可信）→ 丢弃
            continue
        host = _col(cols, 0) or _col(cols, 1) or (_col(cols, 10) if is_h3 else "")
        if not host:
            continue
        method = _col(cols, 2) or _col(cols, 3) or (_col(cols, 11) if is_h3 else "")
        uri = _col(cols, 4) or _col(cols, 5) or (_col(cols, 12) if is_h3 else "")
        headers: dict[str, str] = {}
        authz = _col(cols, 6) or _col(cols, 7) or (_col(cols, 13) if is_h3 else "")
        cookie = _col(cols, 8) or _col(cols, 9) or (_col(cols, 14) if is_h3 else "")
        if authz:
            headers["Authorization"] = authz
        if cookie:
            headers["Cookie"] = cookie
        if not headers:  # 无凭据头 → 无取证价值
            continue
        item: dict[str, Any] = {
            "source": "tls-decrypted",
            "url": f"https://{host}{uri}" if uri.startswith("/") else f"https://{host}",
            "method": method,
            "headers": headers,
        }
        if ncols in (n_h3_meta, n_h12_meta):
            meta = _parse_cred_capture_meta(cols, n_h3 if ncols == n_h3_meta else n_h12)
            if meta is not None:
                item["_capture_meta"] = meta
        out.append(item)
    return out


def extract_decrypted_credentials(pcap_path: str, keylog_path: str) -> list[dict[str, Any]]:
    """用 keylog 解密抽带 Authorization/Cookie 的 HTTP 请求 → **未脱敏** raw payload 列表（脱敏由 caller 做）。绝不抛。"""
    text = run_tshark_decrypt_creds(pcap_path, keylog_path)
    if text is None:
        return []
    return parse_decrypted_credentials(text)


def _normalize_host(raw: str) -> tuple[str, str]:
    """Host 头 → (value, kind)：剥 :port、小写、去尾点；IP 字面量 → kind=ip，否则 domain。坏/空 → ("","")。

    Host 头可能是 IP 字面量、带 ":port"、大小写不一、含尾点（``a.com.``）——不归一则 dedup 键与端点 value 都错。
    """
    h = raw.split(",", 1)[0].strip()  # 逗号聚合兜底（源头已 occurrence=f）
    if not h:
        return "", ""
    if h.startswith("["):  # IPv6 字面量 [::1]:8080 → 取括号内
        h = (h[1 : h.find("]")] if "]" in h else h.strip("[]"))
    elif h.count(":") == 1:  # host:port → 末段全数字才当端口剥掉（IPv6 无括号有多冒号，不误剥）
        left, _, right = h.rpartition(":")
        if right.isdigit():
            h = left
    h = h.strip().lower().rstrip(".")
    if not h:
        return "", ""
    try:
        ipaddress.ip_address(h)
        return h, "ip"
    except ValueError:
        return h, "domain"


def to_endpoints(
    requests: list[HttpRequest],
    observed_at: float | None = None,
    *,
    source: str = _SOURCE,
    is_cleartext: bool = True,
    scheme: str = "http",
    label: str = "明文 HTTP",
    location: str = "http",
) -> list[Endpoint]:
    """把 HTTP 请求按归一化 Host 聚成端点（一 Host 一端点，snippet 附代表性 method/URI/UA）。

    明文 HTTP 后端是 pcap_ingest 抓不到的调证线索：mitm 看不到（若不过代理），但 tshark 直接从裸包解。
    默认标 ``is_cleartext=True``（明文 HTTP）；Host 为 IP 字面量则 kind=ip、否则 domain。
    解密路径经 :func:`decrypted_to_endpoints` 复用此函数，仅换 source/scheme/label 且 is_cleartext=False。
    """
    by_host: dict[str, HttpRequest] = {}
    kinds: dict[str, str] = {}
    for r in requests:
        value, kind = _normalize_host(r.host)
        if not value:
            continue
        by_host.setdefault(value, r)  # 每归一化 Host 留首条作代表
        kinds[value] = kind
    endpoints: list[Endpoint] = []
    for value, rep in by_host.items():
        if len(endpoints) >= _MAX_ENDPOINTS:
            break
        url = f"{scheme}://{rep.host}{rep.uri}" if rep.uri.startswith("/") else value
        ua = f"（UA: {rep.user_agent}）" if rep.user_agent else ""
        snippet = (f"{label} {rep.method} {url} → {rep.dst_ip}:{rep.dst_port}{ua}").strip()
        endpoints.append(
            Endpoint(
                value=value,
                kind=kinds[value],
                evidences=[Evidence(
                    source=source, location=location, snippet=snippet[:200],
                    observed_at=observed_at if observed_at is not None else rep.observed_at,
                )],
                is_cleartext=is_cleartext,
            )
        )
    return endpoints


def decrypted_to_endpoints(requests: list[HttpRequest], observed_at: float | None = None) -> list[Endpoint]:
    """TLS 解密还原的 HTTP/1.1+HTTP/2 请求 → 端点：``is_cleartext=False``、来源标 TLS 解密、scheme=https。

    这是 pcap_ingest（只到 SNI）与明文 tshark 路径（只到明文 HTTP）都够不到的层——解密后才见 h2
    ``:authority``/``:path`` 的真实业务后端与 URL。
    """
    return to_endpoints(
        requests,
        observed_at,
        source=_SOURCE_DECRYPTED,
        is_cleartext=False,
        scheme="https",
        label="TLS 解密",
        location="tls-http",
    )
