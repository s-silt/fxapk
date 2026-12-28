"""fxapk.dynamic.pcap_ingest — 带外 pcap → 接入节点/SNI/DNS 调证线索（纯标准库解析，零依赖）。

针对反分析涉诈 App：即便 TLS 解不开、走 MTProto/native 自建协议（普通抓包 endpoint=0），
只要有一份**带外抓的 pcap**（网关 tcpdump / PCAPdroid 免 root 导出 / Wireshark），就能从裸包抽出
**真实接入节点 IP:port + TLS SNI + DNS 查询 + JA3 指纹**，按 LeadCategory 聚成调证线索 / 回灌
``report.json``——把"解不开也能办案：带外拿接入节点 IP=穿透锚点"变成一条命令。

为什么纯标准库：fxapk 主打"零环境"（不强求 dpkt/scapy/pyshark/tshark）；这里只需 IP:port/SNI/DNS，
用 ``struct`` 手解经典 pcap 足够。支持 Ethernet/RAW-IP/Linux-SLL 链路、IPv4/IPv6、TCP/UDP，以及
pcapng 的 Enhanced Packet Block（best-effort）。**绝不抛**：坏包/坏文件逐条跳过 + logging。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import math as math
import re as _re
import socket as socket
import struct
from dataclasses import dataclass, field
from pathlib import Path as Path

from fxapk.core import infra as infra
from fxapk.core import runtime_inventory as _inv

# ★同包相对导入：runtime_evidence 是纯函数模块、不 import 任何兄弟模块，
#   所以这条边永远不会成环（它是判据的叶子，谁都能引它、它谁都不引）。
from . import runtime_evidence

# 低层离线帧解码与来源标签助手已拆到叶子子模块；原名再导出，保留 pcap_ingest.<name> 调用/patch 面。
from ._pcap_attribution import (  # noqa: F401 — re-export
    _SOURCE,
    _UNATTRIBUTED_SOURCE,
    _aggregate_source,
    _endpoint_source,
)
from ._pcap_wire import (  # noqa: F401 — re-export
    _BoundedReader,
    _CaptureBudgetExceeded,
    _CaptureReadError,
    _bytes_reader,
    _iter_frames as _iter_frames,
    _iter_frames_reader,
    _iter_pcapng,
    _parse_ipv4,
    _parse_ipv6,
    _parse_tcp,
    _parse_udp,
    _pcapng_if_tsresol,
    _strip_link as _strip_link,
    ja4_from_observed_client_hello as ja4_from_observed_client_hello,
)
from fxapk.core.atomic import atomic_write_text
from fxapk.core.models import (
    DOWNGRADE_SNI_MASQUERADE as DOWNGRADE_SNI_MASQUERADE,
    SNI_MASQUERADE_KEY as SNI_MASQUERADE_KEY,
    SUPERSEDED_EVIDENCE_SOURCES,
    Confidence as Confidence,
    Endpoint as Endpoint,
    Evidence,
    EvidenceScope,
    Lead,
    LeadCategory as LeadCategory,
    apply_downgrade as apply_downgrade,
    merge_runtime_into_lead_dict,
)
from fxapk.core.restore import restore_index, strip_restored_downgrades
from fxapk.core.report_schema import ensure_writable_report_version
from fxapk.network.fingerprints import KNOWN_INTERCEPT_IPS as _KNOWN_FANZHA
from fxapk.network.fingerprints import (  # noqa: F401 — public re-export (capture/closure/tests use pcap_ingest.is_known_intercept_ip)
    extract_tls12_leaf_cert_der,
    is_infrastructure_endpoint as is_infrastructure_endpoint,
    is_known_intercept_ip as is_known_intercept_ip,
    ja4x_cert,
    parse_tls_server_hello,
)
from fxapk.dynamic._pcap_tls_quic import (
    _MAX_QUIC_CIDS as _MAX_QUIC_CIDS,
    _QUIC_KNOWN_VERSIONS as _QUIC_KNOWN_VERSIONS,
    _is_quic_version as _is_quic_version,
    _parse_quic_long_header as _parse_quic_long_header,
    _ingest_quic as _ingest_quic,
    _QUIC_INITIAL_SALT as _QUIC_INITIAL_SALT,
    _MAX_QUIC_CRYPTO as _MAX_QUIC_CRYPTO,
    _MAX_QUIC_PENDING as _MAX_QUIC_PENDING,
    _MAX_QUIC_DONE as _MAX_QUIC_DONE,
    _MAX_QUIC_KEYS as _MAX_QUIC_KEYS,
    _quic_crypto_available as _quic_crypto_available,
    _read_quic_varint as _read_quic_varint,
    _quic_derive_initial_keys as _quic_derive_initial_keys,
    _quic_client_initial_keys as _quic_client_initial_keys,
    _quic_server_initial_keys as _quic_server_initial_keys,
    _quic_try_decrypt as _quic_try_decrypt,
    _parse_quic_v1_initial_header as _parse_quic_v1_initial_header,
    _decrypt_quic_initial as _decrypt_quic_initial,
    _decrypt_quic_server_initial as _decrypt_quic_server_initial,
    _collect_crypto_frames as _collect_crypto_frames,
    _QuicCryptoState as _QuicCryptoState,
    _QuicCryptoReassembler as _QuicCryptoReassembler,
    _QuicDecryptor as _QuicDecryptor,
    _ingest_quic_initial as _ingest_quic_initial,
    _u16_list as _u16_list,
    _parse_sni_ext as _parse_sni_ext,
    _ja3 as _ja3,
    _parse_alpn_ext as _parse_alpn_ext,
    _parse_hs_client_hello as _parse_hs_client_hello,
    _parse_client_hello as _parse_client_hello,
    _ja4_alpn_strict as _ja4_alpn_strict,
    _ja4_sni_valid as _ja4_sni_valid,
    _ja4_observed_from_hs as _ja4_observed_from_hs,
    _ja4_from_tls_record as _ja4_from_tls_record,
    _MAX_HELLO_BUF as _MAX_HELLO_BUF,
    _MAX_STITCH_PKTS as _MAX_STITCH_PKTS,
    _ANCHOR_MAX_PAYLOAD as _ANCHOR_MAX_PAYLOAD,
    _HelloState as _HelloState,
    _HelloReassembler as _HelloReassembler,
    _MAX_SERVER_HS_BUF as _MAX_SERVER_HS_BUF,
    _ServerHsState as _ServerHsState,
    _ServerHandshakeReassembler as _ServerHandshakeReassembler,
)
from fxapk.dynamic._pcap_dns import (
    _MAX_TCP_DNS_PER_SEGMENT as _MAX_TCP_DNS_PER_SEGMENT,
    _MAX_TCP_DNS_MSG_LEN as _MAX_TCP_DNS_MSG_LEN,
    _MAX_TCP_DNS_BUF as _MAX_TCP_DNS_BUF,
    _MAX_TCP_DNS_STITCH_PKTS as _MAX_TCP_DNS_STITCH_PKTS,
    _MAX_TCP_DNS_MSGS_PER_FLOW as _MAX_TCP_DNS_MSGS_PER_FLOW,
    _iter_tcp_dns_messages as _iter_tcp_dns_messages,
    _TcpDnsState as _TcpDnsState,
    _TcpDnsReassembler as _TcpDnsReassembler,
    _parse_dns_qname as _parse_dns_qname,
    _read_name as _read_name,
    _decode_rdata as _decode_rdata,
    _parse_dns as _parse_dns,
)
from fxapk.dynamic._pcap_flows import (
    _IP_WHERE as _IP_WHERE,
    _DOMAIN_WHERE as _DOMAIN_WHERE,
    _classify_state as _classify_state,
    remote_endpoints as remote_endpoints,
    _STANDARD_TLS_PORTS as _STANDARD_TLS_PORTS,
    format_peer as format_peer,
    sni_camouflage_carriers as sni_camouflage_carriers,
    _pcap_fp_provenance as _pcap_fp_provenance,
    _pcap_tls_enrichment as _pcap_tls_enrichment,
    _raw_passive_cert_templates as _raw_passive_cert_templates,
    _surviving_passive_cert_templates as _surviving_passive_cert_templates,
    _surviving_pcap_evidence as _surviving_pcap_evidence,
    to_report_leads as to_report_leads,
    to_runtime_endpoints as to_runtime_endpoints,
)
from fxapk.dynamic._pcap_ledger import (
    _ATTRIBUTION_LEDGER_VERSION as _ATTRIBUTION_LEDGER_VERSION,
    _MAX_LEDGER_ATTRIBUTION_LENGTH as _MAX_LEDGER_ATTRIBUTION_LENGTH,
    _ATTRIBUTION_RUNTIME_KEYS as _ATTRIBUTION_RUNTIME_KEYS,
    _AttributionLedgerRejected as _AttributionLedgerRejected,
    _safe_ledger_verdict as _safe_ledger_verdict,
    _parse_carrier as _parse_carrier,
    _carrier_ip as _carrier_ip,
    _carrier_set_target_flag as _carrier_set_target_flag,
    _canonical_ip_text as _canonical_ip_text,
    _sanitize_ledger_capture as _sanitize_ledger_capture,
    _apply_inventory_attribution_projection as _apply_inventory_attribution_projection,
    _sni_carriers as _sni_carriers,
    _MD_SPECIAL_CHARS as _MD_SPECIAL_CHARS,
    _md_escape as _md_escape,
    is_attribution_denied as is_attribution_denied,
    _attribution_mark as _attribution_mark,
    build_ledger_md as build_ledger_md,
    _rd12_ledger_review as _rd12_ledger_review,
    to_ledger_dict as to_ledger_dict,
)

logger = logging.getLogger(__name__)

META_WRITE_OWNER = "dynamic.pcap_ingest"
META_WRITE_CATEGORIES = {
    'runtime_merged': 'signal',
    'runtime_merged_inventory': 'record',
    'runtime_pcap_merges': 'record',
    'pcap_flow_shape_coverage': 'record',
    'runtime_pcap_attribution_ledger': 'record',
    # 带 --uid-sockets 回灌时写：与 capture 落**同一个键**，下游（closure 门控、报告）
    # 不必区分归因数据是哪条路径产的。见 merge_into_report_json。
    # 类别随 capture 侧的既有声明（signal）——同一个键两处类别不一致会被契约测试拦下。
    'capture_signals': 'signal',
}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)

#: 公开别名。``capture`` 在 UID 归因产出后要按同一组常量重标已建好的端点证据
#: （见 ``capture._annotate_runtime_endpoints``）——跨模块比对来源标签必须共用常量，
#: 各处写字面量的话，这边改了名那边不会红。
RUNTIME_PCAP_SOURCE = _SOURCE
RUNTIME_UNATTRIBUTED_SOURCE = _UNATTRIBUTED_SOURCE

_ATTRIBUTION_LEDGER_KEY = "runtime_pcap_attribution_ledger"
_MAX_ATTRIBUTION_LEDGER_FINGERPRINTS = 4096
















def _load_attribution_ledger(meta: dict) -> dict:
    """读取/初始化按 PCAP fingerprint 记账的归因真源。

    旧报告没有 fingerprint 级归因，只能把既有 carrier 结论和正向计数迁入 legacy；
    这些无法解释的历史结论不得被新抓包静默擦除。
    """
    raw = meta.get(_ATTRIBUTION_LEDGER_KEY)
    if isinstance(raw, dict) and "version" in raw:
        if raw.get("version") != _ATTRIBUTION_LEDGER_VERSION:
            raise _AttributionLedgerRejected("unsupported attribution ledger version")
        captures = raw.get("captures")
        if not isinstance(captures, dict):
            raise _AttributionLedgerRejected("malformed attribution ledger captures")
        if len(captures) > _MAX_ATTRIBUTION_LEDGER_FINGERPRINTS:
            raise _AttributionLedgerRejected("attribution ledger exceeds resource limit")
        clean_captures: dict[str, dict] = {}
        for capture_id, capture in captures.items():
            if (
                not isinstance(capture_id, str)
                or not capture_id
                or len(capture_id) > 128
            ):
                continue
            clean = _sanitize_ledger_capture(capture)
            if clean is not None:
                clean_captures[capture_id] = clean

        legacy_target_ips: set[str] = set()
        raw_targets = raw.get("legacy_target_ips")
        if isinstance(raw_targets, list):
            for value in raw_targets:
                if (ip := _canonical_ip_text(value)) is not None:
                    legacy_target_ips.add(ip)
        floor = raw.get("legacy_target_count_floor")
        clean_ledger: dict = {
            "version": _ATTRIBUTION_LEDGER_VERSION,
            "captures": clean_captures,
            "legacy_target_ips": sorted(legacy_target_ips),
            "legacy_target_count_floor": (
                floor
                if isinstance(floor, int) and not isinstance(floor, bool) and floor >= 0
                else 0
            ),
        }
        legacy_unscoped = _sanitize_ledger_capture(raw.get("legacy_unscoped"))
        if legacy_unscoped is not None:
            clean_ledger["legacy_unscoped"] = legacy_unscoped
        meta[_ATTRIBUTION_LEDGER_KEY] = clean_ledger
        return clean_ledger

    legacy_results: dict[str, dict] = {}
    signals = meta.get("capture_signals")
    stored_attr = signals.get("pcap_app_attribution") if isinstance(signals, dict) else None
    if isinstance(stored_attr, dict):
        for carrier, result in stored_attr.items():
            parsed = _parse_carrier(carrier)
            safe = _safe_ledger_verdict(result)
            if parsed is not None and safe:
                legacy_results[parsed[0]] = safe

    pcap_target_key = _inv.TARGET_ATTRIBUTED_SET_KEYS["pcap"]
    raw_legacy_targets = meta.get(pcap_target_key)
    legacy_targets = sorted({
        value
        for value in (raw_legacy_targets if isinstance(raw_legacy_targets, list) else [])
        if isinstance(value, str) and value
    })
    previous = _inv.read_inventory(meta)
    known_targets: set[str] = set()
    for key in _inv.TARGET_ATTRIBUTED_SET_KEYS.values():
        values = meta.get(key)
        if isinstance(values, list):
            known_targets.update(
                value for value in values if isinstance(value, str) and value
            )
    legacy_floor = max(
        _inv.migrate_count(previous, "target_attributed") - len(known_targets),
        0,
    )
    ledger: dict = {
        "version": _ATTRIBUTION_LEDGER_VERSION,
        "captures": {},
        "legacy_target_ips": legacy_targets,
        "legacy_target_count_floor": legacy_floor,
    }
    if legacy_results:
        # 老报告没有 fingerprint；仅隔离留痕，绝不参加新抓包的 carrier/IP 投影。
        ledger["legacy_unscoped"] = {
            "carrier_ips": {
                carrier: _carrier_ip(carrier) for carrier in sorted(legacy_results)
            },
            "sni_carriers": {},
            "verdicts": legacy_results,
        }
        if isinstance(signals, dict):
            signals.pop("pcap_app_attribution", None)
    meta[_ATTRIBUTION_LEDGER_KEY] = ledger
    return ledger


def _update_attribution_ledger(
    meta: dict,
    fingerprint: str,
    summary: "PcapSummary",
    app_attr: dict[str, dict] | None,
) -> tuple[dict[str, dict], dict[str, bool], list[str]]:
    """更新当前 fingerprint，并返回 carrier/IP/target-IP 三个确定性投影。"""
    ledger = _load_attribution_ledger(meta)
    captures = ledger["captures"]
    if (
        fingerprint not in captures
        and len(captures) >= _MAX_ATTRIBUTION_LEDGER_FINGERPRINTS
    ):
        raise _AttributionLedgerRejected("attribution ledger fingerprint limit reached")
    current = captures.get(fingerprint)
    if not isinstance(current, dict):
        current = {"carrier_ips": {}, "sni_carriers": {}, "verdicts": {}}
    remotes = remote_endpoints(summary)
    carrier_ips = {
        f"{remote.proto}/{remote.ip}:{remote.port}": remote.ip
        for remote in remotes
    }
    current["carrier_ips"] = {
        carrier: carrier_ips[carrier] for carrier in sorted(carrier_ips)
    }
    current["sni_carriers"] = {
        name: sorted(carriers)
        for name, carriers in sorted(_sni_carriers(summary).items())
    }
    verdicts = current.get("verdicts")
    verdicts = dict(verdicts) if isinstance(verdicts, dict) else {}
    if isinstance(app_attr, dict):
        for carrier in sorted(carrier_ips):
            result = app_attr.get(carrier)
            safe = _safe_ledger_verdict(result)
            if safe:
                verdicts[carrier] = safe
    current["verdicts"] = verdicts
    captures[fingerprint] = current

    contributions: dict[str, list[tuple[str, dict]]] = {}
    carrier_to_ip: dict[str, str] = {}
    for capture_id in sorted(captures):
        capture = captures.get(capture_id)
        if not isinstance(capture, dict):
            continue
        ips = capture.get("carrier_ips")
        values = capture.get("verdicts")
        if not isinstance(ips, dict) or not isinstance(values, dict):
            continue
        for carrier, result in values.items():
            if isinstance(carrier, str) and isinstance(result, dict):
                contributions.setdefault(carrier, []).append((capture_id, result))
                ip = ips.get(carrier)
                if isinstance(ip, str) and ip:
                    carrier_to_ip[carrier] = ip

    carrier_projection: dict[str, dict] = {}
    for carrier, items in sorted(contributions.items()):
        targets = [item for item in items if item[1].get("is_target_app") is True]
        chosen = min(targets or items, key=lambda item: item[0])[1]
        carrier_projection[carrier] = dict(chosen)

    ip_states: dict[str, list[bool]] = {}
    for carrier, result in carrier_projection.items():
        ip = carrier_to_ip.get(carrier) or _carrier_ip(carrier)
        if ip:
            ip_states.setdefault(ip, []).append(result.get("is_target_app") is True)
    ip_projection = {
        ip: any(states) for ip, states in sorted(ip_states.items()) if states
    }
    legacy_targets = {
        value
        for value in ledger.get("legacy_target_ips", [])
        if isinstance(value, str) and value
    }
    # legacy 只有 IP 级历史状态、没有 fingerprint。可保留未被本轮解释的旧目标，
    # 但同一 IP 一旦有完整 DENIED（全部在表内、无一 TARGET），旧状态只能留在
    # quarantine，不能压过新证据。
    legacy_targets.difference_update(
        ip for ip, verdict in ip_projection.items() if verdict is False
    )
    target_ips = sorted({
        *legacy_targets,
        *(ip for ip, verdict in ip_projection.items() if verdict),
    })
    return carrier_projection, ip_projection, target_ips






# TLS GREASE 值（JA3 计算须剔除）：0x0a0a, 0x1a1a, …, 0xfafa。
_GREASE = {(b << 8) | b for b in range(0x0A, 0x100, 0x10)}


_MAX_FLOW_PAYLOAD_EPOCHS = 16


@dataclass
class Flow:
    """一条按 5 元组聚合的流（方向：src→dst）。"""

    proto: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    packets: int = 0
    bytes_: int = 0
    first_ts: float = 0.0
    last_ts: float = 0.0
    sni: set[str] = field(default_factory=set)
    ja3: set[str] = field(default_factory=set)
    ja4: set[str] = field(default_factory=set)  # JA4 指纹：仅严格长度校验的完整 ClientHello 产出；截断/畸形不猜
    ja4s: set[str] = field(default_factory=set)  # 服务端 JA4S：严格 ServerHello 产出，绝不混入客户端 ja4
    ja4x: set[str] = field(default_factory=set)  # 服务端叶证书 JA4X：仅 TLS <=1.2 明文 Certificate 产出
    cert_templates: set[str] = field(default_factory=set)
    flags: set[str] = field(default_factory=set)  # 本方向见到的 TCP 标志：syn/ack/synack/rst/fin/psh
    flow_shape_lengths: list[tuple[float, int]] = field(default_factory=list, repr=False)
    payload_bytes: int = 0  # 本方向 L4 应用层载荷累计字节（TCP：TCP 头之后）
    payload_first_ts: float = 0.0
    payload_last_ts: float = 0.0
    payload_epochs: list[tuple[int, float, float]] = field(default_factory=list, repr=False)
    epochs_overflow: bool = False
    # QUIC（HTTP/3）长包头明文元数据（RFC 9000 §17.2，纯 stdlib、无需解密）——供 h3 归因 + 按连接 ID
    # 跨 IP 迁移/NAT 重绑关联（五元组聚合做不到）。各 set 有 per-flow 上限（见 _MAX_QUIC_CIDS）。
    quic_versions: set[str] = field(default_factory=set)
    quic_dcids: set[str] = field(default_factory=set)
    quic_scids: set[str] = field(default_factory=set)
    alpn: set[str] = field(default_factory=set)  # ALPN 协商协议（h3/h2/http1.1）——QUIC Initial 解出


@dataclass
class DnsRecord:
    """一条 DNS 查询/应答的结构化证据——保留 QTYPE/RCODE/answers，供 TXT 配置下发通道等直接入报告。"""

    qname: str
    qtype: int
    rcode: int
    txid: int = 0
    answers: list[dict] = field(default_factory=list)  # [{"type": int, "value": str, "ttl": int}]
    ts: float = 0.0


# TCP 连接态分级（远端聚合后据双向载荷/握手标志判定；与 Codex 交接 P0-1 口径一致）。
STATE_ESTABLISHED = "established"  # 双向均有应用层载荷 —— 已通信的真接入节点
STATE_SYN_ONLY = "syn_only"  # 仅本机 SYN、无 SYN-ACK、无任何载荷 —— 连接尝试/待核
STATE_RESET = "reset"  # 见 RST 且无载荷 —— 连接被拒/待核
STATE_UNKNOWN = "unknown"  # 其它（单向载荷、握手无数据等）

# 已知反诈拦截节点（Codex fengzhixin 案抓包交接 §6）：涉诈域名被拦后解析至此的拦截页 IP——非业务
# 接入/落地机。即便有双向载荷（拦截页会回数据）也必须与待核业务接入池严格区分、勿据此调证。
# 常量与判定已上移至 fxapk.network.fingerprints（供 pcap ingest 与归因桥接共用），此处经上方
# import 以 _KNOWN_FANZHA / is_known_intercept_ip 别名保留原有引用。


@dataclass
class ConnObs:
    """A2：一条本机↔远端连接的观测——本机临时端口 + pcap 流时间区间。供 socket_attr 五元组+时间窗归因
    把该远端消歧到具体 UID（floor pcap 帧时钟 = 设备时钟，可与设备侧 socket 观测区间直接比对）。"""

    local_port: int
    first_ts: float = 0.0
    last_ts: float = 0.0


@dataclass
class RemoteEndpoint:
    """按公网远端 (ip:port/proto) 跨多条 5 元组聚合的接入节点——分级 established/syn_only/reset/unknown。"""

    ip: str
    port: int
    proto: str
    out_bytes: int = 0  # 本机→远端 应用层载荷
    in_bytes: int = 0  # 远端→本机 应用层载荷
    packets: int = 0
    connection_count: int = 0  # 不同本机源端口数（连接尝试次数）
    flags: set[str] = field(default_factory=set)
    sni: set[str] = field(default_factory=set)
    ja3: set[str] = field(default_factory=set)
    ja4: set[str] = field(default_factory=set)  # JA4 指纹（跨流聚合，同 ja3 口径）
    ja4s: set[str] = field(default_factory=set)  # 服务端 JA4S 指纹（独立集合，不混入客户端 ja4）
    ja4x: set[str] = field(default_factory=set)  # TLS <=1.2 明文叶证书 JA4X 指纹
    cert_templates: set[str] = field(default_factory=set)
    first_ts: float = 0.0
    last_ts: float = 0.0
    state: str = STATE_UNKNOWN
    quic_versions: set[str] = field(default_factory=set)  # 该远端观测到的 QUIC 版本（h3 归因）
    alpn: set[str] = field(default_factory=set)  # ALPN 协商协议（h3/h2）——QUIC Initial 解出
    #: A2：每本机端口一条连接观测（本地端口 + 时间窗），供五元组归因消歧到 UID。connection_count 仍是
    #: 计数（可含同端口不同本机 IP），connections 按本地端口聚合两方向的时间区间。
    connections: list[ConnObs] = field(default_factory=list)

    @property
    def has_payload(self) -> bool:
        return self.out_bytes > 0 or self.in_bytes > 0


@dataclass
class PcapSummary:
    flows: list[Flow] = field(default_factory=list)
    dns_queries: set[str] = field(default_factory=set)
    dns_records: list[DnsRecord] = field(default_factory=list)
    #: 解析状态——让调用方区分「采集/解析失败」与「真实零业务流量」（二者过去都是空 flows）。
    #: ok=正常解析（flows 可为空=真零流量）；read_error=文件读失败；unparseable=非 pcap/pcapng（坏 magic/过短）；
    #: parse_error=解析中途异常。失败态时 flows 通常为空但**不代表**零流量，closure/pcap-leads 据此不误判。
    parse_status: str = "ok"
    error: str | None = None


# ---------------------------------------------------------------------------
# 解析入口
# ---------------------------------------------------------------------------


def _has_pcap_magic(data: bytes) -> bool:
    """前 4 字节是否 pcap/pcapng magic（经典 µs/ns 大小端 + pcapng SHB）。"""
    return len(data) >= 4 and data[:4] in (
        b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d", b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a",
    )


MAX_CAPTURE_BYTES = 256 * 1024 * 1024
#: Plain capture files at or above this size are decoded in the owned, bounded child
#: (``parse_pcap_isolated``); failures there degrade explicitly, never back to in-process.
ISOLATION_MIN_CAPTURE_BYTES = 32 * 1024 * 1024


def parse_pcap(path: str) -> PcapSummary:
    """读 pcap 文件并解析；文件缺失/坏 → **带失败态**的 summary（不抛）。"""
    from fxapk.core.evidence_archive import ArchiveError, read_reference, split_reference

    if "::" in path:
        try:
            split_reference(path)
            return parse_pcap_bytes(read_reference(path, MAX_CAPTURE_BYTES))
        except (OSError, ValueError) as error:
            code = str(error) if isinstance(error, ArchiveError) else "archive_input_read_failed"
            return PcapSummary(parse_status="resource_limit" if "budget" in code else "read_error", error=code)
    try:
        file = Path(path)
        size = file.stat().st_size
        if size > MAX_CAPTURE_BYTES:
            return PcapSummary(parse_status="resource_limit", error="capture exceeds byte budget; split offline before parsing")
        if size >= ISOLATION_MIN_CAPTURE_BYTES:
            return parse_pcap_isolated(path)[0]
        with file.open("rb") as stream:
            reader = _BoundedReader(stream, MAX_CAPTURE_BYTES)
            try:
                summ = _parse_reader(reader)
                reader.drain()  # 解析提前停（截断/坏头）也要量完整份输入，预算判定与整读一致
            except _CaptureBudgetExceeded:
                return PcapSummary(parse_status="resource_limit", error="capture grew beyond byte budget while reading")
            except _CaptureReadError as wrapped:
                raise wrapped.error from None
    except OSError as exc:
        logger.exception("[pcap] 读取 pcap 失败：%s", path)
        return PcapSummary(parse_status="read_error", error=f"{type(exc).__name__}: {exc}")
    return summ


def parse_pcap_isolated(path: str, limits: object = None) -> tuple[PcapSummary, dict]:
    """Opt-in: parse a plain capture file in an owned bounded child.

    Returns the summary plus the isolation receipt. Any unverified run degrades to an
    explicit ``isolation_failed`` summary; there is no fallback to in-process parsing.
    """
    from fxapk.core.isolated_ingest import IngestLimits, build_receipt, run_isolated

    bounds = limits if isinstance(limits, IngestLimits) else IngestLimits(max_input_bytes=MAX_CAPTURE_BYTES)
    if "::" in path:
        receipt = build_receipt("pcap", bounds, reason="isolation_unsupported_input")
        return PcapSummary(parse_status="isolation_failed", error="isolation_unsupported_input"), receipt
    outcome = run_isolated("pcap", {path: Path(path)}, bounds)
    if outcome.value is None:
        reason = str(outcome.receipt.get("reason"))
        status = "resource_limit" if reason == "input_limit" else "isolation_failed"
        return PcapSummary(parse_status=status, error=reason), outcome.receipt
    return outcome.value, outcome.receipt


def parse_pcap_bytes(data: bytes) -> PcapSummary:
    """解析 pcap/pcapng 字节，聚合出 flows + DNS 查询。绝不抛。失败态写 parse_status/error。"""
    if len(data) > MAX_CAPTURE_BYTES:
        return PcapSummary(parse_status="resource_limit", error="capture exceeds byte budget")
    return _parse_reader(_bytes_reader(data))


def _parse_reader(reader: _BoundedReader) -> PcapSummary:
    """有界顺序读入口的共同解析体。只让 ``_CaptureBudgetExceeded`` / ``_CaptureReadError`` 穿出。"""
    summ = PcapSummary()
    # 头判定只需前 28 字节；短于 28 即已到 EOF，故 len(prefix) 就是整份输入长度。
    prefix = reader.read(28)
    if not _has_pcap_magic(prefix):
        # 坏 magic / 过短 = 非 pcap/pcapng：显式标失败，不与「合法零流量」混同（否则 pcap-leads 误判采集成功）。
        summ.parse_status = "unparseable"
        summ.error = f"unrecognized magic {prefix[:4].hex()}" if prefix else "empty input"
        return summ
    # 有效 magic 但连头都放不下 = 截断文件：也标失败，别当「零流量」（经典全局头 24B、pcapng 最小 SHB 28B）。
    min_len = 28 if prefix[:4] == b"\x0a\x0d\x0d\x0a" else 24
    if len(prefix) < min_len:
        summ.parse_status = "unparseable"
        summ.error = f"truncated header: {len(prefix)} bytes (< {min_len})"
        return summ
    reader.unread(prefix)
    flows: dict[tuple, Flow] = {}
    asm = _HelloReassembler()  # 每份 pcap 独立、无模块级态（并行分析器安全）
    sasm = _ServerHandshakeReassembler()  # 服务端 TLS ServerHello/TLS<=1.2 Certificate 重组器（≤64KiB）
    dasm = _TcpDnsReassembler()  # TCP/53 DNS 64 KiB 有界跨段重组器
    qdec = _QuicDecryptor()    # QUIC Initial 解密态（密钥缓存 + CRYPTO 重组），同样每份 pcap 独立
    tcp_gens: dict[tuple, list] = {}  # 无向 TCP 四元组 → [conn_gen, saw_data_or_close, saw_close]
    diag: dict[str, object] = {}  # 迭代器回传：某记录/块声明字节数超出实际 → 文件中途截断
    try:
        for ts, linktype, frame in _iter_frames_reader(reader, diag):
            try:
                _process_frame(ts, linktype, frame, flows, summ, asm, qdec, sasm, tcp_gens, dasm)
            except Exception:  # noqa: BLE001 - 单包坏不影响其余
                logger.debug("[pcap] 跳过坏包", exc_info=True)
    except (_CaptureBudgetExceeded, _CaptureReadError):
        raise
    except Exception as exc:  # noqa: BLE001 - 整体解析异常也不抛
        logger.exception("[pcap] 解析异常")
        summ.parse_status = "parse_error"
        summ.error = f"{type(exc).__name__}: {exc}"
    # 收尾：对未凑齐的 stitch（snaplen 截断/丢续段）best-effort 捞 SNI 回填对应 Flow（复审 #2：
    # 恢复旧代码对截断 record 能捞出 SNI 的行为，弃 JA3 以不产出算错值）。
    asm.drain()
    for dkey, sni in asm.salvaged:
        f = flows.get(("tcp", *dkey))
        if f is not None:
            f.sni.add(sni)
    summ.flows = list(flows.values())
    if summ.parse_status == "ok" and diag.get("truncated"):
        # 有效头但文件中途截断（某记录/块声明字节数超出实际）：flows 可能不全——显式标 truncated，
        # 不当「ok 零/完整流量」，操作员据此知道要重抓（区别于干净零流量或完整解析）。
        summ.parse_status = "truncated"
        summ.error = "capture truncated mid-file (a record/block claims more bytes than present)"
    return summ


# ---------------------------------------------------------------------------
# QUIC（HTTP/3）长包头元数据（RFC 9000 §17.2）——纯 stdlib、零解密
# ---------------------------------------------------------------------------
# 现代 App 大量走 QUIC（UDP/443），mitm/frida 全看不到。长包头的 version/DCID/SCID 是**明文**，无需
# 任何密钥即可抽取：拿来做 h3 归因、按连接 ID 跨 IP 迁移/NAT 重绑关联（五元组做不到）、发现 QUIC-only
# 后端。★Initial 解密→SNI 是下一步（需惰性 cryptography），本层只做明文元数据、保住模块"零依赖"承诺。









# ---------------------------------------------------------------------------
# QUIC Initial 解密（RFC 9001）：Initial 密钥从公开 DCID 派生 → 去头保护 → AEAD → CRYPTO → ClientHello
# ---------------------------------------------------------------------------
# ★纯取证解析、零注入：Initial 密钥仅依赖**明文** DCID，无需任何会话密钥；1-RTT 应用数据不解（需会话
# 密钥）。cryptography 惰性引入（非 fxapk 声明依赖）——缺库则本层静默禁用、只落 QUIC 元数据，模块其余
# 保持零依赖、绝不抛。密钥派生已对 RFC 9001 §A.1 官方向量（iv/hp）逐字节验证。































def _process_frame(
    ts: float, linktype: int, frame: bytes, flows: dict, summ: PcapSummary,
    asm: _HelloReassembler, qdec: "_QuicDecryptor",
    sasm: "_ServerHandshakeReassembler | None" = None,
    tcp_gens: dict[tuple, list] | None = None,
    dasm: "_TcpDnsReassembler | None" = None,
) -> None:
    et, ipp = _strip_link(linktype, frame)
    if not ipp:
        return
    if et == 0x0800:
        info = _parse_ipv4(ipp)
    elif et == 0x86DD:
        info = _parse_ipv6(ipp)
    else:
        return
    if info is None:
        return
    proto_num, src_ip, dst_ip, l4 = info
    tcp_flags = 0
    if proto_num == 6:
        tcp_parsed = _parse_tcp(l4)
        if tcp_parsed is None:
            return
        sport, dport, seq, tcp_flags, app = tcp_parsed
        proto = "tcp"
    elif proto_num == 17:
        udp_parsed = _parse_udp(l4)
        if udp_parsed is None:
            return
        sport, dport, app = udp_parsed
        proto = "udp"
    else:
        return
    key = (proto, src_ip, sport, dst_ip, dport)
    f = flows.get(key)
    if f is None:
        f = Flow(proto, src_ip, sport, dst_ip, dport, first_ts=ts)
        flows[key] = f
    f.packets += 1
    f.bytes_ += len(frame)
    f.last_ts = ts
    conn_gen = 0
    gstate: list | None = None
    if proto_num == 6 and tcp_gens is not None:
        ep_a = (src_ip, sport)
        ep_b = (dst_ip, dport)
        ukey = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
        gstate = tcp_gens.get(ukey)
        if gstate is None:
            gstate = [0, False, False]  # [conn_gen, saw_data_or_close, saw_close]
            tcp_gens[ukey] = gstate
        if ((tcp_flags & 0x12) == 0x02 and gstate[1]) or ((tcp_flags & 0x12) == 0x12 and gstate[2]):
            gstate[0] += 1
            gstate[1] = False
            gstate[2] = False
        conn_gen = int(gstate[0])
    if app:
        if len(app) <= 65535 and len(flows) <= 256 and len(f.flow_shape_lengths) < 32:
            f.flow_shape_lengths.append((ts, len(app)))
        if ts and (f.payload_first_ts == 0.0 or ts < f.payload_first_ts):
            f.payload_first_ts = ts
        if ts > f.payload_last_ts:
            f.payload_last_ts = ts
        if f.payload_epochs and f.payload_epochs[-1][0] == conn_gen:
            prev_gen, p_ft, p_lt = f.payload_epochs[-1]
            new_ft = ts if (ts and (p_ft == 0.0 or ts < p_ft)) else p_ft
            new_lt = ts if ts > p_lt else p_lt
            f.payload_epochs[-1] = (prev_gen, new_ft, new_lt)
        elif len(f.payload_epochs) < _MAX_FLOW_PAYLOAD_EPOCHS:
            f.payload_epochs.append((conn_gen, ts, ts))
        else:
            f.epochs_overflow = True
    f.payload_bytes += len(app)  # TCP/UDP 均计 L4 应用层载荷（UDP C2/QUIC 只有 UDP 载荷也算有载荷）
    if gstate is not None:
        if tcp_flags & 0x05:  # FIN (0x01) or RST (0x04)
            gstate[1] = True
            gstate[2] = True
        elif app:
            gstate[1] = True
    if proto_num == 6:
        for name, bit in (("fin", 0x01), ("syn", 0x02), ("rst", 0x04), ("psh", 0x08), ("ack", 0x10)):
            if tcp_flags & bit:
                f.flags.add(name)
        if (tcp_flags & 0x02) and (tcp_flags & 0x10):  # SYN+ACK = 本流方向为"远端→本机"的握手应答
            f.flags.add("synack")
        dkey = (src_ip, sport, dst_ip, dport)
        if (tcp_flags & 0x02) and not (tcp_flags & 0x10):
            # 纯 SYN = 新连接：四元组复用则清该方向旧 stitch/tombstone。否则残留态会把新连接完整落
            # 单段的 ClientHello 引流进重组、按随机 ISN 算错偏移丢弃 → 破坏现有单段解析（复审 #1/#5）。
            asm.reset(dkey)
            if sasm is not None:
                sasm.reset(dkey)
                sasm.reset((dst_ip, dport, src_ip, sport))
            if dasm is not None and (dport == 53 or sport == 53):
                dasm.reset(dkey, next_seq=(seq + 1) & 0xFFFFFFFF)
                dasm.reset((dst_ip, dport, src_ip, sport))
        elif (tcp_flags & 0x12) == 0x12:
            if sasm is not None:
                sasm.reset(dkey)
            if dasm is not None and (dport == 53 or sport == 53):
                dasm.reset(dkey, next_seq=(seq + 1) & 0xFFFFFFFF)
                dasm.done.pop((dst_ip, dport, src_ip, sport), None)
        # TLS 握手 record：完整落在本段内 → 走今天原样快路径（现有用例字节级不变）；不完整或该方向
        # 已在跨段 stitch 中 → 交定向重组器凑齐 record 再解，让跨段 ClientHello 的 SNI/JA3 不丢。
        r: tuple[str | None, str | None, str | None] | None = None
        if app[:1] == b"\x16":
            rec_len = struct.unpack("!H", app[3:5])[0] if len(app) >= 5 else -1
            if rec_len >= 0 and len(app) >= 5 + rec_len and dkey not in asm.pending:
                sni0, ja30 = _parse_client_hello(app)
                # record 已完整落在本段（上面 len 校验保证）→ 严格重走一遍拿 JA4 字段；畸形则 JA4 为 None，不影响 sni/ja3。
                r = (sni0, ja30, _ja4_from_tls_record(app))
            else:
                r = asm.feed(dkey, seq, app, f.payload_bytes)
        elif app and dkey in asm.pending:  # continuation 段（非 0x16、非空）→ 补洞（空段不入，复审 #6）
            r = asm.feed(dkey, seq, app, f.payload_bytes)
        if r is not None:
            sni, ja3, ja4v = r
            if sni:
                f.sni.add(sni)
            if ja3:
                f.ja3.add(ja3)
            if ja4v:
                f.ja4.add(ja4v)
        # 服务端 TLS 握手重组（ServerHello JA4S + TLS <=1.2 明文 Certificate JA4X；严格 ≤64KiB，不碰 0x17 密文）
        if sasm is not None and app:
            sr = sasm.feed(dkey, seq, app, f.payload_bytes)
            if sr is not None:
                s_ja4s, s_ja4x, s_alpn = sr
                f.ja4s |= s_ja4s
                f.ja4x |= s_ja4x
                f.alpn |= s_alpn
            f.cert_templates |= sasm.take_cert_templates(dkey)
        if (dport == 53 or sport == 53) and app:
            data_seq = (seq + 1) & 0xFFFFFFFF if (tcp_flags & 0x02) else seq
            dns_msgs = (
                dasm.feed(dkey, data_seq, app)
                if dasm is not None
                else _iter_tcp_dns_messages(app)
            )
            for msg in dns_msgs:
                qn = _parse_dns_qname(msg)
                if qn:
                    summ.dns_queries.add(qn)
                rec = _parse_dns(msg, ts)
                if rec is not None:
                    summ.dns_records.append(rec)
        if tcp_flags & 0x04:
            rev_key = (dst_ip, dport, src_ip, sport)
            asm.reset(dkey)
            asm.reset(rev_key)
            if sasm is not None:
                sasm.reset(dkey)
                sasm.reset(rev_key)
            if dasm is not None and (dport == 53 or sport == 53):
                dasm.reset(dkey)
                dasm.reset(rev_key)
    if proto_num == 17 and app:
        # 内容优先派发：先看是不是 QUIC 长包头（严格 0xC0 门 + 版本白名单，真 DNS 命不中）——是则抽 QUIC
        # 元数据、**不**再当 DNS（哪怕在 UDP/53：反取证 C2 常把 QUIC 伪装到防火墙放行的 53，复审 #2）；
        # 否则若在 53 端口才当 DNS 解。
        if not _ingest_quic(app, f, qdec, (src_ip, sport, dst_ip, dport)) and (dport == 53 or sport == 53):
            qn = _parse_dns_qname(app)
            if qn:
                summ.dns_queries.add(qn)
            rec = _parse_dns(app, ts)
            if rec is not None:
                summ.dns_records.append(rec)


# ---------------------------------------------------------------------------
# TLS ClientHello（SNI + JA3）/ DNS
# ---------------------------------------------------------------------------






















# ---------------------------------------------------------------------------
# ClientHello 跨段重组（P0 PCAP-first）
# ---------------------------------------------------------------------------
# 现代 Chrome/Cronet 的 ClientHello 常带 post-quantum key_share，超 1460B MSS 跨 2 个 TCP 段 —— 今天
# 逐包解析必丢 SNI/JA3。定向重组器：只在某方向**首个** TLS record 是 client_hello 且跨段时开有界缓冲，
# 按 seq 拼到 record 完整再喂 _parse_client_hello。纯解析、状态有界、绝不抛/绝不 OOM，不动 Flow schema，
# 不碰五元组聚合 / _KNOWN_FANZHA / netstate。顺带修掉：现有 _parse_client_hello 对截断 record 会静默算
# **错** JA3（扩展区没读全就提前退出），凑齐才解析天然消除之。
# ★不做（P1/授权动态分析）：通用双向流重组、HTTP 明文、跨多 record 的握手分片、ServerHello、QUIC。

_MAX_OOO_CHUNKS = 64             # 单 stitch 乱序段数上限（防碎段洪水撑 dict）
_MAX_PENDING = 512               # 并发 stitch 上限（超出按插入序 FIFO 淘汰最老）
_MAX_DONE = 4096                 # tombstone 上限（防百万连接 pcap 撑爆）




























# ---------------------------------------------------------------------------
# summary → Lead / 台账 / report.json
# ---------------------------------------------------------------------------


def _ip_public(ip: str) -> bool:
    """该地址是否算**可上报的远端**（摄取层口径），坏输入 → False。

    ★这与 ``infra.classify_ip`` 的"是否值得调证"是**两层不同的问题**，判据有意不同：

    ==================  ==========================  ==========================
    问题                本函数（摄取层）            classify_ip（出口层）
    ==================  ==========================  ==========================
    判据                非私网/回环/链路本地/       ``is_global``
                        多播/未指定/保留
    典型分歧            CGNAT ``100.64.0.0/10``     同一地址判"无需调证"
                        判 True（它确实是远端）     （运营商级 NAT，无调证对象）
    ==================  ==========================  ==========================

    **不要"顺手"把这里改成 ``is_global``**：本函数与 ``probe_ingest`` 的
    ``_ipv6_is_reportable`` / ``url_host_is_reportable`` 是**并集口径**——两条摄取
    路径的产出要合并，口径一旦不同，同一个后端就会被算两次。这三处的一致性由
    ``test_probe_ingest`` 的两条口径对齐测试锁着，单改本函数会直接把它们打红。

    收窄"要不要调证"应当在 ``classify_ip`` 那一层做，那里才有调证对象的概念。
    """
    try:
        a = ipaddress.ip_address(ip)
        return not (
            a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved
        )
    except ValueError:
        return False




































def _attr_block(app_attr: dict[str, dict] | None, re_: "RemoteEndpoint") -> dict:
    """该远端的 UID 归因摘要，供写进端点的 ``enrichment["runtime"]``。

    ★没有 socket 快照（``app_attr`` 为空）时**返回空 dict**——一个字段都不写。
      「没做归因」与「做了归因、结论是不属于目标」必须分得开：前者是不知道，
      后者是证据。往缺失里填 ``target_attributed=False`` 就是把不知道写成了否定。

    键格式与 capture 的 ``capture_signals["pcap_app_attribution"]`` 一致（``proto/ip:port``），
    两条路径经 :func:`socket_attr.attribute_remote_endpoints` 同源产出。
    """
    if not app_attr:
        return {}
    hit = app_attr.get(f"{re_.proto}/{re_.ip}:{re_.port}")
    if not isinstance(hit, dict):
        return {}
    out: dict = {
        "target_attributed": hit.get("is_target_app") is True,
        "attribution": [str(hit.get("attribution", "unknown"))],
    }
    # 目标虽非本条流的所有者、但也连过该远端——不透出的话，下游按 target_attributed
    # 分拣会把"目标也连的真后端"整段当背景噪音丢掉。
    if hit.get("target_uid_among_candidates") is True:
        out["target_among_candidates"] = True
    if isinstance(hit.get("score"), (int, float)):
        out["attribution_score"] = hit["score"]
    return out


def _attr_block_for_carriers(
    app_attr: dict[str, dict] | None, carriers: set[str]
) -> dict:
    """一组 carrier 的 IP 级归因投影；缺任一结果且无 TARGET 时保持 MISSING。

    与 :func:`_attr_block`（单 carrier）的关系：判据同源（runtime_evidence 组合，
    见 :func:`_carrier_set_target_flag`），本函数解决的是**IP 级聚合**——端点 value
    是裸 IP，它的 target_attributed 必须由该 IP 全部端口的结论一次算出，
    不能在逐端口迭代里增量拼（拼出来的结论随 flow 顺序摇摆）。
    """
    flag = _carrier_set_target_flag(app_attr, carriers)
    if flag is None or not app_attr:
        return {}
    hits = [app_attr[carrier] for carrier in sorted(carriers) if carrier in app_attr]
    out: dict = {
        "target_attributed": flag,
        "attribution": sorted({
            str(hit.get("attribution", "unknown"))
            for hit in hits
            if isinstance(hit, dict)
        }),
    }
    if any(
        isinstance(hit, dict) and hit.get("target_uid_among_candidates") is True
        for hit in hits
    ):
        out["target_among_candidates"] = True
    scores = [
        hit["score"]
        for hit in hits
        if isinstance(hit, dict) and isinstance(hit.get("score"), (int, float))
    ]
    if scores:
        out["attribution_score"] = max(scores)
    return out


def _runtime_endpoint_dicts(
    summary: PcapSummary, app_attr: dict[str, dict] | None = None,
    *, shape_input: tuple[dict[str, dict] | None, dict[str, object]] | None = None,
    fp_app_attr: dict[str, dict] | None = None,
    source_app_attr: dict[str, dict] | None = None,
) -> list[dict]:
    """把 pcap 接入节点转成 report.json 的 ``endpoints`` 条目（含 runtime 富化）。

    ``app_attr``：可选的 UID 归因表（``socket_attr.attribute_remote_endpoints`` 的产出）。
    给了才写 ``target_attributed`` 等字段——见 :func:`_attr_block`。

    ★``value`` 用**裸 IP**，不是 Lead 那样的 ``ip:port/proto``。两处各有各的道理：Lead 是调证
      标的，端口是要写进函里的；Endpoint 是被富化/被闭环排序的对象，得跟静态端点、跟各富化器
      的 IP 口径对齐。端口/协议/字节/连接态落进 ``enrichment["runtime"]``，闭环排序据此判优先级
      （见 ``closure.targets._target_rank``）。

    ★这一步此前整个不存在：回灌只往 ``leads`` 里追加，端点侧一片空白。于是"实测双向通信的真
      后端"连闭环候选都进不去——排序排的是端点，而那个端点根本没被创建。报告里 Lead 标着
      ``is_runtime_contact=true``，闭环却挑着静态噪音，两边各说各话。
    """
    camouflage = sni_camouflage_carriers(summary)
    # ★按 IP 聚合，不是按 (ip, port) 各产一条。
    #   同一 IP 上开多个业务端口是常态（实测：一台机 5479＋8796，呈「主通道＋心跳通道」成对形态）。
    #   端点的 value 是裸 IP，若每个端口各产一条同 key 的 dict，合并时后者会把前者的 runtime
    #   整个覆盖掉——端口、字节、SNI 全丢一半。mitm 侧早就用 ``mitm_peers`` 列表累积解决了
    #   同一问题（见 capture._collect_flow_endpoints 的注释），pcap 侧此前没有。
    by_ip: dict[str, dict] = {}
    remotes = remote_endpoints(summary)
    fp_attr = app_attr if fp_app_attr is None else fp_app_attr
    src_attr = app_attr if source_app_attr is None else source_app_attr
    ip_carriers: dict[str, set[str]] = {}
    ip_ja4s: dict[str, set[str]] = {}
    ip_ja4x: dict[str, set[str]] = {}
    ip_cert_templates: dict[str, set[str]] = {}
    for remote in remotes:
        ip_carriers.setdefault(remote.ip, set()).add(
            f"{remote.proto}/{remote.ip}:{remote.port}"
        )
        if remote.ip not in _KNOWN_FANZHA:
            carrier_denied = runtime_evidence.is_denied(
                runtime_evidence.verdict_for_endpoint(fp_attr, remote.proto, remote.ip, remote.port)
            ) or runtime_evidence.is_denied(
                runtime_evidence.verdict_for_endpoint(src_attr, remote.proto, remote.ip, remote.port)
            )
            if not carrier_denied:
                if remote.ja4s:
                    ip_ja4s.setdefault(remote.ip, set()).update(remote.ja4s)
                if remote.ja4x:
                    ip_ja4x.setdefault(remote.ip, set()).update(remote.ja4x)
                if remote.cert_templates:
                    ip_cert_templates.setdefault(remote.ip, set()).update(remote.cert_templates)
    for re_ in remotes:
        sni = sorted(re_.sni)
        # 这个端点打出来的 SNI 里，哪些是"非标端口上的"——即无法据以判定运营方的（见
        # sni_camouflage_carriers）。记在端点上，读报告的人能一眼看出这条连接在伪装成谁。
        masquerading = sorted(s for s in sni if s.strip().lower().rstrip(".") in camouflage)
        peer = format_peer(re_.ip, re_.port)
        snippet = (
            f"->{peer}/{re_.proto} state={re_.state} "
            f"out={re_.out_bytes}B in={re_.in_bytes}B conns={re_.connection_count}"
            + ("，SNI=" + "/".join(sni) if sni else "")
        )[:200]
        ev_source = _endpoint_source(re_.proto, re_.ip, re_.port, src_attr)
        # 显式否定（非目标 UID）承载连接不把 ja4s/ja4x 写入 case_evidence provenance，防止 corpus 误收它进程指纹。
        ev_fp_denied = ev_source == _UNATTRIBUTED_SOURCE or runtime_evidence.is_denied(
            runtime_evidence.verdict_for_endpoint(fp_attr, re_.proto, re_.ip, re_.port)
        )
        ev_prov = (
            _pcap_fp_provenance(re_.ja4, set(), set())
            if ev_fp_denied
            else _pcap_fp_provenance(re_.ja4, re_.ja4s, re_.ja4x, re_.cert_templates)
        )
        ev_dict: dict[str, object] = {
            # 逐端口诚实标记：该端口被判非目标应用就降档，与下方合并分支同法。
            "source": ev_source,
            "location": "pcap",
            "snippet": snippet,
            "observed_at": re_.first_ts or None,
            "scope": EvidenceScope.CASE_EVIDENCE.value,
        }
        if ev_prov:
            ev_dict["provenance"] = ev_prov

        ep = by_ip.get(re_.ip)
        if ep is None:
            tls_enr = _pcap_tls_enrichment(
                ip_ja4s.get(re_.ip, set()), ip_ja4x.get(re_.ip, set()), ip_cert_templates.get(re_.ip, set())
            )
            enr_block: dict[str, object] = {"runtime": {
                # ★端口级明细：``["ip:port", …]``。这是 port-normalize 的数据源
                #   （config/port_norm.py 按 IP 配对 declared↔observed 端口），
                #   此前该字段根本没被生成，文档说的"报告实测端口交叉校验"对 pcap 报告不可用。
                "remote_endpoints": [peer],
                "ports": [re_.port],
                # ★``port`` 是**代表端口**（下方合并时取字节数最大的那个），保留它是为了
                #   向后兼容既有消费方与展示；同 IP 多端口的**权威明细看 ``ports`` /
                #   ``remote_endpoints``**，不要拿它当"该 IP 只有这一个端口"。
                "port": re_.port,
                "proto": re_.proto,
                "state": re_.state,
                # 以下为**IP 级聚合**语义（跨该 IP 的全部端口）：闭环排序与门控读的是这几个。
                "out_bytes": re_.out_bytes,
                "in_bytes": re_.in_bytes,
                "has_payload": re_.has_payload,
                "connection_count": re_.connection_count,
                "sni": sni,
                # ★这条连接以谁的名义握手。它**不是**减分项：非标端口 + 借用知名域名做 SNI，
                #   本身就是自建协议在混入背景流量，反而使这个 IP 更值得查。
                #   记在端点上，是为了让调证对象指向本 IP:端口，而不是被冒充那家公司。
                **({"sni_masquerade": masquerading} if masquerading else {}),
                "first_ts": re_.first_ts or None,
                "last_ts": re_.last_ts or None,
                # ★target_attributed 只在**给了 socket 快照**时才写（见 _attr_block）。
                #   没给就是缺，绝不因为"这是目标的 pcap"默认填 True——带外抓的是整机流量。
                **_attr_block_for_carriers(app_attr, ip_carriers[re_.ip]),
            }}
            if tls_enr:
                enr_block["tls"] = tls_enr
            by_ip[re_.ip] = {
                "value": re_.ip,
                "kind": "ip",
                "is_private": False,  # remote_endpoints 只收公网远端
                "evidences": [ev_dict],
                "enrichment": enr_block,
            }
            continue

        # 同 IP 的后续端口：逐字段**合并**，绝不覆盖。
        rt = ep["enrichment"]["runtime"]
        if peer not in rt["remote_endpoints"]:
            rt["remote_endpoints"].append(peer)
        if re_.port not in rt["ports"]:
            rt["ports"].append(re_.port)
        # 代表端口取**流量最大**的那个（主通道），而不是最后并入的那个——
        # 实测形态是"一主一心跳"，心跳端口若成了代表值，展示与文书会指向次要通道。
        if re_.out_bytes + re_.in_bytes > rt["out_bytes"] + rt["in_bytes"]:
            rt["port"] = re_.port
        rt["out_bytes"] += re_.out_bytes
        rt["in_bytes"] += re_.in_bytes
        rt["connection_count"] += re_.connection_count
        # 任一端口有载荷即该 IP 有载荷；established 优先于 syn_only/reset（闭环据此判优先级）。
        rt["has_payload"] = bool(rt["has_payload"] or re_.has_payload)
        if re_.state == "established":
            rt["state"] = "established"
        if re_.proto != rt.get("proto"):
            rt["proto"] = "mixed"
        rt["sni"] = sorted(set(rt["sni"]) | set(sni))
        if masquerading:
            rt["sni_masquerade"] = sorted(set(rt.get("sni_masquerade") or []) | set(masquerading))
        for key, pick in (("first_ts", min), ("last_ts", max)):
            cur, new = rt.get(key), (re_.first_ts if key == "first_ts" else re_.last_ts) or None
            if new is not None:
                rt[key] = new if cur is None else pick(cur, new)
        # ★同 IP 多端口的归因按 **IP 级一次算出**（_attr_block_for_carriers），不逐端口
        #   增量拼。此前逐端口 or-合并虽修了"只认首个端口"，但只能升不能降、且首创分支
        #   与合并分支两套逻辑——同一 IP 的结论仍取决于哪个端口先被迭代到。
        #   聚合规则与 has_payload/state 同哲学：任一端口确属目标，该 IP 即算被目标连过。
        extra = _attr_block_for_carriers(app_attr, ip_carriers[re_.ip])
        if extra:
            for key in _ATTRIBUTION_RUNTIME_KEYS:
                rt.pop(key, None)
            rt.update(extra)
        ep["evidences"].append(ev_dict)

    shape_attr, coverage = shape_input if shape_input is not None else (app_attr, {})
    _attach_flow_shape_candidates(summary, remotes, shape_attr, by_ip, coverage)
    return list(by_ip.values())


def _attach_flow_shape_candidates(
    summary: PcapSummary, remotes: list[RemoteEndpoint],
    app_attr: dict[str, dict] | None, by_ip: dict[str, dict], coverage: dict[str, object],
) -> None:
    """Account for observed peer groups, not unobserved packets or connections."""
    reasons: dict[str, int] = {}
    coverage.update(
        unit="remote_peer_group",
        parse_status=summary.parse_status,
        inventory_complete=summary.parse_status == "ok",
        observed_flows=len(remotes),
        evaluated_flows=0,
        unevaluated_flows=len(remotes),
        unevaluated_reasons=reasons,
    )

    def skip(reason: str, count: int = 1) -> None:
        if count:
            reasons[reason] = reasons.get(reason, 0) + count

    if summary.parse_status != "ok":
        reason = {
            "truncated": "truncated_capture",
            "resource_limit": "budget_exceeded",
        }.get(summary.parse_status, "parse_unavailable")
        coverage["capture_gap"] = reason
        skip(reason, len(remotes))
        return
    if len(summary.flows) > 256:
        skip("budget_exceeded", len(remotes))
        return
    if app_attr is None:
        skip("uid_unbound", len(remotes))
        return
    directional = {
        (f.proto, f.src_ip, f.src_port, f.dst_ip, f.dst_port): f
        for f in summary.flows
    }
    if len(directional) != len(summary.flows):
        skip("ambiguous_flow", len(remotes))
        return
    from fxapk.network._rd2_flow_protocol import classify_metadata

    by_peer: dict[tuple[str, str, int], list[Flow]] = {}
    for flow in summary.flows:
        key = (flow.proto, flow.dst_ip, flow.dst_port)
        by_peer.setdefault(key, []).append(flow)
    emitted: set[str] = set()
    attempts = 0
    skip("budget_exceeded", max(0, len(remotes) - 256))
    for remote in remotes[:256]:
        if attempts >= 16:
            skip("budget_exceeded")
            continue
        if _attr_block(app_attr, remote).get("target_attributed") is not True:
            skip("uid_unbound_or_non_target")
            continue
        if remote.sni:
            skip("sni_present")
            continue
        if remote.ip in emitted:
            skip("peer_already_represented")
            continue
        if remote.connection_count != 1:
            skip("ambiguous_flow")
            continue
        if remote.out_bytes <= 0 or remote.in_bytes <= 0:
            skip("short_or_one_way_flow")
            continue
        outbound = by_peer.get((remote.proto, remote.ip, remote.port), [])
        if len(outbound) != 1:
            skip("ambiguous_flow")
            continue
        flow = outbound[0]
        reverse = directional.get(
            (flow.proto, flow.dst_ip, flow.dst_port, flow.src_ip, flow.src_port)
        )
        if reverse is None or not reverse.flow_shape_lengths or not flow.flow_shape_lengths:
            skip("short_or_one_way_flow")
            continue
        packets = sorted(
            [(ts, 1, length) for ts, length in flow.flow_shape_lengths]
            + [(ts, -1, length) for ts, length in reverse.flow_shape_lengths]
        )[:32]
        if len(packets) < 6 or len({direction for _, direction, _ in packets}) < 2:
            skip("short_or_one_way_flow")
            continue
        if any(a[0] == b[0] and a[1] != b[1] for a, b in zip(packets, packets[1:])):
            skip("ambiguous_flow")
            continue
        attempts += 1
        candidate = classify_metadata(tuple((d, length) for _, d, length in packets), remote.proto)
        if candidate is not None:
            by_ip[remote.ip]["enrichment"]["protocol_shape_candidate"] = candidate
            emitted.add(remote.ip)
    coverage["evaluated_flows"] = attempts
    coverage["unevaluated_flows"] = len(remotes) - attempts


def _merge_passive_tls_enrichment(enr: dict, new_tls: object) -> bool:
    """幂等合并被动 TLS 服务端指纹（仅在缺失或非 tls_verified 时回填，不碰任何流量计数）。"""
    if not isinstance(new_tls, dict) or not new_tls:
        return False
    cur_tls = enr.get("tls")
    if cur_tls is not None and not isinstance(cur_tls, dict):
        return False
    if isinstance(cur_tls, dict) and cur_tls.get("tls_verified") is True:
        return False
    merged_tls = dict(cur_tls) if isinstance(cur_tls, dict) else {}
    for single_k, list_k in (("ja4s", "ja4s_values"), ("ja4x", "ja4x_values")):
        vals = sorted({
            *(v for v in (merged_tls.get(list_k) or []) if isinstance(v, str) and v),
            *(v for v in (new_tls.get(list_k) or []) if isinstance(v, str) and v),
            *([merged_tls[single_k]] if isinstance(merged_tls.get(single_k), str) and merged_tls[single_k] else []),
            *([new_tls[single_k]] if isinstance(new_tls.get(single_k), str) and new_tls[single_k] else []),
        })[:16]
        if vals:
            merged_tls.setdefault(single_k, vals[0])
            merged_tls[list_k] = vals
    families = sorted({
        v for source in (merged_tls, new_tls) for v in (source.get("cert_template_families") or [])
        if isinstance(v, str) and v
    })[:16]
    if families:
        merged_tls["cert_template_families"] = families
    if not merged_tls or merged_tls == cur_tls:
        return False
    enr["tls"] = merged_tls
    return True


def _raw_passive_pcap_fps(ev: object) -> tuple[set[str], set[str]]:
    """读取单条 ``pcap`` 证据 provenance 中的原始被动 JA4S/JA4X（不按 source/scope 过滤，供撤回比对）。"""
    if not isinstance(ev, dict) or ev.get("location") != "pcap":
        return set(), set()
    prov = ev.get("provenance")
    if not isinstance(prov, dict):
        return set(), set()
    return (
        {v for v in (prov.get("passive_ja4s") or []) if isinstance(v, str) and v},
        {v for v in (prov.get("passive_ja4x") or []) if isinstance(v, str) and v},
    )


def _surviving_passive_pcap_fps(evs: list) -> tuple[set[str], set[str]]:
    """从端点存活的当前案件（``case_evidence``）非否定 ``pcap`` 证据 provenance 收集被动 JA4S/JA4X。"""
    surviving_s: set[str] = set()
    surviving_x: set[str] = set()
    for ev in _surviving_pcap_evidence(evs):
        ev_s, ev_x = _raw_passive_pcap_fps(ev)
        surviving_s.update(ev_s)
        surviving_x.update(ev_x)
    return surviving_s, surviving_x


def _reconcile_passive_tls_enrichment(
    hit: dict,
    evs: list,
    new_tls: object,
    *,
    has_denial: bool,
) -> bool:
    """在回放/合并时调和被动 TLS 指纹：保留 ``tls_verified``，载体被否定时仅从存活合格证据重建。"""
    hit_enr = hit.get("enrichment")
    if not has_denial:
        if not (isinstance(new_tls, dict) and new_tls):
            return False
        if isinstance(hit_enr, dict):
            return _merge_passive_tls_enrichment(hit_enr, new_tls)
        if hit_enr is None:
            created: dict = {}
            if _merge_passive_tls_enrichment(created, new_tls):
                hit["enrichment"] = created
                return True
        return False
    # 存在否定归因（含继承自旧报告的 runtime-derived 降档）时，绝不从降档前构造的 new_tls 播种，
    # 仅以存活的非否定 pcap 证据 provenance 重建被动指纹。
    surviving_s, surviving_x = _surviving_passive_pcap_fps(evs)
    surviving_c = _surviving_passive_cert_templates(evs)
    if not isinstance(hit_enr, dict):
        if hit_enr is None and (surviving_s or surviving_x or surviving_c):
            rebuilt_new = _pcap_tls_enrichment(surviving_s, surviving_x, surviving_c)
            if rebuilt_new:
                hit["enrichment"] = {"tls": rebuilt_new}
                return True
        return False
    cur_tls = hit_enr.get("tls")
    if isinstance(cur_tls, dict) and cur_tls.get("tls_verified") is True:
        return False
    if cur_tls is not None and not isinstance(cur_tls, dict):
        return False
    rebuilt = dict(cur_tls) if isinstance(cur_tls, dict) else {}
    for key in ("ja4s", "ja4s_values", "ja4x", "ja4x_values", "cert_template_families"):
        rebuilt.pop(key, None)
    rebuilt.update(_pcap_tls_enrichment(surviving_s, surviving_x, surviving_c))
    if not rebuilt:
        if "tls" in hit_enr:
            hit_enr.pop("tls", None)
            return True
        return False
    if rebuilt == cur_tls:
        return False
    hit_enr["tls"] = rebuilt
    return True


def _merge_runtime_endpoint_dicts(
    payload: dict,
    fresh: list[dict],
    *,
    locally_denied_ips: set[str] | None = None,
    capture_fingerprint: str | None = None,
    allow_legacy_revoke: bool = True,
) -> int:
    """把运行时端点并进 ``payload["endpoints"]``（按 (kind, value) 去重）。返回新增数。

    命中已有端点 → 把 runtime 富化与证据并进去（静态已知的 IP 这次被实测连上了，是升级不是重复）。
    """
    from fxapk.core.observations import evidence_identity

    existing = payload.get("endpoints")
    if not isinstance(existing, list):
        existing = []
        payload["endpoints"] = existing
    by_key: dict[tuple[str, str], dict] = {
        (str(e.get("kind")), str(e.get("value"))): e
        for e in existing if isinstance(e, dict)
    }
    added = 0
    for ep in fresh:
        key = (ep["kind"], ep["value"])
        hit = by_key.get(key)
        if hit is None:
            by_key[key] = ep
            existing.append(ep)
            added += 1
            continue
        enr = hit.setdefault("enrichment", {})
        if isinstance(enr, dict):
            enr["runtime"] = _merge_runtime_blocks(enr.get("runtime"), ep["enrichment"]["runtime"])
        evs = hit.setdefault("evidences", [])
        revoked = 0
        fps_stripped = False
        if isinstance(evs, list):
            before_s, before_x = _surviving_passive_pcap_fps(evs)
            before_c = _surviving_passive_cert_templates(evs)
            # 与 leads 侧同法：本次归因判否的那条观测，撤销它此前写下的 observed-contact 证据（含旧版内联指纹 snippet）。
            # 不撤销的话两条并存，端点仍带着旧的 runtime-pcap，降档在端点侧同样落空。
            pre_known_fps = _collect_capture_fps(evs)
            revoked = _revoke_superseded_pcap_evidence(
                evs, ep["evidences"],
                allow_legacy_unfingerprinted=allow_legacy_revoke,
                known_fps=pre_known_fps,
            )
            _normalize_legacy_pcap_evidence(
                evs, ep["evidences"],
                allow_legacy_unfingerprinted=allow_legacy_revoke,
                known_fps=pre_known_fps,
            )
            if locally_denied_ips and ep["value"] in locally_denied_ips:
                _strip_same_source_retracted_pcap_fps(
                    evs, ep["evidences"],
                    capture_fingerprint=capture_fingerprint,
                    allow_legacy_unfingerprinted=False,
                    known_fps=pre_known_fps,
                )
            # ★去重：同一份 pcap 重复 --into 时，此前每次都把同样的证据再追加一遍，
            #   报告里同一条连接被列 N 次，读的人以为观测到了 N 次。
            seen = {
                evidence_identity(e)
                for e in evs if isinstance(e, dict)
            }
            for e in ep["evidences"]:
                sig = evidence_identity(e)
                if sig in seen:
                    continue
                seen.add(sig)
                evs.append(e)
            after_s, after_x = _surviving_passive_pcap_fps(evs)
            fps_stripped = not (
                before_s <= after_s and before_x <= after_x and before_c <= _surviving_passive_cert_templates(evs)
            )
        if isinstance(evs, list):
            new_rt = ep["enrichment"].get("runtime")
            incoming_denied = (
                (isinstance(new_rt, dict) and new_rt.get("target_attributed") is False)
                or any(isinstance(e, dict) and e.get("source") == _UNATTRIBUTED_SOURCE for e in ep["evidences"])
            )
            pcap_evs = [e for e in evs if isinstance(e, dict) and e.get("location") == "pcap"]
            all_pcap_denied = bool(pcap_evs) and all(
                e.get("source") == _UNATTRIBUTED_SOURCE for e in pcap_evs
            )
            has_denial = (incoming_denied and (revoked > 0 or all_pcap_denied)) or fps_stripped
            _reconcile_passive_tls_enrichment(hit, evs, ep["enrichment"].get("tls"), has_denial=has_denial)
    return added


def _restamp_runtime_endpoint_evidence(
    payload: dict,
    fresh: list[dict],
    *,
    capture_fingerprint: str | None = None,
) -> int:
    """幂等闸拦下重复合并时，仍让**归因结论**落到端点证据上。返回重标的端点数。

    ★闸的目的是防止字节数/连接数二次累加（那会凭空长出观测强度、直接改变闭环结论），
      **不是**冻结结论。而"先没采到 socket 快照就回灌、后来补上快照重跑同一份 pcap"
      正是要更新归因的场景——若连来源标签一起挡住，降档永远到不了报告，
      端点会一直带着旧的 ``runtime-pcap`` 满足 ``is_runtime_contact``。

    只动 ``evidences``：撤销被取代的旧证据、补上本轮的新证据。绝不碰 ``enrichment``
    里的任何计数，闸要防的那件事一步都不放。

    ★**撤销与追加必须解耦**。此前写成"撤销数为 0 就整条跳过"，于是只有降档
      （``runtime-derived`` 取代 ``runtime-pcap``）走得通，反方向走不通：补上快照重跑、
      本轮明确判定**属于**目标应用时，incoming 全是 ``runtime-pcap``、撤销数恒 0，
      新证据永远追加不上去——lead 面经 :func:`merge_runtime_into_lead_dict` 已恢复
      ``is_runtime_contact``，endpoint 面却停在旧的降档证据上，**两个消费面对同一事实
      给出相反结论**。而闭环排序读的正是 endpoint 面，已确认属目标的后端会继续被当
      降档处理。撤销是"有取代关系时才做"，追加是"结论更新就要做"，两者互不为前提。
    """
    existing = payload.get("endpoints")
    if not isinstance(existing, list):
        return 0
    by_key = {
        (str(ep.get("kind")), str(ep.get("value"))): ep
        for ep in existing if isinstance(ep, dict)
    }
    restamped = 0
    for ep in fresh:
        hit = by_key.get((ep["kind"], ep["value"]))
        if hit is None:
            continue
        evs = hit.get("evidences")
        if not isinstance(evs, list):
            continue
        incoming = ep.get("evidences")
        incoming = incoming if isinstance(incoming, list) else []
        before_s, before_x = _surviving_passive_pcap_fps(evs)
        before_c = _surviving_passive_cert_templates(evs)
        pre_known_fps = _collect_capture_fps(evs)
        # 显式翻案（TARGET 恢复）走原位替换：同一观测只留一条、来源换成本轮结论，
        # 不靠"撤销+追加"拼两条——那会让升档后旧的 runtime-derived 与新的 runtime-pcap 并存。
        replaced = _replace_same_observation_evidence(
            evs, incoming, allow_legacy_unfingerprinted=True, known_fps=pre_known_fps,
        )
        # 撤销：仅当本轮证据取代了旧证据（降档）才有事可做，返回 0 是常态、不是"无需更新"。
        revoked = _revoke_superseded_pcap_evidence(
            evs, incoming, allow_legacy_unfingerprinted=True, known_fps=pre_known_fps,
        )
        stripped = _strip_same_source_retracted_pcap_fps(
            evs, incoming,
            capture_fingerprint=capture_fingerprint,
            allow_legacy_unfingerprinted=True,
            known_fps=pre_known_fps,
        )
        seen = {
            (str(e.get("source")), str(e.get("location")), str(e.get("snippet")), _obs_ts_key(e), _ev_capture_fingerprint(e))
            for e in evs if isinstance(e, dict)
        }
        added = 0
        for e in incoming:
            sig = (str(e.get("source")), str(e.get("location")), str(e.get("snippet")), _obs_ts_key(e), _ev_capture_fingerprint(e))
            if sig not in seen:
                seen.add(sig)
                evs.append(e)
                added += 1
        after_s, after_x = _surviving_passive_pcap_fps(evs)
        fps_stripped = not (
            before_s <= after_s and before_x <= after_x and before_c <= _surviving_passive_cert_templates(evs)
        )
        # ★enrichment.runtime 的**归因结论键**同样要跟上本轮结论——幂等闸冻的是
        #   字节数/连接数（观测强度），不是归因结论。此前这里对 enrichment 一概不碰，
        #   于是 TARGET→DENIED 反转后 `target_attributed` 永远留着旧 True，
        #   闭环排序读的正是它。仍然绝不碰计数键，闸要防的那件事一步都不放。
        old_runtime = ((hit.get("enrichment") or {}).get("runtime") or {})
        new_runtime = ((ep.get("enrichment") or {}).get("runtime") or {})
        runtime_changed = False
        if (
            isinstance(old_runtime, dict)
            and isinstance(new_runtime, dict)
            and "target_attributed" in new_runtime
        ):
            before = {
                key: old_runtime.get(key)
                for key in _ATTRIBUTION_RUNTIME_KEYS
                if key in old_runtime
            }
            for key in _ATTRIBUTION_RUNTIME_KEYS:
                old_runtime.pop(key, None)
            for key in _ATTRIBUTION_RUNTIME_KEYS:
                if key in new_runtime:
                    old_runtime[key] = new_runtime[key]
            after = {
                key: old_runtime.get(key)
                for key in _ATTRIBUTION_RUNTIME_KEYS
                if key in old_runtime
            }
            runtime_changed = before != after
        new_enr = ep.get("enrichment")
        new_tls = new_enr.get("tls") if isinstance(new_enr, dict) else None
        has_denial = (
            (isinstance(new_runtime, dict) and new_runtime.get("target_attributed") is False)
            or any(isinstance(e, dict) and e.get("source") == _UNATTRIBUTED_SOURCE for e in incoming)
            or fps_stripped
        )
        tls_changed = _reconcile_passive_tls_enrichment(hit, evs, new_tls, has_denial=has_denial)
        if replaced or revoked or stripped or added or runtime_changed or tls_changed:
            restamped += 1
    return restamped


def _serialized_evidence_identity(evidence: object) -> tuple[str, str, str]:
    if not isinstance(evidence, dict):
        return ("", "", "")
    raw_scope = evidence.get("scope")
    if isinstance(raw_scope, EvidenceScope):
        scope = raw_scope.value
    elif raw_scope:
        scope = str(raw_scope)
    else:
        scope = EvidenceScope.LEGACY_UNSPECIFIED.value
    return (
        str(evidence.get("location", "")),
        str(evidence.get("snippet", "")),
        scope,
    )


_LEGACY_PCAP_FP_TAG_RE = _re.compile(r"(?:，|\s*[·;]\s*)JA4[SX]=[^，·;]*")
_LEGACY_PCAP_FP_TAIL_PREFIXES: tuple[str, ...] = tuple(sorted(
    {
        marker[:k]
        for marker in ("，JA4S=", "，JA4X=", " · JA4S=", " · JA4X=", "; JA4S=", "; JA4X=", "·JA4S=", "·JA4X=")
        for k in range(1, len(marker))
        if any(sep in marker[:k] for sep in ("，", "·", ";"))
    },
    key=len,
    reverse=True,
))


def _obs_ts_key(evidence: object) -> int | float | str | None:
    if isinstance(evidence, dict):
        raw = evidence.get("observed_at")
    else:
        raw = getattr(evidence, "observed_at", None)
    return raw if isinstance(raw, (int, float, str)) and not isinstance(raw, bool) else None


def _observations_timestamp_compatible(old_ev: object, new_ev: object) -> bool:
    """两条证据均有非 None 的 ``observed_at`` 时，仅当时间戳一致才视为同一观测。"""
    old_ts = _obs_ts_key(old_ev)
    new_ts = _obs_ts_key(new_ev)
    if old_ts is None or new_ts is None:
        return True
    return old_ts == new_ts


def _strip_legacy_pcap_fp_snippet(snippet: str) -> str:
    """剥除旧版 PCAP 证据 snippet 中内联的 ``，JA4S=...`` / ``，JA4X=...`` 段落。"""
    if "JA4S=" not in snippet and "JA4X=" not in snippet:
        return snippet
    return _LEGACY_PCAP_FP_TAG_RE.sub("", snippet)


def _valid_post_fp_tail(stem: str, new_snippet: str) -> bool:
    """确认 ``new_snippet`` 在 ``stem`` 之后仅为空或 ``{quic}``（``，QUIC=`` / ``，ALPN=``）边界。"""
    if not stem or not new_snippet.startswith(stem):
        return False
    tail = new_snippet[len(stem):]
    if not tail:
        return True
    if tail.startswith(("，QUIC=", "，ALPN=")):
        return True
    return len(new_snippet) == 200 and ("，QUIC=".startswith(tail) or "，ALPN=".startswith(tail))


def _matches_legacy_pcap_snippet(old_snippet: str, new_snippet: str) -> bool:
    """判断旧版 ``location=='pcap'`` snippet 是否仅因内联 JA4S/JA4X（含 200 字符任意边界截断）而与新版不同。"""
    if old_snippet == new_snippet or not (old_snippet.startswith("->") and new_snippet.startswith("->")):
        return False
    stripped = _strip_legacy_pcap_fp_snippet(old_snippet)
    if stripped != old_snippet:
        if stripped == new_snippet:
            return True
        if len(old_snippet) == 200 and stripped:
            if new_snippet.startswith(stripped):
                return True
            for pref in _LEGACY_PCAP_FP_TAIL_PREFIXES:
                if stripped.endswith(pref):
                    stem = stripped[: -len(pref)]
                    if _valid_post_fp_tail(stem, new_snippet):
                        return True
        return False
    if len(old_snippet) == 200:
        for pref in _LEGACY_PCAP_FP_TAIL_PREFIXES:
            if old_snippet.endswith(pref):
                stem = old_snippet[: -len(pref)]
                if _valid_post_fp_tail(stem, new_snippet):
                    return True
    return False


def _ev_capture_fingerprint(evidence: object) -> str | None:
    prov = evidence.get("provenance") if isinstance(evidence, dict) else getattr(evidence, "provenance", None)
    if isinstance(prov, dict):
        val = prov.get("capture_fingerprint")
        if isinstance(val, str) and val:
            return val
    return None


def _collect_capture_fps(items: list) -> set[str]:
    """收集证据列表中已记录的非空 ``capture_fingerprint`` 集合。"""
    return {fp for item in items if (fp := _ev_capture_fingerprint(item)) is not None}


def _stamp_capture_fingerprint(evidences: list, fingerprint: str) -> None:
    """将所属采集指纹写入 PCAP 证据的 ``provenance['capture_fingerprint']``，避免不同抓包误互相撤回。"""
    if not fingerprint:
        return
    for ev in evidences:
        if isinstance(ev, dict):
            if ev.get("location") != "pcap":
                continue
            prov = ev.get("provenance")
            stamped = dict(prov) if isinstance(prov, dict) else {}
            stamped["capture_fingerprint"] = fingerprint
            ev["provenance"] = stamped
        elif isinstance(ev, Evidence) and ev.location == "pcap":
            prov = ev.provenance
            stamped = dict(prov) if isinstance(prov, dict) else {}
            stamped["capture_fingerprint"] = fingerprint
            ev.provenance = stamped


def _observations_match(
    old_ev: object,
    new_ev: object,
    *,
    allow_legacy_unfingerprinted: bool = True,
) -> bool:
    """两条证据须观测时间兼容，且当双方或新证据带 ``capture_fingerprint`` 时不得跨捕获匹配。"""
    if not _observations_timestamp_compatible(old_ev, new_ev):
        return False
    old_fp = _ev_capture_fingerprint(old_ev)
    new_fp = _ev_capture_fingerprint(new_ev)
    if new_fp is not None:
        if old_fp is not None:
            return old_fp == new_fp
        return allow_legacy_unfingerprinted
    return True


def _strip_same_source_retracted_pcap_fps(
    existing: list,
    incoming: list,
    *,
    capture_fingerprint: str | None = None,
    allow_legacy_unfingerprinted: bool = False,
    known_fps: set[str] | None = None,
) -> int:
    """按 ``capture_fingerprint`` 精确撤回同源（含 ``runtime-pcap`` 与 ``runtime-derived``）旧证据的被动 JA4S/JA4X。"""
    by_key: dict[tuple[str, str, str, str], list[dict]] = {}
    for ev in incoming:
        if not isinstance(ev, dict) or ev.get("location") != "pcap":
            continue
        loc, snip, scope = _serialized_evidence_identity(ev)
        by_key.setdefault((str(ev.get("source", "")), loc, snip, scope), []).append(ev)
    if not by_key:
        return 0
    k_fps = _collect_capture_fps(existing) if known_fps is None else known_fps
    allow_legacy = allow_legacy_unfingerprinted and (
        capture_fingerprint is None or capture_fingerprint not in k_fps
    )
    changed = 0
    for idx, ev in enumerate(existing):
        if not isinstance(ev, dict) or ev.get("location") != "pcap":
            continue
        old_fp = _ev_capture_fingerprint(ev)
        if capture_fingerprint is not None:
            if old_fp is not None:
                if old_fp != capture_fingerprint:
                    continue
            elif not allow_legacy:
                continue
        loc, snip, scope = _serialized_evidence_identity(ev)
        cands = by_key.get((str(ev.get("source", "")), loc, snip, scope))
        if not cands:
            continue
        old_s, old_x = _raw_passive_pcap_fps(ev)
        old_c = _raw_passive_cert_templates(ev)
        if not (old_s or old_x or old_c):
            continue
        for cand in cands:
            if not _observations_match(ev, cand, allow_legacy_unfingerprinted=allow_legacy):
                continue
            new_s, new_x = _raw_passive_pcap_fps(cand)
            if not (old_s <= new_s and old_x <= new_x and old_c <= _raw_passive_cert_templates(cand)):
                existing[idx] = dict(cand)
                changed += 1
                break
    return changed


def _revoke_superseded_pcap_evidence(
    existing: list,
    incoming: list,
    *,
    allow_legacy_unfingerprinted: bool = True,
    known_fps: set[str] | None = None,
) -> int:
    """就地撤销被本轮取代的旧证据（精确匹配与旧版内联 JA4S/JA4X 均校验观测时间与捕获指纹兼容）。"""
    exact_rules: dict[tuple[str, str, str], list[tuple[frozenset[str], dict]]] = {}
    pcap_rules: dict[tuple[str, str], list[tuple[str, frozenset[str], dict]]] = {}
    for ev in incoming:
        if not isinstance(ev, dict):
            continue
        source = str(ev.get("source", ""))
        replaced = SUPERSEDED_EVIDENCE_SOURCES.get(source)
        if not replaced:
            continue
        ident = _serialized_evidence_identity(ev)
        exact_rules.setdefault(ident, []).append((replaced, ev))
        loc, snip, scope = ident
        if loc == "pcap" and snip.startswith("->"):
            pcap_rules.setdefault((loc, scope), []).append((snip, replaced, ev))
    if not exact_rules:
        return 0
    k_fps = _collect_capture_fps(existing) if known_fps is None else known_fps
    dropped = 0
    kept = []
    for ev in existing:
        if isinstance(ev, dict):
            ident = _serialized_evidence_identity(ev)
            src = str(ev.get("source", ""))
            e_rules = exact_rules.get(ident)
            if e_rules and any(
                src in replaced
                and _observations_match(
                    ev, new_ev,
                    allow_legacy_unfingerprinted=allow_legacy_unfingerprinted and _ev_capture_fingerprint(new_ev) not in k_fps,
                )
                for replaced, new_ev in e_rules
            ):
                dropped += 1
                continue
            loc, old_snip, scope = ident
            p_rules = pcap_rules.get((loc, scope))
            if p_rules and any(
                src in replaced
                and _observations_match(
                    ev, new_ev,
                    allow_legacy_unfingerprinted=allow_legacy_unfingerprinted and _ev_capture_fingerprint(new_ev) not in k_fps,
                )
                and _matches_legacy_pcap_snippet(old_snip, new_snip)
                for new_snip, replaced, new_ev in p_rules
            ):
                dropped += 1
                continue
        kept.append(ev)
    existing[:] = kept
    return dropped


def _merge_runtime_into_lead_dict_preserving_timestamps(
    existing: dict,
    runtime_lead: dict,
    *,
    restored: set[tuple[str, str, str]] | None = None,
    allow_legacy_unfingerprinted: bool = True,
    known_fps: set[str] | None = None,
) -> tuple[bool, bool]:
    """调用 ``merge_runtime_into_lead_dict``，但阻止不同 ``observed_at`` 的精确否定撤销旧观测。"""
    refs = existing.get("source_refs")
    incoming = runtime_lead.get("source_refs")
    stashed: list[tuple[int, dict]] = []
    if isinstance(refs, list) and isinstance(incoming, list):
        sup_rules: dict[tuple[str, str, str], list[tuple[frozenset[str], dict]]] = {}
        for ev in incoming:
            if not isinstance(ev, dict):
                continue
            replaced = SUPERSEDED_EVIDENCE_SOURCES.get(str(ev.get("source", "")))
            if replaced:
                sup_rules.setdefault(_serialized_evidence_identity(ev), []).append((replaced, ev))
        if sup_rules:
            k_fps = _collect_capture_fps(refs) if known_fps is None else known_fps
            kept: list = []
            for idx, ref in enumerate(refs):
                if isinstance(ref, dict):
                    rules = sup_rules.get(_serialized_evidence_identity(ref))
                    src = str(ref.get("source", ""))
                    matching = [new_ev for replaced, new_ev in (rules or ()) if src in replaced]
                    if matching and all(
                        not _observations_match(
                            ref, new_ev,
                            allow_legacy_unfingerprinted=allow_legacy_unfingerprinted and _ev_capture_fingerprint(new_ev) not in k_fps,
                        )
                        for new_ev in matching
                    ):
                        stashed.append((idx, ref))
                        continue
                kept.append(ref)
            if stashed:
                refs[:] = kept
    case_merged, ledger_changed = merge_runtime_into_lead_dict(
        existing, runtime_lead, restored=restored
    )
    if not stashed:
        return case_merged, ledger_changed
    from fxapk.core.admission import DOWNGRADE_ADMISSION, admitted_refs
    from fxapk.core.models import OBSERVED_CONTACT_SOURCES, VALID_ADVICE, lift_downgrade
    from fxapk.core.observations import evidence_identity
    from fxapk.core.restore import normalize_downgrades as _norm_dg

    def _scope_value(evidence: dict) -> str:
        raw = str(evidence.get("scope", EvidenceScope.LEGACY_UNSPECIFIED.value))
        try:
            return EvidenceScope(raw).value
        except ValueError:
            return EvidenceScope.LEGACY_UNSPECIFIED.value

    final_refs = existing.get("source_refs")
    if isinstance(final_refs, list):
        seen = {evidence_identity(r) for r in final_refs if isinstance(r, dict)}
        for orig_idx, ref in stashed:
            ref["scope"] = _scope_value(ref)
            sig = evidence_identity(ref)
            if sig in seen:
                continue
            seen.add(sig)
            final_refs.insert(min(orig_idx, len(final_refs)), ref)
        admitted = admitted_refs(final_refs, "lead_priority")
        if admitted:
            current_dg = _norm_dg(existing.get("downgrades"))
            if DOWNGRADE_ADMISSION in current_dg:
                def _anchor(value: object) -> str | None:
                    return value.strip() if isinstance(value, str) and value.strip() in VALID_ADVICE else None

                current_advice = existing.get("advice")
                shim = Lead(
                    category=LeadCategory.DOMAIN,
                    value=str(existing.get("value", "")),
                    advice=current_advice if isinstance(current_advice, str) else "",
                    base_advice=_anchor(existing.get("base_advice")),
                    downgrades=dict(current_dg),
                    legacy_effective_advice=_anchor(existing.get("legacy_effective_advice")),
                )
                if lift_downgrade(shim, DOWNGRADE_ADMISSION):
                    existing["advice"] = shim.advice
                    existing["downgrades"] = shim.downgrades
                    ledger_changed = True
        existing["is_runtime_seen"] = any(
            isinstance(ref, dict)
            and _scope_value(ref) == EvidenceScope.CASE_EVIDENCE.value
            and str(ref.get("source", "")).startswith("runtime")
            for ref in admitted
        )
        existing["is_runtime_contact"] = any(
            isinstance(ref, dict)
            and _scope_value(ref) == EvidenceScope.CASE_EVIDENCE.value
            and str(ref.get("source", "")) in OBSERVED_CONTACT_SOURCES
            for ref in admitted
        )
    return case_merged, ledger_changed


def _prov_without_capture_fp(evidence: dict) -> dict:
    prov = evidence.get("provenance")
    if not isinstance(prov, dict):
        return {}
    return {k: v for k, v in prov.items() if k != "capture_fingerprint"}


def _normalize_legacy_pcap_evidence(
    existing: list,
    incoming: list,
    *,
    allow_legacy_unfingerprinted: bool = True,
    adopt_unfingerprinted: bool = False,
    known_fps: set[str] | None = None,
) -> int:
    """将已有列表中同源、同观测、仅因旧版内联 JA4S/JA4X（或重放时补写 capture_fingerprint）不同的 PCAP 证据原位规范化。"""
    pcap_incoming: dict[tuple[str, str, str], list[tuple[str, dict]]] = {}
    for ev in incoming:
        if not isinstance(ev, dict):
            continue
        loc, snip, scope = _serialized_evidence_identity(ev)
        src = str(ev.get("source", ""))
        if loc == "pcap":
            pcap_incoming.setdefault((src, loc, scope), []).append((snip, ev))
    if not pcap_incoming:
        return 0
    k_fps = _collect_capture_fps(existing) if known_fps is None else known_fps
    changed = 0
    for idx, ev in enumerate(existing):
        if not isinstance(ev, dict):
            continue
        loc, old_snip, scope = _serialized_evidence_identity(ev)
        src = str(ev.get("source", ""))
        cands = pcap_incoming.get((src, loc, scope))
        if not cands:
            continue
        old_fp = _ev_capture_fingerprint(ev)
        match = next(
            (
                cand for new_snip, cand in cands
                if new_snip.startswith("->")
                and _observations_match(
                    ev, cand,
                    allow_legacy_unfingerprinted=allow_legacy_unfingerprinted and _ev_capture_fingerprint(cand) not in k_fps,
                )
                and _matches_legacy_pcap_snippet(old_snip, new_snip)
            ),
            None,
        )
        if match is None and adopt_unfingerprinted and old_fp is None:
            old_prov = _prov_without_capture_fp(ev)
            match = next(
                (
                    cand for new_snip, cand in cands
                    if new_snip == old_snip
                    and (cand_fp := _ev_capture_fingerprint(cand)) is not None
                    and cand_fp not in k_fps
                    and _observations_timestamp_compatible(ev, cand)
                    and _prov_without_capture_fp(cand) == old_prov
                ),
                None,
            )
        if match is not None and ev != match:
            existing[idx] = dict(match)
            changed += 1
    return changed


def _replace_same_observation_evidence(
    existing: list,
    incoming: list,
    *,
    allow_legacy_unfingerprinted: bool = True,
    known_fps: set[str] | None = None,
) -> int:
    """同一观测显式翻案时原位换来源，保留不同时间戳与不同捕获指纹的独立观测（兼容旧版内联 JA4S/JA4X）。"""
    replacements: dict[tuple[str, str, str], list[dict]] = {}
    pcap_incoming: dict[tuple[str, str], list[tuple[str, dict]]] = {}
    for evidence in incoming:
        if isinstance(evidence, dict):
            ident = _serialized_evidence_identity(evidence)
            replacements.setdefault(ident, []).append(evidence)
            loc, snip, scope = ident
            if loc == "pcap" and snip.startswith("->"):
                pcap_incoming.setdefault((loc, scope), []).append((snip, evidence))
    k_fps = _collect_capture_fps(existing) if known_fps is None else known_fps
    changed = 0
    for index, evidence in enumerate(existing):
        if not isinstance(evidence, dict):
            continue
        ident = _serialized_evidence_identity(evidence)
        replacement = next(
            (
                cand for cand in replacements.get(ident, ())
                if _observations_match(
                    evidence, cand,
                    allow_legacy_unfingerprinted=allow_legacy_unfingerprinted and _ev_capture_fingerprint(cand) not in k_fps,
                )
            ),
            None,
        )
        if replacement is None:
            loc, old_snip, scope = ident
            cands = pcap_incoming.get((loc, scope))
            if cands:
                replacement = next(
                    (
                        cand for new_snip, cand in cands
                        if _observations_match(
                            evidence, cand,
                            allow_legacy_unfingerprinted=allow_legacy_unfingerprinted and _ev_capture_fingerprint(cand) not in k_fps,
                        )
                        and _matches_legacy_pcap_snippet(old_snip, new_snip)
                    ),
                    None,
                )
        if replacement is not None and evidence != replacement:
            existing[index] = replacement
            changed += 1
    return changed


def _lead_attribution_verdict(
    lead: Lead,
    summary: PcapSummary,
    app_attr: dict[str, dict] | None,
) -> bool | None:
    """把 Lead 映回其 carrier，供显式 TARGET 原位撤销旧降档证据。"""
    if lead.category is LeadCategory.IP:
        carriers = {
            f"{remote.proto}/{remote.ip}:{remote.port}"
            for remote in remote_endpoints(summary)
            if lead.value == format_peer(remote.ip, remote.port, remote.proto)
        }
    elif lead.category is LeadCategory.DOMAIN:
        carriers = _sni_carriers(summary).get(lead.value, set())
    else:
        carriers = set()
    return _carrier_set_target_flag(app_attr, carriers)


def _inherit_recorded_downgrades(
    payload: dict,
    fresh_leads: list,
    fresh_eps: list[dict],
    *,
    allow_legacy_unfingerprinted: bool = True,
    local_target_peers: set[str] | None = None,
) -> None:
    """本次**没做归因**时，继承报告里已记下的否定结论。

    ★缺信息不得给否定证据翻案。上一轮带着 socket 快照跑出"这条流不属于目标应用"，
      这一轮忘了带 ``--uid-sockets``——两次看到的是同一批流量，但这一轮**没问过**归因问题。
      若照常写 ``runtime-pcap``，已被证否的端点会重新满足 ``is_runtime_contact``，
      过度断言就这么绕回来了。

    与 :data:`~fxapk.core.models.SUPERSEDED_EVIDENCE_SOURCES` 的方向互补：那边管"新的否定
    覆盖旧的观测"，这边管"新的缺信息不覆盖旧的否定"。带归因的轮次不走本函数——
    那时 ``is_target_app=true`` 是**新证据**，翻案是应当的。
    """
    downgraded_exact: dict[tuple[str, str], list[dict]] = {}
    downgraded_pcap_by_val: dict[str, list[tuple[str, dict]]] = {}
    known_cap_by_val: dict[str, set[str]] = {}
    for bucket, value_key, ev_key in (("leads", "value", "source_refs"), ("endpoints", "value", "evidences")):
        for item in payload.get(bucket) or []:
            if not isinstance(item, dict):
                continue
            val_s = str(item.get(value_key))
            k_cap = known_cap_by_val.setdefault(val_s, set())
            for ev in item.get(ev_key) or []:
                if not isinstance(ev, dict):
                    continue
                cfp = _ev_capture_fingerprint(ev)
                if cfp is not None:
                    k_cap.add(cfp)
                if ev.get("source") == _UNATTRIBUTED_SOURCE:
                    snip_s = str(ev.get("snippet"))
                    downgraded_exact.setdefault((val_s, snip_s), []).append(ev)
                    if str(ev.get("location", "")) == "pcap" and snip_s.startswith("->"):
                        downgraded_pcap_by_val.setdefault(val_s, []).append((snip_s, ev))

    if not downgraded_exact:
        return

    def _is_downgraded(val_s: str, loc_s: str, snip_s: str, fresh_ev: object) -> bool:
        if local_target_peers and (
            val_s in local_target_peers
            or any(snip_s.startswith(f"->{peer} ") for peer in local_target_peers)
        ):
            return False
        k_cap = known_cap_by_val.get(val_s, set())
        allow_leg = allow_legacy_unfingerprinted and _ev_capture_fingerprint(fresh_ev) not in k_cap
        exact_hits = downgraded_exact.get((val_s, snip_s))
        if exact_hits and any(
            _observations_match(old_ev, fresh_ev, allow_legacy_unfingerprinted=allow_leg)
            for old_ev in exact_hits
        ):
            return True
        if loc_s == "pcap":
            return any(
                _observations_match(old_ev, fresh_ev, allow_legacy_unfingerprinted=allow_leg)
                and _matches_legacy_pcap_snippet(old_snip, snip_s)
                for old_snip, old_ev in downgraded_pcap_by_val.get(val_s, ())
            )
        return False

    for lead in fresh_leads:
        for ev in lead.source_refs:
            if ev.source == _SOURCE and _is_downgraded(str(lead.value), str(ev.location), str(ev.snippet), ev):
                ev.source = _UNATTRIBUTED_SOURCE
                if isinstance(ev.provenance, dict):
                    ev.provenance.pop("passive_ja4s", None)
                    ev.provenance.pop("passive_ja4x", None)
                    ev.provenance.pop("passive_cert_templates", None)
    for ep in fresh_eps:
        ep_evs = ep.get("evidences") or []
        ep_downgraded = False
        for ev in ep_evs:
            if ev.get("source") == _SOURCE and _is_downgraded(
                str(ep.get("value")), str(ev.get("location", "")), str(ev.get("snippet")), ev
            ):
                ev["source"] = _UNATTRIBUTED_SOURCE
                ep_downgraded = True
                prov = ev.get("provenance")
                if isinstance(prov, dict):
                    prov.pop("passive_ja4s", None)
                    prov.pop("passive_ja4x", None)
                    prov.pop("passive_cert_templates", None)
                    if not prov:
                        ev.pop("provenance", None)
        if ep_downgraded:
            enr = ep.get("enrichment")
            if isinstance(enr, dict):
                cur_tls = enr.get("tls")
                if isinstance(cur_tls, dict) and cur_tls.get("tls_verified") is True:
                    continue
                surv_s, surv_x = _surviving_passive_pcap_fps(ep_evs)
                rebuilt = _pcap_tls_enrichment(surv_s, surv_x, _surviving_passive_cert_templates(ep_evs))
                if rebuilt:
                    enr["tls"] = rebuilt
                else:
                    enr.pop("tls", None)


def _norm_dns_name(value: object) -> str:
    """DNS 名规范化：小写、去末点；坏值/空值返回空串。"""
    return str(value or "").strip().lower().rstrip(".")


def _runtime_dns_endpoint_dicts(summary: PcapSummary) -> list[dict]:
    """把 PCAP 内可审计的 DNS answer 转成 domain endpoint。

    DNS 与 socket endpoint 的合并代数不同：前者是记录集合，不能受后者的流量求和指纹闸
    控制。每条 record 保留 qtype/rcode/txid/时间戳和 RR owner，CNAME 只写真实观测到的边。
    """
    by_name: dict[str, dict] = {}
    for rec in summary.dns_records:
        qname = _norm_dns_name(rec.qname)
        if not qname:
            continue
        answers: list[dict] = []
        ips: set[str] = set()
        edges: set[tuple[str, str]] = set()
        for ans in rec.answers:
            if not isinstance(ans, dict):
                continue
            rtype = ans.get("type")
            # RR owner 是 CNAME 边的左端，缺失时不能用 query name 代填：旧版摘要只存
            # target，遇到多跳链会被错误展开成多条 qname→target 推断边。
            owner = _norm_dns_name(ans.get("name"))
            value = str(ans.get("value") or "").strip()
            item = {
                "name": owner,
                "type": rtype,
                "value": _norm_dns_name(value) if rtype in (2, 5, 12) else value,
                "ttl": ans.get("ttl"),
            }
            answers.append(item)
            if rtype in (1, 28):
                if (ip := _canonical_ip_text(value)) is not None:
                    ips.add(ip)
            elif rtype == 5:
                target = _norm_dns_name(value)
                if owner and target:
                    edges.add((owner, target))

        record = {
            "qname": qname,
            "qtype": rec.qtype,
            "rcode": rec.rcode,
            "txid": rec.txid,
            "observed_at": rec.ts or None,
            "answers": answers,
        }
        snippet = (
            f"DNS {qname} qtype={rec.qtype} rcode={rec.rcode} "
            f"answers={len(answers)}"
        )[:200]
        ep = by_name.setdefault(qname, {
            "value": qname,
            "kind": "domain",
            "is_private": False,
            "evidences": [],
            "enrichment": {"dns_runtime": {
                "ips": [], "cname_edges": [], "records": [], "source": _SOURCE,
            }},
        })
        dns = ep["enrichment"]["dns_runtime"]
        dns["ips"] = sorted(set(dns["ips"]) | ips)
        edge_set = {
            (_norm_dns_name(e.get("from")), _norm_dns_name(e.get("to")))
            for e in dns["cname_edges"] if isinstance(e, dict)
        } | edges
        dns["cname_edges"] = [
            {"from": src, "to": dst} for src, dst in sorted(edge_set) if src and dst
        ]
        sig = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        seen_records = {
            json.dumps(r, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            for r in dns["records"] if isinstance(r, dict)
        }
        if sig not in seen_records:
            dns["records"].append(record)
        evidence = {
            "source": _SOURCE, "location": "pcap-dns",
            "snippet": snippet, "observed_at": rec.ts or None,
            "scope": EvidenceScope.CASE_EVIDENCE.value,
        }
        if evidence not in ep["evidences"]:
            ep["evidences"].append(evidence)
    return list(by_name.values())


def _merge_runtime_dns_endpoint_dicts(payload: dict, fresh: list[dict]) -> int:
    """把 DNS endpoint 按集合语义幂等并入，不累加观测强度。"""
    existing = payload.get("endpoints")
    if not isinstance(existing, list):
        existing = []
        payload["endpoints"] = existing
    by_key = {
        (str(e.get("kind")), _norm_dns_name(e.get("value"))): e
        for e in existing if isinstance(e, dict)
    }
    added = 0
    for ep in fresh:
        key = ("domain", _norm_dns_name(ep.get("value")))
        hit = by_key.get(key)
        if hit is None:
            existing.append(ep)
            by_key[key] = ep
            added += 1
            continue
        enr = hit.setdefault("enrichment", {})
        if not isinstance(enr, dict):
            continue
        old = enr.get("dns_runtime")
        old = old if isinstance(old, dict) else {}
        new = ep["enrichment"]["dns_runtime"]
        old["source"] = _SOURCE
        for dns_field in ("ips", "cname_edges", "records"):
            combined = [*(old.get(dns_field) or []), *(new.get(dns_field) or [])]
            unique: dict[str, object] = {}
            for value in combined:
                sig = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                unique.setdefault(sig, value)
            old[dns_field] = [unique[k] for k in sorted(unique)]
        enr["dns_runtime"] = old
        evs = hit.setdefault("evidences", [])
        if isinstance(evs, list):
            for evidence in ep.get("evidences") or []:
                if evidence not in evs:
                    evs.append(evidence)
    return added


def _fingerprint_sni_fragment(values: set[str]) -> str:
    """正常 SNI 保持旧指纹；含分隔符的异常值改用无歧义结构化编码。

    ★SNI 是**不可信输入**（对端想写什么写什么）。逗号 join 会让 ``{"a,b","c"}`` 与
      ``{"a","b,c"}`` 撞出同一段指纹——两份端点贡献不同的采集被幂等闸误判为同一份、
      第二份静默丢失。走 JSON 编码即无歧义；只对含分隔符的异常值启用，
      既有报告里已算好的正常指纹不作废。
    """
    ordered = sorted(values)
    if all("," not in value and "\r" not in value and "\n" not in value for value in ordered):
        return "sni=" + ",".join(ordered)
    return "sni-json=" + json.dumps(
        ordered,
        ensure_ascii=False,
        separators=(",", ":"),
    )


def summary_merge_fingerprint(summary: PcapSummary) -> str:
    """这份采集结果的内容指纹，用于「同一份 pcap 别并第二次」。

    ★为什么需要它：``_merge_runtime_blocks`` 对字节数/连接数求和是**跨端口累计**的正确语义，
      但同一份 pcap 重复 ``--into`` 同一个 report.json 时，这个求和就变成了凭空翻倍——
      报告不幂等，而字节数正是闭环判"有无双向载荷"的输入。指纹按内容算（不按文件路径），
      所以两份**不同**的采集仍会正常累加，只挡住重复导入同一份。

    ★判据：指纹只描述**受这道闸保护、且具有累加语义的那一份贡献**——也就是端点侧。

      :func:`merge_into_report_json` 一个函数里其实有**三种不同的合并代数**，各自的幂等性来源
      不同，**不能共用一个"所有落盘内容"的集合**（这正是上一版的错误）：

      ===========================  ==================================  ==============
      合并代数                      字段                                 要不要进指纹
      ===========================  ==================================  ==============
      Lead 侧按证据签名去重（闸外）   ``dns_queries`` / ``packets`` /      **不要**
                                   ``ja3`` / ``alpn`` / ``quic``       （本来就幂等）
      端点侧**求和 / 并集**          端点统计、``sni``                    **要**
      ``meta`` 覆盖写                ``flows`` / ``parse_status``        **不要**
      ===========================  ==================================  ==============

      收多了会怎样：两份**端点贡献完全相同**、只差 ``parse_status``（或 JA3 / ALPN / QUIC /
      packets / DNS 查询）的采集会算出不同指纹 → 闸放行 → ``out_bytes`` / ``in_bytes`` /
      ``connection_count`` **再累加一遍**，凭空长出观测强度。而这些差异本来根本不需要这道闸：
      Lead 侧自带证据签名去重，``meta`` 是覆盖写。

      收少了会怎样：两份端点贡献**不同**的采集撞指纹、第二份被整体跳过，更新静默丢失。
      （实测过：端点与字节数相同、只是第二次多解出 SNI，Lead 侧照常拿到 ``sni_masquerade``、
      端点侧却连 ``runtime.sni`` 都没有，同一份报告两种说法。所以 ``sni`` 必须在。）

      故只收 :func:`_runtime_endpoint_dicts` **真正写进端点**、且参与求和/并集/取端点的字段。
      ★要改这里，先问「这个字段是不是端点侧累加语义的一部分」，而不是「它落不落盘」。
    """
    parts = [
        # 只列 _runtime_endpoint_dicts 真会写进 enrichment["runtime"] 的东西。
        # packets / ja3 / alpn / quic 只进 Lead 证据，闸外已按签名去重，故不在此。
        f"{re_.ip}|{re_.port}|{re_.proto}|{re_.state}"
        f"|out={re_.out_bytes}|in={re_.in_bytes}|conns={re_.connection_count}"
        f"|payload={int(bool(re_.has_payload))}"
        f"|ts={re_.first_ts}-{re_.last_ts}"
        f"|{_fingerprint_sni_fragment(re_.sni)}"
        for re_ in remote_endpoints(summary)
    ]
    # 无端点的采集（如纯 DNS）指纹恒定——这是对的：端点侧无贡献可累加，
    # 而它的 DNS 线索由闸外的 Lead 合并处理，不受本闸影响。
    blob = "\n".join(sorted(parts)).encode("utf-8", "replace")
    return hashlib.sha256(blob).hexdigest()


#: 端口级明细字段：合并时取并集，绝不覆盖（否则同 IP 多端口只剩最后一个）。
_RUNTIME_UNION_KEYS = ("remote_endpoints", "ports", "sni", "sni_masquerade")
#: 计数字段：合并时求和（跨端口累计）。
_RUNTIME_SUM_KEYS = ("out_bytes", "in_bytes", "connection_count")

#: 连接状态强度序（越大＝对"真发生过通信"的证据越强）。合并时取**最强**的那个，
#: 而不是让最后并入的来源说了算——否则一次 SYN-only 的补充采集会把已确证的
#: established 降级成"连接尝试待核"，闭环据此判优先级，等于把真后端降档。
_STATE_RANK = {
    STATE_UNKNOWN: 0,
    STATE_SYN_ONLY: 1,
    STATE_RESET: 2,      # 见 RST 说明对端有反应，强于纯 SYN-only
    STATE_ESTABLISHED: 3,
}


def _merge_runtime_blocks(old: object, new: dict) -> dict:
    """合并两份 ``enrichment["runtime"]``，逐字段按语义处理而非整体覆盖。

    ★此前是 ``{**old, **new}``——新块里有的键一律压掉旧值。同一 IP 上有两个业务端口时，
      后并入的那个把端口、字节数、SNI 全盖掉，报告里只剩一半端口。实测样本里
      「一台机开两个端口、一主一心跳」是常见形态，等于稳定漏掉一半调证标的。

    列表取并集、计数求和、时间取端点、``has_payload`` 取或。

    ``state`` 取**强度最高**的（见 :data:`_STATE_RANK`），``proto`` 两侧不同即升 ``mixed``、
    且 ``mixed`` 只升不降——此前这两个键都由 ``new`` 直接覆盖：一次只含 TCP 的补充采集会把
    已经是 ``mixed`` 的记录退回 ``tcp``，一次 SYN-only 采集会把已确证的 ``established``
    降成"连接尝试待核"。**合并只应增加信息，不应删除已确证的事实**（codex P1）。

    其余未列出的键沿用 ``new`` 覆盖 ``old``——包括 ``target_attributed``：pcap 路径**从不写**该键
    （做不了 UID 归因，见 _runtime_endpoint_dicts），故它不在 ``new`` 里，capture 路径写下的真
    归因不会被这里冲掉。

    ``port``（代表端口）取**两侧总字节数较大的那一侧**的值。跨来源合并时拿不到逐端口明细，
    只能按来源整体判断——比"后并入的赢"准，但比 :func:`_runtime_endpoint_dicts` 内部的逐端口
    比较弱。权威明细始终看 ``ports`` / ``remote_endpoints``。
    """
    base = dict(old) if isinstance(old, dict) else {}
    out = {**base, **new}

    def _traffic(block: dict) -> float:
        return sum(
            v for k in ("out_bytes", "in_bytes")
            if isinstance(v := block.get(k), (int, float))
        )

    if "port" in base and "port" in new and _traffic(base) > _traffic(new):
        out["port"] = base["port"]
    for key in _RUNTIME_UNION_KEYS:
        merged = sorted({*(base.get(key) or []), *(new.get(key) or [])},
                        key=lambda v: (isinstance(v, str), v))
        if merged:
            out[key] = merged
        elif key in out and not out[key]:
            out.pop(key, None)
    for key in _RUNTIME_SUM_KEYS:
        a, b = base.get(key), new.get(key)
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            out[key] = a + b
    if base.get("has_payload") or new.get("has_payload"):
        out["has_payload"] = True

    states = [s for s in (base.get("state"), new.get("state")) if isinstance(s, str) and s]
    if states:
        out["state"] = max(states, key=lambda s: _STATE_RANK.get(s, 0))

    protos = {p for p in (base.get("proto"), new.get("proto")) if isinstance(p, str) and p}
    if protos:
        out["proto"] = "mixed" if (len(protos) > 1 or "mixed" in protos) else protos.pop()
    for key, pick in (("first_ts", min), ("last_ts", max)):
        a, b = base.get(key), new.get(key)
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            out[key] = pick(a, b)
    return out


# ★清单的 schema、别名表、迁移与消费方派生全部集中在
#   :mod:`fxapk.core.runtime_inventory`。此前这几件事散在本模块的私有 helper 里，
#   靠维护者在每个调用点临时决定传不传旧键，同一个「只修撞见的那个键、
#   漏掉结构相同的兄弟」的错误犯过三次。现在按表驱动，probe 回灌路径复用
#   同一份声明——两条路径的清单形状不会再各自漂移。


def merge_into_report_json(
    report_json_path: str,
    summary: PcapSummary,
    app_attr: dict[str, dict] | None = None,
) -> int:
    """把 pcap 线索合并进 report.json：``leads`` + ``endpoints`` + ``meta`` 的运行时信号。

    ``app_attr``：可选的 UID 归因表。给了则端点带 ``target_attributed``，且 inventory 的
    ``uid_attributed`` 置 True（闭环因此不再把动态结论封顶在 partial）。**不给就一律不写**，
    见 :func:`_attr_block`。

    绝不抛，失败返 0。

    - 新键（(category, value) 不存在）→ append，计入返回的 added。
    - 命中已存在键（如静态已抓到同 domain/ip）→ 不丢弃，把 runtime 证据并进原 lead、升为
      ``is_runtime_seen``（静态→活体确认），不计入 added。
    - 落盘走 :func:`atomic_write_text`：写中途失败绝不留半截坏 JSON（保底 return 0）。

    ★只写 leads 是不够的，这份报告的三个消费面各读各的：调证函读 leads、闭环排序读 endpoints、
      可见性读 meta。此前只更新第一面，于是同一份报告里 Lead 标着"实测双向通信"、闭环却挑着
      静态噪音、digest 还写着"未做运行时观测"——三处自相矛盾，而每一处单看都是自洽的。
    """
    try:
        from fxapk.report import json as report_json

        path = Path(report_json_path)
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            logger.warning("[pcap] report.json 顶层非 dict，跳过：%s", path)
            return 0
        ensure_writable_report_version(payload.get("schema_version"))
        # ★归因真源先行：按 fingerprint 记账后拿到三个确定性投影，本轮所有消费面
        #   （lead 证据、端点 runtime、inventory、capture_signals）都从投影出发，
        #   不再各自读"本次的 app_attr"——那正是跨抓包互相擦写的根源。
        #   账本版本/资源边界不支持时在此抛出（_AttributionLedgerRejected），
        #   由外层兜底 return 0，文件一个字节都不动（fail-closed）。
        meta = payload.get("meta")
        if not isinstance(meta, dict):
            meta = {}
            payload["meta"] = meta
        fingerprint = summary_merge_fingerprint(summary)
        carrier_projection, ip_projection, projected_target_ips = (
            _update_attribution_ledger(meta, fingerprint, summary, app_attr)
        )
        remotes_now = remote_endpoints(summary)
        current_carriers = {
            f"{remote.proto}/{remote.ip}:{remote.port}"
            for remote in remotes_now
        }
        effective_app_attr = {
            carrier: carrier_projection[carrier]
            for carrier in sorted(current_carriers)
            if carrier in carrier_projection
        }
        # 被动 JA4S/JA4X 准入与 provenance 严格按**当前 fingerprint 自身**的账本结论过滤，
        # 不受其它抓包历史 TARGET 投影覆盖（避免它进程指纹借跨捕获投影混入目标 TLS 富化）。
        ledger = meta.get(_ATTRIBUTION_LEDGER_KEY)
        ledger_captures = ledger.get("captures") if isinstance(ledger, dict) else None
        ledger_entry = ledger_captures.get(fingerprint) if isinstance(ledger_captures, dict) else None
        raw_local_verdicts = ledger_entry.get("verdicts") if isinstance(ledger_entry, dict) else None
        capture_local_attr: dict[str, dict] = {
            carrier: dict(result)
            for carrier, result in (raw_local_verdicts.items() if isinstance(raw_local_verdicts, dict) else ())
            if carrier in current_carriers and isinstance(result, dict)
        }
        locally_denied_ips = {
            remote.ip
            for remote in remotes_now
            if runtime_evidence.is_denied(
                runtime_evidence.verdict_for_endpoint(capture_local_attr, remote.proto, remote.ip, remote.port)
            )
        }
        existing = payload.get("leads")
        if not isinstance(existing, list):
            existing = []
            payload["leads"] = existing
        existing_by_key: dict[tuple[str, str], dict] = {
            (str(item.get("category")), str(item.get("value"))): item
            for item in existing
            if isinstance(item, dict)
        }
        added = 0
        confirmed = 0
        # 人工恢复凭据（从这份报告自己的 meta 读）：命中的来源不复压。必须在循环外读一次——
        # meta 在下面才被规范化成 dict，此处用宽松取法，坏形状由 restore_index 兜底成空集。
        restored_index = restore_index(payload.get("meta"))
        pcap_domains: set[str] = set()   # 本次采集贡献的域名（用于 inventory，见下）
        # 单条观测的 Evidence.source 按当前捕获自身账本结论覆盖跨捕获 TARGET-wins 投影，
        # 避免已判否的捕获 B 因历史 A=TARGET 被写成 runtime-pcap（导致 A 翻案判否后 B 仍撑起 is_runtime_contact）。
        obs_source_attr: dict[str, dict] = {**effective_app_attr, **capture_local_attr}
        fresh_leads = to_report_leads(summary, obs_source_attr, fp_app_attr=capture_local_attr)
        for lead in fresh_leads:
            _stamp_capture_fingerprint(lead.source_refs, fingerprint)
        flow_coverage: dict[str, object] = {}
        fresh_eps = _runtime_endpoint_dicts(
            summary,
            effective_app_attr,
            shape_input=(app_attr, flow_coverage),
            fp_app_attr=capture_local_attr,
            source_app_attr=obs_source_attr,
        )
        for endpoint in fresh_eps:
            ep_evs = endpoint.get("evidences")
            if isinstance(ep_evs, list):
                _stamp_capture_fingerprint(ep_evs, fingerprint)
        # ★幂等闸：提前计算 ``already``，使 lead 与 endpoint 两侧都能区分“重放旧无指纹报告”与“新抓包”。
        merged_fps = meta.get("runtime_pcap_merges")
        if not isinstance(merged_fps, list):
            merged_fps = []          # 旧报告没有该键 / 键被写坏 → 安全重建
        merged_fps = [f for f in merged_fps if isinstance(f, str)]
        already = fingerprint in merged_fps
        allow_legacy_revoke = already or not merged_fps
        # ★端点的 target_attributed 以**账本 IP 投影**为准，不以本轮 effective 表为准：
        #   同 IP 的另一次抓包（另一 fingerprint、另一端口）确证过 TARGET 时，
        #   本轮哪怕判否，该 IP 仍是"目标连过"——carrier 各说各的，IP 级归账本裁。
        for endpoint in fresh_eps:
            value = str(endpoint.get("value", ""))
            if value not in ip_projection:
                continue
            runtime = ((endpoint.get("enrichment") or {}).get("runtime") or {})
            if isinstance(runtime, dict):
                runtime["target_attributed"] = ip_projection[value]
        if not app_attr:
            # 本次没有任何端点拿到归因结论：不得用"没问过"去覆盖上一轮"问过、答案是否"的结论。
            #
            # ★这里**判 falsy 是对的**，与顶层 ``uid_attributed`` 的 ``is not None`` 不矛盾——
            #   两者问的是不同层次的问题：
            #     - ``uid_attributed``（run 级）：这一轮**执行过**归因吗？``{}`` = 执行过。
            #     - 本分支（端点级）：**这个端点**本轮拿到结论了吗？表为空 = 一个都没有，
            #       每个端点都是"未归因"，按三态属缺信息，不得给已确证的否定翻案。
            #   实测：若此处改判 ``is None``，传 ``{}`` 会让上一轮已确证判否的端点
            #   重新升回 ``contact=True``——正是三态哲学最禁止的"缺信息翻案"。
            local_target_peers: set[str] = set()
            for remote in remotes_now:
                rec = capture_local_attr.get(f"{remote.proto}/{remote.ip}:{remote.port}")
                if isinstance(rec, dict) and rec.get("is_target_app") is True:
                    local_target_peers.add(format_peer(remote.ip, remote.port, remote.proto))
            for dom_name, dom_carriers in _sni_carriers(summary).items():
                if _carrier_set_target_flag(capture_local_attr, dom_carriers) is True:
                    local_target_peers.add(dom_name)
            _inherit_recorded_downgrades(
                payload,
                fresh_leads,
                fresh_eps,
                # 按目标条目自身已知捕获指纹与 local_target_peers 判定旧无指纹否定继承，
                # 不因全局 runtime_pcap_merges 并入过其它无关抓包而放弃保护旧否定。
                allow_legacy_unfingerprinted=True,
                local_target_peers=local_target_peers or None,
            )
        for lead in fresh_leads:
            key = (lead.category.value, lead.value)
            if lead.category is LeadCategory.DOMAIN:
                pcap_domains.add(lead.value)
            lead_dict = report_json._to_jsonable(lead)
            hit = existing_by_key.get(key)
            if hit is not None:
                # 命中已存在键：不丢弃——把 runtime 证据并进原 lead、升为活体确认。
                # ★confirmed 只计**证据**并入；仅抑制账本变化（ledger）不是「确认」，
                #   混计会让日志把降档合并报成「runtime 确认 N 条」。
                # 显式 TARGET 时，同一观测此前记下的降档证据要**原位翻案**（换来源），
                # 不能只追加一条新证据让两个相反结论并存——消费方看到哪条全凭列表顺序。
                refs = hit.get("source_refs")
                incoming_refs = lead_dict.get("source_refs")
                pre_known_fps: set[str] | None = None
                if isinstance(refs, list) and isinstance(incoming_refs, list):
                    pre_known_fps = _collect_capture_fps(refs)
                    if _lead_attribution_verdict(
                        lead, summary, capture_local_attr
                    ) is True:
                        _replace_same_observation_evidence(
                            refs, incoming_refs,
                            allow_legacy_unfingerprinted=already,
                            known_fps=pre_known_fps,
                        )
                    else:
                        _revoke_superseded_pcap_evidence(
                            refs, incoming_refs,
                            allow_legacy_unfingerprinted=allow_legacy_revoke,
                            known_fps=pre_known_fps,
                        )
                        _normalize_legacy_pcap_evidence(
                            refs, incoming_refs,
                            allow_legacy_unfingerprinted=allow_legacy_revoke,
                            adopt_unfingerprinted=already,
                            known_fps=pre_known_fps,
                        )
                        _strip_same_source_retracted_pcap_fps(
                            refs, incoming_refs,
                            capture_fingerprint=fingerprint,
                            allow_legacy_unfingerprinted=already,
                            known_fps=pre_known_fps,
                        )
                ev_merged, _ledger = _merge_runtime_into_lead_dict_preserving_timestamps(
                    hit, lead_dict,
                    restored=restored_index,
                    allow_legacy_unfingerprinted=allow_legacy_revoke,
                    known_fps=pre_known_fps,
                )
                if ev_merged:
                    confirmed += 1
                continue
            # ★首次引入这个值也要认墓碑：这条分支 append 的是一个**已经带着抑制账本**的新
            #   lead，不过滤就等于绕开人工放行（真实序列：replay 放行 → 本轮静态侧没产出该值
            #   → pcap 首次发现 → 带抑制入库 → 核实被抹掉）。
            strip_restored_downgrades(lead_dict, restored_index)
            existing_by_key[key] = lead_dict
            existing.append(lead_dict)
            added += 1

        # Reuse the existing capture dedup state: replay never replaces the latest
        # first-seen snapshot. Capture-level failure reasons are a bounded sticky
        # set, so a later success cannot silently clear an earlier coverage gap.
        previous_coverage = meta.get("pcap_flow_shape_coverage")
        latest_coverage = (
            dict(previous_coverage)
            if already and isinstance(previous_coverage, dict)
            else {**flow_coverage, "capture_fingerprint": fingerprint}
        )
        known_gaps = ("budget_exceeded", "parse_unavailable", "truncated_capture")
        previous_gaps = (
            previous_coverage.get("historical_capture_gaps")
            if isinstance(previous_coverage, dict) else None
        )
        latest_coverage["historical_capture_gaps"] = [
            reason for reason in known_gaps
            if flow_coverage.get("capture_gap") == reason
            or (isinstance(previous_gaps, list) and reason in previous_gaps[:len(known_gaps)])
        ]
        meta["pcap_flow_shape_coverage"] = latest_coverage


        # 端点侧（fresh_eps 已在上面与 leads 一起算好：继承已记下的否定结论要两侧同时到手）：
        # 闭环排序、五层归属、外部富化都以 endpoints 为对象，不补这一步等于白抓。
        # DNS record 是集合语义，不参与流量字节/连接数累加，必须在 flow fingerprint 闸外
        # 独立合并。否则纯 DNS 的指纹恒定，第二次不同 answer 会被静默丢弃。
        fresh_dns_eps = _runtime_dns_endpoint_dicts(summary)
        dns_ep_added = _merge_runtime_dns_endpoint_dicts(payload, fresh_dns_eps)
        for ep in fresh_dns_eps:
            name = _norm_dns_name(ep.get("value"))
            if name:
                pcap_domains.add(name)
            dns = ((ep.get("enrichment") or {}).get("dns_runtime") or {})
            for edge in dns.get("cname_edges") or []:
                if isinstance(edge, dict):
                    for field in ("from", "to"):
                        domain = _norm_dns_name(edge.get(field))
                        if domain:
                            pcap_domains.add(domain)
        if already:
            ep_added = 0
            restamped = _restamp_runtime_endpoint_evidence(
                payload, fresh_eps, capture_fingerprint=fingerprint,
            )
            logger.info(
                "[pcap] 这份采集已并入过（fingerprint=%s…），跳过端点合并以保幂等"
                "（归因结论仍重标 %d 个端点）",
                fingerprint[:12], restamped,
            )
        else:
            ep_added = _merge_runtime_endpoint_dicts(
                payload, fresh_eps,
                locally_denied_ips=locally_denied_ips,
                capture_fingerprint=fingerprint,
                allow_legacy_revoke=allow_legacy_revoke,
            )
            merged_fps.append(fingerprint)
            # ★这份名单**不截尾**。曾经加过 64 条上限来防 meta 膨胀，但截尾会让最老的采集"失忆"：
            #   再次导入时 already=False，字节数与连接数照样求和，凭空长出观测强度——正是这道闸
            #   要防的那件事，被防膨胀的措施自己放了回来。取证工具的取舍是**宁可漏、不可造**：
            #   多留几条哈希只是几 KB，而伪造出来的"双向载荷"会直接改变闭环结论（codex 三轮 P1）。
            meta["runtime_pcap_merges"] = merged_fps

        # meta 侧：可见性据此判 runtime 这一维走没走过。不写就一直是"未做运行时观测"。
        #
        # ★条件必须含 DNS：纯 DNS 采集（无 flow、无端点）同样是**真观测**，却曾被
        #   ``fresh_eps or summary.flows`` 整个挡在门外——首次导入不产生 inventory、
        #   ``runtime_merged`` 也不置 True，可见性一直显示"未做运行时观测"（codex 五轮 P1）。
        # DNS answer 现已随 fresh_dns_eps 落盘，故 record-only 采集也有可审计证据。
        observed = bool(fresh_eps or fresh_dns_eps or summary.flows or summary.dns_queries)
        if observed:
            meta["runtime_merged"] = True
            # ★清单的键集合、别名迁移、以及「谁读它」全部由 runtime_inventory 那张表决定；
            #   本路径只负责如实提供**自己这次贡献了哪些值**。计数由贡献集合派生，
            #   集合语义天然幂等（同一份采集并几次结果不变），所以不受上面的指纹闸影响。
            #   ★``uid_attributed`` **随本次是否真做了归因而定**：给了 socket 快照
            #   （``--uid-sockets`` 或同目录自动探测）才是 True。没给仍是 False，
            #   闭环据此把动态结论**封顶 partial**，绝不抬成 complete。
            #   —— 此前这里恒 False：即便 capture 早已把某端点判为 confirmed，
            #      经 ``pcap-leads --into`` 回灌后也一律降成"未归因"，
            #      同一份采集因走的路径不同得出相反结论。
            meta[_inv.INVENTORY_META_KEY] = _inv.build_inventory(
                meta,
                source="pcap",
                endpoint_values=(str(ep.get("value", "")) for ep in fresh_eps),
                domain_values=pcap_domains,
                parse_status=summary.parse_status,
                # ★``is not None`` 不用 ``bool()``：``{}`` = 归因执行过、只是没有可归因的远端，
                #   与"没执行过"含义相反。用 falsy 会让同一条命令的 ledger 写"已归因"、
                #   inventory 写"未归因"——同一份数据两个出口相反结论。
                uid_attributed=app_attr is not None,
                # ★只收**真的归到目标 app** 的那些端点值。传端点总数（或让下游拿总数顶替）
                #   会把背景噪音写成"目标已确认通信"——实测 33 个接入节点里只有 1 个属目标。
                #   值取**账本全量投影**而非本次 fresh_eps：目标集是跨抓包的裁决结果，
                #   本次没看到 ≠ 不再是目标，本次判否 = 从投影里退出（见下面的替换）。
                target_attributed_values=projected_target_ips,
            )
            # build_inventory 的集合语义只增不减；账本投影是唯一有权收缩目标集的裁决，
            # 故在其后**整体替换** pcap 那本账（probe 的账与 legacy floor 原样保留）。
            _apply_inventory_attribution_projection(meta, projected_target_ips)
            if app_attr is not None:
                # 与 capture 落同一个键：下游（closure 门控 evaluate_capture_quality、报告）
                # 读的是 capture_signals.pcap_app_attribution，不区分数据来自哪条路径。
                # ★``{}`` 也要写：它表示"归因执行过、结果为空"，与键缺失（没执行过）含义相反；
                #   塌掉的话，闭环会把"问过、没有可归因远端"当成"没问过"而封顶 partial。
                signals = meta.get("capture_signals")
                if not isinstance(signals, dict):
                    signals = {}
                    meta["capture_signals"] = signals
                # ★不再 ``update(app_attr)`` 全局覆写——那是 carrier 级"后写者胜"，
                #   反转一次抓包会连带擦掉另一次抓包已确证的结论。改为整表来自账本投影
                #   （TARGET-wins、确定性），capture_signals 从共享草稿变成派生视图。
                signal_projection = {
                    carrier: dict(result)
                    for carrier, result in sorted(carrier_projection.items())
                }
                # capture_signals 是既有的详细取证面：若当前输入与账本最终 verdict
                # 一致，保留其 UID/process 等原始细节；ledger 自身仍只存安全投影字段。
                if isinstance(app_attr, dict):
                    for carrier, projected in signal_projection.items():
                        current_result = app_attr.get(carrier)
                        if (
                            isinstance(current_result, dict)
                            and isinstance(current_result.get("is_target_app"), bool)
                            and current_result.get("is_target_app")
                            is projected.get("is_target_app")
                        ):
                            signal_projection[carrier] = dict(current_result)
                signals["pcap_app_attribution"] = signal_projection
            # 清单换过键名：旧键留着会让两套形状长期并存，读方各读一套。整块重建后清掉。
            for _stale in _inv.INVENTORY_META_ALIASES:
                meta.pop(_stale, None)

        elif summary.parse_status != "ok":
            # ★解析失败且零观测：**空结果不等于零流量**。此前 inventory 写入整块在
            #   ``if observed:`` 里，于是一份解析失败的 pcap（坏文件 / 截断 / 不支持的链路层）
            #   在 meta 里毫无痕迹——闭环拿不到 parse_status，只能按「没有业务候选」判，
            #   把「这份采集根本没读成」误当成「样本确实没有对外通信」。
            #   写一份零贡献但带真实 parse_status 的清单，让 derive_capture_quality 的
            #   floor_parse_status 通路把它变成「采集失败、需重抓」而非「零流量」。
            if _inv.INVENTORY_META_KEY not in meta:
                meta["runtime_merged"] = True  # 这条路走过了（哪怕失败），不是「纯静态」
                meta[_inv.INVENTORY_META_KEY] = _inv.build_inventory(
                    meta,
                    source="pcap",
                    endpoint_values=(),
                    domain_values=(),
                    parse_status=summary.parse_status,
                    uid_attributed=False,
                    target_attributed_values=(),
                )

        # ★刷新派生视图：visibility 快照是**算出来的**，不是证据。上面往 meta 追加了
        #   ``runtime_merged`` / inventory，不重算就会落盘一份自相矛盾的报告——实测过
        #   「23 个运行时端点、27 条活体确认线索，快照却写着『未做运行时观测（纯静态分析）』」。
        #   判据本身没错（它读 runtime_merged），错在**没人把新信号带回快照**。
        #
        #   无条件刷、不放进 `if observed`：重算幂等且信息保持（见 refresh_visibility_snapshot
        #   与 _preserve_confirmed_gaps），所以连「本次无新信号、但快照本来就旧」的报告也会被
        #   一并修正；而真·空采集不会凭空得到 runtime 维——meta 里没有 runtime_merged，
        #   重算照样是 unavailable。
        #   ★延迟导入：closure.sources 反向懒引本模块，模块级互引会成环。
        from fxapk.core.closure import refresh_visibility_snapshot

        refresh_visibility_snapshot(meta)

        atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2))
        # ★把「没做 UID 归因」和「做了、0 条归目标」分开说：此前两者都只体现为
        #   "runtime 确认 0 条"，读的人无从判断该去补快照还是该接受这个结论。
        # ★三态各说各的，别把后两者合并：``None`` 没问过 / ``{}`` 问过但没有可归因远端 /
        #   非空表 才有计数可报。此前 ``if app_attr:`` 把 ``{}`` 归进"没给快照"，
        #   于是明明给了快照的纯 DNS 采集会被报成"未做 UID 归因"，读的人会去补一份已经有的东西。
        if app_attr:
            from fxapk.dynamic import socket_attr as _sa

            c = _sa.attribution_counts(app_attr)
            attr_note = (f"UID 归因 {c['total']} 个端点："
                         f"confirmed {c['confirmed']}/probable {c['probable']}/"
                         f"ambiguous {c['ambiguous']}/unattributed {c['unattributed']}，"
                         f"其中 {c['target_app']} 属目标 app")
        elif app_attr is not None:
            attr_note = "已做 UID 归因，但本次采集没有可归因的远端（无公网接入节点）"
        else:
            attr_note = "未做 UID 归因（本次没给 socket 快照）——不等于这些端点不属目标 app"
        logger.info(
            "[pcap] 追加 %d 条线索、%d 个运行时IP端点、%d 个DNS端点，runtime 证据合并 %d 条；%s → %s",
            added, ep_added, dns_ep_added, confirmed, attr_note, path,
        )
        return added
    except (OSError, ValueError):
        logger.exception("[pcap] 读取/解析 report.json 失败：%s", report_json_path)
        return 0
    except Exception:  # noqa: BLE001 - 追加失败不抛
        logger.exception("[pcap] 追加进 report.json 异常：%s", report_json_path)
        return 0
