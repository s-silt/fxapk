"""归属台账：台账读写与清洗、库存归属投影、Markdown / dict 台账导出（自 ``fxapk.dynamic.pcap_ingest`` 拆出）。"""

from __future__ import annotations

import importlib
import ipaddress
from fxapk.core import runtime_inventory as _inv
from . import runtime_evidence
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
    _iter_frames,
    _iter_frames_reader,
    _iter_pcapng,
    _parse_ipv4,
    _parse_ipv6,
    _parse_tcp,
    _parse_udp,
    _pcapng_if_tsresol,
    _strip_link,
    ja4_from_observed_client_hello,
)
from fxapk.core.models import (
    Lead,
)
from fxapk.network.fingerprints import (  # noqa: F401 — public re-export (capture/closure/tests use pcap_ingest.is_known_intercept_ip)
    extract_tls12_leaf_cert_der,
    is_infrastructure_endpoint,
    is_known_intercept_ip,
    ja4x_cert,
    parse_tls_server_hello,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from fxapk.dynamic.pcap_ingest import Flow
    from fxapk.dynamic.pcap_ingest import PcapSummary
    from fxapk.dynamic.pcap_ingest import RemoteEndpoint
    import fxapk.dynamic.pcap_ingest as _facade_module


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.pcap_ingest``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.pcap_ingest``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.pcap_ingest")


_ATTRIBUTION_LEDGER_VERSION = 1


_MAX_LEDGER_ATTRIBUTION_LENGTH = 128


_ATTRIBUTION_RUNTIME_KEYS = (
    "target_attributed",
    "attribution",
    "target_among_candidates",
    "attribution_score",
)


class _AttributionLedgerRejected(ValueError):
    """账本版本/资源边界不受当前实现支持；整次落盘须 fail-closed。"""


def _safe_ledger_verdict(result: object) -> dict[str, object]:
    """只保留 ledger 投影需要的有界字段；详细 socket 证据不在此复制。

    ★``is_target_app`` 按 :mod:`runtime_evidence` 的口径存**三态**：``True`` / ``False`` /
      ``None``（ambiguous、unattributed 或坏值一律归一成 ``None``）。三者都是"问过了"，
      在表内且不为 True 即 DENIED——不能像旧私库草稿那样只认显式 bool，
      否则 ambiguous 记录经账本一转手就丢了降档结论。
    """
    if not isinstance(result, dict):
        return {}
    is_target = result.get("is_target_app")
    out: dict[str, object] = {
        "is_target_app": is_target if isinstance(is_target, bool) else None,
    }
    attribution = result.get("attribution")
    if isinstance(attribution, str):
        out["attribution"] = attribution[:_MAX_LEDGER_ATTRIBUTION_LENGTH]
    score = result.get("score")
    if (
        isinstance(score, (int, float))
        and not isinstance(score, bool)
        and _facade().math.isfinite(score)
    ):
        out["score"] = score
    among = result.get("target_uid_among_candidates")
    if isinstance(among, bool):
        out["target_uid_among_candidates"] = among
    return out


def _parse_carrier(carrier: object) -> tuple[str, str] | None:
    """校验 ``tcp|udp/ip:port``，返回（规范 carrier，规范 IP）。"""
    if not isinstance(carrier, str) or carrier.count("/") != 1:
        return None
    proto, endpoint = carrier.split("/", 1)
    if proto not in {"tcp", "udp"}:
        return None
    try:
        if endpoint.startswith("["):
            close = endpoint.find("]")
            if close <= 1 or endpoint[close + 1 : close + 2] != ":":
                return None
            host = endpoint[1:close]
            port_text = endpoint[close + 2 :]
        else:
            host, port_text = endpoint.rsplit(":", 1)
        port = int(port_text)
        if not 1 <= port <= 65535:
            return None
        address = ipaddress.ip_address(host)
    except (ValueError, TypeError):
        return None
    canonical_ip = str(address)
    return f"{proto}/{canonical_ip}:{port}", canonical_ip


def _carrier_ip(carrier: str) -> str:
    """从合法 carrier 取规范 IP；兼容裸/方括号 IPv6，坏值返回空串。"""
    parsed = _parse_carrier(carrier)
    return parsed[1] if parsed is not None else ""


def _carrier_set_target_flag(
    app_attr: dict[str, dict] | None,
    carriers: set[str],
) -> bool | None:
    """一组 carrier 的 IP 级目标归属：True / False / None（缺信息）。

    量词全部来自 :mod:`runtime_evidence`（唯一真源），此处只做组合，不自定判据：

    - 任一 carrier 单独判为 TARGET → ``True``。目标连过该 IP 的任一端口，该 IP 即算
      被目标连过（与 has_payload/state 的聚合哲学一致）；个别端口缺结论不掩盖已确认的
      TARGET——这也是既有 ``_attr_block`` 逐端口 or-合并的既有语义。
    - 整组按保守量词判 DENIED（全部在表内、无一 TARGET）→ ``False``。
    - 其余 → ``None``：缺任一结论且无 TARGET 时保持 MISSING，不得用部分否定盖信息缺口。
    """
    if not carriers:
        return None
    if any(
        runtime_evidence.verdict_for_carriers(app_attr, (carrier,))
        is runtime_evidence.AttributionVerdict.TARGET
        for carrier in carriers
    ):
        return True
    if runtime_evidence.is_denied(
        runtime_evidence.verdict_for_carriers(app_attr, carriers)
    ):
        return False
    return None


def _canonical_ip_text(value: object) -> str | None:
    """只接受 IP 文本；账本按原值校验，DNS 由调用方先去首尾空白。"""
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _sanitize_ledger_capture(capture: object) -> dict | None:
    """把历史 capture 收窄到版本 1 的可投影形状；坏对象直接隔离。"""
    if not isinstance(capture, dict):
        return None
    carrier_ips: dict[str, str] = {}
    raw_ips = capture.get("carrier_ips")
    if isinstance(raw_ips, dict):
        for carrier, value in raw_ips.items():
            parsed = _parse_carrier(carrier)
            if parsed is not None and _canonical_ip_text(value) == parsed[1]:
                carrier_ips[parsed[0]] = parsed[1]

    verdicts: dict[str, dict[str, object]] = {}
    raw_verdicts = capture.get("verdicts")
    if isinstance(raw_verdicts, dict):
        for carrier, result in raw_verdicts.items():
            parsed = _parse_carrier(carrier)
            safe = _safe_ledger_verdict(result)
            if parsed is None or not safe:
                continue
            verdicts[parsed[0]] = safe
            carrier_ips.setdefault(parsed[0], parsed[1])

    sni_carriers: dict[str, list[str]] = {}
    raw_sni = capture.get("sni_carriers")
    if isinstance(raw_sni, dict):
        for name, carriers in raw_sni.items():
            if not isinstance(name, str) or not isinstance(carriers, list):
                continue
            valid = sorted({
                parsed[0]
                for carrier in carriers
                if (parsed := _parse_carrier(carrier)) is not None
            })
            if valid:
                sni_carriers[name[:253]] = valid
    return {
        "carrier_ips": dict(sorted(carrier_ips.items())),
        "sni_carriers": dict(sorted(sni_carriers.items())),
        "verdicts": dict(sorted(verdicts.items())),
    }


def _apply_inventory_attribution_projection(meta: dict, target_ips: list[str]) -> None:
    """以 ledger 投影替换 pcap 那本目标账，并保留 probe 与 legacy floor。

    ★这是全模块唯一允许**收缩**目标集的地方：``_inv.accumulate_values`` 的集合语义
      只增不减（幂等所需），但显式 DENIED 是新证据、必须能把 IP 撤出目标集——
      收缩的依据是账本全量投影，不是"本次没看到"。
    """
    meta[_inv.TARGET_ATTRIBUTED_SET_KEYS["pcap"]] = list(target_ips)
    known: set[str] = set()
    for key in _inv.TARGET_ATTRIBUTED_SET_KEYS.values():
        values = meta.get(key)
        if isinstance(values, list):
            known.update(value for value in values if isinstance(value, str) and value)
    ledger = meta.get(_facade()._ATTRIBUTION_LEDGER_KEY)
    floor = (
        ledger.get("legacy_target_count_floor", 0)
        if isinstance(ledger, dict)
        else 0
    )
    inventory = meta.get(_inv.INVENTORY_META_KEY)
    if isinstance(inventory, dict):
        inventory["target_attributed"] = max(
            floor if isinstance(floor, int) and floor >= 0 else 0,
            len(known),
        )


def _sni_carriers(summary: PcapSummary) -> dict[str, set[str]]:
    """SNI 域名 → 承载它的归因键（``proto/ip:port``）集合。

    ★键必须由 :func:`remote_endpoints` 产出，不能自己按 ``flow.dst`` 拼——那等于**重新假定**
      哪一端是远端。出站流里 dst 确实是服务器，但设备上的应用监听 TLS、外部主动连入时，
      ClientHello 在 ``公网源 → 本机目的`` 方向，按 dst 拼会得到本机地址；归因表的键是远端，
      查表必然落空，于是被当作"未完全归因"而保留 observed-contact——**保守的方向恰好是
      本次要消除的过度断言**。``remote_endpoints`` 对出站/入站/双公网三种形态都判过方向，
      且归因表本身就是它的产出喂进 ``socket_attr.attribute_remote_endpoints`` 得来的，同源必对齐。

    DNS 查询出来的域名没有承载连接，不进本表——那是"查过这个名字"，不是"连过这台机器"。
    """
    carriers: dict[str, set[str]] = {}
    for re_ in _facade().remote_endpoints(summary):
        for name in re_.sni:
            carriers.setdefault(name, set()).add(f"{re_.proto}/{re_.ip}:{re_.port}")
    return carriers


#: markdown 结构/行内语法字符：嵌不可信字段前逐字符反斜杠转义（含反引号，堵逃逸 inline-code 注入 HTML/链接）。
#: 无正则实现——本模块把 `re` 用作 RemoteEndpoint 循环变量，不引入 re 模块避免撞名。
_MD_SPECIAL_CHARS = frozenset("\\`*_{}[]()#+-.!|>&<~")


def _md_escape(value: object) -> str:
    """markdown 台账里嵌可能含不可信内容的字段（如 error 里的文件路径/解析异常串）前转义：折叠空白 +
    反斜杠转义 markdown 结构/行内语法字符（含反引号），防被渲染成结构/链接或逃逸注入原始 HTML。"""
    collapsed = " ".join(str(value).split())  # 折叠所有空白（含换行）为单空格，堵伪造新行/标题
    return "".join("\\" + ch if ch in _MD_SPECIAL_CHARS else ch for ch in collapsed)


def is_attribution_denied(lead: Lead) -> bool:
    """该 lead 是否**经归因明确判定**不属于目标应用。

    ★判据是"存在 ``runtime-derived`` 证据"，不是 ``not lead.is_runtime_contact``。
      **在本函数当前的输入上两者等价**（实测：``to_report_leads`` 产的每条 lead 都带
      runtime 证据，纯 DNS 域名同样带 ``runtime-pcap``，故 ``not is_runtime_contact``
      不会把它算进来）。分开写是因为两者的**语义**不同，而语义差会在别处显形：
      合并后的报告里，同一个值可能积累多次采集的证据、一次判是一次判否，
      那时 ``is_runtime_contact`` 仍为真而本函数为真——谁对取决于问的是
      "有没有被目标连过"还是"这次归因否掉了它"。

    展示层（台账标注、CLI 计数）共用本函数，是为了让"两处必须同口径"这件事显式成立，
    而不是靠两边各自写的表达式碰巧相等。
    """
    return any(ev.source == _UNATTRIBUTED_SOURCE for ev in lead.source_refs)


def _attribution_mark(lead: Lead) -> str:
    """台账行尾的归因标记。空串 = 本次没做归因，或归因认了它。

    ★台账**不删行**：它是"这次抓包看见了什么"的全量留证，无载荷节点、被排除的拦截节点
      都照列不误。归因判否的节点同样留着——但必须**标出来**，否则读台账的人会把整机流量
      里别的应用的连接当成本样本的调证锚点。
    """
    if is_attribution_denied(lead):
        return "  ⚠ **归因：不属目标应用**（整机抓包里的其他进程流量，不作本样本的调证锚点）"
    return ""


def build_ledger_md(summary: PcapSummary, app_attr: dict[str, dict] | None = None) -> str:
    """把 pcap 线索聚成调证台账（markdown），按 IP 接入节点 / 域名 分组。

    ``app_attr``：可选的 UID 归因表。给了就在行尾标出"不属目标应用"的节点——
    此前本函数不接归因，于是同一条命令里 ``--into`` 的报告已把某节点降档，
    ``--md`` 的台账却仍把它列在调证锚点下，两份产物结论相反。
    """
    leads = _facade().to_report_leads(summary, app_attr)
    ips = [l for l in leads if l.category == _facade().LeadCategory.IP]
    doms = [l for l in leads if l.category == _facade().LeadCategory.DOMAIN]
    lines: list[str] = [
        "# pcap 调证台账（带外抓包线索聚合）",
        "",
    ]
    if summary.parse_status != "ok":
        # error 可能含文件路径/解析异常串（潜在不可信）→ 转义后再嵌 markdown，别自己开注入面（同 probe-leads 的教训）。
        lines += [
            f"> ⚠ pcap 解析未成功（{_md_escape(summary.parse_status)}：{_md_escape(summary.error)}）——"
            "空结果**不代表零流量**，请核对 pcap 文件完整性/格式后重抓。",
            "",
        ]
    unattributed = sum(1 for l in ips + doms if _attribution_mark(l))
    lines += [
        f"接入节点 {len(ips)} 个、域名 {len(doms)} 个、DNS 查询 {len(summary.dns_queries)} 条。",
        "解不开密文也能办案：下列接入节点 IP/SNI 即穿透真源站的调证锚点。",  # leak-scan: allow 原样搬迁的运行时输出文本
    ]
    if app_attr is not None:
        lines.append(
            f"> UID 归因已做：其中 **{unattributed}** 条经归因判定**不属于目标应用**，"
            "已在行尾标注——带外抓的是整机流量，那些是别的进程的连接，不作本样本的调证锚点。"
            if unattributed else
            "> UID 归因已做：未发现判定为「不属于目标应用」的节点。"
        )
    else:
        lines.append(
            "> ⚠ **本次未做 UID 归因**（没给 socket 快照）。带外抓的是整机流量，"
            "下列节点里可能混有其他应用的连接——那是「未归因」，不是「已确认属本样本」。"
        )
    lines += [
        "",
        "## 接入节点（IP:port）",
        "> 调证落点：" + _facade()._IP_WHERE,
        "",
    ]
    for l in ips:
        snippet = l.source_refs[0].snippet if l.source_refs else ""
        lines.append(f"- `{l.value}`  {snippet}{_attribution_mark(l)}")
    lines.append("")
    lines.append("## 域名（TLS SNI / DNS）")
    lines.append("> 调证落点：" + _facade()._DOMAIN_WHERE)
    lines.append("")
    for l in doms:
        lines.append(f"- `{l.value}`  [{l.advice}]  {l.notes}{_attribution_mark(l)}")
    lines.append("")
    return "\n".join(lines)


def _rd12_ledger_review(
    summary: PcapSummary, remotes: list[RemoteEndpoint],
    app_attr: dict[str, dict] | None,
) -> dict[str, object]:
    """Review this offline capture only; never reuse a historical UID verdict."""
    from itertools import pairwise

    from fxapk.network._rd12_cross_session import Flow as ReviewFlow
    from fxapk.network._rd12_cross_session import review_window

    refusal: dict[str, object] = {
        "kind": "auxiliary_review",
        "confidence_bp": None,
        "review_candidate": False,
        "closure_upgrade_allowed": False,
        "uid_override_allowed": False,
    }
    if summary.parse_status != "ok":
        return {**refusal, "status": summary.parse_status, "capture_complete": False}
    if len(remotes) > 64 or len(summary.flows) > 128:
        return {**refusal, "status": "budget_exceeded"}
    # Do not cherry-pick an eligible prefix or infer a flow count for an incomplete window.
    if len(remotes) not in {16, 64}:
        return {**refusal, "status": "short_window" if len(remotes) < 16 else "unsupported_window",
                "observed_peer_groups": len(remotes)}
    if not isinstance(app_attr, dict):
        return {**refusal, "status": "uid_unbound"}

    directional = {(f.proto, f.src_ip, f.src_port, f.dst_ip, f.dst_port): f for f in summary.flows}
    if len(directional) != len(summary.flows):
        return {**refusal, "status": "ambiguous_flow"}
    target_uid = None
    capture_hour = None
    rows: list[tuple[tuple[float, str, str, int], Flow, Flow]] = []
    for remote in remotes:
        carrier = f"{remote.proto}/{remote.ip}:{remote.port}"
        receipt = app_attr.get(carrier)
        if not isinstance(receipt, dict):
            return {**refusal, "status": "uid_unbound"}
        uid = receipt.get("uid")
        matched = receipt.get("matched_by")
        if (
            type(uid) is not int or not 0 <= uid < (1 << 31)
            or receipt.get("attribution") != "confirmed" or receipt.get("is_target_app") is not True
            or type(matched) is not list or len(matched) > 8
            or "local_port" not in matched or "time_window" not in matched
            or (target_uid is not None and uid != target_uid)
        ):
            return {**refusal, "status": "uid_unbound"}
        target_uid = uid
        if remote.connection_count != 1 or len(remote.connections) != 1:
            return {**refusal, "status": "ambiguous_flow"}
        local_port = remote.connections[0].local_port
        outbound = [
            f for f in summary.flows if f.proto == remote.proto and f.dst_ip == remote.ip
            and f.dst_port == remote.port and f.src_port == local_port
        ]
        if len(outbound) != 1:
            return {**refusal, "status": "ambiguous_flow"}
        flow = outbound[0]
        reverse = directional.get((flow.proto, flow.dst_ip, flow.dst_port, flow.src_ip, flow.src_port))
        if reverse is None:
            return {**refusal, "status": "incomplete_flow"}
        for direction in (flow, reverse):
            start, end = direction.first_ts, direction.last_ts
            if not (_facade().math.isfinite(start) and _facade().math.isfinite(end) and 0 < start <= end < (1 << 42)):
                return {**refusal, "status": "time_unavailable"}
            if capture_hour is None:
                capture_hour = int(start // 3600)
            if int(start // 3600) != capture_hour or int(end // 3600) != capture_hour:
                return {**refusal, "status": "cross_hour_window"}
            if len(direction.flow_shape_lengths) > 32:
                return {**refusal, "status": "budget_exceeded"}
            for ts, length in direction.flow_shape_lengths:
                if (not _facade().math.isfinite(ts) or not start <= ts <= end
                        or int(ts // 3600) != capture_hour
                        or type(length) is not int or not 1 <= length <= 65535):
                    return {**refusal, "status": "invalid_sample_span"}
        first = min(flow.first_ts, reverse.first_ts)
        rows.append(((first, remote.proto, remote.ip, remote.port), flow, reverse))

    from fxapk.network._rd2_flow_protocol import classify_metadata

    records: list[ReviewFlow] = []
    attempts = 0
    for key, out, back in sorted(rows, key=lambda row: row[0]):
        ordered = sorted(
            [(ts, 1, length) for ts, length in out.flow_shape_lengths[:32]]
            + [(ts, -1, length) for ts, length in back.flow_shape_lengths[:32]]
        )[:32]
        samples = tuple((direction, length) for _, direction, length in ordered)
        lengths = sorted(length for _, length in samples)
        bp = None
        # Keep the preexisting 16-evaluation ceiling; the other rows remain unassessed.
        if (attempts < 16 and not out.sni and not back.sni
                and not any(a[0] == b[0] and a[1] != b[1] for a, b in pairwise(ordered))
                and len(samples) >= 6 and len({direction for direction, _ in samples}) == 2):
            attempts += 1
            candidate = classify_metadata(samples, out.proto)
            confidence = candidate.get("confidence_lower_bound") if candidate else None
            if isinstance(confidence, float) and _facade().math.isfinite(confidence) and 0 <= confidence <= 1:
                bp = int(confidence * 10000)
        # Session zero identifies this capture-local window only, never another file.
        records.append(ReviewFlow(
            0, int(key[0] * 1000), target_uid, "assessed" if bp is not None else "unassessed",
            bp, out.payload_bytes, back.payload_bytes, lengths[len(lengths) // 2] if lengths else 0,
        ))
    return review_window(tuple(records), target_uid=target_uid)


def to_ledger_dict(
    summary: PcapSummary, app_attr: dict[str, dict] | None = None
) -> dict[str, object]:
    """台账的程序化形态。``app_attr`` 给了就带上归因状态。

    ★``uid_attributed`` 是**顶层**字段，让消费者一眼分得清"没做归因"与"做了归因、都属目标"：
      两种情形下逐条的 ``target_attributed`` 都可能不为 True，但含义相反。此前本函数
      整个不接归因，消费者拿不到任何归因线索，只能把整机流量里的背景连接当案件线索。
    """
    leads = _facade().to_report_leads(summary, app_attr)
    res = _facade().remote_endpoints(summary)
    endpoints = [
        {
            "value": _facade().format_peer(re.ip, re.port, re.proto),
            "ip": re.ip,
            "port": re.port,
            "proto": re.proto,
            "state": re.state,  # established / syn_only / reset / unknown —— SYN-only 为连接尝试待核
            "out_bytes": re.out_bytes,
            "in_bytes": re.in_bytes,
            "packets": re.packets,
            "connection_count": re.connection_count,
            "first_ts": re.first_ts or None,
            "last_ts": re.last_ts or None,
            "sni_identity_verified": False,
            "sni": sorted(re.sni),
            "no_sni": not re.sni,
            "quic_versions": sorted(re.quic_versions),  # h3 归因（明文长包头元数据）
            "alpn": sorted(re.alpn),  # ALPN 协商协议（QUIC Initial / ServerHello 解出）
            "ja4": sorted(re.ja4),  # JA4 指纹（完整严格校验的 ClientHello 才有；无则为空列表）
            "ja4s": sorted(re.ja4s),  # 服务端 JA4S 指纹（严格 ServerHello；无则为空列表）
            "ja4x": sorted(re.ja4x),  # TLS <=1.2 明文叶证书 JA4X（TLS 1.3/QUIC 绝不伪造）
            # 归因摘要（做了才有键，见 _attr_block：缺失≠否定）
            **_facade()._attr_block(app_attr, re),
        }
        for re in res
    ]
    return {
        # 解析状态先行：程序化消费者据此区分「解析/采集失败」与「真实零业务流量」（失败态空 endpoints 不当零流量）。
        "flow_window_review": _rd12_ledger_review(summary, res, app_attr),
        "parse_status": summary.parse_status,
        "error": summary.error,
        # 本次到底问没问过"这条流属不属于目标应用"。False 时下面所有 target_attributed 的缺失
        # 都只表示**没问过**，消费者不得据此判"不属目标"。
        "uid_attributed": app_attr is not None,
        "endpoints": [
            {
                "value": l.value,
                "advice": l.advice,
                "snippet": (l.source_refs[0].snippet if l.source_refs else ""),
                # runtime-pcap = 观测到接触；runtime-derived = 已归因、判定不属目标应用。
                "source": (l.source_refs[0].source if l.source_refs else ""),
                "runtime_contact": l.is_runtime_contact,
            }
            for l in leads
            if l.category == _facade().LeadCategory.IP
        ],
        "remote_endpoints": endpoints,
        # 按累计字节 / 连接尝试次数排序的 Top（供研判先看谁通信最多、谁被反复拨号）。
        "top_bytes": sorted(
            endpoints, key=lambda e: e["out_bytes"] + e["in_bytes"], reverse=True
        )[:10],
        "top_connections": sorted(endpoints, key=lambda e: e["connection_count"], reverse=True)[:10],
        "domains": [{"value": l.value, "advice": l.advice} for l in leads if l.category == _facade().LeadCategory.DOMAIN],
        "dns_queries": sorted(summary.dns_queries),
        "dns_records": [
            {
                "qname": r.qname,
                "qtype": r.qtype,
                "rcode": r.rcode,
                "txid": r.txid,
                "observed_at": r.ts or None,
                "answers": r.answers,
            }
            for r in summary.dns_records
        ],
    }
