"""流与端点：连接状态判定、远端端点汇总与线索 / 运行时端点投影（自 ``fxapk.dynamic.pcap_ingest`` 拆出；``_ip_public`` 经门面取）。"""

from __future__ import annotations

import importlib
import logging
from collections.abc import Iterator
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
    Endpoint,
    Evidence,
    EvidenceScope,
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
    from fxapk.dynamic.pcap_ingest import PcapSummary
    from fxapk.dynamic.pcap_ingest import RemoteEndpoint
    import fxapk.dynamic.pcap_ingest as _facade_module

logger = logging.getLogger("fxapk.dynamic.pcap_ingest")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.pcap_ingest``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.pcap_ingest``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.pcap_ingest")


_IP_WHERE = "向云厂商 / IDC 调该 IP 的主机租户实名 + 入站连接日志（native/自建协议接入节点，穿透真源站锚点）。"


_DOMAIN_WHERE = "向注册商 / ICP 备案 / 云厂商调域名归属与租户实名。"


def _classify_state(re: "RemoteEndpoint") -> str:
    """据双向载荷 + 握手标志判连接态。双向载荷=established；仅 SYN 无应答无载荷=syn_only（待核）。"""
    if re.out_bytes > 0 and re.in_bytes > 0:
        return _facade().STATE_ESTABLISHED
    if re.has_payload:
        return _facade().STATE_UNKNOWN  # 单向有载荷：观测到数据但非双向（仍作线索，不降为待核）
    if "rst" in re.flags:
        return _facade().STATE_RESET
    if "syn" in re.flags and "synack" not in re.flags:
        return _facade().STATE_SYN_ONLY
    return _facade().STATE_UNKNOWN


def remote_endpoints(summary: PcapSummary) -> list[RemoteEndpoint]:
    """把 flows 按**公网远端** (ip:port/proto) 跨多条 5 元组聚合成接入节点，并分级连接态。

    本机↔远端两个方向（client→server / server→client）各自是一条 5 元组 Flow；此处按远端归并：
    - 本机→远端方向贡献 ``out_bytes`` + 本机侧标志（syn/rst）+ 连接尝试次数（不同本机源端口）;
    - 远端→本机方向贡献 ``in_bytes`` + 远端侧握手标志（synack）。
    仅公网远端入选（私网/回环远端跳过）。绝不抛。
    """
    agg: dict[tuple[str, str, int], RemoteEndpoint] = {}
    conn_src: dict[tuple[str, str, int], set[tuple[str, int]]] = {}
    #: A2：key → {本机端口: [first_ts, last_ts]}——按本机临时端口聚合两方向 Flow 的时间区间。
    conn_win: dict[tuple[str, str, int], dict[int, list[float]]] = {}

    def _touch(key: tuple[str, str, int], ip: str, port: int, proto: str) -> RemoteEndpoint:
        re = agg.get(key)
        if re is None:
            re = _facade().RemoteEndpoint(ip=ip, port=port, proto=proto)
            agg[key] = re
        return re

    def _touch_win(key: tuple[str, str, int], local_port: int, first_ts: float, last_ts: float) -> None:
        w = conn_win.setdefault(key, {}).get(local_port)
        if w is None:
            conn_win[key][local_port] = [first_ts, last_ts]
            return
        if first_ts and (w[0] == 0.0 or first_ts < w[0]):
            w[0] = first_ts
        if last_ts > w[1]:
            w[1] = last_ts

    ip_public = _facade()._ip_public
    public: dict[str, bool] = {}

    def _pub(ip: str) -> bool:
        hit = public.get(ip)
        if hit is None:
            hit = public[ip] = ip_public(ip)
        return hit

    for f in summary.flows:
        dst_pub = _pub(f.dst_ip)
        src_pub = _pub(f.src_ip)
        if dst_pub and not src_pub:
            remote_is_dst = True  # 本机(私)→远端(公)：出站
        elif src_pub and not dst_pub:
            remote_is_dst = False  # 远端(公)→本机(私)：入站
        elif dst_pub and src_pub:
            # 两端都公网（如移动网 IPv6 GUA 直连）——不丢弃：SYN 方向/端口启发式判哪端是远端。
            if "syn" in f.flags and "synack" not in f.flags:
                remote_is_dst = True  # 本机发起 SYN → dst 是远端
            elif "synack" in f.flags:
                remote_is_dst = False  # 见 SYN-ACK → src 是远端（服务端）
            else:
                remote_is_dst = f.dst_port <= f.src_port  # 端口小的一端更像服务端/远端
        else:
            continue  # 两端都私网：不产接入节点
        if remote_is_dst:  # 本机→远端：出站
            key = (f.proto, f.dst_ip, f.dst_port)
            re = _touch(key, f.dst_ip, f.dst_port, f.proto)
            re.out_bytes += f.payload_bytes
            re.flags |= {x for x in f.flags if x in ("syn", "rst", "fin", "ack", "psh")}
            re.sni |= f.sni
            re.ja3 |= f.ja3
            re.ja4 |= f.ja4
            conn_src.setdefault(key, set()).add((f.src_ip, f.src_port))
            _touch_win(key, f.src_port, f.first_ts, f.last_ts)  # 出站：本机端口 = src_port
        else:  # 远端→本机：入站
            key = (f.proto, f.src_ip, f.src_port)
            re = _touch(key, f.src_ip, f.src_port, f.proto)
            re.in_bytes += f.payload_bytes
            if "synack" in f.flags:
                re.flags.add("synack")
            if "rst" in f.flags:
                re.flags.add("rst")
            re.sni |= f.sni
            re.ja3 |= f.ja3
            re.ja4 |= f.ja4
            re.ja4s |= f.ja4s  # 服务端 JA4S 仅归属远端发出的流（绝不把本机服务端握手贴到远端客户端 IP）
            re.ja4x |= f.ja4x  # 服务端 TLS<=1.2 明文证书 JA4X 仅归属远端发出的流
            re.cert_templates |= f.cert_templates
            conn_src.setdefault(key, set()).add((f.dst_ip, f.dst_port))  # 入站方向也计本机端口(P1)
            _touch_win(key, f.dst_port, f.first_ts, f.last_ts)  # 入站：本机端口 = dst_port
        re.packets += f.packets
        re.quic_versions |= f.quic_versions  # QUIC 版本聚合到远端（两方向共用）
        re.alpn |= f.alpn  # ALPN 聚合到远端
        if f.first_ts and (re.first_ts == 0.0 or f.first_ts < re.first_ts):
            re.first_ts = f.first_ts
        if f.last_ts > re.last_ts:
            re.last_ts = f.last_ts

    for key, re in agg.items():
        re.connection_count = len(conn_src.get(key, set()))
        re.connections = [
            _facade().ConnObs(local_port=p, first_ts=w[0], last_ts=w[1])
            for p, w in sorted(conn_win.get(key, {}).items())
        ]
        re.state = _classify_state(re)
    # ★按 (ip, port, proto) 排序输出：dict 保插入序＝flow 序，同一组观测换个输入顺序
    #   就产生报告 diff。聚合键本身是 (proto, ip, port)，这里显式重排——读报告的人按 IP
    #   找端点，同 IP 的多端口要挨在一起，不能被 tcp/udp 分栏拆开（codex 复审 P2）。
    return [
        agg[key]
        for key in sorted(agg, key=lambda key: (key[1], key[2], key[0]))
    ]


#: SNI→运营方这条推断成立的前提：该 TLS 服务跑在**约定端口**上。
#: 只收公认的 TLS 端口——名单越长判据越弱，这里刻意保持窄。
_STANDARD_TLS_PORTS: frozenset[int] = frozenset({
    443,    # HTTPS / QUIC
    8443,   # 备用 HTTPS
    853,    # DNS-over-TLS
    993, 995, 465, 587,  # IMAPS / POP3S / SMTPS / submission
    636,    # LDAPS
    989, 990,  # FTPS
    5223,   # XMPP over TLS
})


def format_peer(ip: str, port: int, proto: str = "") -> str:
    """把 ``(ip, port[, proto])`` 拼成**无歧义**的端点字面。

    ★IPv6 必须加方括号（RFC 3986）：裸拼出来的 ``2001:db8::1:443/tcp`` 在字面上无法与
      「末段是 443 的裸地址」区分，下游 ``infra._strip_port_suffix`` 剥不掉端口，于是
      IPv6 的运行时 Lead 永远匹配不上裸 IPv6 Endpoint —— target 选择、closure 回写、
      letters 归属链三处同时击穿（codex P1）。IPv4 保持原样，不动既有形态。
    """
    hostport = _facade().infra.format_hostport(ip, port)
    return f"{hostport}/{proto}" if proto else hostport


def sni_camouflage_carriers(summary: PcapSummary) -> dict[str, list[str]]:
    """``{SNI 域名: [承载它的非标端点 ip:port/proto, ...]}``——只收**全部**承载端点都在非标端口的。

    ★为什么按端口判、而不是维护一份"知名域名"白名单：实测样本在 30135/tcp 的自建协议连接上
      打出网易云音乐、jsDelivr 镜像、有道、BootCDN 的 SNI。回灌把这些域名一并当业务线索，
      于是生成的是一封指名网易/有道的调证函——把无关企业写成了嫌疑方，本项目最重的那类错误。
      白名单挡不住：对方下次换个域名就绕过去了。而**推断链**本身是可以判的——「ClientHello
      里写着 X，所以这台机器归 X 的运营方」不能单凭 SNI 成立。非标端口是本规则沿用的
      实战降档线索；标准端口同样不证明域名、承载 IP 与运营主体一致。

    ★只在**全部**承载端点都非标时才算：只要该域名在某个标准端口上也出现过，就说明它确实作为
      TLS 名称使用过，不因另有一条非标连接而按本启发式整体降级。实际承载 IP 仍独立保留，
      该例外不代表名称真实性、DNS 对应关系或运营者身份已核验。

    绝不抛；无 SNI / 无 flows → 空 dict。
    """
    carriers: dict[str, list[tuple[str, int, str]]] = {}
    for re_ in _facade().remote_endpoints(summary):
        for s in re_.sni:
            name = str(s).strip().lower().rstrip(".")
            if name:
                carriers.setdefault(name, []).append((re_.ip, re_.port, re_.proto))
    out: dict[str, list[str]] = {}
    for name, eps in carriers.items():
        if any(port in _STANDARD_TLS_PORTS for _ip, port, _proto in eps):
            continue
        out[name] = sorted(format_peer(ip, port, proto) for ip, port, proto in eps)
    return out


def _pcap_fp_provenance(
    ja4: set[str], ja4s: set[str], ja4x: set[str], cert_templates: frozenset[str] | set[str] = frozenset()
) -> dict[str, list[str]]:
    prov: dict[str, list[str]] = {}
    if ja4:
        prov["passive_ja4"] = sorted(ja4)[:16]
    if ja4s:
        prov["passive_ja4s"] = sorted(ja4s)[:16]
    if ja4x:
        prov["passive_ja4x"] = sorted(ja4x)[:16]
    if cert_templates:
        prov["passive_cert_templates"] = sorted(cert_templates)[:16]
    return prov


def _pcap_tls_enrichment(
    ja4s: set[str], ja4x: set[str], cert_templates: frozenset[str] | set[str] = frozenset()
) -> dict[str, object]:
    tls: dict[str, object] = {}
    if ja4s:
        ordered_s = sorted(ja4s)[:16]
        tls["ja4s"] = ordered_s[0]
        tls["ja4s_values"] = ordered_s
    if ja4x:
        ordered_x = sorted(ja4x)[:16]
        tls["ja4x"] = ordered_x[0]
        tls["ja4x_values"] = ordered_x
    if cert_templates:
        tls["cert_template_families"] = sorted(cert_templates)[:16]
    return tls


def _surviving_pcap_evidence(evs: list) -> Iterator[dict]:
    for ev in evs:
        if not isinstance(ev, dict):
            continue
        raw_scope = ev.get("scope")
        scope_val = raw_scope.value if isinstance(raw_scope, EvidenceScope) else raw_scope
        if (
            ev.get("location") != "pcap"
            or ev.get("source") == _UNATTRIBUTED_SOURCE
            or scope_val != EvidenceScope.CASE_EVIDENCE.value
        ):
            continue
        yield ev


def _raw_passive_cert_templates(ev: object) -> set[str]:
    prov = ev.get("provenance") if isinstance(ev, dict) and ev.get("location") == "pcap" else None
    if not isinstance(prov, dict):
        return set()
    return {v for v in (prov.get("passive_cert_templates") or []) if isinstance(v, str) and v}


def _surviving_passive_cert_templates(evs: list) -> set[str]:
    return {family for ev in _surviving_pcap_evidence(evs) for family in _raw_passive_cert_templates(ev)}


def to_report_leads(
    summary: PcapSummary,
    app_attr: dict[str, dict] | None = None,
    *,
    fp_app_attr: dict[str, dict] | None = None,
) -> list[Lead]:
    """把 pcap summary 转成 report 的 Lead（公网接入节点 IP + SNI/DNS 域名，source=runtime-pcap）。"""
    leads: list[Lead] = []
    seen: set[tuple[str, str]] = set()
    camouflage = sni_camouflage_carriers(summary)

    for re in _facade().remote_endpoints(summary):
        value = format_peer(re.ip, re.port, re.proto)
        masked = sorted(s for s in re.sni if str(s).strip().lower().rstrip(".") in camouflage)
        key = (_facade().LeadCategory.IP.value, value)
        if key in seen:
            continue
        seen.add(key)
        ja3 = ("，JA3=" + "/".join(sorted(re.ja3))) if re.ja3 else ""
        ja4 = ("，JA4=" + "/".join(sorted(re.ja4))) if re.ja4 else ""
        sni = ("，SNI=" + "/".join(sorted(re.sni))) if re.sni else ""
        quic = ("，QUIC=" + "/".join(sorted(re.quic_versions))) if re.quic_versions else ""
        if re.alpn:
            quic += "，ALPN=" + "/".join(sorted(re.alpn))
        if re.ip in _facade()._KNOWN_FANZHA:
            # 反诈拦截节点即便有双向载荷（拦截页会回数据）也非业务接入/落地机——标『无需调证』，
            # 不静默丢（仍留台账作拦截证据），但严禁当接入节点升"建议调证"、污染归因。
            advice, confidence = _facade().infra.ADVICE_SKIP, _facade().Confidence.HIGH
            notes = "反诈拦截节点（涉诈域名被拦后解析至此的拦截页）——非业务接入/落地机，排除，勿据此调证。"  # leak-scan: allow 原样搬迁的运行时输出文本
        elif re.has_payload:
            advice, confidence = _facade().infra.ADVICE_INVESTIGATE, _facade().Confidence.HIGH
            if re.state == _facade().STATE_ESTABLISHED:
                notes = "带外 pcap 实测接入节点（双向载荷=已通信后端）；凭此 IP 调证穿透真源站。"
            else:
                notes = "带外 pcap 观测到应用层载荷（单向，未见回程）；作接入节点调证。"
        else:
            advice, confidence = _facade().infra.ADVICE_REVIEW, _facade().Confidence.MEDIUM
            notes = (
                "带外 pcap 仅见连接尝试（SYN-only / 无双向载荷 / RST），待核——"
                "可能为 ClientCore 轮询/容灾池或背景噪音，勿当实测接入节点直接调证。"
            )
        if masked and advice != _facade().infra.ADVICE_SKIP:
            # ★域名是戏服，这个 IP 才是实体。非标端口上借用知名域名做 SNI，是自建协议在混入
            #   背景流量——它**加重**而非削弱本端点的可疑度，同时把调证方向钉死在本 IP:端口上：
            #   被冒充的那家公司与本案无关，向它发函是把无关方写成嫌疑方。
            notes += (
                f"★该连接以 {'、'.join(masked)} 的名义握手，但端口非标准 TLS 端口——"
                "SNI 系伪装、不代表运营方；调证对象是本 IP:端口（向其 IDC/云厂商调租户实名与访问日志），"
                "**不是**被冒充域名的运营方。伪装本身是自建协议混流的加重信号。"
            )
        lead_source = _endpoint_source(re.proto, re.ip, re.port, app_attr)
        lead_fp_denied = lead_source == _UNATTRIBUTED_SOURCE or (
            fp_app_attr is not None
            and runtime_evidence.is_denied(
                runtime_evidence.verdict_for_endpoint(fp_app_attr, re.proto, re.ip, re.port)
            )
        )
        leads.append(
            Lead(
                category=_facade().LeadCategory.IP,
                value=value,
                where_to_request=_IP_WHERE,
                confidence=confidence,
                advice=advice,
                source_refs=[
                    Evidence(
                        # 归因判定不属于目标应用时降为 runtime-derived，见 _endpoint_source。
                        source=lead_source,
                        location="pcap",
                        snippet=(
                            f"->{value} state={re.state} out={re.out_bytes}B in={re.in_bytes}B "
                            f"conns={re.connection_count} pkts={re.packets}{sni}{ja3}{ja4}{quic}"
                        )[:200],
                        observed_at=re.first_ts or None,  # 首包时间 → 观测时刻（0.0 视作未知留 None）
                        provenance=(
                            _pcap_fp_provenance(re.ja4, set(), set())
                            if lead_fp_denied
                            else _pcap_fp_provenance(re.ja4, re.ja4s, re.ja4x, re.cert_templates)
                        ),
                    )
                ],
                # 结构化回带，让 letters 能自己渲染警示——上面那段 notes 文案下游出口读不到。
                sni_masquerade=masked if advice != _facade().infra.ADVICE_SKIP else [],
                notes=notes,
            )
        )

    domains: dict[str, str] = {}
    domain_ts: dict[str, float] = {}  # SNI 域名 → 承载它的最早 flow 首包时间（DNS 域名无 per-query ts，留空）
    for f in summary.flows:
        for s in f.sni:
            domains.setdefault(s, "TLS SNI")
            if f.first_ts and (s not in domain_ts or f.first_ts < domain_ts[s]):
                domain_ts[s] = f.first_ts
    for q in summary.dns_queries:
        domains.setdefault(q, "DNS 查询")

    camouflage = sni_camouflage_carriers(summary)
    sni_carriers = _facade()._sni_carriers(summary)
    for dom, src in sorted(domains.items()):
        key = (_facade().LeadCategory.DOMAIN.value, dom)
        if key in seen:
            continue
        seen.add(key)
        try:
            advice, _reason = _facade().infra.classify_domain(dom)
        except Exception:  # noqa: BLE001 - 分级失败给默认
            advice = "建议调证"
        notes = f"带外 pcap 捕获（{src}）。"
        confidence = _facade().Confidence.HIGH
        carriers = camouflage.get(dom)
        base = advice or _facade().infra.ADVICE_INVESTIGATE
        # SNI 只出现在非标准 TLS 端口上 → 它证明不了这台机器归谁运营，降档待核。
        # ★只在判据链本判最高档时才记这笔抑制：base 本来就是最低档的（已知第三方基础设施）
        #   压了也没有意义，撤销时也不会因此升档，记上去只是给账本添噪。
        masq_note = (
            f"⚠ 该域名仅作为 SNI 出现在非标准 TLS 端口（{'、'.join(carriers)}）上。"
            "标准端口之外，ClientHello 里的 SNI 不构成「该域名运营方即此端点运营方」的证据——"
            "自建协议用知名域名做 SNI 混入背景流量是常见手法。"
            "★标的应是承载它的 IP:端口，不是该域名的运营方；如需以此域名为标的，先核实证书/Host 一致。"
        ) if carriers and base == _facade().infra.ADVICE_INVESTIGATE else ""
        lead = Lead(
            category=_facade().LeadCategory.DOMAIN,
            value=dom,
            where_to_request=_DOMAIN_WHERE,
            confidence=confidence,
            advice=base,
            base_advice=base,
            source_refs=[
                Evidence(
                    # 承载该 SNI 的连接全被判非目标应用时降档，见 _aggregate_source。
                    source=_aggregate_source(sni_carriers.get(dom), app_attr),
                    location="pcap",
                    snippet=f"{src}: {dom}",
                    observed_at=domain_ts.get(dom),  # SNI 域名带首包时间，DNS 域名留 None
                )
            ],
                # ★被冒用的域名，其 Lead 的标的**就是**被借用的那个名字——故填自身。
                #   与 IP 侧填「本连接借用了谁」方向相反，但字段语义一致：这条线索上出现的
                #   这些名字，其持有方与本次分析无关，不得作为文书的受文方。
                #
                #   为什么必须是结构化字段、而不是上面那段 notes：notes 在合并与出口两处都
                #   丢失。实测（1.4.0）——该域名同时被 core.leads._domain_lead 产出一条
                #   ``ADVICE_INVESTIGATE`` 的同键 Lead，合并时 notes 不搬运，于是报告里活下来
                #   的是没有任何警示的那条，letters 照单套打出指向被冒用服务的文书。
                #   merge_runtime_into_lead_dict 早已实现该字段的并集搬运，此前**只有 IP 侧
                #   填了它**，域名侧一直空着，那套搬运逻辑完全落空。
            sni_masquerade=[dom] if carriers else [],
            notes=notes,
        )
        if masq_note:
            _facade().apply_downgrade(lead, _facade().DOWNGRADE_SNI_MASQUERADE, masq_note)
        leads.append(lead)
    return leads


def to_runtime_endpoints(
    summary: PcapSummary,
    *,
    stats: dict[str, object] | None = None,
    app_attr: dict[str, dict] | None = None,
) -> list[Endpoint]:
    """把 pcap summary 转成 runtime_report 的 ``Endpoint``（公网接入节点 IP + SNI/DNS 域名，
    ``source=runtime-pcap``）——供 capture 把带外 pcap 的接入节点【自动并入】``runtime_report.endpoints``，
    随后经 merge → asn 富化 → infra 归属分级（Google/云 IP 自动判为第三方基础设施并在报告里折叠）。

    与 :func:`to_report_leads` 同源（同样只收 public dst IP + SNI/DNS 域名），但产 ``Endpoint`` 而非
    ``Lead``；**此处不做噪音判定**——IP 侧交下游 asn/infra 分级，域名侧的 OS/GMS/连通性噪音由调用方
    （capture）按 host 名单折叠。绝不抛（坏 summary 退化为空列表由调用方兜底）。
    """
    endpoints: list[Endpoint] = []
    seen: set[str] = set()
    dropped = 0
    intercept_dropped: list[str] = []
    remotes = _facade().remote_endpoints(summary)
    # ★本函数按**裸 IP** 折叠（同 IP 的后续端口直接 continue），故来源标签必须按该 IP 的
    #   全部端口聚合判定。若只看首个被迭代到的端口，同一 IP 的 :443 属目标、:9000 属他进程时，
    #   结论会随 flow 顺序摇摆——443 先出现就是 runtime-pcap、9000 先出现就是 runtime-derived。
    ip_carriers: dict[str, set[str]] = {}
    ip_ja4: dict[str, set[str]] = {}
    ip_ja4s: dict[str, set[str]] = {}
    ip_ja4x: dict[str, set[str]] = {}
    ip_cert_templates: dict[str, set[str]] = {}
    for re_ in remotes:
        ip_carriers.setdefault(re_.ip, set()).add(f"{re_.proto}/{re_.ip}:{re_.port}")
        if re_.ip not in _facade()._KNOWN_FANZHA and re_.has_payload:
            if re_.ja4:
                ip_ja4.setdefault(re_.ip, set()).update(re_.ja4)
            # 显式否定（非目标 UID）承载连接的服务端指纹不得混入目标归属（runtime-pcap）provenance 与 enrichment["tls"]。
            carrier_denied = runtime_evidence.is_denied(
                runtime_evidence.verdict_for_endpoint(app_attr, re_.proto, re_.ip, re_.port)
            )
            if not carrier_denied:
                if re_.ja4s:
                    ip_ja4s.setdefault(re_.ip, set()).update(re_.ja4s)
                if re_.ja4x:
                    ip_ja4x.setdefault(re_.ip, set()).update(re_.ja4x)
                if re_.cert_templates:
                    ip_cert_templates.setdefault(re_.ip, set()).update(re_.cert_templates)
    for re in remotes:
        # ★反诈拦截节点排除（Codex fengzhixin 案抓包交接 §6）：被拦截域名解析至此的拦截页，即便
        #   有双向载荷也非业务接入/落地机，绝不升为 runtime 端点（会污染归因）；仍在 pcap 台账留证。
        #
        # ★这条排除必须**可见**：它是全仓降噪纪律里唯一直接判「无需调证」的通道，而名单命中与否
        #   取决于一份人工维护的常量表。此前它与下面的「无载荷」共用一个计数、日志只提无载荷，
        #   于是「有个端点被当拦截节点吞了」在报告里完全看不出来。名单若哪天收错（某 IP 改作
        #   普通业务地址并被后端租用），静默丢弃会让人永远发现不了。
        if re.ip in _facade()._KNOWN_FANZHA:
            if re.ip not in intercept_dropped:
                intercept_dropped.append(re.ip)
            continue
        # ★自动并入护栏：无载荷（SYN-only/reset/仅握手）节点不升为主报告"公网 IP 建议调证"——
        # 下游 _ip_lead 对 pcap Endpoint 只按公私网给 advice、会绕过这里的态分级，故直接过滤；
        # 它们仍在 pcap 台账（to_report_leads）与原始 floor.pcap 中作"待核"，不静默丢弃。
        if not re.has_payload:
            dropped += 1
            continue
        if re.ip in seen:
            continue
        seen.add(re.ip)
        ip_ja4_set = ip_ja4.get(re.ip, set())
        ip_ja4s_set = ip_ja4s.get(re.ip, set())
        ip_ja4x_set = ip_ja4x.get(re.ip, set())
        ip_cert_templates_set = ip_cert_templates.get(re.ip, set())
        ip_ja4_sorted = sorted(ip_ja4_set)[:16]
        ja3 = ("，JA3=" + "/".join(sorted(re.ja3))) if re.ja3 else ""
        ja4 = ("，JA4=" + "/".join(ip_ja4_sorted)) if ip_ja4_sorted else ""
        sni = ("，SNI=" + "/".join(sorted(re.sni))) if re.sni else ""
        quic = ("，QUIC=" + "/".join(sorted(re.quic_versions))) if re.quic_versions else ""
        if re.alpn:
            quic += "，ALPN=" + "/".join(sorted(re.alpn))
        tls_enr = _pcap_tls_enrichment(ip_ja4s_set, ip_ja4x_set, ip_cert_templates_set)
        endpoints.append(
            _facade().Endpoint(
                value=re.ip,
                kind="ip",
                evidences=[
                    Evidence(
                        # 端点按裸 IP 折叠，故按该 IP 的全部端口聚合判定，见 _aggregate_source。
                        source=_aggregate_source(ip_carriers.get(re.ip), app_attr),
                        location="pcap",
                        snippet=(
                            f"->{format_peer(re.ip, re.port, re.proto)} state={re.state} "
                            f"out={re.out_bytes}B in={re.in_bytes}B pkts={re.packets}"
                            f"{sni}{ja3}{ja4}{quic}"
                        )[:200],
                        observed_at=re.first_ts or None,
                        provenance=_pcap_fp_provenance(ip_ja4_set, ip_ja4s_set, ip_ja4x_set, ip_cert_templates_set),
                    )
                ],
                enrichment={"tls": tls_enr} if tls_enr else {},
            )
        )
    if dropped:
        logger.info(
            "[pcap] 自动并入过滤无载荷接入节点 %d 个（SYN-only/连接尝试，留 pcap 台账作待核，不升'建议调证'）",
            dropped,
        )
    if intercept_dropped:
        logger.info(
            "[pcap] 自动并入排除已知反诈拦截节点 %d 个：%s（非业务接入/落地机，留 pcap 台账留证）",
            len(intercept_dropped), "、".join(intercept_dropped),
        )
    if stats is not None:
        # ★两类丢弃分开记：性质完全不同——「无载荷」是形态判据，「拦截节点」是名单判据。
        #   合在一起数就等于把后者藏进前者里。
        stats["no_payload_dropped"] = dropped
        stats["intercept_excluded"] = list(intercept_dropped)
    # SNI / DNS 域名端点（DNS 域名无 per-query ts，留 None）。
    domain_ts: dict[str, float] = {}
    domains: dict[str, str] = {}
    for f in summary.flows:
        for s in f.sni:
            domains.setdefault(s, "TLS SNI")
            if f.first_ts and (s not in domain_ts or f.first_ts < domain_ts[s]):
                domain_ts[s] = f.first_ts
    for q in summary.dns_queries:
        domains.setdefault(q, "DNS 查询")
    # ★伪装判定必须随端点一起走：域名端点并入主报告后，由 core.leads._domain_lead 重新产 Lead，
    #   而那个生产者只看得到 Endpoint 自身——它不知道这个名字是从哪个端口的握手里抠出来的，
    #   于是把被冒用的域名判成 ``ADVICE_INVESTIGATE``。实测（1.4.0）由此对两个知名服务各套打出
    #   一份文书；同批未并入 endpoints 的两个伪装域名反而因走不到这条路径而幸免——决定安全与否
    #   的竟是「有没有进 endpoints」这条与伪装判断毫不相干的分叉。
    camouflage = sni_camouflage_carriers(summary)
    sni_carriers = _facade()._sni_carriers(summary)
    for dom, src in sorted(domains.items()):
        if dom in seen:
            continue
        seen.add(dom)
        ep = _facade().Endpoint(
            value=dom,
            kind="domain",
            evidences=[
                Evidence(
                    # 与 to_report_leads 的域名 Lead 同一判据，见 _aggregate_source。
                    source=_aggregate_source(sni_carriers.get(dom), app_attr),
                    location="pcap",
                    snippet=f"{src}: {dom}",
                    observed_at=domain_ts.get(dom),
                )
            ],
        )
        carriers = camouflage.get(str(dom).strip().lower().rstrip("."))
        if carriers:
            ep.enrichment[_facade().SNI_MASQUERADE_KEY] = {"carriers": list(carriers)}
        endpoints.append(ep)
    return endpoints
