"""fxapk.dynamic._capture_quality — capture 业务证据质量构建（纯搬移，经 ``fxapk.dynamic.capture`` 再导出）。"""

from __future__ import annotations

import logging
from typing import Any

from fxapk.core.closure import evaluate_capture_quality
from fxapk.core.models import Endpoint
from fxapk.dynamic import pcap_ingest

logger = logging.getLogger("fxapk.dynamic.capture")


def _build_capture_quality(
    floor_summary: pcap_ingest.PcapSummary | None,
    mitm_endpoints: list[Endpoint],
    pcap_app_attr: dict[str, Any],
    *,
    channel_ready: bool,
    runtime_variant: str = "original-runtime",
) -> dict[str, object]:
    """Build strict business-evidence quality without changing capture step semantics.

    ★P0-a：``runtime_variant`` 必须随 raw 一并传进 :func:`evaluate_capture_quality`——闭环门读的是
    ``report.meta['capture_quality']``（``_capture_meta`` 的**第一顺位**），只把 variant 放进
    ``capture_signals``（第三顺位）在真采集路径下永远读不到，那道 modified 封顶守卫就成了空接线。
    """
    raw_flows = getattr(floor_summary, "flows", []) if floor_summary is not None else []
    flows = raw_flows if isinstance(raw_flows, list) else []
    packet_count = sum(max(0, int(getattr(flow, "packets", 0) or 0)) for flow in flows)
    business_keys: set[str] = set()
    #: business_keys 的子集：双向均有应用层载荷（``STATE_ESTABLISHED``）。
    #: 「App 发出了字节」与「对端回了字节」是两件事，只有后者成立才谈得上"与后端通信过"。
    established_keys: set[str] = set()
    intercept_observed = False
    infra_excluded = 0
    #: 归因到目标 App 的对端的 IP 与 SNI —— 用来判断某个 mitm 端点是不是同一个目标端点。
    #: 代理是**整机**级的（adb 全局代理），抓到的流量不都属于目标 App。
    sni_by_key: dict[str, set[str]] = {}
    if floor_summary is not None:
        try:
            remotes = pcap_ingest.remote_endpoints(floor_summary)
        except Exception:  # noqa: BLE001 - quality must not break capture on a degraded parser result
            logger.exception("[capture] 无法从 floor 摘要计算业务流量质量")
            remotes = []
        for remote in remotes:
            if pcap_ingest.is_known_intercept_ip(remote.ip):
                intercept_observed = True
                continue
            if pcap_ingest.is_infrastructure_endpoint(remote.ip, remote.port):
                # 公共解析器上的 DNS query：App 在解析域名而已，不是业务通信。实测每份样本各数条
                # （223.5.5.5 / 114.114.114.114 / 119.29.29.29，均仅出站 ~6KB、入站 0B）被
                # 计为业务候选，把"动态未闭环"写成了 complete。
                infra_excluded += 1
                continue
            if bool(getattr(remote, "has_payload", False)) or bool(getattr(remote, "sni", set())):
                # A2：键含 proto 族，对齐 pcap_app_attr 的 "proto/ip:port"——否则 target_count 恒 0
                #   （落盘 runtime_report.json 的 pre-merge quality 块误判 partial；Fable 复审 LOW-MED）。
                key = f"{remote.proto}/{remote.ip}:{remote.port}"
                business_keys.add(key)
                sni_by_key.setdefault(key, set()).update(
                    str(s).lower().rstrip(".") for s in (getattr(remote, "sni", None) or ())
                )
                if getattr(remote, "state", "") == pcap_ingest.STATE_ESTABLISHED:
                    established_keys.add(key)

    def _target_attributed(keys: set[str]) -> int:
        return sum(
            1
            for key in keys
            if isinstance(pcap_app_attr.get(key), dict)
            and pcap_app_attr[key].get("is_target_app") is True
        )

    target_count = _target_attributed(business_keys)

    def _is_target_key(key: str) -> bool:
        attr = pcap_app_attr.get(key)
        return isinstance(attr, dict) and attr.get("is_target_app") is True

    #: 归因到目标 App 的对端 —— mitm 端点靠它反查自己属不属于目标。
    #: ★IP 侧带端口：同一个公网 IP 上跑着不同服务是常态（共享 CDN 边缘、大云入口）。只比 IP，
    #:   「目标 App 直连 1.2.3.4:9000」与「别的 App 经代理访问 1.2.3.4:443」就成了同一个端点。
    attributed_ip_ports = {
        key.split("/", 1)[-1] for key in business_keys if _is_target_key(key)
    }
    attributed_hosts = {
        host for key in business_keys if _is_target_key(key) for host in sni_by_key.get(key, ())
    }

    def _mitm_is_target(ep: Endpoint) -> bool:
        """该 mitm 端点能否对上一个**已归因到目标 App** 的 floor 端点。

        ★这是一座桥，不是一份归因证据：mitm 侧结构上拿不到进程身份（代理是整机级的），
          能比对的只有对端标识。收紧到 ip:port / SNI 之后，剩余的不确定性是「目标 App 与
          另一个 App 在同一采集窗口内接触了同一个 ip:port」——共享 CDN 上仍然可能发生。
          故它只作为 floor 侧的补强，且要求 mitm 这边确实完成了一次往返（见 _mitm_has_response）。
        """
        if ep.kind == "ip":
            return bool(_mitm_ip_ports(ep) & attributed_ip_ports)
        if ep.kind == "domain":
            return ep.value.lower().rstrip(".") in attributed_hosts
        return False

    def _mitm_ip_ports(ep: Endpoint) -> set[str]:
        """该 mitm IP 端点实连过的 ``ip:port`` 集合（由 _collect_flow_endpoints 记录）。

        缺失（旧 runtime_report / 别的产出路径）→ 空集，即不参与桥接：宁可少判一次闭环，
        不可凭一个只对上 IP 的巧合判 complete。
        """
        rt = ep.enrichment.get("runtime")
        peers = rt.get("mitm_peers") if isinstance(rt, dict) else None
        return {str(p) for p in peers} if isinstance(peers, (list, set, tuple)) else set()

    def _mitm_has_response(ep: Endpoint) -> bool:
        """该 mitm 端点是否**确实收到过响应**。

        ★mitmproxy 的 HTTPFlow 只要有请求就存在，``flow.response`` 可以是 None（后端沉默、
          连接被重置、采集在响应到达前结束）；tshark 的明文 HTTP 与 TLS 解密两路更是只抽请求
          （过滤器就是 ``http.request``）。此前把「有 mitm 端点」直接当成「完成了一次请求-响应」，
          于是"目标 App 发出去、没人应"照样被计成双向载荷、闭环判 complete。
        """
        rt = ep.enrichment.get("runtime")
        return bool(rt.get("mitm_response_seen")) if isinstance(rt, dict) else False

    # 双向证据分两侧记账，**不互相填补**：
    #   floor 侧 —— 归因到目标 App 且双向有载荷的对端；
    #   mitm 侧 —— 经代理拿到的完整请求-响应。
    # ★★ 代理是**整机**级的（adb 全局代理把全设备流量都回流 mitmproxy），所以「有 mitm 端点」
    #    绝不等于「目标 App 有双向通信」——那可能是系统连通性检查或别的 App。此前
    #    `floor_bidir or len(mitm)`、以及后来改成的 `floor_bidir + len(mitm)`，都让
    #    「目标 App 只有单向 floor 流量」+「任意无关 mitm 端点」凑出了 complete：
    #    两个计数各自都不足以支撑闭环，相加/回退不该突然够。
    #    真正要问的是「**同一个端点**上既归因到目标、又有双向载荷」，故单列
    #    ``bidirectional_target_count`` 供门控消费；旧的合计值仅保留作分侧可见性。
    #    ★mitm 侧还必须**确实有响应**：HTTPFlow 有请求就存在，响应可以是 None；tshark 的
    #    明文与解密两路更是只抽请求。「有 mitm 端点」≠「完成了一次往返」——不校验就等于把
    #    "目标 App 发出去、后端沉默"写成双向通信，与上面那个洞同类，只是换了一侧。
    floor_bidirectional = _target_attributed(established_keys)
    mitm_bidirectional = len(mitm_endpoints)
    mitm_attr_bidirectional = sum(
        1 for ep in mitm_endpoints if _mitm_is_target(ep) and _mitm_has_response(ep)
    )
    bidirectional_count = floor_bidirectional + mitm_bidirectional
    bidirectional_target_count = floor_bidirectional + mitm_attr_bidirectional
    raw = {
        # ★P0-a：随 quality 一并落盘，使闭环门（读 meta['capture_quality']）能看到本轮是否为诱导轮。
        "runtime_variant": runtime_variant,
        "channel_ready": channel_ready,
        "pcap_valid": packet_count > 0,
        "packet_count": packet_count,
        "business_candidate_count": max(
            len(business_keys),
            0 if intercept_observed and not business_keys else len(mitm_endpoints),
        ),
        "target_attributed_count": target_count,
        # ★门控消费这一个：同一端点上既归因到目标 App、又有双向载荷。
        "bidirectional_target_count": bidirectional_target_count,
        "bidirectional_business_count": bidirectional_count,
        # 分侧计数：让"双向证据来自 floor 实测还是 mitm 代理"在报告里可分辨。
        "bidirectional_floor_count": floor_bidirectional,
        "bidirectional_mitm_count": mitm_bidirectional,
        # mitm 侧能对上目标端点的那部分（其余是整机代理抓到的旁人流量）。
        "bidirectional_mitm_attributed_count": mitm_attr_bidirectional,
        "infrastructure_excluded_count": infra_excluded,
        # floor 解析状态入结构化质量：让 closure/case-close 区分「解析/采集失败」与「真实零业务流量」
        # （二者都空 flows，但前者要重抓、后者是真无业务流量）。None=无 floor pcap。
        "floor_parse_status": getattr(floor_summary, "parse_status", "ok") if floor_summary is not None else "absent",
    }
    return evaluate_capture_quality(raw)
