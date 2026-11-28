"""fxapk.dynamic._pcap_attribution — pcap 证据来源标签（按 UID 归因结论映射）。

由 :mod:`fxapk.dynamic.pcap_ingest` 拆出并原名再导出；行为与原实现一致。
只依赖叶子模块 ``runtime_evidence``，不会成环。
"""

from __future__ import annotations

from . import runtime_evidence

_SOURCE = "runtime-pcap"

#: 做过 UID 归因、且结论是「不属于目标应用」时改钉的来源。仍是 runtime*（``is_runtime_seen``
#: 不变、报告照常标"运行时出现"），但不在 :data:`fxapk.core.models.OBSERVED_CONTACT_SOURCES`
#: 里，故 ``is_runtime_contact`` 为假、不会渲染成"已抓到通信的确认 C2"。
#: 与 ``dynamic.merge._RUNTIME_DERIVED_SOURCE`` 同值同义——那边管的是合成/写串的来源，
#: 这边管的是**归因否定**的来源，两条降档通道汇到同一档。
_UNATTRIBUTED_SOURCE = "runtime-derived"


def _endpoint_source(proto: str, ip: str, port: object, app_attr: dict[str, dict] | None) -> str:
    """按 UID 归因结果决定该远端证据的来源标签。

    ★三态，不是两态——与 :func:`_attr_block` 同一条哲学（「没做归因」≠「做了归因、结论是否」）：

    - **没有归因表**（未采 socket 快照）→ 维持 ``runtime-pcap``。工具连这个问题都没问过，
      属信息缺失，不因缺信息反向降档，否则等于把"不知道"写成"不是"。
    - **有归因表但该远端不在其中** → 同上，维持原样。
    - **有归因表且明确判定 ``is_target_app`` 不为真** → 降为 ``runtime-derived``。
      这是**否定证据**，不是缺失：工具已经算出这条流不属于目标应用（unattributed / 属他进程 /
      仅 probable），此时若仍按 observed-contact 渲染，就是把别的应用的流量说成本样本实连。

    ★这条降档存在的理由（2026-08-12 实证）：同一次全设备抓包并入两个样本的报告后，
      工具已判 ``is_target_app=false`` 的流量在报告中仍显示为"已抓到通信的确认 C2"；
      同批次另有一处把 ``unattributed`` 的 17 个包写成"命中 0"，一处把 24 个端点里
      18 个 ``unattributed`` 的一律给了 contact。三次同源，根因都在**来源标签不带归因结论**。
    """
    # ★判据本身在 runtime_evidence（唯一真源），本函数只负责把 verdict 映射成来源标签。
    #   此前判据在这里与 capture 各写一份、靠注释同步——同一份 pcap 经不同路径得到相反结论。
    verdict = runtime_evidence.verdict_for_endpoint(app_attr, proto, ip, port)
    return _UNATTRIBUTED_SOURCE if runtime_evidence.is_denied(verdict) else _SOURCE


def _aggregate_source(carriers: set[str] | None, app_attr: dict[str, dict] | None) -> str:
    """按**一组**承载连接的归因结果，决定该证据的来源标签。

    用在两类被聚合的对象上：SNI 域名（承载 = 出现过该 SNI 的全部远端）与按裸 IP 折叠的端点
    （承载 = 该 IP 的全部端口）。与 :func:`_endpoint_source` 同为三态，只是判据从单个远端
    变成集合：

    - 无归因表 / 没有承载连接（DNS 查询名）→ 维持 ``runtime-pcap``。
    - 任一承载端点确属目标应用 → 维持。目标确实连过，哪怕别的进程也连了同一个名字/同一台机器。
    - 有承载端点未被归因（不在表内）→ 维持。缺信息不反向降档，同 :func:`_endpoint_source` 第 2 态。
    - 全部承载端点都被归因、且无一属目标 → 降为 ``runtime-derived``。

    ★域名不是归因表的键，但不能因此一概按无法归因处理：SNI 是**某条具体连接**里的字段，
      那条连接有 ``proto/ip:port``、查得到归因。此前域名侧固定钉 ``runtime-pcap``，
      于是同一条被判非目标的连接，IP 侧降了档、它的 SNI 域名却仍渲染成"已抓到通信"。
    ★按裸 IP 折叠的端点同理：只看首个被迭代到的端口，结论会随 flow 顺序摇摆。
    """
    # ★同上：量词在 runtime_evidence 里定义一次，这里只做 verdict → 来源标签的映射。
    verdict = runtime_evidence.verdict_for_carriers(app_attr, carriers or ())
    return _UNATTRIBUTED_SOURCE if runtime_evidence.is_denied(verdict) else _SOURCE
