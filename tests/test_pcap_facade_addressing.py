"""PB-2d：拆出的 ``_pcap_*`` 运行期经门面 ``fxapk.dynamic.pcap_ingest`` 取可打桩函数（早绑定变异 P2 / P3 原先存活或无对应测试）。"""

from __future__ import annotations

import pytest

from fxapk.dynamic import pcap_ingest


class _Called(Exception):
    pass


def _raise(*_a: object, **_k: object) -> object:
    raise _Called


def test_lead_projection_reads_remote_endpoints_through_the_facade(monkeypatch: pytest.MonkeyPatch) -> None:
    # 空 summary 上真实汇总没有端点；只有经门面取到打桩的汇总，才会产出这条公网接入节点线索。
    stub = pcap_ingest.RemoteEndpoint(
        ip="8.8.8.8", port=443, proto="tcp", out_bytes=10, in_bytes=10, state=pcap_ingest.STATE_ESTABLISHED
    )
    monkeypatch.setattr(pcap_ingest, "remote_endpoints", lambda _summary: [stub])
    leads = pcap_ingest.to_report_leads(pcap_ingest.PcapSummary())
    assert any("8.8.8.8" in lead.value for lead in leads)


def test_ledger_markdown_reads_lead_projection_through_the_facade(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_ingest, "to_report_leads", _raise)
    with pytest.raises(_Called):
        pcap_ingest.build_ledger_md(pcap_ingest.PcapSummary())


def test_hello_reassembler_pending_cap_follows_the_facade(monkeypatch: pytest.MonkeyPatch) -> None:
    # 握手与 DNS 重组共用门面上的 _MAX_PENDING：打桩须对 ClientHello 重组器同样生效。
    monkeypatch.setattr(pcap_ingest, "_MAX_PENDING", 1)
    asm = pcap_ingest._HelloReassembler()
    anchor = b"\x16\x03\x01" + (2000).to_bytes(2, "big") + b"\x01" + b"\x00" * 12
    for i in range(3):
        asm.feed((f"10.0.0.{i}", 50000, "192.0.2.1", 443), 1000, anchor, len(anchor))
    assert len(asm.pending) == 1
