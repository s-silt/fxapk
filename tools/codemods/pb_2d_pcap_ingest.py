"""PB-2d：``fxapk/dynamic/pcap_ingest.py`` 门面瘦身。在基准提交上运行可重现同一份改动：

    python tools/codemods/pb_2d_pcap_ingest.py

留在门面：数据类型（``Flow``、``DnsRecord``、``ConnObs``、``RemoteEndpoint``、``PcapSummary``）、pcap 解析入口与逐帧处理、
``_ip_public``（拆出模块运行期经门面取）、写 ``meta`` 的台账读写（``_ATTRIBUTION_LEDGER_KEY``、
``_load_attribution_ledger``、``_update_attribution_ledger``：META_WRITE_OWNER 声明写入方为本模块，契约测试按
源文件核对）、被打桩的台账上限 ``_MAX_ATTRIBUTION_LEDGER_FINGERPRINTS``、握手与 DNS
重组共用的 ``_MAX_PENDING`` / ``_MAX_DONE`` / ``_MAX_OOO_CHUNKS`` 以及报告合并各段。拆出模块运行期经门面取属性。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "codemods"))

from _phase_b_split import SplitPlan, run, write  # noqa: E402

#: 对 ``fxapk.dynamic.pcap_ingest`` 打桩或经它取用的名字（按 AST 在 tests/、fxapk/、plugins/ 中收集），
#: 以及测试里与顶层名相同的字符串常量。
PATCHED = frozenset({
    'ISOLATION_MIN_CAPTURE_BYTES', 'MAX_CAPTURE_BYTES', 'Path', '_MAX_ATTRIBUTION_LEDGER_FINGERPRINTS', '_ip_public', '_ja4_observed_from_hs', 'build_ledger_md', 'is_known_intercept_ip', 'ja4_from_observed_client_hello', 'merge_into_report_json', 'parse_pcap', 'parse_pcap_bytes', 'remote_endpoints', 'to_report_leads',
    'META_WRITE_CATEGORIES', 'META_WRITE_KEYS', 'META_WRITE_OWNER', 'to_runtime_endpoints',
    # 测试经门面取用、但不是本模块定义的名字（导入），门面须保留。
    "LeadCategory", "_KNOWN_FANZHA", "_iter_frames", "_strip_link", "is_infrastructure_endpoint",
    # 握手 / DNS 重组共用的上限：门面打桩须对所有重组器同时生效（原单文件里同一个全局）。
    "_MAX_PENDING", "_MAX_DONE", "_MAX_OOO_CHUNKS",
    # 原计划要求保留全量符号门面：门面不再自用的导入也保留为属性。
    "Confidence", "DOWNGRADE_SNI_MASQUERADE", "Endpoint", "SNI_MASQUERADE_KEY", "apply_downgrade", "infra", "math",
    "socket",
})

TARGETS = {
    "_pcap_tls_quic": (
        "TLS / QUIC：ClientHello 与服务端握手重组、JA3 / JA4 指纹、QUIC Initial 解密（自 ``fxapk.dynamic.pcap_ingest`` 拆出）。",
        (
            "_MAX_QUIC_CIDS", "_QUIC_KNOWN_VERSIONS", "_is_quic_version", "_parse_quic_long_header", "_ingest_quic",
            "_QUIC_INITIAL_SALT", "_MAX_QUIC_CRYPTO", "_MAX_QUIC_PENDING", "_MAX_QUIC_DONE", "_MAX_QUIC_KEYS",
            "_quic_crypto_available", "_read_quic_varint", "_quic_derive_initial_keys", "_quic_client_initial_keys",
            "_quic_server_initial_keys", "_quic_try_decrypt", "_parse_quic_v1_initial_header", "_decrypt_quic_initial",
            "_decrypt_quic_server_initial", "_collect_crypto_frames", "_QuicCryptoState", "_QuicCryptoReassembler",
            "_QuicDecryptor", "_ingest_quic_initial",
            "_u16_list", "_parse_sni_ext", "_ja3", "_parse_alpn_ext", "_parse_hs_client_hello", "_parse_client_hello",
            "_ja4_alpn_strict", "_ja4_sni_valid", "_ja4_observed_from_hs", "_ja4_from_tls_record",
            "_MAX_HELLO_BUF", "_MAX_STITCH_PKTS", "_ANCHOR_MAX_PAYLOAD",
            "_HelloState", "_HelloReassembler", "_MAX_SERVER_HS_BUF", "_ServerHsState", "_ServerHandshakeReassembler",
        ),
    ),
    "_pcap_dns": (
        "DNS：UDP / TCP DNS 报文重组与解析（自 ``fxapk.dynamic.pcap_ingest`` 拆出）。",
        (
            "_MAX_TCP_DNS_PER_SEGMENT", "_MAX_TCP_DNS_MSG_LEN", "_MAX_TCP_DNS_BUF", "_MAX_TCP_DNS_STITCH_PKTS",
            "_MAX_TCP_DNS_MSGS_PER_FLOW", "_iter_tcp_dns_messages", "_TcpDnsState", "_TcpDnsReassembler",
            "_parse_dns_qname", "_read_name", "_decode_rdata", "_parse_dns",
        ),
    ),
    "_pcap_flows": (
        "流与端点：连接状态判定、远端端点汇总与线索 / 运行时端点投影（自 ``fxapk.dynamic.pcap_ingest`` 拆出；"
        "``_ip_public`` 经门面取）。",
        (
            "_IP_WHERE", "_DOMAIN_WHERE", "_classify_state", "remote_endpoints", "_STANDARD_TLS_PORTS", "format_peer",
            "sni_camouflage_carriers", "_pcap_fp_provenance", "_pcap_tls_enrichment", "to_report_leads",
            "to_runtime_endpoints",
        ),
    ),
    "_pcap_ledger": (
        "归属台账：台账读写与清洗、库存归属投影、Markdown / dict 台账导出（自 ``fxapk.dynamic.pcap_ingest`` 拆出）。",
        (
            "_ATTRIBUTION_LEDGER_VERSION",
            "_MAX_LEDGER_ATTRIBUTION_LENGTH", "_ATTRIBUTION_RUNTIME_KEYS", "_AttributionLedgerRejected",
            "_safe_ledger_verdict", "_parse_carrier", "_carrier_ip", "_carrier_set_target_flag", "_canonical_ip_text",
            "_sanitize_ledger_capture",
            "_apply_inventory_attribution_projection", "_sni_carriers",
            "_MD_SPECIAL_CHARS", "_md_escape", "is_attribution_denied", "_attribution_mark", "build_ledger_md",
            "_rd12_ledger_review", "to_ledger_dict",
        ),
    ),
}

# 搬到新文件后成为新增行，被 leak-scan --strict 拦下的语境词：注释与文档串只改措辞；
# 运行时输出文本保持原样，只加行内放行注释（改字面会改变报告内容）。
TEXT_EDITS = {
    "fxapk.dynamic._pcap_flows": (
        ("白名单挡不住：团伙下次换个域名", "白名单挡不住：对方下次换个域名"),  # leak-scan: allow 引用待替换的原文
        ("交接 §6）：涉诈域名被拦后解析至此的拦截页，即便",  # leak-scan: allow 引用待替换的原文
         "交接 §6）：被拦截域名解析至此的拦截页，即便"),
        ('非业务接入/落地机，排除，勿据此调证。"\n',
         '非业务接入/落地机，排除，勿据此调证。"  # leak-scan: allow 原样搬迁的运行时输出文本\n'),
    ),
    "fxapk.dynamic._pcap_ledger": (
        ('即穿透真源站的调证锚点。",\n',
         '即穿透真源站的调证锚点。",  # leak-scan: allow 原样搬迁的运行时输出文本\n'),
    ),
}

PLAN = SplitPlan(
    facade_path=ROOT / "fxapk" / "dynamic" / "pcap_ingest.py",
    facade_module="fxapk.dynamic.pcap_ingest",
    targets=TARGETS,
    patched=PATCHED,
    text_edits=TEXT_EDITS,
)

if __name__ == "__main__":
    for path in write(PLAN, run(PLAN)):
        print(path.relative_to(ROOT).as_posix())
