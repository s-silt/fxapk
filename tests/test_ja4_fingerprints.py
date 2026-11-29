import logging
import socket
import struct

from fxapk.dynamic import pcap_ingest
from fxapk.dynamic._pcap_wire import ja4_from_observed_client_hello
from fxapk.core import corpus
from fxapk.core.corpus import shared_ja4_sightings
from fxapk.network.fingerprints import TlsClientHelloFields, ja4_client


def _fields(**kw):
    base = dict(
        transport="tcp",
        legacy_version=0x0303,
        supported_versions=(0x1A1A, 0x0304, 0x0303),
        cipher_suites=(0x0A0A, 0x1301, 0x1302),
        extensions=(0x2A2A, 0x0000, 0x0010, 0x002B, 0x000D),
        signature_algorithms=(0x0403, 0x0804),
        alpn_protocols=(b"h2", b"http/1.1"),
        complete=True,
    )
    base.update(kw)
    return TlsClientHelloFields(**base)


def test_synthetic_vector_structure_and_grease_ignored():
    fp = ja4_client(_fields())
    a, b, c = fp.split("_")
    assert a == "t13d0204h2"
    assert len(b) == 12 and len(c) == 12
    # GREASE 与顺序不影响 b/c
    fp2 = ja4_client(_fields(cipher_suites=(0x1302, 0x1301), extensions=(0x002B, 0x0010, 0x000D, 0x0000)))
    assert fp2 == fp


def test_incomplete_or_ambiguous_yields_none():
    assert ja4_client(_fields(complete=False)) is None
    assert ja4_client(_fields(extensions=(0x0000, 0x0000, 0x002B, 0x0010))) is None
    assert ja4_client(_fields(cipher_suites=(0x10000,))) is None
    assert ja4_from_observed_client_hello({"transport": "tcp", "complete": True}) is None


def test_no_sni_no_alpn_empty_ciphers():
    fp = ja4_client(_fields(supported_versions=(), cipher_suites=(), extensions=(), alpn_protocols=(), signature_algorithms=()))
    assert fp == "t12i000000_000000000000_000000000000"


def test_ja4_sightings_suppress_repeated_and_default():
    fp = ja4_client(_fields())
    other = ja4_client(_fields(alpn_protocols=()))
    obs = [{"case": "c1", "sample": "s1", "ja4": fp, "complete": True}] * 4  # 仅同样本重复
    obs += [{"case": f"c{i}", "sample": f"s{i}", "ja4": other, "complete": True} for i in range(7)]  # 常见
    obs += [
        {"case": "c1", "sample": "a", "ja4": fp, "complete": True, "stack_label": "OkHttp"},
        {"case": "c2", "sample": "b", "ja4": fp, "complete": True},
    ]
    assert shared_ja4_sightings(obs) == []


def test_ja4_sightings_distinct_weak_overlap():
    fp = ja4_client(_fields())
    obs = [
        {"case": "c2", "sample": "b", "ja4": fp, "complete": True},
        {"case": "c1", "sample": "a", "ja4": fp, "complete": True},
        {"case": "c1", "sample": "x", "ja4": "t13d_bogus", "complete": True},
        {"case": "c3", "sample": "y", "ja4": fp, "complete": False},
    ]
    assert shared_ja4_sightings(obs) == [
        {"ja4": fp, "cases": ["c1", "c2"], "samples": ["a", "b"], "strength": "weak", "meaning": "descriptive_compatibility_only"}
    ]


def test_ja4_sightings_rejects_newline_unicode_unsafe_ids_and_over_cap():
    fp = ja4_client(_fields())
    unicode_fp = fp[:4] + "٠٢٠٤" + fp[8:]
    bad = [
        {"case": "c1", "sample": "a", "ja4": fp + "\n", "complete": True},
        {"case": "c2", "sample": "b", "ja4": fp + "\n", "complete": True},
        {"case": "c1", "sample": "a", "ja4": unicode_fp, "complete": True},
        {"case": "c2", "sample": "b", "ja4": unicode_fp, "complete": True},
        {"case": "/tmp/c1", "sample": "a", "ja4": fp, "complete": True},
        {"case": "https://example.com/c2", "sample": "b", "ja4": fp, "complete": True},
        {"case": "c3", "sample": "user@example.com", "ja4": fp, "complete": True},
    ]
    assert shared_ja4_sightings(bad) == []
    over_cap = [
        {"case": "c1", "sample": "a", "ja4": fp, "complete": True},
        {"case": "c2", "sample": "b", "ja4": fp, "complete": True},
    ] + [{"case": "c3", "sample": "c", "ja4": fp, "complete": False}] * 9999
    assert shared_ja4_sightings(over_cap) == []


def _eth(payload: bytes) -> bytes:
    return b"\x11\x22\x33\x44\x55\x66\xaa\xbb\xcc\xdd\xee\xff\x08\x00" + payload


def _ipv4(payload: bytes, src: str, dst: str) -> bytes:
    hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, 6, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return hdr + payload


def _tcp(payload: bytes, sport: int, dport: int, seq: int = 1000, flags: int = 0x18) -> bytes:
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, (5 << 4), flags, 65535, 0, 0)
    return hdr + payload


def _pcap(packets: list[bytes]) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, pkt in enumerate(packets):
        out += struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt)) + pkt
    return out


def _ext(et: int, body: bytes) -> bytes:
    return struct.pack("!HH", et, len(body)) + body


def _sni_ext(host: str) -> bytes:
    raw = host.encode("ascii")
    entry = b"\x00" + struct.pack("!H", len(raw)) + raw
    return _ext(0x0000, struct.pack("!H", len(entry)) + entry)


def _alpn_ext(protos: tuple[bytes, ...]) -> bytes:
    items = b"".join(struct.pack("!B", len(p)) + p for p in protos)
    return _ext(0x0010, struct.pack("!H", len(items)) + items)


def _supported_versions_ext(versions: tuple[int, ...]) -> bytes:
    items = b"".join(struct.pack("!H", v) for v in versions)
    return _ext(0x002B, struct.pack("!B", len(items)) + items)


def _sigalgs_ext(algs: tuple[int, ...]) -> bytes:
    items = b"".join(struct.pack("!H", a) for a in algs)
    return _ext(0x000D, struct.pack("!H", len(items)) + items)


def _build_ch_handshake(
    *,
    legacy_version: int = 0x0303,
    ciphers: tuple[int, ...] = (0x0A0A, 0x1301, 0x1302),
    exts: list[bytes] | None = None,
    declared_hs_len: int | None = None,
) -> bytes:
    if exts is None:
        exts = [
            _ext(0x2A2A, b""),
            _sni_ext("app.example.com"),
            _alpn_ext((b"h2", b"http/1.1")),
            _supported_versions_ext((0x1A1A, 0x0304, 0x0303)),
            _sigalgs_ext((0x0403, 0x0804)),
        ]
    cs_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    ext_bytes = b"".join(exts)
    body = (
        struct.pack("!H", legacy_version)
        + b"\x00" * 32
        + b"\x00"
        + struct.pack("!H", len(cs_bytes)) + cs_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(ext_bytes)) + ext_bytes
    )
    hs_len = len(body) if declared_hs_len is None else declared_hs_len
    return b"\x01" + struct.pack("!I", hs_len)[1:] + body


def _tls_record(payload: bytes, ver: bytes = b"\x03\x01", rec_len: int | None = None) -> bytes:
    ln = len(payload) if rec_len is None else rec_len
    return b"\x16" + ver + struct.pack("!H", ln) + payload


def _pcap_for_records(segments: list[tuple[int, bytes]], dst: str = "100.64.0.9") -> bytes:
    pkts = [_eth(_ipv4(_tcp(seg, 50000, 443, seq=seq), "10.0.0.2", dst)) for seq, seg in segments]
    return _pcap(pkts)


def test_passive_pcap_to_ledger_surfaces_canonical_ja4():
    expected = ja4_client(_fields())
    rec = _tls_record(_build_ch_handshake())
    summary = pcap_ingest.parse_pcap_bytes(_pcap_for_records([(1000, rec)]))
    assert summary.parse_status == "ok"
    assert len(summary.flows) == 1
    assert summary.flows[0].sni == {"app.example.com"}
    assert summary.flows[0].ja3
    assert summary.flows[0].ja4 == {expected}

    ledger = pcap_ingest.to_ledger_dict(summary)
    assert len(ledger["remote_endpoints"]) == 1
    ep = ledger["remote_endpoints"][0]
    assert ep["ip"] == "100.64.0.9"
    assert ep["sni"] == ["app.example.com"]
    assert ep["ja4"] == [expected]


def test_passive_pcap_split_client_hello_reassembly_surfaces_ja4():
    expected = ja4_client(_fields())
    rec = _tls_record(_build_ch_handshake())
    cut = 40
    summary = pcap_ingest.parse_pcap_bytes(_pcap_for_records([(1000, rec[:cut]), (1000 + cut, rec[cut:])]))
    assert summary.parse_status == "ok"
    ledger = pcap_ingest.to_ledger_dict(summary)
    assert ledger["remote_endpoints"][0]["ja4"] == [expected]
    assert ledger["remote_endpoints"][0]["sni"] == ["app.example.com"]


def test_passive_pcap_incomplete_client_hello_omits_ja4():
    # 1) 合法捕获记录承载的 TLS record 自身长度完整，但内部 ClientHello handshake 声明未完
    hs = _build_ch_handshake()
    hs_incomplete = _build_ch_handshake(declared_hs_len=len(hs) + 16)
    rec_incomplete_hs = _tls_record(hs_incomplete)
    s1 = pcap_ingest.parse_pcap_bytes(_pcap_for_records([(1000, rec_incomplete_hs)], dst="100.64.0.10"))
    assert s1.parse_status == "ok"
    led1 = pcap_ingest.to_ledger_dict(s1)
    assert led1["remote_endpoints"][0]["ja4"] == []

    # 2) 合法捕获记录只含半截 TLS record（无续段）→ 可捞 SNI，但 JA4 必须缺席
    rec_full = _tls_record(hs)
    s2 = pcap_ingest.parse_pcap_bytes(_pcap_for_records([(1000, rec_full[:-12])], dst="100.64.0.11"))
    assert s2.parse_status == "ok"
    led2 = pcap_ingest.to_ledger_dict(s2)
    assert led2["remote_endpoints"][0]["ja4"] == []


def test_strict_ja4_rejects_duplicate_ext_empty_sigalgs_malformed_sni_and_bad_record_hdr():
    base_exts = [
        _sni_ext("app.example.com"),
        _alpn_ext((b"h2",)),
        _supported_versions_ext((0x0304,)),
        _sigalgs_ext((0x0403,)),
    ]
    bad_records = [
        # 重复扩展
        _tls_record(_build_ch_handshake(exts=base_exts + [_ext(0x0015, b"\x00"), _ext(0x0015, b"\x00")])),
        # 空 signature_algorithms 列表
        _tls_record(_build_ch_handshake(exts=[_sni_ext("app.example.com"), _supported_versions_ext((0x0304,)), _ext(0x000D, b"\x00\x00")])),
        # 畸形 SNI（空体 / 截断 / 非 host_name / IP 字面量）——绝不据此推断 'd'
        _tls_record(_build_ch_handshake(exts=[_ext(0x0000, b""), _supported_versions_ext((0x0304,))])),
        _tls_record(_build_ch_handshake(exts=[_ext(0x0000, b"\x00\x05\x00\x00\x09abc"), _supported_versions_ext((0x0304,))])),
        _tls_record(_build_ch_handshake(exts=[_ext(0x0000, b"\x00\x05\x01\x00\x02ab"), _supported_versions_ext((0x0304,))])),
        _tls_record(_build_ch_handshake(exts=[_sni_ext("198.51.100.1"), _supported_versions_ext((0x0304,))])),
        # 非法 TLS record 头版本（0x0400 / 0x0304）
        _tls_record(_build_ch_handshake(exts=base_exts), ver=b"\x04\x00"),
        _tls_record(_build_ch_handshake(exts=base_exts), ver=b"\x03\x04"),
    ]
    for idx, rec in enumerate(bad_records):
        summary = pcap_ingest.parse_pcap_bytes(_pcap_for_records([(1000, rec)], dst=f"100.64.0.{20 + idx}"))
        assert summary.parse_status == "ok"
        ledger = pcap_ingest.to_ledger_dict(summary)
        assert ledger["remote_endpoints"][0]["ja4"] == [], f"case {idx} should not emit JA4"

    # 存量 SNI/JA3 不受非法 record 版本收紧影响
    legacy_summary = pcap_ingest.parse_pcap_bytes(_pcap_for_records([(1000, bad_records[-1])], dst="100.64.0.99"))
    assert legacy_summary.flows[0].sni == {"app.example.com"}
    assert legacy_summary.flows[0].ja3
    assert legacy_summary.flows[0].ja4 == set()


def test_passive_pcap_to_corpus_shared_ja4_end_to_end():
    expected = ja4_client(_fields())
    rec = _tls_record(_build_ch_handshake())
    summary = pcap_ingest.parse_pcap_bytes(_pcap_for_records([(1000, rec)]))
    runtime_eps = pcap_ingest.to_runtime_endpoints(summary)
    assert any(ep.evidences and ep.evidences[0].provenance.get("passive_ja4") == [expected] for ep in runtime_eps)

    def _serialize_endpoints(scope: str | None) -> list[dict]:
        rows: list[dict] = []
        for ep in runtime_eps:
            evs: list[dict] = []
            for ev in ep.evidences:
                item: dict[str, object] = {
                    "source": ev.source,
                    "location": ev.location,
                    "snippet": ev.snippet,
                    "observed_at": ev.observed_at,
                    "provenance": dict(ev.provenance),
                }
                if scope is not None:
                    item["scope"] = scope
                evs.append(item)
            rows.append({"value": ep.value, "kind": ep.kind, "evidences": evs})
        return rows

    sha1 = "1" * 64
    sha2 = "2" * 64
    case_eps = _serialize_endpoints("case_evidence")
    row1 = corpus.manifest_entry({"meta": {"sample_sha256": sha1}, "endpoints": case_eps}, case_id="case_1")
    row2 = corpus.manifest_entry({"meta": {"sample_sha256": sha2}, "endpoints": case_eps}, case_id="case_2")
    assert row1["passive_ja4"] == [expected]
    assert row2["passive_ja4"] == [expected]
    assert corpus.shared_ja4_from_entries([row1, row2]) == [
        {
            "ja4": expected,
            "cases": ["case_1", "case_2"],
            "samples": [sha1, sha2],
            "strength": "weak",
            "meaning": "descriptive_compatibility_only",
        }
    ]

    row_batch = corpus.manifest_entry(
        {"meta": {"sample_sha256": sha2}, "endpoints": _serialize_endpoints("batch_reference")},
        case_id="case_2",
    )
    row_missing = corpus.manifest_entry(
        {"meta": {"sample_sha256": sha2}, "endpoints": _serialize_endpoints(None)},
        case_id="case_2",
    )
    row_malformed_ep = corpus.manifest_entry(
        {"meta": {"sample_sha256": sha2}, "endpoints": "not-a-list"},
        case_id="case_2",
    )
    row_oversized_ep = corpus.manifest_entry(
        {"meta": {"sample_sha256": sha2}, "endpoints": case_eps + [{}] * 5000},
        case_id="case_2",
    )
    row_oversized_cases = {**row2, "case_ids": [f"case_{i}" for i in range(100)]}
    row_quarantined = {**row2, "record_state": "quarantined"}

    for negative in (row_batch, row_missing, row_malformed_ep, row_oversized_ep):
        assert "passive_ja4" not in negative
        assert corpus.shared_ja4_from_entries([row1, negative]) == []
    assert corpus.shared_ja4_from_entries([row1, row_oversized_cases]) == []
    assert corpus.shared_ja4_from_entries([row1, row_quarantined]) == []
    assert corpus.shared_ja4_from_entries("not-a-list") == []  # type: ignore[arg-type]


def test_ja4_sightings_preserves_uppercase_alpn_and_s3():
    fp_upper = ja4_client(_fields(alpn_protocols=(b"AZ",)))
    assert fp_upper is not None and fp_upper.startswith("t13d0204AZ_")
    assert shared_ja4_sightings([
        {"case": "c1", "sample": "a", "ja4": fp_upper, "complete": True},
        {"case": "c2", "sample": "b", "ja4": fp_upper, "complete": True},
    ]) == [
        {"ja4": fp_upper, "cases": ["c1", "c2"], "samples": ["a", "b"], "strength": "weak", "meaning": "descriptive_compatibility_only"}
    ]
    fp_s3 = ja4_client(_fields(legacy_version=0x0300, supported_versions=(), extensions=(0x0000, 0x0010), alpn_protocols=(b"AZ",)))
    assert fp_s3 is not None and fp_s3.startswith("ts3d0202AZ_")
    assert shared_ja4_sightings([
        {"case": "c1", "sample": "a", "ja4": fp_s3, "complete": True},
        {"case": "c2", "sample": "b", "ja4": fp_s3, "complete": True},
    ]) == [
        {"ja4": fp_s3, "cases": ["c1", "c2"], "samples": ["a", "b"], "strength": "weak", "meaning": "descriptive_compatibility_only"}
    ]


def test_ja4_client_omits_when_supported_versions_grease_only_or_empty():
    assert ja4_client(_fields(supported_versions=(0x1A1A,))) is None
    assert ja4_client(_fields(supported_versions=(0x0A0A, 0x2A2A))) is None
    assert ja4_client(_fields(supported_versions=())) is None


def test_to_runtime_endpoints_unions_ja4_across_collapsed_ip_ports_without_promoting_excluded():
    expected = ja4_client(_fields())
    dst_ip = "100.64.0.20"
    no_payload_ip = "100.64.0.21"
    intercept_ip = sorted(pcap_ingest._KNOWN_FANZHA)[0]
    http_req = b"GET / HTTP/1.1\r\nHost: benign.example\r\n\r\n"
    tls_rec = _tls_record(_build_ch_handshake())
    pkts = [
        _eth(_ipv4(_tcp(http_req, 50000, 80, seq=1000), "10.0.0.2", dst_ip)),
        _eth(_ipv4(_tcp(tls_rec, 50001, 443, seq=2000), "10.0.0.2", dst_ip)),
        _eth(_ipv4(_tcp(b"", 50002, 443, seq=3000, flags=0x02), "10.0.0.2", no_payload_ip)),
        _eth(_ipv4(_tcp(tls_rec, 50003, 443, seq=4000), "10.0.0.2", intercept_ip)),
    ]
    summary = pcap_ingest.parse_pcap_bytes(_pcap(pkts))
    assert summary.parse_status == "ok"

    stats: dict[str, object] = {}
    runtime_eps = pcap_ingest.to_runtime_endpoints(summary, stats=stats)
    ip_eps = [ep for ep in runtime_eps if ep.kind == "ip"]
    assert [ep.value for ep in ip_eps] == [dst_ip]

    ev = ip_eps[0].evidences[0]
    assert ev.source == pcap_ingest.RUNTIME_PCAP_SOURCE
    assert ev.snippet.startswith(f"->{dst_ip}:80/tcp ")
    assert f"，JA4={expected}" in ev.snippet
    assert ev.provenance == {"passive_ja4": [expected]}
    assert stats == {"no_payload_dropped": 1, "intercept_excluded": [intercept_ip]}


def test_ja4_helpers_log_fixed_diagnostic_on_unexpected_exception_only(monkeypatch, caplog):
    hs = _build_ch_handshake()
    rec = _tls_record(hs)

    with caplog.at_level(logging.DEBUG, logger=pcap_ingest.logger.name):
        assert pcap_ingest._ja4_observed_from_hs(hs[:-10], "tcp") is None
        assert pcap_ingest._ja4_from_tls_record(rec[:-10]) is None
    assert caplog.records == []

    sentinel_message = "simulated parser failure detail for test"

    class _BenignSentinelError(RuntimeError):
        pass

    def _boom_bridge(_obs):
        raise _BenignSentinelError(sentinel_message)

    monkeypatch.setattr(pcap_ingest, "ja4_from_observed_client_hello", _boom_bridge)
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger=pcap_ingest.logger.name):
        assert pcap_ingest._ja4_observed_from_hs(hs, "tcp") is None
    assert len(caplog.records) == 1
    assert caplog.records[0].exc_info is None
    msg = caplog.records[0].getMessage()
    assert "_BenignSentinelError" in msg
    assert sentinel_message not in msg
    assert "app.example.com" not in msg

    def _boom_hs(_hs, _transport):
        raise _BenignSentinelError(sentinel_message)

    monkeypatch.setattr(pcap_ingest, "_ja4_observed_from_hs", _boom_hs)
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger=pcap_ingest.logger.name):
        assert pcap_ingest._ja4_from_tls_record(rec) is None
    assert len(caplog.records) == 1
    assert caplog.records[0].exc_info is None
    msg2 = caplog.records[0].getMessage()
    assert "_BenignSentinelError" in msg2
    assert sentinel_message not in msg2
    assert "app.example.com" not in msg2


def test_ja4_alpn_ignores_grease_and_falls_back_to_00():
    fp_real = ja4_client(_fields(alpn_protocols=(b"\x0a\x0a", b"h2")))
    assert fp_real is not None and fp_real.startswith("t13d0204h2_")
    fp_only = ja4_client(_fields(alpn_protocols=(b"\x0a\x0a", b"\x1a\x1a")))
    assert fp_only is not None and fp_only.startswith("t13d020400_")


def test_ja4_sightings_supports_unicode_dot_case_ids_nfc_collapse_and_rejects_control():
    fp = ja4_client(_fields())
    assert fp is not None
    nfc = "case-\u00e9"
    nfd = "case-e\u0301"
    assert shared_ja4_sightings([
        {"case": "case.1", "sample": "a", "ja4": fp, "complete": True},
        {"case": nfd, "sample": "b", "ja4": fp, "complete": True},
        {"case": "bad\x00case", "sample": "c", "ja4": fp, "complete": True},
    ]) == [
        {"ja4": fp, "cases": ["case-é", "case.1"], "samples": ["a", "b"], "strength": "weak", "meaning": "descriptive_compatibility_only"}
    ]
    assert shared_ja4_sightings([
        {"case": nfc, "sample": "a", "ja4": fp, "complete": True},
        {"case": nfd, "sample": "b", "ja4": fp, "complete": True},
    ]) == []
    entries = [
        {"sample_sha256": "a" * 64, "case_ids": ["case.1", "bad\ncase"], "passive_ja4": [fp]},
        {"sample_sha256": "b" * 64, "case_id": nfd, "passive_ja4": [fp]},
    ]
    assert corpus.shared_ja4_from_entries(entries) == [
        {"ja4": fp, "cases": ["case-é", "case.1"], "samples": ["a" * 64, "b" * 64], "strength": "weak", "meaning": "descriptive_compatibility_only"}
    ]
