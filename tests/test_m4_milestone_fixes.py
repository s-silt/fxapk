"""M4 里程碑终验修复回归测试（覆盖 12 项跨批次缺陷与边界条件）。"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fxapk.analyzers.windows_pe import WindowsPeAnalyzer, _MAX_SCRIPT_BYTES, _MAX_SCRIPT_FILES
from fxapk.core import hermes_analysis, infra, linkage
from fxapk.core.attribution import tenant_distribution_edge
from fxapk.core.closure import close_report
from fxapk.core.closure._shared import ClosureConfig
from fxapk.core.closure.expansion import build_origin_check_plan, tls_pair_clusters
from fxapk.core.closure.historical import to_epoch_seconds
from fxapk.core.leads import _passive_dns_records
from fxapk.core.meta_contract import META_CATEGORY_RECORD, META_KEY_REGISTRY, PIPELINE_OWNER
from fxapk.core.models import (
    ANALYSIS_MODE_PASSIVE,
    AnalysisConfig,
    Endpoint,
    Evidence,
    EvidenceScope,
    Lead,
    LeadCategory,
)
from fxapk.core.visibility import assess as assess_visibility
from fxapk.dynamic import cryptohook, merge
from fxapk.dynamic.correlate import correlate
from fxapk.report.digest import build_digest
from fxapk.report.json import to_dict
from tests.conftest import FakeContext
from tests.test_c3_historical_dns import DOMAIN, INCIDENT, _endpoint, _history, _report
from tests.test_c4e_platform_anchors import _c2, _pair, _row
from tests.test_hermes_cli_bridge import _build_hbc
from tests.test_split_double_hash import _sha, _zip


def test_websocket_payment_account_redacted_in_digest_and_snippet() -> None:
    report = _report(_endpoint())
    ev = cryptohook.normalize_credential_event({
        "source": "okhttp-websocket",
        "url": "wss://ws.example.test/push",
        "direction": "in",
        "opcode": "text",
        "ts": 123,
        "body": json.dumps({
            "bank_card_no": "6222020200112233445",
            "payee_account": "payee@example.test",
        }),
    })
    assert ev is not None
    merge._merge_websocket_frames(report, [ev])
    payment_leads = [ld for ld in report.leads if ld.category == LeadCategory.PAYMENT]
    assert {ld.value for ld in payment_leads} == {"6222020200112233445", "payee@example.test"}
    for ld in payment_leads:
        assert all("[REDACTED]" in (ref.snippet or "") for ref in ld.source_refs)
        assert all("6222020200112233445" not in (ref.snippet or "") for ref in ld.source_refs)
        assert all("payee@example.test" not in (ref.snippet or "") for ref in ld.source_refs)
    digest = build_digest(to_dict(report), redact=True)
    blob = json.dumps(digest, ensure_ascii=False)
    assert "6222020200112233445" not in blob
    assert "payee@example.test" not in blob


def test_windows_encoded_command_omits_raw_script_from_snippets() -> None:
    secret_url = "https://alice:topsecret@payload.synthetic.test/a.exe?token=tok999"
    inner = f"schtasks /create /tn upd /tr c:\\x.exe; Start-Process '{secret_url}'"
    encoded = base64.b64encode(inner.encode("utf-16-le")).decode("ascii")
    ctx = FakeContext(
        files={
            "install.ps1": f"powershell -w hidden -enc {encoded}".encode("utf-8"),
            ".fxapk-internal/windows_pe.json": json.dumps({
                "input_kind": "windows_dir",
                "main_name": "client.exe",
                "pe": {"ok": True, "sections": [{"name": ".text", "raw_size": 100}], "imports": {}},
            }).encode("utf-8"),
        },
        platform="windows",
    )
    res = WindowsPeAnalyzer().analyze(ctx)
    urls = [ep for ep in res.endpoints if ep.kind == "url"]
    assert any(ep.value == secret_url for ep in urls)
    for ep in urls:
        for ev in ep.evidences:
            assert "topsecret" not in (ev.snippet or "")
            assert "tok999" not in (ev.snippet or "")
    finding = next(f for f in res.findings if f.id == "WIN-SCRIPT-PERSISTENCE")
    for ev in finding.evidences:
        assert "topsecret" not in (ev.snippet or "")
        assert "tok999" not in (ev.snippet or "")


def test_historical_passive_dns_note_uses_adjudicated_targets_only() -> None:
    ep = _endpoint(**_history())
    report = _report(ep)
    close_report(report, ClosureConfig(online=False, incident_at=INCIDENT), enrichers=[])
    lead = next(ld for ld in report.leads if ld.category == LeadCategory.DOMAIN and ld.value == DOMAIN)
    notes = [line for line in lead.evidence_to_obtain if line.startswith("历史解析（被动 DNS")]
    assert len(notes) == 1
    note = notes[0]
    assert "8.8.8.8" in note
    for excluded in ("1.1.1.1", "183.192.65.101", "223.5.5.5", "10.0.0.8", "9.9.9.9", "8.8.4.4"):
        assert excluded not in note

    records = _passive_dns_records({
        "otx": {"passive_dns": [{"value": "8.8.4.4", "kind": "ip", "first_seen": "2026-06-01"}]},
        "virustotal": {"passive_dns": [{"value": "8.8.4.4", "kind": "ip", "last_seen": "2026-05-20"}]},
    })
    assert len(records) == 1
    assert not (records[0].get("first_seen") == "2026-06-01" and records[0].get("last_seen") == "2026-05-20")


def test_origin_check_plan_excludes_inherited_domain_edge_ips() -> None:
    edge_a = tenant_distribution_edge("tenant-a.pages.dev")
    edge_b = tenant_distribution_edge("tenant-b.pages.dev")
    ep_a = Endpoint(kind="domain", value="tenant-a.pages.dev", enrichment={
        "attribution": {
            "domain_edge_provider": edge_a,
            "ips": [{"ip": "8.8.8.8", "edge_provider": {"name": "Cloudflare, Inc.", "inherited_from_domain": True}}],
        },
        "resolved_ip_enrichment": {"8.8.8.8": {"shodan": {"services": [{"http_title": "Shared Landing"}]}}},
    })
    ep_b = Endpoint(kind="domain", value="tenant-b.pages.dev", enrichment={
        "attribution": {
            "domain_edge_provider": edge_b,
            "ips": [{"ip": "8.8.4.4", "edge_provider": {"name": "Cloudflare, Inc.", "inherited_from_domain": True}}],
        },
        "resolved_ip_enrichment": {"8.8.4.4": {"shodan": {"services": [{"http_title": "Shared Landing"}]}}},
    })
    targets = [
        {"value": "tenant-a.pages.dev", "origin": {"required": True, "status": "missing"}, "resolved_ips": ["8.8.8.8"]},
        {"value": "tenant-b.pages.dev", "origin": {"required": True, "status": "missing"}, "resolved_ips": ["8.8.4.4"]},
    ]
    plan = build_origin_check_plan(targets, [ep_a, ep_b], mode=ANALYSIS_MODE_PASSIVE)
    assert plan["entries"] == []


def test_provider_routing_respects_lead_priority_admission() -> None:
    report = _report(_endpoint())
    report.leads.extend([
        Lead(
            category=LeadCategory.PAYMENT,
            value="mch_id=1234567890",
            where_to_request="ProviderA",
            advice="建议调证",
            source_refs=[Evidence(source="dex", scope=EvidenceScope.BATCH_REFERENCE, location="x")],
        ),
        Lead(
            category=LeadCategory.PAYMENT,
            value="mch_id=1234567891",
            where_to_request="ProviderB",
            advice="建议调证",
            source_refs=[Evidence(source="derived-hermes", scope=EvidenceScope.CASE_EVIDENCE, location="x")],
        ),
        Lead(
            category=LeadCategory.PAYMENT,
            value="mch_id=1234567892",
            where_to_request="ProviderC",
            advice="建议调证",
            source_refs=[Evidence(source="dex", scope=EvidenceScope.CASE_EVIDENCE, location="x")],
        ),
    ])
    closure = close_report(report, ClosureConfig(online=False, incident_at=INCIDENT), enrichers=[])
    merchant_keys = [
        key
        for row in closure["provider_routing"]["report_level"]
        if row["layer"] == "payment_merchant"
        for key in row["lookup_keys"]
    ]
    assert merchant_keys == ["mch_id=1234567892"]


def test_bare_path_style_storage_endpoints_are_public_channels() -> None:
    for bare in (
        "tos-cn-beijing.volces.com",  # leak-scan: allow 火山 TOS 裸区域端点夹具，非案件 IOC
        "ks3-cn-beijing.ksyuncs.com",  # leak-scan: allow 金山 KS3 裸区域端点夹具，非案件 IOC
        "gz.zos.ctyun.cn",  # leak-scan: allow 天翼 ZOS 裸区域端点夹具，非案件 IOC
    ):
        assert infra.is_known_infra(bare) is True
        samples = [(sid, {"meta": {}, "leads": [_c2(bare)]}) for sid in ("s1", "s2")]
        assert correlate(samples) == []
    tenant_path = "https://tos-cn-beijing.volces.com/evil-cfg/cfg.json"  # leak-scan: allow 火山 TOS 路径式桶夹具，非案件 IOC
    clusters = correlate([(sid, {"meta": {}, "leads": [_c2(tenant_path)]}) for sid in ("s1", "s2")])
    assert [c.members for c in clusters] == [["s1", "s2"]]


def test_shared_go_source_sha256_dedupes_even_when_missing_from_native_list() -> None:
    shared_so = "e" * 64
    go_id = "a" * 64
    rows = []
    for name in ("a", "b"):
        row = _row(name, builds=[{"identifier": "build-root-1"}])
        row["platform_anchors"] = [{"kind": "go_build", "value": go_id, "source_sha256": shared_so}]
        rows.append(row)
    pair = _pair(linkage.rank_link_candidates(rows), "a", "b")
    assert pair is not None
    assert "build_identity" not in {s["family"] for s in pair["supporting_evidence"]}
    assert {
        "family": "build_identity",
        "kind": "go_build",
        "value": go_id,
        "weight": 0,
        "reason": "shared-native-component",
    } in pair["excluded_evidence"]


def test_historical_epoch_rejects_milliseconds_and_overflow() -> None:
    assert to_epoch_seconds(1700000000000) is None
    assert to_epoch_seconds("999999999999") is None
    assert to_epoch_seconds(253402300799) == 253402300799
    assert to_epoch_seconds(253402300800) is None


def test_tls_pair_clusters_enforces_cross_view_uniqueness_and_domain_edge() -> None:
    pair_a = {"ja4s": "t130200_1301_aaaa", "ja4x": "bbbb_cccc_dddd"}
    pair_b = {"ja4s": "t130200_1302_eeee", "ja4x": "ffff_0000_1111"}
    endpoints = [
        Endpoint(kind="ip", value="8.8.8.8", enrichment={"tls": dict(pair_a)}),
        Endpoint(kind="ip", value="8.8.4.4", enrichment={"tls": dict(pair_a)}),
        Endpoint(kind="domain", value="multi.synthetic.test", enrichment={
            "resolved_ip_enrichment": {"8.8.8.8": {"tls": dict(pair_b)}},
        }),
        Endpoint(kind="domain", value="edge.synthetic.test", enrichment={
            "attribution": {
                "domain_edge_provider": {"name": "Cloudflare, Inc.", "role": "cdn", "tier": "confirmed"},
                "ips": [{"ip": "1.0.0.1", "edge_provider": {"name": "Cloudflare, Inc.", "inherited_from_domain": True}}],
            },
            "resolved_ip_enrichment": {"1.0.0.1": {"tls": dict(pair_a)}},
        }),
    ]
    assert tls_pair_clusters(endpoints) == []


def test_split_hermes_auto_records_unscanned_gap_when_first_split_is_plain_js(tmp_path: Path) -> None:
    plain_path = "assets/index.android.bundle"
    hbc_path = "assets/native.bundle"
    base_apk = _zip({plain_path: b'console.log("plain");'})
    feat_apk = _zip({hbc_path: _build_hbc(version=90, strings=(("https://demo.test/config", True, False),))})
    container = tmp_path / "sample.xapk"
    container.write_bytes(_zip({"base.apk": base_apk, "feature.apk": feat_apk}))
    container_sha = _sha(container.read_bytes())
    base_sha, feat_sha = _sha(base_apk), _sha(feat_apk)
    split = {
        "input_kind": "xapk",
        "file_sources": {
            plain_path: {"split_id": "", "split_member_path": plain_path, "split_sha256": base_sha},
            hbc_path: {"split_id": "rn", "split_member_path": hbc_path, "split_sha256": feat_sha},
        },
        "members": [
            {"split_id": "", "path": "base.apk", "sha256": base_sha},
            {"split_id": "rn", "path": "feature.apk", "sha256": feat_sha},
        ],
    }
    ctx = SimpleNamespace(
        apk_path="",
        sample_sha256=container_sha,
        main_dex_report={"split_bundle": split},
        _split_container_path=str(container),
    )
    state = SimpleNamespace(
        config=AnalysisConfig(hermes="auto"),
        platform="android",
        ctx=ctx,
        meta={},
        endpoints=[],
        analyzer_status=[],
    )
    with patch.object(hermes_analysis, "_resolve_hermes_inspector", return_value=("rich", lambda *a, **k: {}, "")):
        hermes_analysis.run_hermes_stage(state)
    receipt = state.meta.get("hermes_analysis")
    assert isinstance(receipt, dict)
    assert receipt["status"] == "skipped"
    assert receipt["reason"] == "split_hermes_members_not_scanned"
    assert "split_hermes_members_not_scanned" in receipt["coverage_gaps"]
    assert receipt["container_sha256"] == container_sha
    assert receipt["member_sha256"] == base_sha
    assert any(row["name"] == "hermes" for row in state.analyzer_status)


def test_windows_script_scan_cap_marks_coverage_gap_and_partial_visibility() -> None:
    base_meta = json.dumps({
        "input_kind": "windows_dir",
        "main_name": "client.exe",
        "pe": {"ok": True, "sections": [{"name": ".text", "raw_size": 100}], "imports": {}},
    }).encode("utf-8")
    many_files = {f"scripts/s{i:03d}.bat": b"echo ok\r\n" for i in range(_MAX_SCRIPT_FILES + 1)}
    many_files[".fxapk-internal/windows_pe.json"] = base_meta
    res_many = WindowsPeAnalyzer().analyze(FakeContext(files=many_files, platform="windows"))
    assert "windows_script_scan_incomplete" in res_many.meta["windows_pe"]["coverage_gaps"]

    oversized_files = {
        "big.ps1": b"A" * (_MAX_SCRIPT_BYTES + 1),
        ".fxapk-internal/windows_pe.json": base_meta,
    }
    res_big = WindowsPeAnalyzer().analyze(FakeContext(files=oversized_files, platform="windows"))
    assert "windows_script_scan_incomplete" in res_big.meta["windows_pe"]["coverage_gaps"]
    vis = assess_visibility(
        {"meta": {"platform": "windows", "windows_pe": res_big.meta["windows_pe"]}},
    )
    assert vis["sources"]["native"]["visibility"] == "partial"


def test_runtime_meta_keys_registered_in_meta_key_registry() -> None:
    for key in ("device_clock_skew_ms", "runtime_websocket_frames"):
        contract = META_KEY_REGISTRY.get(key)
        assert contract is not None
        assert contract.owners == frozenset({PIPELINE_OWNER})
        assert contract.category == META_CATEGORY_RECORD
