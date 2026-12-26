"""C3：NRD 注册时长、CT 同证关联域名、ja4s+ja4x 前置聚簇与离线源站核查计划。"""

from __future__ import annotations

from fxapk.core.closure.expansion import (
    NRD_WINDOW_SECONDS,
    build_origin_check_plan,
    ct_related,
    registration_age,
    signing_reference_epoch,
    tls_pair_clusters,
)
from fxapk.core.closure.historical import to_epoch_seconds
from fxapk.core.models import ANALYSIS_MODE_AUTHORIZED_ACTIVE, ANALYSIS_MODE_PASSIVE, Endpoint

DOMAIN = "shop.evil-synthetic.test"
SIGNED = "2026-03-01T00:00:00+00:00"


def test_signing_reference_takes_earliest_certificate() -> None:
    meta = {"certificates": [{"not_before": "2026-04-01T00:00:00+00:00"}, {"not_before": SIGNED}, {"not_before": ""}]}
    assert signing_reference_epoch(meta) == to_epoch_seconds(SIGNED)
    assert signing_reference_epoch({}) is None


def test_registration_age_flags_short_lived_nrd_at_the_window_edge() -> None:
    reference = to_epoch_seconds(SIGNED)
    assert reference is not None
    for delta, nrd, after in ((NRD_WINDOW_SECONDS, True, False), (NRD_WINDOW_SECONDS + 1, False, False),
                              (0, True, False), (-1, False, True)):
        age = registration_age({"rdap": {"created": reference - delta}}, reference)
        assert age["seconds_registered_before_cert_not_before"] == delta
        assert (age["short_lived_nrd"], age["registered_after_cert_not_before"]) == (nrd, after)
    unknown = registration_age({}, reference)
    assert unknown["status"] == "unknown" and unknown["missing"] == ["created"]


def test_ct_related_domains_only_follow_names_on_the_same_certificate() -> None:
    ep = Endpoint(kind="domain", value=DOMAIN, enrichment={"certs": {"certificates": [
        {"id": "1", "names": [DOMAIN, "backup-pay.test", "api.evil-synthetic.test"]},
        {"id": "2", "names": ["*.evil-synthetic.test", "mirror-pay.test"]},   # 通配覆盖本域名
        {"id": "3", "names": ["other.evil-synthetic.test", "unrelated.test"]},  # 不含本域名
        {"id": "4", "names": ["*.shop.evil-synthetic.test", "deep.test"]},  # 通配只覆盖下一级
    ]}})
    assert ct_related(ep, frozenset({"api.evil-synthetic.test"})) == {
        "domains": ["backup-pay.test", "mirror-pay.test"], "ips": [],
    }


def test_ct_related_reads_verified_tls_san_and_splits_ips_from_names() -> None:
    ep = Endpoint(kind="domain", value=DOMAIN, enrichment={"tls": {"tls_verified": True, "certificate_san": [
        DOMAIN, "alt-pay.test", "203.0.113.9", "admin@evil-synthetic.test", "Evil Org Ltd",
    ]}})
    assert ct_related(ep, frozenset()) == {"domains": ["alt-pay.test"], "ips": ["203.0.113.9"]}
    unverified = Endpoint(kind="domain", value=DOMAIN, enrichment={"tls": {"certificate_san": [DOMAIN, "alt-pay.test"]}})
    assert ct_related(unverified, frozenset()) == {"domains": [], "ips": []}


def _cdn_edge() -> dict:
    return {"attribution": {"ips": [{"edge_provider": {"name": "Cloudflare", "role": "cdn", "tier": "confirmed",
                                                       "category": "cdn"}}]}}


def test_tls_pair_clusters_need_two_ips_with_a_single_observed_pair() -> None:
    pair = {"ja4s": "t130200_1301_aaaa", "ja4x": "bbbb_cccc_dddd"}
    endpoints = [
        # 结案会给选中端点补 source_status（无 tls 条目）：被动 pcap 指纹仍可用。
        Endpoint(kind="ip", value="8.8.8.8", enrichment={"tls": dict(pair), "source_status": {"asn": {"status": "hit"}}}),
        Endpoint(kind="ip", value="8.8.4.4", enrichment={"tls": {**pair, "ja4s_values": [pair["ja4s"]],
                                                                  "ja4x_values": [pair["ja4x"]]}}),
        Endpoint(kind="ip", value="1.1.1.1", enrichment={"tls": {**pair, "ja4x": "other"}}),
        Endpoint(kind="ip", value="1.0.0.1", enrichment={"tls": {"ja4s": pair["ja4s"]}}),
        Endpoint(kind="ip", value="9.9.9.9", enrichment={"tls": dict(pair), **_cdn_edge()}),
        # 多值：排序首值拼起来不一定同一握手，不入簇。
        Endpoint(kind="ip", value="223.5.5.5", enrichment={"tls": {**pair, "ja4s_values": [pair["ja4s"], "zz"],
                                                                  "ja4x_values": [pair["ja4x"]]}}),
        # 失败来源残留与主动核验 TLS 不是被动观测。
        Endpoint(kind="ip", value="223.6.6.6", enrichment={"tls": dict(pair),
                                                          "source_status": {"tls": {"status": "failed"}}}),
        Endpoint(kind="ip", value="1.2.4.8", enrichment={"tls": {**pair, "tls_verified": True}}),
    ]
    (cluster,) = tls_pair_clusters(endpoints)
    assert cluster["members"] == ["8.8.4.4", "8.8.8.8"]
    assert cluster["review_only"] is True and cluster["cluster_id"] == "tls-pair-cluster-0001"
    assert all("attribution" not in ep.enrichment for ep in endpoints[:4])
    assert tls_pair_clusters(endpoints[:1]) == []


def _cdn_target(**extra: object) -> dict:
    return {"value": DOMAIN, "origin": {"required": True, "status": "missing"}, "resolved_ips": ["9.9.9.9"], **extra}


def test_origin_plan_collects_history_and_same_certificate_candidates() -> None:
    spki = "a" * 64
    domain = Endpoint(kind="domain", value=DOMAIN, enrichment={
        "tls": {"spki_sha256": spki},
        "resolved_ip_enrichment": {"9.9.9.9": {"tls": {"spki_sha256": spki}}},
    })
    same_cert = Endpoint(kind="ip", value="8.8.4.4", enrichment={"tls": {"spki_sha256": spki.upper()}})
    other_cert = Endpoint(kind="ip", value="1.0.0.1", enrichment={"tls": {"spki_sha256": "b" * 64}})
    named_cdn = Endpoint(kind="ip", value="223.5.5.5", enrichment={"tls": {"spki_sha256": spki}, **_cdn_edge()})
    same_title = Endpoint(kind="ip", value="223.6.6.6", enrichment={"shodan": {"services": [{"http_title": "Pay Admin"}]}})
    domain.enrichment["resolved_ip_enrichment"]["9.9.9.9"]["shodan"] = {"services": [{"http_title": "Pay Admin"}]}
    # 当前解析 9 个 IP、逐 IP 富化截断到 1 个：截断外的当前 IP 也不是源站候选。
    domain.enrichment["dns"] = {"ips": ["9.9.9.9", "114.114.114.114"]}
    domain.enrichment["dns_records"] = {"views": [{"records": [{"type": "A", "data": "119.29.29.29"}]}]}
    cdn_history = Endpoint(kind="ip", value="1.12.12.12", enrichment=_cdn_edge())
    history = {"targets": [
        {"value": "8.8.8.8", "window_covers_incident": True},
        {"value": "9.9.9.9", "window_covers_incident": False},  # 当前解析（边缘）不进候选
        {"value": "114.114.114.114", "window_covers_incident": False},  # 当前解析但被截断
        {"value": "119.29.29.29", "window_covers_incident": False},  # dns_records 里的当前解析
        {"value": "1.12.12.12", "window_covers_incident": True},  # 报告里已归属 CDN
    ]}
    plan = build_origin_check_plan(
        [_cdn_target(historical_resolution_targets=history), {"value": "ok.test", "origin": {"required": False}}],
        [domain, same_cert, other_cert, named_cdn, same_title, cdn_history], mode=ANALYSIS_MODE_PASSIVE,
    )
    assert plan["executed"] is False
    rows = {row["candidate_ip"]: row for row in plan["entries"]}
    assert set(rows) == {"8.8.8.8", "8.8.4.4", "223.6.6.6"}
    assert rows["223.6.6.6"]["basis"] == ["same_http_title"]
    assert rows["8.8.8.8"]["basis"] == ["historical_resolution"]
    assert rows["8.8.8.8"]["historical_window_covers_incident"] is True
    assert rows["8.8.4.4"]["basis"] == ["same_tls_leaf_certificate"]
    assert rows["8.8.4.4"]["ports"] == [443]
    (command,) = rows["8.8.4.4"]["commands"]
    for flag in ("--report", "--source-note", "--case-id", "--candidate-ip 8.8.4.4"):
        assert flag in command


def test_authorized_mode_adds_nonstandard_ports_and_favicon_check() -> None:
    plan = build_origin_check_plan(
        [_cdn_target(historical_resolution_targets={"targets": [{"value": "8.8.8.8"}]})],
        [], mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE,
    )
    (row,) = plan["entries"]
    assert row["ports"] == [443, 8443, 8080, 2083, 2087, 8888]
    assert "favicon_body_sha256" in row["checks"]
    assert len(row["commands"]) == 12
    assert any(f"https://{DOMAIN}:8443/favicon.ico" in c for c in row["commands"])


def test_crtsh_keeps_sans_grouped_per_certificate() -> None:
    from fxapk.enrichers.certs import _parse_crtsh

    parsed = _parse_crtsh([
        {"id": 7, "name_value": f"{DOMAIN}\nbackup-pay.test", "common_name": DOMAIN},
        {"id": 7, "name_value": "BACKUP-PAY.test."},
        {"id": 9, "name_value": "other.evil-synthetic.test\nunrelated.test"},
        {"id": "bad", "name_value": "ignored.test"},
    ], "evil-synthetic.test")
    assert parsed["certificates"] == [
        {"id": "7", "names": ["backup-pay.test", DOMAIN]},
        {"id": "9", "names": ["other.evil-synthetic.test", "unrelated.test"]},
    ]
    ep = Endpoint(kind="domain", value=DOMAIN, enrichment={"certs": parsed})
    assert ct_related(ep, frozenset())["domains"] == ["backup-pay.test"]
