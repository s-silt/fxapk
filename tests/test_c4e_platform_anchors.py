"""C4e：跨平台主体锚入 corpus/linkage、passive_ja4 有界弱佐证、correlate 公共通道防投毒。"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from fxapk.core import linkage, linkage_ml
from fxapk.core._corpus_manifest import platform_anchors
from fxapk.core.gobuildinfo import GoBuildInfo, build_identity_sha256
from fxapk.dynamic.correlate import Fingerprint, correlate, extract_weak_fingerprints
from tests.test_linkage import _entry, _sample  # pyright: ignore[reportPrivateUsage]

SIGNER = "1" * 64
GUID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
JA4 = "t13d1516h2_8daaf6152771_02713d6af862"


def _win(**fields: Any) -> dict[str, Any]:
    return {"meta": {"windows_pe": fields}, "findings": [], "leads": []}


def _kinds(report: dict[str, Any]) -> dict[tuple[str, str], str]:
    return {(a["kind"], a["value"]): a.get("weak_reason", "") for a in platform_anchors(report)}


def test_verified_authenticode_signer_is_strong_and_pdb_lowercased() -> None:
    report = _win(
        authenticode_verification="verified", authenticode_verified_signer_sha256=SIGNER,
        cert_details=[{"sha256": SIGNER, "subject": "CN=Synthetic Signer", "issuer": "CN=Synthetic Signer",
                       "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"}],
        pdb_guids=[GUID.upper(), "00000000-0000-0000-0000-000000000000", "5e5f7a10"],
    )
    assert _kinds(report) == {("authenticode_signer", SIGNER): "", ("pdb_guid", GUID): ""}


@pytest.mark.parametrize(("fields", "findings", "reason"), [
    ({"authenticode_verification": "unverified:image_digest_mismatch", "signer_sha256s": [SIGNER]}, [],
     "authenticode_unverified"),
    ({"authenticode_verification": "verified", "authenticode_verified_signer_sha256": SIGNER,
      "cert_details": [{"sha256": SIGNER, "subject": "CN=Synthetic Signer", "issuer": "CN=Synthetic Signer"}]},
     ["WIN-DLL-SIDELOADING-PAIR"], "sideload_host"),
    ({"authenticode_verification": "verified", "authenticode_verified_signer_sha256": SIGNER,
      "cert_details": [{"sha256": SIGNER, "subject": "CN=Android Debug, O=Android, C=US",
                        "issuer": "CN=Android Debug, O=Android, C=US"}]}, [], "rd11_public_scaffold"),
])
def test_untrustworthy_signers_are_exclusion_only(fields: dict[str, Any], findings: list[str], reason: str) -> None:
    report = _win(**fields)
    report["findings"] = [{"id": fid} for fid in findings]
    assert _kinds(report) == {("authenticode_signer", SIGNER): reason}


def test_ios_team_enterprise_and_udid_set() -> None:
    udids = ["A" * 40, "b" * 40]
    report = {"meta": {"ios_bundle": {
        "team_id": "TEAM123456", "provision_type": "enterprise",
        "mobileprovision": {"ProvisionedDevices": udids, "provisioned_devices_truncated": False},
    }}}
    udid_sha = hashlib.sha256("\n".join(sorted(u.lower() for u in udids)).encode()).hexdigest()
    assert _kinds(report) == {("apple_enterprise_team_id", "TEAM123456"): "", ("ios_udid_set", udid_sha): ""}
    report["meta"]["ios_bundle"].update(provision_type="adhoc")
    report["meta"]["ios_bundle"]["mobileprovision"].update(ProvisionedDevices=list(reversed(udids)))
    assert _kinds(report) == {("apple_team_id", "TEAM123456"): "", ("ios_udid_set", udid_sha): ""}
    report["meta"]["ios_bundle"]["mobileprovision"]["provisioned_devices_truncated"] = True
    assert _kinds(report) == {("apple_team_id", "TEAM123456"): ""}


def test_merchant_id_needs_corpus_relation_admission() -> None:
    def lead(scope: str, *, resolved: bool = True, advice: str = "建议调证") -> dict[str, Any]:
        ref: dict[str, Any] = {"source": "dex", "location": "classes.dex", "scope": scope}
        if resolved:
            ref.update(structure_status="parsed", reference_status="referenced",
                       provenance={"method": "Lsynthetic/Pay;->init"}, locator={"dex": "classes.dex"})
        return {"category": "PAYMENT", "value": "mch_id=1234567890", "advice": advice, "source_refs": [ref]}

    assert _kinds({"meta": {}, "leads": [lead("case_evidence")]}) == {("merchant_id", "mch_id=1234567890"): ""}
    assert _kinds({"meta": {}, "leads": [lead("batch_reference")]}) == {}
    assert _kinds({"meta": {}, "leads": [lead("case_evidence", resolved=False)]}) == {}
    assert _kinds({"meta": {}, "leads": [lead("case_evidence", advice="待核")]}) == {}


@pytest.mark.parametrize(("info", "expected"), [
    (GoBuildInfo(main_path="example.test/agent", replaces=["/home/dev/agent/lib"]), True),
    (GoBuildInfo(main_path="example.test/agent", replaces=["github.com/fork/lib v1.2.3"]), False),
    (GoBuildInfo(main_path="example.test/agent", ldflags_x=[{"var": "main.version", "kind": "opaque", "sha256": "0" * 64}]),
     False),
    (GoBuildInfo(main_path="example.test/agent", ldflags_x=[{"var": "main.token", "kind": "sensitive_by_name", "length": 32,
                                                            "sha256": "0" * 64}]), True),
    (GoBuildInfo(main_path="example.test/agent", replaces=["D:/work/agent"]), True),
    (GoBuildInfo(main_path="example.test/agent", ldflags_x=[{"var": "main.token", "kind": "sensitive_by_name", "length": 0,
                                                            "sha256": "0" * 64}]), False),
    (GoBuildInfo(main_path="example.test/agent", ldflags_x=[{"var": "example.test/monkey/version.Version",
                                                            "kind": "sensitive_by_name", "length": 32, "sha256": "0" * 64}]), False),
    (GoBuildInfo(main_path="command-line-arguments", replaces=["D:/work/agent"]), False),
    (GoBuildInfo(main_path="example.test/agent", ldflags_x=[{"var": "main.MonkeyVersion", "kind": "sensitive_by_name",
                                                            "length": 10, "sha256": "0" * 64}]), False),
    (GoBuildInfo(main_path="example.test/agent", ldflags_x=[{"var": "main.apiKey", "kind": "sensitive_by_name",
                                                            "length": 32, "sha256": "0" * 64}]), True),
    (GoBuildInfo(main_path="example.test/agent", ldflags_x=[{"var": "main.token", "kind": "sensitive_by_name",
                                                            "length": 4096, "sha256": "0" * 64}]), False),
])
def test_go_build_identity_requires_private_inputs(info: GoBuildInfo, expected: bool) -> None:
    assert (build_identity_sha256(info) is not None) is expected


def _row(label: str, *anchors: tuple[str, str, str], cases: tuple[str, ...] = ("case-a",), **kwargs: Any) -> dict:
    entry = _entry(label, cases=cases, **kwargs)
    entry["platform_anchors"] = [
        {"kind": kind, "value": value, **({"weak_reason": reason} if reason else {})}
        for kind, value, reason in anchors
    ]
    return entry


def _pair(result: dict[str, Any], left: str, right: str) -> dict[str, Any] | None:
    wanted = {_sample(left), _sample(right)}
    return next(
        (c for c in result["candidates"] if {c["left"]["sample_sha256"], c["right"]["sample_sha256"]} == wanted),
        None,
    )


def test_shared_verified_signer_is_a_strong_signing_match() -> None:
    result = linkage.rank_link_candidates([
        _row("a", ("authenticode_signer", SIGNER, "")), _row("b", ("authenticode_signer", SIGNER, "")),
    ])
    pair = _pair(result, "a", "b")
    assert pair is not None and pair["strong_family_count"] == 1
    (support,) = pair["supporting_evidence"]
    assert (support["family"], support["strength"], support["weight"]) == ("signing", "strong", 45)
    assert support["matches"][0]["kind"] == "authenticode_signer"


def test_weak_side_never_scores_and_stays_visible() -> None:
    result = linkage.rank_link_candidates([
        _row("a", ("authenticode_signer", SIGNER, ""), builds=[{"identifier": "build-root-1"}]),
        _row("b", ("authenticode_signer", SIGNER, "authenticode_unverified"), builds=[{"identifier": "build-root-1"}]),
    ])
    pair = _pair(result, "a", "b")
    assert pair is not None and pair["strong_family_count"] == 0
    assert {"family": "signing", "kind": "authenticode_signer", "value": SIGNER, "weight": 0,
            "reason": "authenticode_unverified"} in pair["excluded_evidence"]
    only_weak = linkage.rank_link_candidates([
        _row("a", ("authenticode_signer", SIGNER, "sideload_host")), _row("b", ("authenticode_signer", SIGNER, "")),
    ])
    assert _pair(only_weak, "a", "b") is None


def test_independent_platform_families_lift_the_single_strong_cap() -> None:
    merchant = "mch_id=1234567890"
    one = linkage.rank_link_candidates([
        _row("a", ("pdb_guid", GUID, "")), _row("b", ("pdb_guid", GUID, "")),
    ])
    two = linkage.rank_link_candidates([
        _row("a", ("pdb_guid", GUID, ""), ("merchant_id", merchant, "")),
        _row("b", ("pdb_guid", GUID, ""), ("merchant_id", merchant, "")),
    ])
    single, double = _pair(one, "a", "b"), _pair(two, "a", "b")
    assert single is not None and double is not None
    assert {s["family"] for s in double["supporting_evidence"]} == {"build_identity", "payment"}
    assert double["strong_family_count"] == 2
    assert single["review_priority_score"] == 45 and double["review_priority_score"] == 90


@pytest.mark.parametrize(("kind", "broad"), [("apple_enterprise_team_id", True), ("apple_team_id", False)])
def test_signing_reseller_team_is_demoted_when_spread_across_unrelated_groups(kind: str, broad: bool) -> None:
    rows = [_row(f"s{i}", (kind, "TEAM123456", ""), ("pdb_guid", GUID, ""), cases=(f"case-{i}",)) for i in range(4)]
    result = linkage.rank_link_candidates(rows)
    pair = _pair(result, "s0", "s1")
    assert pair is not None and pair["uncapped_score"] == 90
    codes = {cap["code"] for cap in pair["score_caps"]}
    assert ("broad_shared_anchor_only" in codes) is broad
    assert pair["review_priority_score"] == (linkage._BROAD_SHARED_ANCHOR_CAP if broad else 90)  # pyright: ignore[reportPrivateUsage]


def test_rare_ja4_is_bounded_weak_and_common_ja4_is_excluded() -> None:
    def rows(extra: int) -> list[dict[str, Any]]:
        out = [_row(n, builds=[{"identifier": "build-root-1"}]) for n in ("a", "b")]
        out += [_row(f"x{i}") for i in range(extra)]
        for row in out:
            row["passive_ja4"] = [JA4]
        return out

    rare = _pair(linkage.rank_link_candidates(rows(0)), "a", "b")
    assert rare is not None
    tls = [s for s in rare.get("supplemental_evidence", []) if s["family"] == "tls_fingerprint"]
    assert [(s["strength"], s["weight"]) for s in tls] == [("weak", 4)]
    assert rare["support_family_count"] == len(rare["supporting_evidence"]) == 1
    assert rare["uncapped_score"] == 34
    linkage_ml.extract_pair_features(rare)
    common = _pair(linkage.rank_link_candidates(rows(4)), "a", "b")
    assert common is not None
    assert not [s for s in common.get("supplemental_evidence", []) if s["family"] == "tls_fingerprint"]
    assert {"family": "tls_fingerprint", "kind": "passive_ja4", "value": JA4, "weight": 0,
            "reason": "common-tls-stack"} in common["excluded_evidence"]


def _c2(value: str) -> dict[str, Any]:
    return {"category": "DOMAIN", "value": value, "advice": "建议调证", "is_c2": True,
            "source_refs": [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}]}


@pytest.mark.parametrize(("value", "weak"), [
    ("https://raw.githubusercontent.com/x/y/main/c.txt", True),
    ("gitee.com", True),
    ("mybucket.oss-cn-hangzhou.aliyuncs.com", False),  # leak-scan: allow 公开云对象存储后缀形态夹具，非案件
    ("https://oss-cn-hangzhou.aliyuncs.com/mybucket/cfg.json", False),  # leak-scan: allow 公开云路径式桶形态夹具，非案件
    ("https://s3.amazonaws.com/mybucket/cfg.json", False),  # leak-scan: allow 公开云路径式桶形态夹具，非案件
    ("c2.synthetic.test", False),
])
def test_public_channel_hosts_do_not_merge_clusters(value: str, weak: bool) -> None:
    samples = [(sid, {"meta": {}, "leads": [_c2(value)]}) for sid in ("s1", "s2")]
    assert (Fingerprint("c2", value) in extract_weak_fingerprints(samples[0][1])) is weak
    clusters = correlate(samples)
    if weak:
        assert clusters == []
    else:
        assert [c.members for c in clusters] == [["s1", "s2"]] and clusters[0].weak_shared == []


def test_weak_shared_listed_inside_cluster_formed_by_strong_key() -> None:
    def report(sign_hint: str) -> dict[str, Any]:
        return {"meta": {"sign_sha256": SIGNER, "uni_appid": "__UNI__SYNTH",
                         "certificates": [{"template_review_hint": {"predicted_label": sign_hint}}]},
                "leads": [_c2("gitee.com")]}

    (cluster,) = correlate([("s1", report("public_scaffold_default")), ("s2", report("standard_custom"))])
    assert [(f.kind, f.value) for f in cluster.shared] == [("uni_appid", "__UNI__SYNTH")]
    assert cluster.weak_shared == [
        (Fingerprint("c2", "gitee.com"), "public_channel"),
        (Fingerprint("sign", SIGNER), "rd11_public_scaffold"),
    ]


def test_rare_ja4_weight_is_capped() -> None:
    rows = [_row(n, builds=[{"identifier": "build-root-1"}]) for n in ("a", "b")]
    for row in rows:
        row["passive_ja4"] = [JA4, JA4.replace("1516", "1517"), JA4.replace("1516", "1518")]
    pair = _pair(linkage.rank_link_candidates(rows), "a", "b")
    assert pair is not None
    (tls,) = [s for s in pair["supplemental_evidence"] if s["family"] == "tls_fingerprint"]
    assert (tls["match_count"], tls["weight"]) == (3, 8)


def test_weak_revision_of_the_same_sample_overrides_its_strong_revision() -> None:
    rows = [
        _row("a", ("authenticode_signer", SIGNER, ""), builds=[{"identifier": "build-root-1"}], tool_version="1.0.0"),
        _row("a", ("authenticode_signer", SIGNER, "authenticode_unverified"), builds=[{"identifier": "build-root-1"}],
             tool_version="2.0.0"),
        _row("b", ("authenticode_signer", SIGNER, ""), builds=[{"identifier": "build-root-1"}]),
    ]
    pair = _pair(linkage.rank_link_candidates(rows), "a", "b")
    assert pair is not None and pair["strong_family_count"] == 0
    assert any(row["reason"] == "authenticode_unverified" for row in pair["excluded_evidence"])


def test_ios_udid_set_requires_device_identifier_shape() -> None:
    for devices in ([False], ["unknown"], ["A" * 40, "unknown"], ["A" * 40, ""]):
        report = {"meta": {"ios_bundle": {"mobileprovision": {"ProvisionedDevices": devices}}}}
        assert _kinds(report) == {}
    ok = {"meta": {"ios_bundle": {"mobileprovision": {"ProvisionedDevices": ["00008030-001A2B3C4D5E6F70"]}}}}
    assert [k for k, _ in _kinds(ok)] == ["ios_udid_set"]


def test_windows_generic_sign_sha256_defers_to_verified_authenticode() -> None:
    weak = [_row(n, ("authenticode_signer", SIGNER, "authenticode_unverified"), sign=SIGNER,
                 builds=[{"identifier": "build-root-1"}]) for n in ("a", "b")]
    pair = _pair(linkage.rank_link_candidates(weak), "a", "b")
    assert pair is not None and pair["strong_family_count"] == 0
    strong = [_row(n, ("authenticode_signer", SIGNER, ""), sign=SIGNER) for n in ("a", "b")]
    pair = _pair(linkage.rank_link_candidates(strong), "a", "b")
    assert pair is not None
    (signing,) = pair["supporting_evidence"]
    assert [m["kind"] for m in signing["matches"]] == ["authenticode_signer"]


def test_android_rd11_public_scaffold_certificate_is_exclusion_only() -> None:
    rows = [_row(n, sign=SIGNER, builds=[{"identifier": "build-root-1"}]) for n in ("a", "b")]
    for row in rows:
        row["sign_public_scaffold"] = True
    pair = _pair(linkage.rank_link_candidates(rows), "a", "b")
    assert pair is not None and pair["strong_family_count"] == 0
    assert {"family": "signing", "kind": "certificate_sha256", "value": SIGNER, "weight": 0,
            "reason": "rd11_public_scaffold"} in pair["excluded_evidence"]


def test_broad_platform_cap_survives_ioc_echo_and_counts_broad_families_once() -> None:
    merchant = "mch_id=1234567890"
    echo = [_row(f"s{i}", ("apple_enterprise_team_id", "TEAM123456", ""), ("merchant_id", merchant, ""),
                 cases=(f"case-{i}",), iocs=[merchant]) for i in range(4)]
    pair = _pair(linkage.rank_link_candidates(echo), "s0", "s1")
    assert pair is not None and pair["review_priority_score"] == 49
    assert any(row["reason"] == "platform-anchor-echo" for row in pair["excluded_evidence"])
    domain = [_row(f"s{i}", ("apple_enterprise_team_id", "TEAM123456", ""), ("pdb_guid", GUID, ""),
                   cases=(f"case-{i}",), iocs=["shared.synthetic.test"] if i < 2 else None) for i in range(4)]
    pair = _pair(linkage.rank_link_candidates(domain), "s0", "s1")
    assert pair is not None and pair["uncapped_score"] == 98
    assert pair["review_priority_score"] == 89


def test_correlate_unverified_windows_signer_never_clusters() -> None:
    def report(verification: str) -> dict[str, Any]:
        return {"meta": {"sign_sha256": SIGNER, "windows_pe": {
            "authenticode_verification": verification, "authenticode_verified_signer_sha256":
                SIGNER if verification == "verified" else ""}}, "leads": []}

    assert correlate([("s1", report("unverified:image_digest_mismatch")), ("s2", report("verified"))]) == []
    assert [c.members for c in correlate([("s1", report("verified")), ("s2", report("verified"))])] == [["s1", "s2"]]


@pytest.mark.parametrize("meta", [
    {"platform": "windows", "sign_sha256": SIGNER},
    {"sign_sha256": SIGNER, "windows_pe": {"authenticode_verification": "unverified:signer_count"}},
])
def test_windows_sign_without_local_verification_is_flagged_and_exclusion_only(meta: dict[str, Any]) -> None:
    from fxapk.core import corpus

    assert corpus.manifest_entry({"meta": meta}).get("sign_authenticode_unverified") is True
    rows = [_row(n, sign=SIGNER, builds=[{"identifier": "build-root-1"}]) for n in ("a", "b")]
    for row in rows:
        row["sign_authenticode_unverified"] = True
    pair = _pair(linkage.rank_link_candidates(rows), "a", "b")
    assert pair is not None and pair["strong_family_count"] == 0
    assert any(row["reason"] == "authenticode_unverified" for row in pair["excluded_evidence"])


def _win_report(sign: str, *, subject: str = "CN=Synthetic Signer", sideload: bool = False) -> dict[str, Any]:
    return {"meta": {"sign_sha256": sign, "windows_pe": {
        "authenticode_verification": "verified", "authenticode_verified_signer_sha256": sign,
        "cert_details": [{"sha256": sign, "subject": subject, "issuer": subject}]}},
        "findings": [{"id": "WIN-DLL-SIDELOADING-PAIR"}] if sideload else [], "leads": []}


@pytest.mark.parametrize(("kwargs", "reason"), [
    ({"subject": "CN=Unknown, OU=Unknown, O=Unknown, L=Unknown, ST=Unknown, C=Unknown"}, "rd11_public_scaffold"),
    ({"sideload": True}, "sideload_host"),
])
def test_correlate_windows_signer_follows_platform_weakness(kwargs: dict[str, Any], reason: str) -> None:
    report = _win_report(SIGNER, **kwargs)
    assert extract_weak_fingerprints(report) == {Fingerprint("sign", SIGNER): reason}
    assert correlate([("s1", report), ("s2", _win_report(SIGNER, **kwargs))]) == []


def test_correlate_weakness_is_per_sample() -> None:
    weak = {"meta": {"sign_sha256": SIGNER, "windows_pe": {"authenticode_verification": "unverified:image_digest_mismatch"}},
            "leads": []}
    (cluster,) = correlate([("s1", _win_report(SIGNER)), ("s2", _win_report(SIGNER)), ("s3", weak)])
    assert cluster.members == ["s1", "s2"]
    assert cluster.weak_shared == []


def test_tls_support_reaches_ml_features_and_omitted_review() -> None:
    from fxapk.core.linkage_review import explain_link_candidate

    rows = [_row(n, builds=[{"identifier": "build-root-1"}]) for n in ("a", "b")]
    for row in rows:
        row["passive_ja4"] = [JA4]
    result = linkage.rank_link_candidates(rows)
    pair = _pair(result, "a", "b")
    assert pair is not None
    features = linkage_ml.extract_pair_features(pair)
    assert (features["match_count_tls_fingerprint"], features["weight_tls_fingerprint"]) == (1.0, 4.0)
    omitted = explain_link_candidate(rows, _sample("a"), _sample("b"))["candidate"]
    assert omitted["supplemental_evidence"] == [
        {"family": "tls_fingerprint", "strength": "weak", "weight": 4, "match_count": 1, "values_omitted": True}
    ]


@pytest.mark.parametrize("native_name", ["libgojni.so", "libhermes.so"])
def test_go_build_from_the_same_shared_native_is_not_a_second_family(native_name: str) -> None:
    from tests.test_linkage import _native  # pyright: ignore[reportPrivateUsage]

    lib = "e" * 64
    go = "a" * 64
    rows = []
    for n in ("a", "b"):
        row = _row(n, native=[_native(lib, native_name)])
        row["platform_anchors"] = [{"kind": "go_build", "value": go, "source_sha256": lib}]
        rows.append(row)
    pair = _pair(linkage.rank_link_candidates(rows), "a", "b")
    assert pair is not None
    assert "build_identity" not in {s["family"] for s in pair["supporting_evidence"]}
    assert {"family": "build_identity", "kind": "go_build", "value": go, "weight": 0,
            "reason": "shared-native-component"} in pair["excluded_evidence"]
    assert pair["strong_family_count"] <= 1


def test_go_build_from_different_native_bytes_still_counts() -> None:
    from tests.test_linkage import _native  # pyright: ignore[reportPrivateUsage]

    go = "a" * 64
    rows = []
    for n, lib in (("a", "e" * 64), ("b", "f" * 64)):
        row = _row(n, native=[_native(lib, "libagent.so")])
        row["platform_anchors"] = [{"kind": "go_build", "value": go, "source_sha256": lib}]
        rows.append(row)
    pair = _pair(linkage.rank_link_candidates(rows), "a", "b")
    assert pair is not None and [s["family"] for s in pair["supporting_evidence"]] == ["build_identity"]


def _rd7_baseline(candidate: dict[str, Any]) -> dict[str, Any]:
    from fxapk.core import _rd7_linkage as rd7

    policy = {
        "baseline_weights": rd7._baseline_weights_plain(),  # pyright: ignore[reportPrivateUsage]
        "calibrated_weights": rd7._baseline_weights_plain(),  # pyright: ignore[reportPrivateUsage]
        "baseline_caps": dict(rd7.BASELINE_RULE_CAPS),
        "calibrated_caps": dict(rd7.BASELINE_RULE_CAPS),
    }
    state, declared = rd7.extract_candidate_rule_state(candidate)
    evaluated = rd7.evaluate_calibrated_rule_state(state, policy, use_calibrated=False)
    assert evaluated["final_score"] <= declared
    return evaluated


def _c4e_corpus() -> list[dict[str, Any]]:
    merchant = "mch_id=1234567890"
    rows = [
        _row("sig1", ("authenticode_signer", SIGNER, "")), _row("sig2", ("authenticode_signer", SIGNER, "")),
        _row("two1", ("pdb_guid", GUID, ""), ("merchant_id", merchant, "")),
        _row("two2", ("pdb_guid", GUID, ""), ("merchant_id", merchant, "")),
        _row("bld1", ("ios_udid_set", "d" * 64, ""), builds=[{"identifier": "build-root-1"}]),
        _row("bld2", ("ios_udid_set", "d" * 64, ""), builds=[{"identifier": "build-root-1"}]),
        _row("w1", ("authenticode_signer", "2" * 64, ""), builds=[{"identifier": "build-root-2"}]),
        _row("w2", ("authenticode_signer", "2" * 64, "authenticode_unverified"), builds=[{"identifier": "build-root-2"}]),
    ]
    rows += [_row(f"e{i}", ("apple_enterprise_team_id", "TEAM123456", ""),
                  ("pdb_guid", "99999999-9999-9999-9999-999999999999", ""),
                  cases=(f"case-{i}",), iocs=["shared.synthetic.test"] if i < 2 else None) for i in range(4)]
    rows += [_row(f"g{i}", ("go_build", "7" * 64, ""), ("merchant_id", "mch_id=1234598765", ""),
                  cases=(f"case-g{i}",), builds=[{"identifier": "build-root-g"}] if i < 2 else None) for i in range(4)]
    rows += [_row(f"t{i}", ("apple_team_id", "TEAM654321", ""), cases=(f"case-t{i}",)) for i in range(4)]
    rows += [_row(f"n{i}", ("apple_enterprise_team_id", "TEAMNAT001", ""), cases=(f"case-n{i}",),
                  native=[{"name": "libshared_kit.so", "sha256": "5" * 64}],
                  iocs=["kit.synthetic.test"] if i < 2 else None) for i in range(4)]
    rows += [_row(f"k{i}", ("apple_enterprise_team_id", "TEAMKIT001", ""), ("ios_udid_set", "e" * 64, ""),
                  cases=(f"case-k{i}",), builds=[{"identifier": "build-root-k"}] if i < 2 else None,
                  repack_verdict="repack_suspected" if i == 0 else "unknown") for i in range(4)]
    for name in ("sig1", "sig2", "bld1", "bld2"):
        next(r for r in rows if r["sample_sha256"] == _sample(name))["passive_ja4"] = [JA4]
    return rows


def test_rd7_baseline_evaluation_reproduces_c4e_rule_scores() -> None:
    result = linkage.rank_link_candidates(_c4e_corpus(), limit=50)
    families = {s["family"] for c in result["candidates"] for s in c["supporting_evidence"]}
    assert {"signing", "build_identity", "payment", "device", "build", "ioc"} <= families
    assert any(c.get("supplemental_evidence") for c in result["candidates"])
    assert any(cap["code"] == "broad_shared_anchor_only" for c in result["candidates"] for cap in c["score_caps"])
    multi_broad = [c for c in result["candidates"] if c["strong_family_count"] > 1
                   and any(cap["code"] == "single_strong_family" for cap in c["score_caps"])]
    assert len(multi_broad) >= 2
    assert any(any(cap["code"] == "repack_suspected" for cap in c["score_caps"]) for c in multi_broad)
    assert any({s["family"] for s in c["supporting_evidence"]} >= {"native", "signing", "ioc"} for c in multi_broad)
    for candidate in result["candidates"]:
        evaluated = _rd7_baseline(candidate)
        assert evaluated["uncapped_score"] == candidate["uncapped_score"], candidate["candidate_id"]
        assert evaluated["final_score"] == candidate["review_priority_score"], candidate["candidate_id"]
        assert evaluated["strong_family_count"] == candidate["strong_family_count"]
        assert evaluated["support_family_count"] == candidate["support_family_count"]
