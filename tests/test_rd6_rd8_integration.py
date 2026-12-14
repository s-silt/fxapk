"""Focused synthetic integration and invariant tests for RD6 & RD8 (INT-1A).

Strictly offline, pure synthetic fixtures, zero new dependencies.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.resources
import json
from pathlib import Path
from typing import Any

import pytest

from fxapk.analyzers.classify import classify_app
from fxapk.analyzers.repack_identity import RepackIdentityAnalyzer
from fxapk.core import _rd6_classifier as rd6
from fxapk.core import _rd8_repack as rd8
from fxapk.core.models import (
    CertInfo,
    Endpoint,
    Evidence,
    EvidenceScope,
    Finding,
    Lead,
    LeadCategory,
    Report,
    Severity,
)
from fxapk.core.recognition_codec import canonical_json_v1, parse_json_v1
from tests.conftest import FakeContext

_ELF = b"\x7fELF" + b"\x00" * 16
_RICH_STACK_FILES = {
    "lib/arm64-v8a/libhermes.so": _ELF,
    "lib/arm64-v8a/libjsi.so": _ELF,
    "lib/arm64-v8a/libopencv_java4.so": _ELF,
    "lib/arm64-v8a/libcardioDecider.so": _ELF,
    "lib/arm64-v8a/libsqlcipher.so": _ELF,
}

_FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "numpy",
        "sklearn",
        "scikit_learn",
        "torch",
        "z3",
        "pickle",
        "_pickle",
        "joblib",
        "marshal",
        "shelve",
        "dill",
        "cloudpickle",
        "subprocess",
        "requests",
        "socket",
        "urllib",
        "http",
    }
)


def _blank_report(**meta: object) -> Report:
    return Report(
        package_name="com.example.synthetic",
        meta=dict(meta),
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )


def _cert(sha256: str = "ab" * 32, *, is_debug: bool = False, schemes: list[str] | None = None) -> CertInfo:
    return CertInfo(
        subject="CN=Synthetic",
        issuer="CN=Synthetic",
        sha256=sha256,
        not_before="2024-01-01T00:00:00",
        not_after="2049-01-01T00:00:00",
        is_debug=is_debug,
        schemes=list(schemes or ["v1", "v2"]),
    )


def _classify_leads(report: Report) -> list[Lead]:
    return [
        lead
        for lead in report.leads
        if lead.category == LeadCategory.CONFIG_KEY
        and (
            "涉诈类型研判" in (lead.value or "")  # leak-scan: allow existing generic report field label
            or "应用类型研判" in (lead.value or "")
        )
    ]


# ---------------------------------------------------------------------------
# 1. Pure-stdlib / zero-new-deps AST guard & canonical rule self-verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mod_path", [Path(rd6.__file__), Path(rd8.__file__)])
def test_core_modules_have_no_forbidden_imports_or_exec(mod_path: Path) -> None:
    tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
    imported_top: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_top.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_top.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"eval", "exec", "__import__"}
    assert imported_top.isdisjoint(_FORBIDDEN_RUNTIME_IMPORTS)


def test_packaged_json_artifacts_verify_canonically() -> None:
    model = rd6.load_default_calibrated_weights()
    assert model.model_version == rd6.MODEL_VERSION
    assert model.repack_host_sdk_guard is True
    assert len(model.classes) == 10
    assert len(model.feature_names) == 47

    policy = rd8.load_default_policy()
    assert policy.schema_version == "1.0"
    assert policy.scale == rd8.SCORE_SCALE
    assert policy.official_diff_disclaimer == rd8.OFFICIAL_DIFF_DISCLAIMER

    for fname in (rd6.DEFAULT_WEIGHTS_FILENAME, rd8.DEFAULT_POLICY_FILENAME):
        raw_bytes = (importlib.resources.files("fxapk") / "rules" / fname).read_bytes()
        parsed = parse_json_v1(raw_bytes.decode("utf-8"))
        assert isinstance(parsed, dict)
        assert canonical_json_v1(parsed) == raw_bytes


def test_rd6_weights_tamper_and_strict_rejection(tmp_path: Path) -> None:
    raw_bytes = (
        importlib.resources.files("fxapk") / "rules" / rd6.DEFAULT_WEIGHTS_FILENAME
    ).read_bytes()
    doc = parse_json_v1(raw_bytes.decode("utf-8"))
    assert isinstance(doc, dict)

    # 1) Weight tamper without re-sealing hash
    tampered = copy.deepcopy(doc)
    tampered["bias_bp"][0] += 1
    bad_path = tmp_path / "tampered_rd6.json"
    bad_path.write_bytes(canonical_json_v1(tampered))
    with pytest.raises(rd6.CalibratedModelError, match="artifact_sha256_mismatch"):
        rd6.load_calibrated_weights(bad_path)

    # 2) Non-canonical pretty-printed bytes rejected on file load
    pretty_path = tmp_path / "pretty_rd6.json"
    pretty_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(rd6.CalibratedModelError, match="non_canonical_model_bytes"):
        rd6.load_calibrated_weights(pretty_path)

    # 3) Resealed repack_host_sdk_guard=False rejected
    no_guard = copy.deepcopy(doc)
    no_guard["repack_host_sdk_guard"] = False
    unsigned = {k: v for k, v in no_guard.items() if k != "artifact_sha256"}
    no_guard["artifact_sha256"] = hashlib.sha256(canonical_json_v1(unsigned)).hexdigest()
    with pytest.raises(rd6.CalibratedModelError, match="repack_host_sdk_guard_must_be_true"):
        rd6.validate_calibrated_weights_dict(no_guard)


def test_rd8_policy_tamper_and_forbidden_term_rejection(tmp_path: Path) -> None:
    raw_bytes = (
        importlib.resources.files("fxapk") / "rules" / rd8.DEFAULT_POLICY_FILENAME
    ).read_bytes()
    doc = parse_json_v1(raw_bytes.decode("utf-8"))
    assert isinstance(doc, dict)

    # 1) Weight tamper without re-sealing hash
    tampered = copy.deepcopy(doc)
    tampered["verdict_model"]["biases_bp"]["unknown"] += 1
    bad_path = tmp_path / "tampered_rd8.json"
    bad_path.write_bytes(canonical_json_v1(tampered))
    with pytest.raises(rd8.PolicyIntegrityError, match="artifact_sha256_mismatch"):
        rd8.load_policy(bad_path)

    # 2) Resealed forbidden assertive term rejected
    bad_term = copy.deepcopy(doc)
    bad_term["policy_id"] = "confirmed_implant_policy"
    body = {k: v for k, v in bad_term.items() if k != "artifact_sha256"}
    bad_term["artifact_sha256"] = hashlib.sha256(canonical_json_v1(body)).hexdigest()
    with pytest.raises(rd8.PolicyIntegrityError, match="forbidden_assertive_term"):
        rd8.validate_policy_dict(bad_term)


# ---------------------------------------------------------------------------
# 2. RD6 classify_app integration: repack guard, fine-grained classes, fallback
# ---------------------------------------------------------------------------


def test_classify_repack_suspected_without_independent_c2_must_abstain() -> None:
    report = _blank_report(
        repack_identity={"verdict": "repack_suspected"},
        dangerous_matched=["CAMERA", "RECORD_AUDIO", "READ_CONTACTS", "READ_SMS", "RECEIVE_SMS"],
        sdks=["Agora RTC", "Alipay", "WeChat", "JPush", "Flutter"],
        crypto_addresses=["TSyntheticRepackHostAddr00000000001"],
        payment_keywords=["聚合支付", "USDT", "充值"],
        contacts={"telegram": 1, "qq": 1},
        closure={"status": "partial", "gaps": ["origin_missing"]},
    )
    existing_lead = Lead(
        category=LeadCategory.DOMAIN,
        value="host.example.com",
        advice="建议调证",
        source_refs=[
            Evidence(
                source="runtime",
                location="pcap",
                snippet="ordinary host contact without implant attribution",
                scope=EvidenceScope.CASE_EVIDENCE,
                provenance={"implant_attributed": False},
            )
        ],
    )
    report.leads = [existing_lead]
    report.endpoints = [
        Endpoint(value="https://host.example.com/bet/place", kind="url"),
        Endpoint(value="https://host.example.com/vchat/room", kind="url"),
    ]
    report.findings = [
        Finding(
            id="H1",
            title="视频通话与投注页面",
            severity=Severity.INFO,
            category="ui",
            description="一对一视频通话 下注 彩票",
        )
    ]

    classify_app(report)

    cls = report.meta["app_classification"]
    assert cls["type"] == "未定"
    assert cls["reason"] == "repack_suspected_without_independent_c2_or_stealer"
    assert cls["top_candidate"] is None
    assert cls["calibrated"]["type"] == "未定"
    assert cls["calibrated"]["all_scores_bp"] is None
    assert cls["calibrated"]["produce_investigation_lead"] is False
    assert cls["calibrated"]["advisory_only"] is True
    assert _classify_leads(report) == []
    # Closure and existing leads are never altered.
    assert report.meta["closure"] == {"status": "partial", "gaps": ["origin_missing"]}
    assert existing_lead.advice == "建议调证"


def test_classify_repack_unlocked_by_independent_rat_evidence() -> None:
    report = _blank_report(
        repack_identity={"verdict": "repack_suspected"},
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
    )
    report.leads = [
        Lead(
            category=LeadCategory.DOMAIN,
            value="ctrl.example.net",
            advice="建议调证",
            source_refs=[
                Evidence(
                    source="runtime",
                    location="pcap",
                    snippet="implant c2",
                    scope=EvidenceScope.CASE_EVIDENCE,
                    provenance={"implant_attributed": True},
                )
            ],
        )
    ]
    report.endpoints = [Endpoint(value="https://ctrl.example.net/rat/cmd", kind="url")]
    report.findings = [
        Finding(
            id="R1",
            title="远控木马行为",
            severity=Severity.HIGH,
            category="behavior",
            description="无障碍静默劫持与黑屏保活控屏",
        )
    ]

    runtime_leads = report.leads
    report.leads = []
    classify_app(report)
    assert report.meta["app_classification"]["engine"] == "rd6_repack_guard"
    assert _classify_leads(report) == []
    report.leads = runtime_leads
    classify_app(report)

    cls = report.meta["app_classification"]
    assert cls["type"] == "远程控制"
    assert cls["engine"] == "rd6_calibrated"
    assert cls["advisory_only"] is False
    assert cls["calibrated"]["type"] == "远程控制"
    assert cls["calibrated"]["decision_kind"] == "calibrated_classification"
    assert cls["calibrated"]["advisory_only"] is False
    assert cls["calibrated"]["produce_investigation_lead"] is True
    assert isinstance(cls["calibrated"]["investigation"], dict)
    leads = _classify_leads(report)
    assert len(leads) == 1
    assert leads[0].value == "应用类型研判：远程控制"
    assert leads[0].advice == "建议调证"
    assert leads[0].base_advice == "建议调证"


def test_classify_fallback_to_yaml_when_weights_tampered(tmp_path: Path) -> None:
    bad_weights = tmp_path / "broken_weights.json"
    bad_weights.write_text('{"artifact_sha256": "0000"}', encoding="utf-8")

    report = _blank_report(
        permissions=[
            "android.permission.READ_CONTACTS",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
        ],
        dangerous_matched=["READ_CONTACTS", "READ_SMS"],
    )
    report.endpoints = [Endpoint(value="https://api.example.com/loan/apply", kind="url")]
    report.findings = [
        Finding(
            id="L1",
            title="借款额度",
            severity=Severity.INFO,
            category="text",
            description="立即放款 秒到账",
        )
    ]

    classify_app(report, weights_path=bad_weights)

    cls = report.meta["app_classification"]
    assert cls["type"] == "贷款盘"
    assert cls["calibrated"]["status"] == "unavailable"
    assert cls["calibrated"]["fallback"] == "app_types.yaml"
    assert len(_classify_leads(report)) == 1


def test_classify_input_caps_and_anti_fraud_copy_and_idempotence() -> None:
    # Oversized endpoints & anti-fraud warning text must not falsely trigger gambling/extortion.
    report = _blank_report(
        repack_identity={"verdict": "unknown"},
    )
    report.endpoints = [
        Endpoint(value=f"https://cdn.example.com/beta_feature/{i}/drawable/icon.png", kind="url")
        for i in range(400)
    ]
    report.findings = [
        Finding(
            id="AF1",
            title="反诈提醒",
            severity=Severity.INFO,
            category="ui",
            description="警惕裸聊敲诈上传通讯录与虚假投资杀猪盘骗局。",
        )
    ]

    feats = rd6.extract_signal_feature_dict(report)
    assert feats["path_gambling_bet"] == 0
    assert feats["text_blackmail_extortion"] == 0
    assert feats["text_invest_finance"] == 0

    classify_app(report)
    assert report.meta["app_classification"]["type"] == "未定"

    # Re-classifying after a prior classification lead must not self-reinforce.
    report.leads.append(
        Lead(
            category=LeadCategory.CONFIG_KEY,
            value="涉诈类型研判：裸聊敲诈",  # leak-scan: allow synthetic report label
            notes="通讯录群发敲诈（命中信号：text_blackmail_extortion）",
            source_refs=[
                Evidence(
                    source="analysis-derived",
                    location="rd6_calibrated",
                    snippet="text_blackmail_extortion",
                    scope=EvidenceScope.CASE_EVIDENCE,
                )
            ],
        )
    )
    feats_after = rd6.extract_signal_feature_dict(report)
    assert feats_after["text_blackmail_extortion"] == 0


# ---------------------------------------------------------------------------
# 3. RD8 repack_identity integration: three-state, blind packed, bounded hints
# ---------------------------------------------------------------------------


def test_repack_identity_unobservable_packed_stays_unknown_and_suppresses_prefixes() -> None:
    files = {
        "META-INF/HXK.RSA": b"\x30\x82",
        "lib/arm64-v8a/libflutter.so": _ELF,
        "lib/arm64-v8a/libjiagu.so": _ELF,  # known packer stub in ZIP directory
    }
    ctx = FakeContext(
        package_name="com.solara.app",
        files=files,
        native_libs=[p for p in files if p.endswith(".so")],
        certificates=[_cert(is_debug=False)],
        dex_strings=["Lcom/solara/app/MainActivity;", "Lx/y/NativeBridge;"],
    )
    res = RepackIdentityAnalyzer().analyze(ctx)
    ri = res.meta["repack_identity"]

    assert ri["verdict"] == "unknown"
    assert ri["isolated_package_prefix_candidates"] == []
    assert ri["prefix_isolation_status"] == "unavailable_dex_blind"
    assert ri["rd8_isolation"]["safety_gates"]["is_hardened"] is True
    assert ri["rd8_isolation"]["safety_gates"]["is_dex_blind"] is True
    assert ri["rd8_isolation"]["safety_gates"]["self_built_blocked"] is True
    assert res.findings == []


def test_repack_identity_dex_unavailable_stays_unknown() -> None:
    ctx = FakeContext(
        package_name="com.solara.app",
        files={"META-INF/HXK.RSA": b"\x30\x82", "lib/arm64-v8a/libflutter.so": _ELF},
        native_libs=["lib/arm64-v8a/libflutter.so"],
        certificates=[_cert(is_debug=False)],
    )
    ctx.dex_available = False  # type: ignore[attr-defined]

    res = RepackIdentityAnalyzer().analyze(ctx)
    ri = res.meta["repack_identity"]

    assert ri["verdict"] == "unknown"
    assert ri["isolated_package_prefix_candidates"] == []
    assert ri["prefix_isolation_status"] == "unavailable_dex_blind"


def test_repack_identity_bounded_prefix_hints_and_redaction_and_no_injection_claim() -> None:
    # Over 80 distinct prefixes -> must be bounded to <= 64 and marked analyst_hint_only.
    dex_strings = [f"Lcom/hostbrand/mod{i}/Cls{i};" for i in range(40)]
    dex_strings += [f"Lorg/extra{i}/Sub/Item{i};" for i in range(45)]
    dex_strings += [
        "Lx/a/jni/Loader;",
        "Lcom/confirmed_implant/bridge/Hook;",
    ]
    files = {"META-INF/QQWWEEDD.RSA": b"\x30\x82", **_RICH_STACK_FILES}
    ctx = FakeContext(
        package_name="com.hostbrand.wallet",
        files=files,
        native_libs=[p for p in files if p.endswith(".so")],
        certificates=[_cert(is_debug=False)],
        dex_strings=dex_strings,
    )

    res = RepackIdentityAnalyzer().analyze(ctx)
    ri = res.meta["repack_identity"]

    assert ri["verdict"] == "repack_suspected"
    cands = ri["isolated_package_prefix_candidates"]
    assert 0 < len(cands) <= rd8.MAX_PREFIX_ENTRIES
    assert ri["prefix_isolation_status"] == "available"
    assert ri["official_diff_disclaimer"] == rd8.OFFICIAL_DIFF_DISCLAIMER
    for cand in cands:
        assert cand["heuristic_role"] == "analyst_hint_only"
        assert cand["isolation_action"] in {
            "isolate_pending_official_diff",
            "review_pending_official_diff",
        }
        assert "confirmed_implant" not in cand["package_prefix"].lower()

    # Finding wording must never assert injection/backdoor without an official baseline.
    finding = next(f for f in res.findings if f.id == "REPACK-IDENTITY-SUSPECTED")
    text = finding.title + finding.description + finding.recommendation
    for banned in ("后门", "植入", "注入", "恶意"):
        assert banned not in text


def test_repack_identity_release_dictionary_alias_is_advisory() -> None:
    files = {"META-INF/PRODUCTION.RSA": b"\x30\x82", **_RICH_STACK_FILES}
    ctx = FakeContext(
        package_name="com.solara.wallet",
        files=files,
        native_libs=[p for p in files if p.endswith(".so")],
        certificates=[_cert(is_debug=False)],
        dex_strings=["Lcom/solara/wallet/MainActivity;"],
    )
    res = RepackIdentityAnalyzer().analyze(ctx)
    ri = res.meta["repack_identity"]
    assert ri["verdict"] == "repack_suspected"
    assert ri["rd8_isolation"]["verdict"] == "unknown"
    assert ri["rd8_isolation"]["heuristic_role"] == "analyst_hint_only"
    assert any(f.id == "REPACK-IDENTITY-SUSPECTED" for f in res.findings)

    ctx.dex_available = False  # type: ignore[attr-defined]
    blind = RepackIdentityAnalyzer().analyze(ctx)
    blind_identity = blind.meta["repack_identity"]
    assert blind_identity["verdict"] == "repack_suspected"
    assert blind_identity["rd8_isolation"]["verdict"] == "unknown"
    assert any(f.id == "REPACK-IDENTITY-SUSPECTED" for f in blind.findings)
    report = _blank_report(repack_identity=blind_identity)
    report.endpoints = [Endpoint(value="https://example.test/rat/cmd", kind="url")]
    classify_app(report)
    assert report.meta["app_classification"]["engine"] == "rd6_repack_guard"
    assert _classify_leads(report) == []


def test_repack_identity_tampered_policy_fails_closed(tmp_path: Path) -> None:
    bad_policy = tmp_path / "bad_policy.json"
    bad_policy.write_text('{"policy_id":"bad"}', encoding="utf-8")

    ctx = FakeContext(
        package_name="com.solara.app",
        files={"META-INF/HXK.RSA": b"\x30\x82", "lib/arm64-v8a/libjiagu.so": _ELF},
        native_libs=["lib/arm64-v8a/libjiagu.so"],
        certificates=[_cert(is_debug=False)],
    )
    res = RepackIdentityAnalyzer(policy_path=bad_policy).analyze(ctx)
    ri = res.meta["repack_identity"]
    assert ri["verdict"] == "unknown"
    assert ri["isolated_package_prefix_candidates"] == []
    assert ri["rd8_isolation"]["status"] == "unavailable"


def test_rd8_zero_inflation_adapter_never_reads_file_or_dex() -> None:
    class _ZeroInflationTrapContext:
        sample_sha256 = "1" * 64

        def list_files(self) -> list[str]:
            return ["META-INF/HXK.RSA", "classes.dex", "lib/arm64-v8a/libflutter.so"]

        def declared_size(self, path: str) -> int | None:
            return 1_200_000 if path == "classes.dex" else 100

        def native_libs(self) -> list[str]:
            return ["lib/arm64-v8a/libflutter.so"]

        @property
        def package_name(self) -> str:
            raise AssertionError("must not touch cold ctx.package_name")

        def certificates(self) -> list[Any]:
            raise AssertionError("must not touch lazy ctx.certificates()")

        def read_file(self, _path: str) -> bytes | None:
            raise AssertionError("must not inflate archive members")

        def dex_strings(self) -> list[str]:
            raise AssertionError("must not scan dex strings")

    meta = rd8.build_metadata_from_context(
        _ZeroInflationTrapContext(),
        package_name="com.solara.app",
        certificates=[_cert(sha256="2" * 64, is_debug=False)],
        dex_visibility="complete",
        is_hardened=False,
        package_prefix_tree=[
            {
                "prefix": "com.solara.app.ui",
                "class_count": 50,
                "depth": 4,
                "matches_manifest_brand": True,
                "matches_known_sdk": False,
                "is_obfuscated_short": False,
                "has_native_bridge_hint": False,
            }
        ],
    )
    policy = rd8.load_default_policy()
    out = rd8.evaluate_repack_isolation(meta, policy)
    assert out["verdict"] == "self_built"
    assert out["safety_gates"]["evidence_incomplete"] is False


def test_rd8_incomplete_evidence_blocks_self_built() -> None:
    policy = rd8.load_default_policy()
    base: dict[str, Any] = {
        "sample_sha256": "1" * 64,
        "package_name": "com.solara.app",
        "sig_files": ["META-INF/HXK.RSA"],
        "cert_count": 1,
        "cert_sha256s": ["2" * 64],
        "has_debug_cert": False,
        "v1_sig_present": True,
        "v2_v3_only": False,
        "so_basenames": ["libflutter.so"],
        "dex_count": 1,
        "dex_declared_sizes": [1_000_000],
        "is_hardened": False,
        "dex_visibility": "complete",
        "package_prefix_tree": [
            {
                "prefix": "com.solara.app.ui",
                "class_count": 40,
                "depth": 4,
                "matches_manifest_brand": True,
                "matches_known_sdk": False,
                "is_obfuscated_short": False,
                "has_native_bridge_hint": False,
            }
        ],
    }
    assert rd8.evaluate_repack_isolation(base, policy)["verdict"] == "self_built"

    for field, bad_val in (
        ("cert_count", 0),
        ("has_debug_cert", None),
        ("is_hardened", None),
        ("dex_visibility", "partial"),
        ("package_prefix_tree", None),
    ):
        broken = copy.deepcopy(base)
        broken[field] = bad_val
        out = rd8.evaluate_repack_isolation(broken, policy)
        assert out["verdict"] != "self_built", f"{field}={bad_val!r} must block self_built"
        assert out["safety_gates"]["evidence_incomplete"] is True


def test_rd6_cross_platform_derived_corpus_gating_repack_guard_and_quarantine() -> None:
    """PR-I1: Flutter/Hermes derived strings feed RD6 corpus with strict status/admitted/repack/quarantine gates."""
    from fxapk.analyzers.classify import _build_direct_report, _collect_report_derived_refs
    from fxapk.core.models import (
        ADVICE_REVIEW,
        DOWNGRADE_EVIDENCE_SCOPE,
        Confidence,
        has_case_evidence,
    )

    # 1) Usable flutter_analysis.business_terms & hermes_analysis.feature_candidates enter RD6 features
    #    and differ strictly from _build_direct_report(report).
    flutter_rep = _blank_report(
        flutter_analysis={
            "status": "partial",
            "business_terms": ["刷单返佣", "抢单任务", "反诈提醒：警惕裸聊敲诈上传通讯录"],
        }
    )
    flutter_vec = rd6.extract_signal_features(flutter_rep)
    flutter_direct_vec = rd6.extract_signal_features(_build_direct_report(flutter_rep))
    assert flutter_vec != flutter_direct_vec
    flutter_dict = rd6.extract_signal_feature_dict(flutter_rep)
    assert flutter_dict["text_task_rebate"] == 1
    assert flutter_dict["text_blackmail_extortion"] == 0

    hermes_rep = _blank_report(
        hermes_analysis={
            "status": "ok",
            "feature_candidates": ["彩票下注", "反诈宣传：防范刷单返佣"],
        }
    )
    hermes_vec = rd6.extract_signal_features(hermes_rep)
    hermes_direct_vec = rd6.extract_signal_features(_build_direct_report(hermes_rep))
    assert hermes_vec != hermes_direct_vec
    hermes_dict = rd6.extract_signal_feature_dict(hermes_rep)
    assert hermes_dict["text_gambling_bet"] == 1
    assert hermes_dict["text_task_rebate"] == 0

    # 2) status="failed", status="unavailable", admitted!=True/None, and empty candidate lists
    #    are ignored in RD6 & derived refs.
    for bad_meta in (
        {"flutter_analysis": {"status": "failed", "business_terms": ["刷单返佣"]}},
        {"flutter_analysis": {"status": "unavailable", "business_terms": ["刷单返佣"]}},
        {"flutter_analysis": {"status": "partial", "admitted": False, "business_terms": ["刷单返佣"]}},
        {"flutter_analysis": {"status": "partial", "admitted": 0, "business_terms": ["刷单返佣"]}},
        {"flutter_analysis": {"status": "partial", "admitted": "false", "business_terms": ["刷单返佣"]}},
        {"flutter_analysis": {"status": "ok", "business_terms": []}},
        {"hermes_analysis": {"status": "failed", "feature_candidates": ["彩票下注"]}},
        {"hermes_analysis": {"status": "ok", "admitted": False, "feature_candidates": ["彩票下注"]}},
        {"hermes_analysis": {"status": "ok", "admitted": 0, "feature_candidates": ["彩票下注"]}},
        {"hermes_analysis": {"status": "ok", "admitted": "false", "feature_candidates": ["彩票下注"]}},
        {"hermes_analysis": {"status": "ok", "feature_candidates": []}},
    ):
        bad_rep = _blank_report(**bad_meta)
        bad_dict = rd6.extract_signal_feature_dict(bad_rep)
        assert bad_dict["text_task_rebate"] == 0
        assert bad_dict["text_gambling_bet"] == 0
        _, ref_sources = _collect_report_derived_refs(bad_rep, "未定")
        assert "derived-native" not in ref_sources
        assert "derived-hermes" not in ref_sources

    # 2b) Long (>128 char) anti-fraud warning sentence with warning marker past char 128 MUST
    #     strip cleanly BEFORE 128-char truncation in both Flutter and Hermes derived lists.
    long_warning_pad = "安全合规说明内容" * 16  # 128 chars
    long_warning = f"刷单返佣与裸聊敲诈上传通讯录，{long_warning_pad}，反诈提醒切勿轻信"
    assert len(long_warning) == 152 and long_warning.index("反诈") > 128
    for long_meta in (
        {"flutter_analysis": {"status": "partial", "business_terms": [long_warning]}},
        {"hermes_analysis": {"status": "ok", "feature_candidates": [long_warning]}},
    ):
        long_rep = _blank_report(**long_meta)
        long_feats = rd6.extract_signal_feature_dict(long_rep)
        assert long_feats["text_task_rebate"] == 0
        assert long_feats["text_blackmail_extortion"] == 0

    # 3) repack_suspected CANNOT be unlocked by derived cross-platform strings alone.
    repack_rep = _blank_report(
        repack_identity={"verdict": "repack_suspected"},
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
        ],
        flutter_analysis={
            "status": "partial",
            "business_terms": ["无障碍静默劫持", "短信转发木马", "通讯录群发敲诈"],
        },
        hermes_analysis={
            "status": "ok",
            "feature_candidates": ["黑屏保活控屏", "拦截银行验证码", "录屏敲诈勒索"],
        },
    )
    repack_dict = rd6.extract_signal_feature_dict(repack_rep)
    assert repack_dict["repack_suspected"] == 1
    assert repack_dict["text_rat_remote_control"] == 0
    assert repack_dict["rat_stealth_combo"] == 0
    assert repack_dict["text_sms_trojan_forward"] == 0
    assert repack_dict["sms_stealer_exfil_combo"] == 0
    assert repack_dict["text_blackmail_extortion"] == 0
    cal_repack = rd6.classify_feature_vector(
        rd6.extract_signal_features(repack_rep), rd6.load_default_calibrated_weights()
    )
    assert cal_repack.type == rd6.UNDETERMINED_CLASS
    assert cal_repack.produce_investigation_lead is False
    classify_app(repack_rep)
    assert repack_rep.meta["app_classification"]["type"] == "未定"
    assert repack_rep.meta["app_classification"]["engine"] == "rd6_repack_guard"
    assert _classify_leads(repack_rep) == []

    # 3b) Standalone rd6.extract_signal_features + classify_feature_vector on repack_suspected
    #     with a derived-native BATCH_REFERENCE RAT endpoint MUST stay blocked by Gate 1.
    repack_ep_rep = _blank_report(
        repack_identity={"verdict": "repack_suspected"},
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
        ],
    )
    repack_ep_rep.endpoints = [
        Endpoint(
            value="https://ctrl.example.test/rat/cmd?note=无障碍静默劫持",
            kind="url",
            evidences=[
                Evidence(
                    source="derived-native",
                    location="lib/arm64-v8a/libapp.so@0x10",
                    scope=EvidenceScope.BATCH_REFERENCE,
                )
            ],
        ),
        Endpoint(
            value="https://ctrl.example.test/sms/exfil",
            kind="url",
            evidences=[
                Evidence(
                    source="derived-hermes",
                    location="hermes:assets/index.android.bundle",
                    scope=EvidenceScope.CASE_EVIDENCE,
                )
            ],
        ),
    ]
    repack_ep_feats = rd6.extract_signal_feature_dict(repack_ep_rep)
    assert repack_ep_feats["repack_suspected"] == 1
    assert repack_ep_feats["path_rat_remote_control"] == 0
    assert repack_ep_feats["rat_stealth_combo"] == 0
    assert repack_ep_feats["text_rat_remote_control"] == 0
    assert repack_ep_feats["sms_stealer_exfil_combo"] == 0
    cal_repack_ep = rd6.classify_feature_vector(
        rd6.extract_signal_features(repack_ep_rep), rd6.load_default_calibrated_weights()
    )
    assert cal_repack_ep.type == rd6.UNDETERMINED_CLASS
    assert cal_repack_ep.produce_investigation_lead is False
    assert cal_repack_ep.reason == "repack_suspected_without_independent_c2_or_stealer"

    # 3c) _run_rd6_calibrated keeps advisory_only=True when combined class disagrees with direct_cal_result.type.
    from fxapk.analyzers.classify import _run_rd6_calibrated

    rat_direct_rep = _blank_report(
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
    )
    rat_direct_rep.endpoints = [Endpoint(value="https://ctrl.example.test/rat/cmd", kind="url")]
    rat_direct_rep.findings = [
        Finding(id="R1", title="远控", severity=Severity.HIGH, category="behavior", description="无障碍静默劫持")
    ]
    rat_feats = rd6.extract_signal_features(rat_direct_rep)
    res_same, meta_same = _run_rd6_calibrated(
        rat_feats, direct_supported=True, expected_direct_type="远程控制"
    )
    assert res_same is not None and res_same.type == "远程控制"
    assert meta_same["decision_kind"] == "calibrated_classification"
    assert meta_same["advisory_only"] is False
    res_diff, meta_diff = _run_rd6_calibrated(
        rat_feats, direct_supported=True, expected_direct_type="违规放贷"
    )
    assert res_diff is not None and res_diff.type == "远程控制"
    assert meta_diff["decision_kind"] == "heuristic_candidate"
    assert meta_diff["advisory_only"] is True

    # 4) Standalone RD6 hit from derived-only cross-platform strings emits quarantined
    #    ADVICE_REVIEW / LOW / BATCH_REFERENCE lead (for both Flutter and Hermes).
    from fxapk.report.digest import build_digest
    from fxapk.report.json import to_dict

    for expected_src, derived_meta in (
        (
            "derived-native",
            {"flutter_analysis": {"status": "partial", "business_terms": ["无障碍静默劫持"]}},
        ),
        (
            "derived-hermes",
            {"hermes_analysis": {"status": "ok", "feature_candidates": ["无障碍静默劫持"]}},
        ),
    ):
        derived_rd6_rep = _blank_report(
            permissions=[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.MEDIA_PROJECTION",
            ],
            **derived_meta,
        )
        classify_app(derived_rd6_rep)
        cls = derived_rd6_rep.meta["app_classification"]
        assert cls["type"] == "远程控制"
        assert cls["engine"] == "rd6_calibrated"
        assert cls["derived_only"] is True
        assert cls["advisory_only"] is True
        assert cls["qualification"] == "review_only"
        assert cls["evidence_sources"] == [expected_src]
        assert cls["calibrated"]["model_threshold_hit"] is True
        assert cls["calibrated"]["produce_investigation_lead"] is False
        assert cls["calibrated"]["investigation"] is None
        assert cls["calibrated"]["advisory_only"] is True
        derived_digest = build_digest(to_dict(derived_rd6_rep))
        assert derived_digest["app_classification"]["calibrated"]["produce_investigation_lead"] is False
        assert derived_digest["app_classification"]["calibrated"]["model_threshold_hit"] is True
        assert derived_digest["app_classification"]["calibrated"]["investigation"] is None
        leads = _classify_leads(derived_rd6_rep)
        assert len(leads) == 1
        lead = leads[0]
        assert lead.value == "应用类型研判：远程控制"
        assert lead.advice == ADVICE_REVIEW
        assert lead.base_advice == ADVICE_REVIEW
        assert lead.confidence is Confidence.LOW
        assert DOWNGRADE_EVIDENCE_SCOPE in lead.downgrades
        assert has_case_evidence(lead.source_refs) is False
        assert lead.source_refs and all(
            ref.source == expected_src and ref.scope is EvidenceScope.BATCH_REFERENCE
            for ref in lead.source_refs
        )

    # 5) Non-contributing platform with ordinary SDK strings MUST NOT be cited as an evidence source.
    mixed_rep = _blank_report(
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
        flutter_analysis={"status": "partial", "business_terms": ["无障碍静默劫持"]},
        hermes_analysis={"status": "ok", "feature_candidates": ["ReactNative", "normalSdkVersion"]},
    )
    classify_app(mixed_rep)
    mixed_cls = mixed_rep.meta["app_classification"]
    assert mixed_cls["type"] == "远程控制"
    assert mixed_cls["evidence_sources"] == ["derived-native"]
    mixed_leads = _classify_leads(mixed_rep)
    assert len(mixed_leads) == 1
    assert [ref.source for ref in mixed_leads[0].source_refs] == ["derived-native"]

    # Redundant contributors (both Flutter and Hermes supplying the matched feature) cite both.
    both_rep = _blank_report(
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
        flutter_analysis={"status": "partial", "business_terms": ["无障碍静默劫持"]},
        hermes_analysis={"status": "ok", "feature_candidates": ["无障碍静默劫持"]},
    )
    classify_app(both_rep)
    both_cls = both_rep.meta["app_classification"]
    assert both_cls["type"] == "远程控制"
    assert sorted(both_cls["evidence_sources"]) == ["derived-hermes", "derived-native"]

    # Order-preserving additive attribution: a contributing derived-native endpoint placed BEFORE
    # 22 later direct endpoints (exhausting the 1,024-char endpoint corpus cap) alongside a
    # redundant Hermes cue MUST retain both derived-native and derived-hermes!
    ordered_rep = _blank_report(
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
        hermes_analysis={"status": "ok", "feature_candidates": ["无障碍静默劫持"]},
    )
    ordered_rep.endpoints = [
        Endpoint(
            value="https://ctrl.example.test/rat/cmd?note=无障碍静默劫持",
            kind="url",
            evidences=[
                Evidence(
                    source="derived-native",
                    location="lib/arm64-v8a/libapp.so@0x20",
                    scope=EvidenceScope.BATCH_REFERENCE,
                )
            ],
        ),
        *[
            Endpoint(
                value=f"https://cfg-{idx:02d}.remote-config-padding-domain.example.test/v1/cfg",
                kind="url",
                evidences=[Evidence(source="remote_config", location=f"rc:{idx}")],
            )
            for idx in range(22)
        ],
    ]
    classify_app(ordered_rep)
    ordered_cls = ordered_rep.meta["app_classification"]
    assert ordered_cls["type"] == "远程控制"
    assert sorted(ordered_cls["evidence_sources"]) == ["derived-hermes", "derived-native"]
    ordered_leads = _classify_leads(ordered_rep)
    assert len(ordered_leads) == 1
    assert sorted(ref.source for ref in ordered_leads[0].source_refs) == [
        "derived-hermes",
        "derived-native",
    ]

    # Truncated trailing endpoint MUST NOT be retroactively attributed when earlier derived
    # endpoints already exhausted the 1,024-char endpoint corpus budget during full scoring!
    truncated_rep = _blank_report(
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
        flutter_analysis={"status": "partial", "business_terms": ["无障碍静默劫持"]},
    )
    truncated_rep.endpoints = [
        *[
            Endpoint(
                value=f"https://fl-{idx:02d}.flutter-padding-domain.example.test/v1/assets/item",
                kind="url",
                evidences=[
                    Evidence(
                        source="derived-native",
                        location=f"lib/arm64-v8a/libapp.so@0x{idx:x}",
                        scope=EvidenceScope.BATCH_REFERENCE,
                    )
                ],
            )
            for idx in range(25)
        ],
        Endpoint(
            value="https://late.hermes.example.test/v1/ping?note=无障碍静默劫持",
            kind="url",
            evidences=[
                Evidence(
                    source="derived-hermes",
                    location="hermes:assets/index.android.bundle",
                    scope=EvidenceScope.BATCH_REFERENCE,
                )
            ],
        ),
    ]
    classify_app(truncated_rep)
    trunc_cls = truncated_rep.meta["app_classification"]
    assert trunc_cls["type"] == "远程控制"
    assert trunc_cls["evidence_sources"] == ["derived-native"]
    trunc_leads = _classify_leads(truncated_rep)
    assert len(trunc_leads) == 1
    assert [ref.source for ref in trunc_leads[0].source_refs] == ["derived-native"]

    # Endpoint text truncation receipt MUST record dropped trailing Hermes & Flutter endpoints
    # separately under derived_corpus_truncation["endpoints"] in both report and build_digest!
    trunc_ep_receipt = trunc_cls.get("derived_corpus_truncation", {}).get("endpoints")
    assert isinstance(trunc_ep_receipt, dict)
    assert trunc_ep_receipt["derived-hermes"] == {
        "total": 1,
        "included": 0,
        "truncated": 0,
        "dropped": 1,
    }
    assert trunc_ep_receipt["derived-native"]["dropped"] >= 1
    trunc_dict = to_dict(truncated_rep)
    assert (
        trunc_dict["meta"]["app_classification"]["derived_corpus_truncation"]["endpoints"]
        == trunc_ep_receipt
    )
    assert (
        build_digest(trunc_dict)["app_classification"]["derived_corpus_truncation"]["endpoints"]
        == trunc_ep_receipt
    )

    # 6) Explicit anti-fraud educational examples ("反诈科普。无障碍静默劫持权限案例") MUST be
    #    excluded wholesale, while generic operational reminders ("无障碍静默劫持。断开时提醒")
    #    MUST still strip only the reminder clause and keep the RAT signal!
    for edu_meta in (
        {"flutter_analysis": {"status": "partial", "business_terms": ["反诈科普。无障碍静默劫持权限案例"]}},
        {"hermes_analysis": {"status": "ok", "feature_candidates": ["反诈科普。无障碍静默劫持权限案例"]}},
    ):
        edu_rep = _blank_report(
            permissions=[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.MEDIA_PROJECTION",
            ],
            **edu_meta,
        )
        classify_app(edu_rep)
        assert edu_rep.meta["app_classification"]["type"] == "未定"
        assert _classify_leads(edu_rep) == []

    for ops_src, ops_meta in (
        ("derived-native", {"flutter_analysis": {"status": "partial", "business_terms": ["无障碍静默劫持。断开时提醒"]}}),
        ("derived-hermes", {"hermes_analysis": {"status": "ok", "feature_candidates": ["无障碍静默劫持。断开时提醒"]}}),
    ):
        ops_rep = _blank_report(
            permissions=[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.MEDIA_PROJECTION",
            ],
            **ops_meta,
        )
        classify_app(ops_rep)
        assert ops_rep.meta["app_classification"]["type"] == "远程控制"
        assert ops_rep.meta["app_classification"]["evidence_sources"] == [ops_src]
        assert len(_classify_leads(ops_rep)) == 1

    # 6b) Derived endpoints past MAX_ENDPOINTS (256) MUST still be recorded in
    #     derived_corpus_truncation["endpoints"] without expanding the 256-item scoring cap!
    ov_rep = _blank_report(
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
    )
    ov_rep.endpoints = [
        *[
            Endpoint(
                value=f"https://plain-{idx:03d}.example.test/v1/ok",
                kind="url",
                evidences=[Evidence(source="dex", location=f"dex:{idx}")],
            )
            for idx in range(260)
        ],
        Endpoint(
            value="https://late-fl.example.test/rat/cmd",
            kind="url",
            evidences=[
                Evidence(
                    source="derived-native",
                    location="lib/arm64-v8a/libapp.so@0x10",
                    scope=EvidenceScope.BATCH_REFERENCE,
                )
            ],
        ),
        Endpoint(
            value="https://late-hm.example.test/rat/cmd",
            kind="url",
            evidences=[
                Evidence(
                    source="derived-hermes",
                    location="hermes:assets/index.android.bundle",
                    scope=EvidenceScope.BATCH_REFERENCE,
                )
            ],
        ),
    ]
    classify_app(ov_rep)
    ov_ep_trunc = ov_rep.meta["app_classification"].get("derived_corpus_truncation", {}).get("endpoints")
    assert isinstance(ov_ep_trunc, dict)
    assert ov_ep_trunc["derived-native"]["list_cap_dropped"] == 1
    assert ov_ep_trunc["derived-hermes"]["list_cap_dropped"] == 1
    ov_digest = build_digest(to_dict(ov_rep))
    assert ov_digest["app_classification"]["derived_corpus_truncation"]["endpoints"] == ov_ep_trunc

    # 7) Exhausting RD6 shared corpus budget (16,384 chars) with neutral prior findings MUST
    #    record per-source derived_corpus_truncation receipts in both report & build_digest!
    budget_rep = _blank_report(
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
        hermes_analysis={"status": "ok", "feature_candidates": ["无障碍静默劫持"]},
        flutter_analysis={"status": "partial", "business_terms": ["刷单返佣", "抢单任务"]},
    )
    neutral_pad = "neutral_diagnostic_token_" * 20  # 500 chars each; 40 findings > 16,384 chars
    budget_rep.findings = [
        Finding(
            id=f"N{idx:02d}",
            title=f"常规诊断项{idx:02d}",
            severity=Severity.INFO,
            category="info",
            description=neutral_pad,
        )
        for idx in range(40)
    ]
    classify_app(budget_rep)
    budget_cls = budget_rep.meta["app_classification"]
    trunc_map = budget_cls.get("derived_corpus_truncation")
    assert isinstance(trunc_map, dict)
    assert trunc_map["derived-hermes"] == {"total": 1, "included": 0, "truncated": 0, "dropped": 1}
    assert trunc_map["derived-native"] == {"total": 2, "included": 0, "truncated": 0, "dropped": 2}
    budget_dict = to_dict(budget_rep)
    assert budget_dict["meta"]["app_classification"]["derived_corpus_truncation"] == trunc_map
    digest_out = build_digest(budget_dict)
    assert digest_out["app_classification"]["derived_corpus_truncation"] == trunc_map
    # Non-truncated reports MUST omit derived_corpus_truncation (zero noise / 0-diff).
    assert "derived_corpus_truncation" not in mixed_cls

