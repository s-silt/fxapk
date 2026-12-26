"""Integration & invariant tests for INT-1C (RD9 domain morphology + RD10 response fingerprints).

Strictly offline, pure synthetic fixtures (RFC 2606/6761 domains, RFC 5737 IPs, zero network):
- RD9: pure-stdlib & zero-float AST, canonical NFC + self_sha256 integrity, cloud/dynamic
  exemptions, review-only bounded output (no generation/prediction/DNS/enumeration/tasking),
  integration with ``algo_channel`` and ``EndpointsAnalyzer``.
- RD10: pure-stdlib & zero-network AST, canonical NFC + self_sha256 + policy-cap integrity,
  URL-path / cookie-value / Location-path invariance, raw value & secret omission, HAR bounds,
  integration with ``exposure``, ``AdminPanelAnalyzer``, and ``FourthPartyPaymentAnalyzer``.
- Closure & grading-cap invariance: RD9/RD10 weak heuristics never promote ``closure.status``,
  five-layer gates, or lead grading caps.
"""

from __future__ import annotations

import ast
import copy
import json
import logging
import sys
import unicodedata
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from fxapk.analyzers import endpoints as endpoints_mod
from fxapk.analyzers.admin_panel import AdminPanelAnalyzer
from fxapk.analyzers.endpoints import EndpointsAnalyzer
from fxapk.analyzers.fourth_party_payment import FourthPartyPaymentAnalyzer
from fxapk.config import algo_channel
from fxapk.core import _rd9_algo_domain as rd9
from fxapk.core import _rd10_response_panel as rd10
from fxapk.core import exposure
from fxapk.core.closure import (
    CLOSURE_COMPLETE,
    assemble_target_closure,
    evaluate_closure,
)
from fxapk.core.models import Endpoint, Report
from tests.conftest import FakeContext

REPO_ROOT = Path(__file__).resolve().parent.parent
RD9_MODULE_PATH = REPO_ROOT / "fxapk" / "core" / "_rd9_algo_domain.py"
RD10_MODULE_PATH = REPO_ROOT / "fxapk" / "core" / "_rd10_response_panel.py"
RD9_RULES_PATH = REPO_ROOT / "fxapk" / "rules" / rd9.RULES_FILENAME
RD10_RULES_PATH = REPO_ROOT / "fxapk" / "rules" / rd10.RULES_FILENAME

EXPECTED_RD9_SHA256 = "16936ceabe02b8366992f7868bcecfd00cae84bbaaea9966ad9d5e7a2c62e024"
EXPECTED_RD10_SHA256 = "8e610d40d79c3f9a96c47da16ec3d1fe76715c22aff887ed78c693d5543c755f"


def _join_host(*labels: str) -> str:
    return ".".join(labels)


def _load_rd9_or_fail() -> rd9.AlgoDomainScorer:
    assert RD9_RULES_PATH.is_file(), f"Missing bundled RD9 rule weights: {RD9_RULES_PATH}"
    return rd9.load_model(RD9_RULES_PATH)


def _load_rd10_or_fail() -> rd10.PanelPaymentModel:
    assert RD10_RULES_PATH.is_file(), f"Missing bundled RD10 rule weights: {RD10_RULES_PATH}"
    return rd10.load_model(RD10_RULES_PATH)


def _write_canonical_rd9(path: Path, payload: dict[str, Any]) -> None:
    body = {k: v for k, v in payload.items() if k != "self_sha256"}
    body["self_sha256"] = rd9.canonical_payload_sha256(body)
    text = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    path.write_bytes(unicodedata.normalize("NFC", text).encode("utf-8"))


def _write_canonical_rd10(path: Path, payload: dict[str, Any]) -> None:
    body = {k: v for k, v in payload.items() if k != "self_sha256"}
    body["self_sha256"] = rd10.compute_model_self_sha256(body)
    path.write_bytes(rd10.canonical_json_bytes(body))


def _synthetic_admin_record(
    *,
    cookie_value: str = "synthetic_placeholder_session_001",
    request_url: str = "https://portal.example.test/opaque-route-a",
) -> dict[str, Any]:
    return {
        "request_url": request_url,
        "status_code": 200,
        "headers": [
            ("server", "nginx/1.24.0"),
            ("x-powered-by", "ThinkPHP/6.1"),
            ("content-type", "text/html; charset=utf-8"),
            ("x-admin-auth", "required"),
            ("x-panel-ver", "2.4"),
            ("set-cookie", f"admin_sess={cookie_value}; Path=/; HttpOnly"),
            ("set-cookie", f"ruoyi_token={cookie_value}; Path=/; HttpOnly"),
        ],
        "body": (
            "<!doctype html><html><head><title>若依后台管理系统</title>"
            "<link rel='stylesheet' href='/static/ruoyi/chunk-elementui.css'>"
            "<script src='/static/assets/js/require-backend.min.js'></script>"
            "</head><body><div id='admin-login' class='ruoyi'>"
            "<form><input type='password' name='pwd'>"
            "<input type='text' name='captcha_code'></form></div></body></html>"
        ),
    }


def _synthetic_payment_record(
    *,
    secret_val: str = "synthetic_placeholder_sign_002",
    request_url: str = "https://gw.example.test/opaque-route-b",
) -> dict[str, Any]:
    body = json.dumps(
        {
            "code": 0,
            "msg": "merchant channel active",
            "mch_id": "MCH-SYNTHETIC-01",
            "merchant_no": "MNO-SYNTHETIC-01",
            "order_no": "ORD-SYNTHETIC-01",
            "order_status": "pending",
            "pay_status": "wait",
            "pay_type": "qr",
            "cashier_url": "https://cashier.example.test/order",
            "notify_url": "https://callback.example.test/notify",
            "sign_type": "hmac",
            "sign": secret_val,
        },
        ensure_ascii=False,
    )
    return {
        "request_url": request_url,
        "status_code": 200,
        "headers": [
            ("server", "nginx"),
            ("content-type", "application/json; charset=utf-8"),
            ("x-gateway-trace", f"trace-{secret_val}"),
            ("x-pay-sign", secret_val),
            ("set-cookie", f"cashier_sid={secret_val}; Path=/; HttpOnly"),
            ("set-cookie", f"pay_order_sid={secret_val}; Path=/; HttpOnly"),
        ],
        "body": body,
    }


def _synthetic_kefu_record() -> dict[str, Any]:
    body = json.dumps(
        {
            "code": 200,
            "msg": "agent online",
            "kefu_id": "KF-SYNTHETIC-1",
            "visitor_id": "VIS-SYNTHETIC-1",
            "agent_online": True,
            "ws_url": "wss://chat.example.test/ws",
            "greeting": "welcome",
            "offline_tip": "leave a note",
        },
        ensure_ascii=False,
    )
    return {
        "status_code": 200,
        "headers": [
            ("server", "workerman/4.1"),
            ("content-type", "application/json"),
            ("x-kefu-node", "node-1"),
            ("x-chat-session", "synthetic_placeholder_chat_003"),
            ("set-cookie", "chat_sid=synthetic_placeholder_chat_003; Path=/"),
            ("set-cookie", "visiter_id=synthetic_placeholder_vis_003; Path=/"),
        ],
        "body": body,
    }


# ---------------------------------------------------------------------------
# RD9 AST, Integrity & Morphology Tests
# ---------------------------------------------------------------------------


def test_rd9_pure_stdlib_and_zero_float_ast() -> None:
    tree = ast.parse(RD9_MODULE_PATH.read_text(encoding="utf-8"))
    forbidden_modules = {
        "pickle",
        "marshal",
        "shelve",
        "socket",
        "http",
        "ssl",
        "subprocess",
        "requests",
        "httpx",
        "aiohttp",
        "numpy",
        "scipy",
        "sklearn",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root in sys.stdlib_module_names
                assert root not in forbidden_modules
        elif isinstance(node, ast.ImportFrom):
            assert node.module is not None
            root = node.module.split(".")[0]
            assert root in sys.stdlib_module_names
            assert root not in forbidden_modules
            assert node.module != "urllib.request"
        elif isinstance(node, ast.Constant):
            assert not isinstance(node.value, float), f"Float literal forbidden: {node.value!r}"
        elif isinstance(node, ast.Div):
            raise AssertionError("True division '/' is forbidden in RD9 int64 scorer")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "float", "float() call forbidden in RD9 int64 scorer"


def test_rd9_packaged_resource_and_sha256_integrity() -> None:
    pkg_rule = resources.files("fxapk").joinpath("rules", rd9.RULES_FILENAME)
    assert pkg_rule.is_file(), "RD9 JSON weights must be readable via importlib.resources"
    scorer = _load_rd9_or_fail()
    assert scorer.schema_version == rd9.SCHEMA_VERSION
    assert scorer.model_sha256 == EXPECTED_RD9_SHA256

    rd9.reset_default_model_cache()
    default_scorer = rd9.load_default_model()
    assert default_scorer is not None
    assert default_scorer.model_sha256 == EXPECTED_RD9_SHA256


def test_rd9_integrity_rejects_tampering_non_nfc_floats_and_overflow(tmp_path: Path) -> None:
    raw_bytes = RD9_RULES_PATH.read_bytes()
    payload = json.loads(raw_bytes.decode("utf-8"))

    # 1) Tampered weight without updating self_sha256
    tampered = copy.deepcopy(payload)
    tampered["weights_int64"][0] += 1
    p_tampered = tmp_path / "tampered.json"
    p_tampered.write_text(json.dumps(tampered, separators=(",", ":")), encoding="utf-8")
    with pytest.raises(ValueError, match="self_sha256 mismatch"):
        rd9.load_model(p_tampered)

    # 2) Duplicate JSON keys
    p_dup = tmp_path / "dup.json"
    p_dup.write_text('{"schema_version":"a","schema_version":"b"}', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        rd9.load_model(p_dup)

    # 3) Non-NFC raw UTF-8 and ASCII-escaped combining sequence
    p_nfd = tmp_path / "nfd.json"
    p_nfd.write_bytes('{"k":"e\u0301"}'.encode("utf-8"))
    with pytest.raises(ValueError, match="NFC"):
        rd9.load_model(p_nfd)

    p_esc_nfd = tmp_path / "esc_nfd.json"
    p_esc_nfd.write_bytes(b'{"k":"e\\u0301"}')
    with pytest.raises(ValueError, match="NFC"):
        rd9.load_model(p_esc_nfd)

    # 4) Float literal & non-finite constant
    p_float = tmp_path / "float.json"
    p_float.write_text('{"x":1.5}', encoding="utf-8")
    with pytest.raises(ValueError, match="Floating-point"):
        rd9.load_model(p_float)

    p_nan = tmp_path / "nan.json"
    p_nan.write_text('{"x":NaN}', encoding="utf-8")
    with pytest.raises(ValueError, match="Non-finite"):
        rd9.load_model(p_nan)

    # 5) Wrong schema_version even with recomputed self_sha256
    wrong_schema = copy.deepcopy(payload)
    wrong_schema["schema_version"] = "fxapk.rd9.wrong.v99"
    p_schema = tmp_path / "schema.json"
    _write_canonical_rd9(p_schema, wrong_schema)
    with pytest.raises(ValueError, match="Unsupported schema_version"):
        rd9.load_model(p_schema)

    # 6) Aggregate int64 overflow weight with recomputed self_sha256
    overflow = copy.deepcopy(payload)
    overflow["weights_int64"][1] = rd9.INT64_MAX // 2
    p_overflow = tmp_path / "overflow.json"
    _write_canonical_rd9(p_overflow, overflow)
    with pytest.raises(ValueError, match="overflow"):
        rd9.load_model(p_overflow)

    # 7) Missing/bool/int-subclass bias_int64 & threshold_int64 strictly rejected
    for field_name in ("bias_int64", "threshold_int64"):
        missing_key = copy.deepcopy(payload)
        del missing_key[field_name]
        p_missing = tmp_path / f"missing_{field_name}.json"
        _write_canonical_rd9(p_missing, missing_key)
        with pytest.raises(ValueError, match=f"Invalid {field_name}"):
            rd9.load_model(p_missing)

        for bad_val in (None, True, False, rd9.INT64_MAX + 1):
            bad_int = copy.deepcopy(payload)
            bad_int[field_name] = bad_val
            p_bad = tmp_path / f"bad_{field_name}_{type(bad_val).__name__}_{bad_val}.json"
            _write_canonical_rd9(p_bad, bad_int)
            with pytest.raises(ValueError, match=f"Invalid {field_name}"):
                rd9.load_model(p_bad)

    class _SubInt(int):
        pass

    with pytest.raises(ValueError, match="Invalid bias_int64"):
        rd9._validate_strict_int64(_SubInt(1), "bias_int64")


def test_rd9_classification_exemptions_and_no_tasking() -> None:
    scorer = _load_rd9_or_fail()

    # Rotating hex-digest subdomain -> review-only heuristic candidate
    rot = algo_channel.classify_domain_morphology(
        "9f3a8c7e12d4b0a1c6e5f892a3b4c5d6.example.com",
        scorer=scorer,
    )
    assert rot is not None
    assert rot["decision_kind"] == "heuristic_candidate"
    assert rot["review_only"] is True
    assert rot["can_promote_closure"] is False
    assert rot["network_requests_made"] == 0
    assert rot["is_algo_subdomain"] is True
    assert rot["cloud_or_dynamic_exempt"] is False
    assert rot["registrable_domain"] == "example.com"
    serialized = json.dumps(rot, ensure_ascii=False).lower()
    assert "config-channel" not in serialized
    assert "followup_cli_template" not in rot
    assert "analyst_hint" not in rot

    # Benign subdomains
    for host in ("www.example.com", "api.example.org", "static.example.net"):
        res = scorer.score_domain(host)
        assert res["is_algo_subdomain"] is False
        assert res["cloud_or_dynamic_exempt"] is False

    # Exemptions: managed cloud suffix, IPv4-dash-quad, punycode, underscore service label
    cloud_host = _join_host("9f3a8c7e12d4b0a1c6e5f892a3b4c5d6", "s3", "us-east-1", "amazonaws", "com")
    res_cloud = scorer.score_domain(cloud_host)
    assert res_cloud["is_algo_subdomain"] is False
    assert res_cloud["cloud_or_dynamic_exempt"] is True
    assert res_cloud["reason"] == "managed_cloud_suffix_guard"

    res_quad = scorer.score_domain("ec2-198-51-100-42.example.net")
    assert res_quad["is_algo_subdomain"] is False
    assert res_quad["cloud_or_dynamic_exempt"] is True
    assert res_quad["reason"] == "ipv4_dash_quad_guard"

    res_xn = scorer.score_domain("xn--9f3a8c7e12d4b0a1.example.com")
    assert res_xn["is_algo_subdomain"] is False
    assert res_xn["cloud_or_dynamic_exempt"] is True
    assert res_xn["reason"] == "punycode_guard"

    res_svc = scorer.score_domain("_9f3a8c7e12d4b0a1.example.com")
    assert res_svc["is_algo_subdomain"] is False
    assert res_svc["cloud_or_dynamic_exempt"] is True
    assert res_svc["reason"] == "service_underscore_guard"

    # Bare apex, public suffix, IP literals, and newline injection
    for non_sub in (
        "example.com",
        "co.uk",  # leak-scan: allow public PSL suffix, not a target
        "198.51.100.10",
        "2001:db8::1",
        "9f3a8c7e12d4b0a1.example.com\n",
    ):
        res = scorer.score_domain(non_sub)
        assert res["is_algo_subdomain"] is False


def test_rd9_endpoints_analyzer_attaches_review_only_metadata_without_leads() -> None:
    _load_rd9_or_fail()
    rd9.reset_default_model_cache()

    cloud_host = _join_host("9f3a8c7e12d4b0a1c6e5f892a3b4c5d6", "s3", "us-east-1", "amazonaws", "com")
    ctx = FakeContext(
        dex_strings=[
            "https://9f3a8c7e12d4b0a1c6e5f892a3b4c5d6.example.com/cfg",
            f"https://{cloud_host}/obj",
            "https://api.example.org/v1/health",
        ]
    )
    result = EndpointsAnalyzer().analyze(ctx)
    assert result.leads == []
    assert result.findings == []
    assert result.meta["algo_domain_candidate_count"] == 1

    by_val = {ep.value: ep for ep in result.endpoints if ep.kind == "domain"}
    rot_ep = by_val["9f3a8c7e12d4b0a1c6e5f892a3b4c5d6.example.com"]
    meta_rot = rot_ep.enrichment.get("algo_domain_morphology")
    assert isinstance(meta_rot, dict)
    assert meta_rot["is_algo_subdomain"] is True
    assert meta_rot["review_only"] is True
    assert meta_rot["can_promote_closure"] is False

    cloud_ep = by_val[cloud_host]
    meta_cloud = cloud_ep.enrichment.get("algo_domain_morphology")
    assert isinstance(meta_cloud, dict)
    assert meta_cloud["is_algo_subdomain"] is False
    assert meta_cloud["cloud_or_dynamic_exempt"] is True

    # Benign domain should not be flagged as algo subdomain
    benign_ep = by_val["api.example.org"]
    assert "algo_domain_morphology" not in benign_ep.enrichment


def test_rd9_endpoints_analyzer_never_logs_raw_host_on_error(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    raw_host = "synthetic-host-9f3a8c7e12d4.example.test"

    class _FailingScorer:
        def score_domain(self, host_or_url: str) -> dict[str, Any]:
            raise RuntimeError(f"synthetic scorer failure on {host_or_url}")

    monkeypatch.setattr(endpoints_mod, "_load_rd9_model", lambda: _FailingScorer())
    ctx = FakeContext(dex_strings=[f"https://{raw_host}/cfg"])
    with caplog.at_level(logging.DEBUG):
        result = EndpointsAnalyzer().analyze(ctx)

    assert result.meta["algo_domain_candidate_count"] == 0
    assert raw_host not in caplog.text
    assert "RuntimeError" in caplog.text


# ---------------------------------------------------------------------------
# RD10 AST, Integrity, Invariance & Integration Tests
# ---------------------------------------------------------------------------


def test_rd10_pure_stdlib_and_zero_network_ast() -> None:
    tree = ast.parse(RD10_MODULE_PATH.read_text(encoding="utf-8"))
    forbidden_modules = {
        "pickle",
        "marshal",
        "shelve",
        "socket",
        "http",
        "ssl",
        "subprocess",
        "requests",
        "httpx",
        "aiohttp",
        "numpy",
        "scipy",
        "sklearn",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root in sys.stdlib_module_names
                assert root not in forbidden_modules
        elif isinstance(node, ast.ImportFrom):
            assert node.module is not None
            root = node.module.split(".")[0]
            assert root in sys.stdlib_module_names
            assert root not in forbidden_modules
            assert node.module != "urllib.request"


def test_rd10_packaged_resource_integrity_and_policy_caps(tmp_path: Path) -> None:
    pkg_rule = resources.files("fxapk").joinpath("rules", rd10.RULES_FILENAME)
    assert pkg_rule.is_file(), "RD10 JSON weights must be readable via importlib.resources"
    model = _load_rd10_or_fail()
    assert model.schema_version == rd10.SCHEMA_VERSION
    assert model.self_sha256 == EXPECTED_RD10_SHA256

    rd10.reset_default_model_cache()
    default_model = rd10.load_default_model()
    assert default_model is not None
    assert default_model.self_sha256 == EXPECTED_RD10_SHA256

    payload = json.loads(RD10_RULES_PATH.read_bytes().decode("utf-8"))

    # Tampered bias rejected
    tampered = copy.deepcopy(payload)
    tampered["bias_int64"]["admin_panel_candidate"] += 1
    p_tampered = tmp_path / "rd10_tampered.json"
    p_tampered.write_bytes(rd10.canonical_json_bytes(tampered))
    with pytest.raises(ValueError, match="self_sha256"):
        rd10.load_model(p_tampered)

    # Policy cap mutations rejected even with recomputed self_sha256
    for field, bad_val in (
        ("exposure_max_tier", 2),
        ("can_promote_closure", True),
        ("network_requests_made", 1),
        ("url_path_features_used", True),
    ):
        mutated = copy.deepcopy(payload)
        mutated["policy"][field] = bad_val
        p_mut = tmp_path / f"rd10_bad_{field}.json"
        _write_canonical_rd10(p_mut, mutated)
        with pytest.raises(ValueError):
            rd10.load_model(p_mut)

    # Duplicate keys, non-NFC, NaN rejected
    p_dup = tmp_path / "rd10_dup.json"
    p_dup.write_text('{"a":1,"a":2}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        rd10.load_model(p_dup)

    p_esc_nfd = tmp_path / "rd10_esc_nfd.json"
    p_esc_nfd.write_bytes(b'{"k":"e\\u0301"}')
    with pytest.raises(ValueError, match="non-NFC"):
        rd10.load_model(p_esc_nfd)

    p_nan = tmp_path / "rd10_nan.json"
    p_nan.write_text('{"x":Infinity}', encoding="utf-8")
    with pytest.raises(ValueError, match="non-finite"):
        rd10.load_model(p_nan)


def test_rd10_classification_invariance_and_secret_omission() -> None:
    model = _load_rd10_or_fail()

    # URL-path independence & cookie-value invariance
    secret_a = "SYNTHETIC_SECRET_TOKEN_ALPHA_111"
    secret_b = "SYNTHETIC_SECRET_TOKEN_BETA_222"
    rec_a = _synthetic_admin_record(
        cookie_value=secret_a,
        request_url="https://a.example.test/completely/unrelated/path",
    )
    rec_b = _synthetic_admin_record(
        cookie_value=secret_b,
        request_url="https://b.example.test/admin/console/login",
    )
    assert rd10.extract_response_features(rec_a) == rd10.extract_response_features(rec_b)

    verdict_admin = model.classify_response(rec_a)
    assert verdict_admin["predicted_label"] == "admin_panel_candidate"
    assert verdict_admin["is_candidate"] is True
    assert verdict_admin["decision_kind"] == "heuristic_candidate"
    assert verdict_admin["candidate_strength"] == "weak_candidate"
    assert verdict_admin["exposure_tier"] == 1
    assert verdict_admin["can_promote_closure"] is False
    assert verdict_admin["network_requests_made"] == 0
    assert verdict_admin["url_path_features_used"] is False
    assert verdict_admin["review_only"] is True
    assert len(verdict_admin["matched_signals"]) <= rd10.MAX_MATCHED_SIGNALS
    assert secret_a not in json.dumps(verdict_admin, ensure_ascii=False)
    assert "a.example.test" not in json.dumps(verdict_admin, ensure_ascii=False)

    # Fourth-party payment weak candidate & zero secret echo
    pay_secret = "SYNTHETIC_PAY_SECRET_333"
    verdict_pay = model.classify_response(_synthetic_payment_record(secret_val=pay_secret))
    assert verdict_pay["predicted_label"] == "fourth_party_payment_candidate"
    assert verdict_pay["is_candidate"] is True
    assert verdict_pay["exposure_tier"] == 1
    assert verdict_pay["can_promote_closure"] is False
    assert pay_secret not in json.dumps(verdict_pay, ensure_ascii=False)
    assert "gw.example.test" not in json.dumps(verdict_pay, ensure_ascii=False)

    # Private livechat weak candidate
    verdict_kefu = model.classify_response(_synthetic_kefu_record())
    assert verdict_kefu["predicted_label"] == "private_kefu_candidate"
    assert verdict_kefu["is_candidate"] is True
    assert verdict_kefu["can_promote_closure"] is False

    # Generic servers & standard benign APIs stay benign_or_default
    benign_records = [
        {
            "status_code": 404,
            "headers": [("server", "nginx/1.24.0"), ("content-type", "text/html")],
            "body": "<html><head><title>404 Not Found</title></head><body><hr><center>nginx</center></body></html>",
        },
        {
            "status_code": 403,
            "headers": [
                ("server", "cloudflare"),
                ("cf-ray", "synthetic-ray-001"),
                ("content-type", "text/html"),
            ],
            "body": "<html><head><title>Attention Required | Cloudflare</title></head><body>Cloudflare Ray ID</body></html>",
        },
        {
            "status_code": 400,
            "headers": [("content-type", "application/problem+json")],
            "body": json.dumps(
                {
                    "type": "https://example.test/probs/bad-request",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": "missing parameter",
                    "instance": "/items/1",
                }
            ),
        },
        {"status_code": 200, "headers": [("content-type", "application/json")], "body": "{}"},
    ]
    for rec in benign_records:
        v = model.classify_response(rec)
        assert v["predicted_label"] == rd10.BENIGN_LABEL
        assert v["is_candidate"] is False


def test_rd10_exposure_and_analyzer_integration_omits_raw_values_and_keeps_caps() -> None:
    model = _load_rd10_or_fail()
    rd10.reset_default_model_cache()

    # 1) exposure.assess_tech_stack schema remains exact {"name", "note"};
    #    passive service banner RD10 path is removed.
    assert not hasattr(exposure, "assess_passive_banner_candidates")
    shodan_banner = {
        "services": [
            {
                "port": 443,
                "http_status": 200,
                "http_server": "nginx/1.24.0",
                "x_powered_by": ["ThinkPHP/6.1"],
                "cookie_names": ["admin_sess", "ruoyi_token"],
                "http_title": "Jeecg-Boot 管理后台",
            }
        ]
    }
    tech = exposure.assess_tech_stack(shodan_banner)
    jeecg = next(item for item in tech if "Jeecg" in str(item["name"]))
    assert set(jeecg) == {"name", "note"}

    # 2) exposure RD10 offline helpers accept explicit caller-provided archived metadata only
    single = exposure.classify_archived_response(_synthetic_admin_record(), model=model)
    assert single is not None
    assert single["predicted_label"] == "admin_panel_candidate"
    assert single["exposure_tier"] == 1
    assert single["can_promote_closure"] is False

    batch = exposure.assess_archived_response_candidates(
        [_synthetic_admin_record(), _synthetic_payment_record(), {"status_code": 404, "headers": []}],
        model=model,
    )
    assert {item["predicted_label"] for item in batch} == {
        "admin_panel_candidate",
        "fourth_party_payment_candidate",
    }

    # 3) Generic context .har files are NOT automatically screened (suffix is not authorization)
    har_secret = "SYNTHETIC_HAR_SECRET_999"
    admin_rec = _synthetic_admin_record(
        cookie_value=har_secret,
        request_url="https://secret-host.example.test/private/path-a",
    )
    pay_rec = _synthetic_payment_record(
        secret_val=har_secret,
        request_url="https://secret-host.example.test/private/path-b",
    )
    har_payload = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {"url": "https://secret-host.example.test/private/path-a"},
                    "response": {
                        "status": admin_rec["status_code"],
                        "headers": [{"name": k, "value": v} for k, v in admin_rec["headers"]],
                        "content": {"text": admin_rec["body"]},
                    },
                },
                {
                    "request": {"url": "https://secret-host.example.test/private/path-b"},
                    "response": {
                        "status": pay_rec["status_code"],
                        "headers": [{"name": k, "value": v} for k, v in pay_rec["headers"]],
                        "content": {"text": pay_rec["body"]},
                    },
                },
            ],
        }
    }
    har_bytes = json.dumps(har_payload, ensure_ascii=False).encode("utf-8")
    ctx = FakeContext(
        dex_strings=[],
        files={"web/archive.har": har_bytes},
    )

    assert not hasattr(AdminPanelAnalyzer, "_screen_archived_har")
    admin_res = AdminPanelAnalyzer().analyze(ctx)
    assert admin_res.leads == []
    assert "admin_panel_fp_candidates" not in admin_res.meta
    assert "admin_panel_fp_candidate_count" not in admin_res.meta

    assert not hasattr(FourthPartyPaymentAnalyzer, "_screen_archived_har")
    pay_res = FourthPartyPaymentAnalyzer().analyze(ctx)
    assert pay_res.leads == []
    assert "fourth_party_payment_fp_candidates" not in pay_res.meta
    assert "fourth_party_payment_fp_candidate_count" not in pay_res.meta

    # 4) Explicit authorized offline caller helpers on both analyzers omit raw values & secrets
    direct_admin = AdminPanelAnalyzer.classify_archived_response(admin_rec, model=model)
    assert direct_admin is not None and direct_admin["matches_admin_panel_candidate"] is True
    admin_batch = AdminPanelAnalyzer.classify_archived_responses([admin_rec, pay_rec], model=model)
    assert len(admin_batch) == 1
    assert admin_batch[0]["matches_admin_panel_candidate"] is True
    admin_batch_json = json.dumps(admin_batch, ensure_ascii=False)
    assert har_secret not in admin_batch_json
    assert "secret-host.example.test" not in admin_batch_json
    assert "/private/path-a" not in admin_batch_json

    direct_pay = FourthPartyPaymentAnalyzer.classify_archived_response(pay_rec, model=model)
    assert direct_pay is not None and direct_pay["matches_fourth_party_payment_candidate"] is True
    pay_batch = FourthPartyPaymentAnalyzer.classify_archived_responses(
        [admin_rec, pay_rec], model=model
    )
    assert len(pay_batch) == 1
    assert pay_batch[0]["matches_fourth_party_payment_candidate"] is True
    pay_batch_json = json.dumps(pay_batch, ensure_ascii=False)
    assert har_secret not in pay_batch_json
    assert "secret-host.example.test" not in pay_batch_json
    assert "/private/path-b" not in pay_batch_json


def test_rd10_hard_caps_missing_status_and_no_secret_logging(
    caplog: pytest.LogCaptureFixture,
) -> None:
    model = _load_rd10_or_fail()
    admin_rec = _synthetic_admin_record()
    pay_rec = _synthetic_payment_record()

    # 1) Hard record-count cap enforced even when caller requests a larger max_records
    oversized_records = [admin_rec] * (exposure.MAX_ARCHIVED_RESPONSE_RECORDS + 20)
    capped_exposure = exposure.assess_archived_response_candidates(
        oversized_records, model=model, max_records=10_000
    )
    assert len(capped_exposure) == exposure.MAX_ARCHIVED_RESPONSE_RECORDS

    assert (
        exposure.assess_archived_response_candidates(oversized_records, model=model, max_records=0)
        == []
    )
    assert (
        exposure.assess_archived_response_candidates(
            oversized_records, model=model, max_records=True
        )
        == []
    )
    bad_records: Any = "not-a-sequence"
    assert exposure.assess_archived_response_candidates(bad_records, model=model) == []
    assert AdminPanelAnalyzer.classify_archived_responses(bad_records, model=model) == []
    assert FourthPartyPaymentAnalyzer.classify_archived_responses(bad_records, model=model) == []

    capped_admin = AdminPanelAnalyzer.classify_archived_responses(
        oversized_records, model=model, max_records=10_000
    )
    assert len(capped_admin) == 32

    capped_pay = FourthPartyPaymentAnalyzer.classify_archived_responses(
        [pay_rec] * (exposure.MAX_ARCHIVED_RESPONSE_RECORDS + 20),
        model=model,
        max_records=10_000,
    )
    assert len(capped_pay) == 32

    # HAR entry count hard-capped at MAX_HAR_ENTRIES
    har_many = {
        "log": {
            "entries": [{"response": {"headers": []}}] * (rd10.MAX_HAR_ENTRIES + 5),
        }
    }
    har_capped = rd10.classify_har_payload(har_many, model, max_entries=10_000)
    assert har_capped["examined_entries"] == rd10.MAX_HAR_ENTRIES
    assert har_capped["truncated"] is True

    # 2) Never invent missing HTTP status (no default 200)
    no_status_rec: dict[str, Any] = {"headers": [("server", "nginx/1.24.0")]}
    no_status_feats = rd10.extract_response_features(no_status_rec)
    assert "status:other" in no_status_feats
    assert "status:200" not in no_status_feats
    no_status_verdict = model.classify_response(no_status_rec)
    assert no_status_verdict["predicted_label"] == rd10.BENIGN_LABEL
    assert no_status_verdict["is_candidate"] is False

    har_missing_status = {
        "log": {
            "entries": [
                {"response": {"headers": [("server", "nginx/1.24.0")]}},
                {"response": {"status": 0, "headers": []}},
            ]
        }
    }
    har_missing_res = rd10.classify_har_payload(har_missing_status, model)
    assert har_missing_res["entries"][0]["status_code"] is None
    assert har_missing_res["entries"][1]["status_code"] is None
    assert all(e["predicted_label"] == rd10.BENIGN_LABEL for e in har_missing_res["entries"])

    # 3) Never log raw identifiers or secrets on RD10 classification errors
    leaked_secret = "SYNTHETIC_SECRET_LOG_LEAK_777"
    leaked_host = "hidden-target.example.test"

    class _FailingModel:
        def classify_response(self, _record: Any) -> dict[str, Any]:
            raise ValueError(f"bad record {leaked_secret} https://{leaked_host}/x")

    stub_model: Any = _FailingModel()
    with caplog.at_level(logging.DEBUG):
        assert (
            exposure.assess_archived_response_candidates([{"headers": []}], model=stub_model)
            == []
        )
        assert (
            AdminPanelAnalyzer.classify_archived_responses([{"headers": []}], model=stub_model)
            == []
        )
        assert (
            FourthPartyPaymentAnalyzer.classify_archived_responses(
                [{"headers": []}], model=stub_model
            )
            == []
        )
    assert leaked_secret not in caplog.text
    assert leaked_host not in caplog.text
    assert "ValueError" in caplog.text


def test_rd9_and_rd10_do_not_alter_closure_status_or_five_layer_gates() -> None:
    rd9_scorer = _load_rd9_or_fail()
    rd10_model = _load_rd10_or_fail()

    # CDN-only endpoint without Origin must remain non-complete before & after RD9/RD10 metadata
    ep_base = Endpoint(
        kind="domain",
        value="9f3a8c7e12d4b0a1c6e5f892a3b4c5d6.example.com",
        enrichment={
            "dns": {"a": ["198.51.100.20"]},
            "cdn": {"is_cdn": True, "provider": "Cloudflare"},
            "source_status": {
                "dns": "hit",
                "rdap": "no_record",
                "bgp": "no_record",
                "icp": "no_record",
            },
        },
    )
    report_before = Report(
        package_name="com.example.fixture", meta={}, leads=[],
        endpoints=[ep_base], findings=[], analyzer_status=[],
    )
    closure_before = evaluate_closure(
        report_before,
        [assemble_target_closure(ep_base)],
        require_dynamic=False,
    )

    ep_annotated = copy.deepcopy(ep_base)
    ep_annotated.enrichment["algo_domain_morphology"] = rd9_scorer.score_domain(ep_annotated.value)
    report_after = Report(
        package_name="com.example.fixture",
        leads=[],
        findings=[],
        analyzer_status=[],
        endpoints=[ep_annotated],
        meta={
            "algo_domain_candidate_count": 1,
            "admin_panel_fp_candidate_count": 1,
            "admin_panel_fp_candidates": [rd10_model.classify_response(_synthetic_admin_record())],
            "fourth_party_payment_fp_candidate_count": 1,
            "fourth_party_payment_fp_candidates": [
                rd10_model.classify_response(_synthetic_payment_record())
            ],
        },
    )
    closure_after = evaluate_closure(
        report_after,
        [assemble_target_closure(ep_annotated)],
        require_dynamic=False,
    )

    assert closure_before["status"] != CLOSURE_COMPLETE
    assert closure_after["status"] == closure_before["status"]
    assert closure_after["gaps"] == closure_before["gaps"]



def test_rd10_preprocessing_budgets() -> None:
    model = _load_rd10_or_fail()
    with pytest.raises(ValueError, match="traversal limit"):
        rd10.classify_har_payload({"log": {"entries": [None] * 200_001}}, model)
    with pytest.raises(ValueError, match="character budget"):
        rd10.classify_har_payload(
            {"log": {"entries": []}, "ignored": "x" * (rd10.MAX_HAR_RAW_BYTES + 1)},
            model,
        )
    assert not rd10._normalize_header_list(
        [None] * rd10.MAX_HEADERS + [("server", "synthetic")]
    )
    headers = rd10._normalize_header_list(
        [("server", " " * rd10.MAX_HEADER_VALUE_LEN + "ignored")]
    )
    assert headers == [("server", "")]
    assert not rd10._extract_cookie_name(" " * rd10.MAX_HEADER_VALUE_LEN + "ignored")
    no_cookie = rd10.extract_response_features({"status_code": 200})
    late_cookie = rd10.extract_response_features(
        {"status_code": 200, "set_cookie": [None] * rd10.MAX_SET_COOKIE_HEADERS + ["PHPSESSID"]}
    )
    assert late_cookie == no_cookie


def test_rd10_skips_costly_malformed_markup(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected_parser() -> None:
        pytest.fail("malformed markup reached the parser")

    monkeypatch.setattr(rd10, "_ResponseHTMLSkeletonParser", unexpected_parser)
    features: set[str] = set()
    rd10._extract_html_features("<!--" * 2048, features)
    rd10._extract_html_features("<" * 257, features)
    rd10.extract_response_features({"status_code": 200, "body": "<!--" * 65_536})
    assert not features


def test_rd10_allows_html5_doctype_and_comments_while_blocking_xml_dtd() -> None:
    """HTML5 <!DOCTYPE html>、注释与单独的 XML 声明不得阻断 DOM 特征提取，XML DTD <!ENTITY/<!ATTLIST 仍须拦截。"""
    html5_feats: set[str] = set()
    rd10._extract_html_features(
        "<!DOCTYPE html>\n<!-- header comment -->\n"
        "<html><head><title>FastAdmin Console</title></head>"
        "<body><form action='/login'><input type='password' name='pwd'></form></body></html>",
        html5_feats,
    )
    assert "dom_title:fastadmin" in html5_feats

    xml_decl_feats: set[str] = set()
    rd10._extract_html_features(
        "<?xml version='1.0' encoding='UTF-8'?>\n<!DOCTYPE html>\n"
        "<html><head><title>FastAdmin Console</title></head><body></body></html>",
        xml_decl_feats,
    )
    assert "dom_title:fastadmin" in xml_decl_feats

    bare_decl_feats: set[str] = set()
    rd10._extract_html_features(
        "<?xml version='1.0'?><html><head><title>FastAdmin</title></head></html>", bare_decl_feats
    )
    assert "dom_title:fastadmin" in bare_decl_feats

    for dtd_body in (
        "<!DOCTYPE x [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><html><head><title>FastAdmin</title></head></html>",
        "<!DOCTYPE x [<!ATTLIST a b CDATA 'c'>]><html><head><title>FastAdmin</title></head></html>",
        "<?xml version='1.0'?><!DOCTYPE x [<!ENTITY a 'b'>]><html><head><title>FastAdmin</title></head></html>",
    ):
        blocked_feats: set[str] = set()
        rd10._extract_html_features(dtd_body, blocked_feats)
        assert not blocked_feats
