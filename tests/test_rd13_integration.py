"""Golden vectors, real v2.3.0 producers and the read-only projection boundary."""

import hashlib
import json
import re
from copy import deepcopy
from importlib.resources import files
from pathlib import Path

import pytest
from fxapk.core import _rd13_bridge as adapter


def _pcap(port=443, proto="tcp", state="established", copies=7):
    return {
        "kind": "ip",
        "evidences": [
            {"source": "runtime-pcap", "scope": "case_evidence", "location": "pcap"}
        ],
        "enrichment": {
            "runtime": {
                "ports": [port],
                "proto": proto,
                "state": state,
                "connection_count": copies,
                "target_attributed": True,
            },
            "protocol_shape_candidate": {
                "predicted_shape": "length_prefixed_binary_rpc",
                "evidence_level": "heuristic_candidate",
                "target_app_attribution_implied": False,
                "closure_upgrade_allowed": False,
            },
        },
    }


def test_real_static_fields_golden_vector_and_duplicate_projections():
    report = {
        "schema_version": "1.3",
        "meta": {
            "permissions": [
                "android.permission.READ_SMS",
                "READ_SMS",
                "android.permission.RECEIVE_SMS",
                "vendor.permission.CAMERA",
            ],
            "sdks": [
                "支付宝 (Alipay SDK)",
                "支付宝 (Alipay SDK)",
                "银联支付 (UnionPay / UPPay)",
            ],
            "sdk_categories": {"payment": 2, "push": 5, "storage": True},
            "app_framework": {"identified": True, "name": "flutter"},
            "sensitive_apis": ["SAPI-READ-SMS"],
            "webview_signals": ["WV-ADD-JS-INTERFACE"],
            "uses_cleartext_traffic": False,
            "self_hosted_im_fingerprints": ["IM-MQTT-PAHO"],
            "crypto_recipe": {
                "algo": "AES",
                "mode": "CBC",
                "recipes": [{"algo": "AES", "mode": "CBC"}],
            },
        },
        "findings": [
            {"id": "SAPI-READ-SMS"},
            {"id": "PERM-READ-SMS"},
            {"id": "PERM-COMBO-SMS-INTERCEPT"},
        ],
    }
    expected = (
        (12, 1),
        (18, 1),
        (19, 1),
        (48, 1),
        (52, 1),
        (54, 1),
        (64, 2),
        (66, 3),
        (71, 1),
        (74, 1),
        (80, 1),
        (86, 1),
    )
    before = deepcopy(report)
    assert adapter.static_from_report(report) == expected
    assert report == before
    for key in ("permissions", "sdks", "sensitive_apis", "webview_signals"):
        report["meta"][key].reverse()
    report["findings"].reverse()
    assert adapter.static_from_report(report) == expected


def test_real_dynamic_fields_and_trained_permutation_golden_vector():
    meta = {
        "runtime_variant": "original-runtime",
        "runtime_crypto_event_count": 10,
        "runtime_credential_count": 2,
        "runtime_database_count": 1,
        "runtime_clipboard_address_count": False,
        "runtime_sensitive_apis": ["SmsManager.sendTextMessage"],
        "runtime_crypto_recipe": {"algo": "AES", "mode": "GCM"},
        "capture_quality": {
            "bidirectional_target_count": 2,
            "target_attributed_count": 3,
        },
    }
    report = {"schema_version": "1.3", "meta": meta, "endpoints": [_pcap()]}
    expected = (
        (2, 1),
        (32, 1),
        (34, 1),
        (35, 1),
        (47, 1),
        (52, 3),
        (57, 2),
        (58, 3),
        (80, 1),
        (83, 1),
        (84, 1),
        (94, 2),
        (95, 3),
    )
    view = adapter.dynamic_from_report(report)
    assert (view.runtime_variant, view.features) == ("original-runtime", expected)
    assert adapter.static_from_report(report) == ()
    static_only = {"meta": {"sdks": ["TalkingData"], "permissions": ["READ_SMS"]}}
    assert adapter.dynamic_from_report(static_only).features == ()


def test_unbound_mixed_and_non_case_network_abstains():
    for action in (
        "unknown",
        "not_target",
        "multiple_ports",
        "two_carriers",
        "batch",
        "derived",
        "bad_port",
    ):
        endpoint = _pcap()
        rt = endpoint["enrichment"]["runtime"]
        evidence = endpoint["evidences"][0]
        if action == "unknown":
            del rt["target_attributed"]
        elif action == "not_target":
            rt["target_attributed"] = False
        elif action == "multiple_ports":
            rt["ports"].append(80)
        elif action == "two_carriers":
            endpoint["evidences"].append(dict(evidence))
        elif action == "batch":
            evidence["scope"] = "batch_reference"
        elif action == "derived":
            evidence["source"] = "runtime-derived"
        else:
            rt["ports"] = [True]
        assert adapter.dynamic_from_report({"endpoints": [endpoint]}).features == (), (
            action
        )
    endpoint = _pcap()
    endpoint["enrichment"]["protocol_shape_candidate"]["closure_upgrade_allowed"] = True
    assert 47 not in dict(
        adapter.dynamic_from_report({"endpoints": [endpoint]}).features
    )


def test_provenance_and_absence_are_preserved():
    r = {
        "meta": {
            "runtime_database_count": 1,
            "capture_quality": {"runtime_variant": "original-runtime"},
        }
    }
    assert adapter.dynamic_from_report(r) == adapter.DynamicView(
        "unspecified-runtime", ((84, 1),)
    )
    r["meta"]["runtime_variant"] = "modified-runtime"
    assert adapter.dynamic_from_report(r) == adapter.DynamicView(
        "conflicting-runtime", ()
    )
    r["meta"]["capture_quality"]["runtime_variant"] = "modified-runtime"
    assert adapter.dynamic_from_report(r) == adapter.DynamicView(
        "modified-runtime", ((84, 1),)
    )
    r["meta"]["capture_quality"]["capture_apk_identity_which"] = "unknown"
    assert adapter.dynamic_from_report(r).features == ()
    assert adapter.static_from_manifest({"finding_ids": ["UNRECOGNIZED"]}) == ()
    assert adapter.static_from_report({"schema_version": "1.0", "meta": None}) == ()
    with pytest.raises(ValueError, match="unsupported"):
        adapter.dynamic_from_report({"schema_version": "2.0"})
    assert (
        adapter.static_from_report(
            {
                "meta": {
                    "sdk_categories": {"push": True},
                    "sdks": ["unknown"],
                    "app_framework": {"name": "flutter", "identified": False},
                }
            }
        )
        == ()
    )
    assert (
        adapter.dynamic_from_report(
            {
                "meta": {
                    "runtime_database_count": "2",
                    "runtime_credential_count": -2,
                    "runtime_crypto_event_count": True,
                }
            }
        ).features
        == ()
    )


def test_literals_and_arbitrary_extension_fields_are_never_read():
    class Guard(dict):
        blocked = frozenset({
            "payload",
            "domain",
            "ip",
            "value",
            "snippet",
            "sni",
            "remote_endpoints",
            "key",
            "iv_value",
            "runtime_credentials",
            "domains",
            "key_iocs",
            "report_path",
        })

        def get(self, key, default=None):
            if key in self.blocked:
                raise AssertionError("forbidden field access")
            return super().get(key, default)

        def __getitem__(self, key):
            if key in self.blocked:
                raise AssertionError("forbidden field access")
            return super().__getitem__(key)

        def items(self):
            raise AssertionError("recursive field walk")

        def values(self):
            raise AssertionError("recursive value walk")

    ep = Guard(_pcap(), value=object())
    ep["enrichment"]["runtime"] = Guard(ep["enrichment"]["runtime"], sni=object())
    ep["evidences"][0] = Guard(ep["evidences"][0], snippet=object())
    meta = Guard(
        crypto_recipe=Guard(algo="AES", key=object()),
        runtime_crypto_recipe=Guard(mode="CBC", iv_value=object()),
        permissions=["vendor.permission.CAMERA"],
        sdk_categories={},
        runtime_credentials=object(),
    )
    r = Guard(meta=meta, endpoints=[ep], payload=object())
    assert adapter.static_from_report(r) == ((80, 1),)
    output = adapter.dynamic_from_report(r).features
    assert len(output) == 6 and all(type(v) is int for pair in output for v in pair)
    assert adapter.static_from_manifest(
        Guard(finding_ids=["SAPI-CONTACTS"], domains=object())
    ) == ((4, 1),)


def test_published_vocabulary_and_training_layout_cover_all_96_logical_slots():
    # Verify the whole SDK name/category lookup against the pinned wheel without a YAML library.
    content = files("fxapk").joinpath("rules", "sdks.yaml").read_text("utf8")
    names = re.findall(r'^  - name: "([^"\n]+)"', content, re.MULTILINE)
    cats = re.findall(r'^    category: "([^"\n]+)"', content, re.MULTILINE)
    assert dict(zip(names, cats, strict=True)) == adapter._SDK_NAMES
    sdk_categories = set(adapter._SDK_CATEGORIES)
    assert set(cats) == sdk_categories
    static = set()
    for name in ("flutter", "unity", "react_native"):
        for cleartext in (True, False):
            meta = {
                "permissions": list(adapter._PERMISSIONS),
                "sensitive_apis": list(adapter._API),
                "sdks": names,
                "self_hosted_im_fingerprints": list(adapter._STACK),
                "uses_cleartext_traffic": cleartext,
                "app_framework": {"name": name, "identified": True},
                "webview_signals": list(adapter._WEBVIEW),
                "crypto_recipe": {
                    "recipes": [{"algo": a} for a in adapter._ALGO]
                    + [{"mode": m} for m in adapter._MODE]
                },
            }
            static.update(dict(adapter.static_from_report({"meta": meta})))
    dynamic = set()
    for n, port in enumerate((80, 443, 53, 1883, 42, 2050, 49999)):
        ep = _pcap(
            port, ("tcp", "udp")[n % 2], ("established", "syn_only", "reset")[n % 3]
        )
        ep["enrichment"]["protocol_shape_candidate"]["predicted_shape"] = tuple(
            adapter._SHAPE
        )[n % 4]
        meta = {
            **dict.fromkeys(adapter._RUNTIME_COUNTS, 7),
            "runtime_sensitive_apis": list(adapter._RUNTIME_API),
            "capture_quality": dict.fromkeys(adapter._QUALITY_COUNTS, 9),
        }
        dynamic.update(
            dict(
                adapter.dynamic_from_report({"endpoints": [ep], "meta": meta}).features
            )
        )
    # Independent inverse of the training permutation: 5 * 13 == 1 mod 16.
    unpermuted = {col // 16 * 16 + (13 * (col % 16 - 3)) % 16 for col in dynamic}
    assert static | unpermuted == set(range(96))
    assert [adapter.dynamic_slot(i) for i in range(16)] == [
        3,
        8,
        13,
        2,
        7,
        12,
        1,
        6,
        11,
        0,
        5,
        10,
        15,
        4,
        9,
        14,
    ]


def test_malformed_values_and_order_do_not_change_features():
    report = {
        "meta": {
            "sdks": [{}],
            "permissions": [None],
            "runtime_sensitive_apis": [[], True],
            "runtime_variant": ["unexpected"],
            "crypto_recipe": {"recipes": [False, None]},
        }
    }
    assert adapter.static_from_report(report) == ()
    assert adapter.dynamic_from_report(report) == adapter.DynamicView(
        "conflicting-runtime", ()
    )
    report = {"endpoints": [_pcap(45), _pcap(8443), _pcap(51555)]}
    before = adapter.dynamic_from_report(report)
    report["endpoints"].reverse()
    assert adapter.dynamic_from_report(report) == before


def test_real_pcap_merge_and_runtime_summary_producers(monkeypatch):
    from fxapk.core.closure.gates import evaluate_capture_quality
    from fxapk.dynamic import cryptohook, pcap_ingest

    # Supply a pre-aggregated synthetic carrier to the real report-field writer.
    # The opaque peer label is used only by the producer and its mock UID table.
    peer = pcap_ingest.RemoteEndpoint(
        "opaque-peer",
        443,
        "tcp",
        out_bytes=100,
        in_bytes=100,
        connection_count=1,
        state="established",
    )
    monkeypatch.setattr(pcap_ingest, "remote_endpoints", lambda _summary: [peer])
    attrs = {
        "tcp/opaque-peer:443": {"is_target_app": True, "attribution": "five_tuple"}
    }
    endpoints = pcap_ingest._runtime_endpoint_dicts(pcap_ingest.PcapSummary(), attrs)
    quality = evaluate_capture_quality(
        {"quality": {"target_attributed_count": 2, "bidirectional_target_count": 1}}
    )
    api = cryptohook.sensitive_api_hints_from_events(
        [{"api": "TelephonyManager.getDeviceId"}]
    )
    meta = {"capture_quality": quality, "runtime_sensitive_apis": api}
    result = adapter.dynamic_from_report(
        {"schema_version": "1.3", "endpoints": endpoints, "meta": meta}
    )
    assert result.runtime_variant == "unspecified-runtime"
    assert result.features == (
        (3, 1),
        (32, 1),
        (34, 1),
        (35, 1),
        (52, 2),
        (57, 1),
        (58, 1),
    )


def test_no_cross_field_rule_injection_and_empty_static_abstains():
    r = {
        "meta": {
            "webview_signals": ["SAPI-IMEI", "PERM-CAMERA"],
            "sensitive_apis": ["WV-ADD-JS-INTERFACE"],
            "self_hosted_im_fingerprints": ["SAPI-LOCATION"],
        }
    }
    assert adapter.static_from_report(r) == ()
    row = {
        "sample_sha256": "a" * 64,
        "sample_sha256_synthetic": False,
        "domains": ["opaque"],
    }
    assert adapter.static_from_manifest(row) == ()


def test_100_corpus_rows_match_the_native_retrieval_contract():
    policy = adapter.load_policy()
    rows = [
        {
            "sample_sha256": f"{i:064x}",
            "sample_sha256_synthetic": False,
            "finding_ids": ["SAPI-IMEI" if i == 57 else "WV-EVALUATE-JS"],
        }
        for i in range(100)
    ]
    entries = [(row["sample_sha256"], adapter.static_from_manifest(row)) for row in rows]
    view = adapter.dynamic_from_report(
        {"meta": {"runtime_sensitive_apis": ["TelephonyManager.getImei"]}}
    )
    result = adapter.retrieve(policy, entries, view.features, limit=100)
    assert len(result) == 100 and {item["corpus_id"] for item in result} == {
        row[0] for row in entries
    }
    assert all(item["kind"] == "cross_view_candidate" for item in result)
    assert result == adapter.retrieve(policy, list(reversed(entries)), view.features, limit=100)


def _fixture(tmp_path: Path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    identifier, quarantine = "1" * 64, "2" * 64
    revision = "3" * 64
    def record(ident):
        return {
            "sample_sha256": ident,
            "sample_sha256_synthetic": False,
            "tool_version": "2.3.0",
            "ruleset_digest": revision,
            "report_path": f"reports/{ident}/2.3.0_{revision}.report.json",
            "evidence_surface": "static",
            "finding_ids": ["PERM-READ-SMS"],
        }
    manifest = [record(identifier), record(quarantine)]
    quarantined = {
        **record(quarantine), "case_ids": [],
        "record_state": "quarantined", "record_state_reason": "fixture",
    }
    def write_manifest():
        (corpus / "manifest.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in manifest), encoding="utf-8"
        )
    write_manifest()
    (corpus / "catalog.jsonl").write_text(json.dumps(quarantined) + "\n", encoding="utf-8")
    runtime = tmp_path / "runtime.json"
    runtime.write_text(
        json.dumps({
            "schema_version": "1.3",
            "meta": {"runtime_variant": "modified-runtime", "runtime_database_count": 2},
        }),
        encoding="utf-8",
    )
    return corpus, runtime, manifest, write_manifest


def test_manifest_preview_is_read_only_and_candidate_only(tmp_path):
    from fxapk.commands.corpus import corpus_app
    from typer.testing import CliRunner

    root, query, manifest, _ = _fixture(tmp_path.resolve())
    snapshot = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()}
    result = CliRunner().invoke(
        corpus_app, ["cross-view-candidates", str(query), "--corpus", str(root)]
    )
    assert result.exit_code == 0, result.exception
    output = json.loads(result.stdout)
    assert output["runtime_variant"] == "modified-runtime"
    assert output["static_source"] == "manifest_findings_only"
    assert output["adapter_validation"] == "post_training_codebook"
    assert output["model_validation"] == "synthetic_only_no_real_report_efficacy_claim"
    assert output["review_only"] and not output["identity_established"] and not output["sample_binding_verified"]
    assert [candidate["corpus_id"] for candidate in output["candidates"]] == [manifest[0]["sample_sha256"]]
    assert set(output["candidates"][0]) == {"kind", "corpus_id", "cosine_ppm"}
    assert {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()} == snapshot
    assert adapter.candidate("a" * 64, 1_000_000) == {
        "kind": "cross_view_candidate", "corpus_id": "a" * 64, "cosine_ppm": 1_000_000,
    }


def test_pinned_stored_report_is_required_for_full_static_view(tmp_path):
    from fxapk.core.corpus import bridge_cross_view_preview

    root, runtime, manifest, write_manifest = _fixture(tmp_path.resolve())
    assert bridge_cross_view_preview(root, runtime, use_stored_reports=True)["status"] == "not_evaluated"
    entry = manifest[0]
    path = root / entry["report_path"]
    path.parent.mkdir(parents=True)
    raw = json.dumps({
        "schema_version": "1.3",
        "meta": {
            "sample_sha256": entry["sample_sha256"], "tool_version": entry["tool_version"],
            "ruleset_digest": entry["ruleset_digest"], "permissions": ["android.permission.READ_SMS"],
            "app_framework": {"identified": True, "name": "flutter"},
        },
    }).encode("utf-8")
    path.write_bytes(raw)
    entry["report_bytes_sha256"] = hashlib.sha256(raw).hexdigest()
    write_manifest()
    assert bridge_cross_view_preview(root, runtime, use_stored_reports=True)["status"] == "evaluated"
    path.write_bytes(raw + b" ")
    with pytest.raises(ValueError, match="registered report digest differs"):
        bridge_cross_view_preview(root, runtime, use_stored_reports=True)


def test_fail_closed_duplicate_catalog_and_tampered_policy(tmp_path):
    from fxapk.core.corpus import bridge_cross_view_preview

    policy = files("fxapk").joinpath("rules", adapter.MODEL_FILE).read_bytes()
    assert hashlib.sha256(policy).hexdigest() == adapter.MODEL_SHA256
    assert adapter.load_policy() is adapter.load_policy()
    with pytest.raises(ValueError, match="model hash mismatch"):
        adapter._decode_policy(policy + b" ")
    root, runtime, _, _ = _fixture(tmp_path.resolve())
    catalog = root / "catalog.jsonl"
    catalog.write_bytes(catalog.read_bytes() * 2)
    with pytest.raises(ValueError, match="duplicate bridge corpus catalog row"):
        bridge_cross_view_preview(root, runtime)


def test_query_rejects_nonfinite_duplicate_and_non_regular_files(tmp_path):
    from fxapk.core.corpus import bridge_cross_view_preview

    root, runtime, _, _ = _fixture(tmp_path.resolve())
    runtime.write_text('{"meta":{"runtime_database_count":NaN}}', encoding="utf-8")
    with pytest.raises(ValueError):
        bridge_cross_view_preview(root, runtime)
    runtime.write_text('{"meta":{},"meta":{}}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON field"):
        bridge_cross_view_preview(root, runtime)
    with pytest.raises((OSError, ValueError, RuntimeError)):
        bridge_cross_view_preview(root, root)

def _m1_meta():
    return {
        "unity_il2cpp": {
            "basis": "derived_static", "status": "parsed", "version": 29,
            "literal_count": 3, "literal_data_bytes": 40,
        },
        "hybrid_container": {
            "basis": "derived_static",
            "observations": [
                {"framework": "capacitor", "marker": "capacitor_config", "status": "parsed"},
                {"framework": "cocos", "marker": "cocos_settings", "status": "parsed"},
                {"framework": "cocos", "marker": "cocos_script_container", "status": "path_only"},
            ],
        },
        "main_dex_visibility": {"split_bundle": {
            "input_kind": "apks", "outer_metadata_used_for_identity": False,
            "manifest_view": "static_declarations_not_install_merge", "verified_min_sdk": 24,
            "verified_signer_sha256": "a" * 64, "common_signature_schemes": ["v2"],
            "members": [
                {"split_id": "", "sha256": "b" * 64},
                {"split_id": "config.en", "sha256": "c" * 64},
            ],
        }},
        "cloaking_fence": {
            "basis": "derived_static", "scan_capped": False,
            "indicators_by_source": {"packaged_dex": ["sim", "locale", "vpn", "invite"]},
        },
        "firebase": {"database_url": "https://config.example.test"},
        "remote_config_candidate_count": 7,
        "remote_config_source_scope": "dex-strings",
        "hermes_analysis": {
            "status": "ok", "reason": "", "provenance": "derived-hermes",
            "host_only": True, "runtime_observed": False, "closure_evidence": False,
            "coverage_gaps": [], "skipped_members": [], "member_count": 1,
            "inspected_members": [{"status": "ok", "coverage_gap": None}],
        },
    }


def test_frozen_m1_columns_and_qualification_explanations():
    from fxapk.core._m1_static_features import HERMES_QUALIFIER, QUALIFIERS

    expected_names = (
        "unity_metadata_parsed", "unity_business", "capacitor_parsed", "cocos_parsed",
        "cocos_path_only", "verified_split", "guard_sim", "guard_locale", "guard_vpn",
        "guard_invite", "public_config_firebase", "public_config_candidate", "hermes_ok",
    )
    assert adapter.M1_STATIC_COLUMNS == dict(zip(expected_names, range(32, 45), strict=True))
    meta = _m1_meta()
    report = {"schema_version": "1.3", "meta": meta}
    features = adapter.static_from_report(report)
    assert features == tuple((col, 1) for col in range(32, 45) if col != 33)
    assert adapter.static_from_report(json.loads(json.dumps(report))) == features
    assert adapter.static_from_manifest(meta) == ()
    assert adapter.dynamic_from_report(report) == adapter.dynamic_from_report({})
    explanations = {**QUALIFIERS, "hermes_ok": HERMES_QUALIFIER}
    assert tuple(explanations) == expected_names
    assert "unavailable" in explanations["unity_business"]
    assert "not a branch" in explanations["guard_vpn"]
    assert "path only, not parsed" in explanations["cocos_path_only"]
    assert "host-only" in explanations["hermes_ok"]
    assert "config.example.test" not in repr(explanations)


def test_old_report_and_malformed_m1_receipts_have_identical_features_and_scores():
    old = {
        "meta": {"permissions": ["android.permission.READ_SMS"]},
        "endpoints": [_pcap()],
    }
    meta = _m1_meta()
    meta["unity_il2cpp"]["literal_count"] = True
    meta["hybrid_container"]["observations"][0]["status"] = "path_only"
    meta["main_dex_visibility"]["split_bundle"]["members"].pop(0)
    meta["cloaking_fence"]["indicators_by_source"] = {"supplied_dex": ["sim"]}
    meta["firebase"] = {"database_url": "[REDACTED]"}
    meta["remote_config_candidate_count"] = True
    meta["hermes_analysis"]["inspected_members"][0]["coverage_gap"] = "missing"
    malformed = {**old, "meta": {**old["meta"], **meta}}
    policy = adapter.load_policy()
    query = adapter.dynamic_from_report(old)
    assert adapter.dynamic_from_report(malformed) == query
    legacy = adapter.static_from_report(old)
    assert adapter.static_from_report(malformed) == legacy == ((18, 1),)
    ident = "a" * 64
    assert adapter.retrieve(policy, [(ident, legacy)], query.features, limit=1) == adapter.retrieve(
        policy, [(ident, adapter.static_from_report(malformed))], query.features, limit=1,
    )


def test_selected_model_canonical_serialization_and_native_loader(monkeypatch):
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

    raw = files("fxapk").joinpath("rules", adapter.MODEL_FILE).read_bytes()
    model = json.loads(raw)
    assert raw == canonical(model) + b"\n"
    assert len(raw) == 8094
    assert hashlib.sha256(raw).hexdigest() == (
        "c879aa0920dd12abb79b5d44985189e1c05cdd12716a2d815f11e990d167aa25"
    )
    body = {"schema": model["schema"], "data": model["data"]}
    assert hashlib.sha256(canonical(body)).hexdigest() == model["sha256"] == (
        "dd8abcfd0f8ab65b9f9d533edfe5183914bb42bce0d76b51029ee67896f87798"
    )
    # Canonical selected-member data digest, independent of the package envelope.
    assert hashlib.sha256(canonical(model["data"])).hexdigest() == (
        "68210f9b5e538ca8e7d23c4d4a2b58dc075cd1f94ff9d6afaa9de74f456efcfb"
    )
    assert adapter.load_policy() == tuple(
        tuple(tuple(map(tuple, row)) for row in model["data"][tower])
        for tower in ("static", "dynamic")
    )

    # Repin outer bytes to isolate internal seal and schema validation.
    model["data"]["input_max"] = 4
    tampered = canonical(model)
    monkeypatch.setattr(adapter, "MODEL_SHA256", hashlib.sha256(tampered).hexdigest())
    with pytest.raises(ValueError, match="model seal mismatch"):
        adapter._decode_policy(tampered)
    model["sha256"] = hashlib.sha256(canonical(body)).hexdigest()
    malformed = canonical(model)
    monkeypatch.setattr(adapter, "MODEL_SHA256", hashlib.sha256(malformed).hexdigest())
    with pytest.raises(ValueError, match="integer outside bridge bounds"):
        adapter._decode_policy(malformed)


def test_pinned_corpus_uses_m1_presence_without_changing_candidate_projection(tmp_path):
    from fxapk.core.corpus import bridge_cross_view_preview

    root, runtime, manifest, write_manifest = _fixture(tmp_path.resolve())
    entry = manifest[0]
    path = root / entry["report_path"]
    path.parent.mkdir(parents=True)
    report = {
        "schema_version": "1.3",
        "meta": {key: entry[key] for key in ("sample_sha256", "tool_version", "ruleset_digest")},
    }
    report["meta"]["permissions"] = ["android.permission.READ_SMS"]

    def preview():
        raw = json.dumps(report).encode()
        path.write_bytes(raw)
        entry["report_bytes_sha256"] = hashlib.sha256(raw).hexdigest()
        write_manifest()
        return bridge_cross_view_preview(root, runtime, use_stored_reports=True)

    old = preview()
    report["meta"]["remote_config_candidate_count"] = 1
    report["meta"]["remote_config_source_scope"] = "dex-strings"
    new = preview()
    query = adapter.dynamic_from_report(json.loads(runtime.read_bytes()))
    assert new["candidates"] == adapter.retrieve(
        adapter.load_policy(), [(entry["sample_sha256"], ((18, 1), (43, 1)))],
        query.features, limit=10,
    )
    assert new["candidates"] != old["candidates"]
    assert {**new, "candidates": []} == {**old, "candidates": []}


@pytest.mark.parametrize(
    ("order", "winner"),
    [
        (("old", "remote"), "remote"),
        (("remote", "old"), "remote"),
        (("remote", "legacy_conflict", "both"), None),
        (("remote", "m1_only"), None),
        (("remote", "empty"), "remote"),
        (("empty", "remote"), "remote"),
        (("remote", "firebase"), None),
        (("firebase", "remote"), None),
        (("remote", "firebase", "both"), "both"),
        (("both", "firebase", "remote"), "both"),
    ],
)
def test_pinned_corpus_selects_only_an_observed_maximum(tmp_path, order, winner):
    from fxapk.core.corpus import bridge_cross_view_preview, report_relpath

    root, runtime, manifest, write_manifest = _fixture(tmp_path.resolve())
    entry = manifest.pop(0)
    legacy = {"permissions": ["android.permission.READ_SMS"]}
    remote = {"remote_config_candidate_count": 1, "remote_config_source_scope": "dex-strings"}
    firebase = {"firebase": {"database_url": "https://config.example.test"}}
    revisions = {
        "old": legacy,
        "remote": {**legacy, **remote},
        "firebase": {**legacy, **firebase},
        "both": {**legacy, **remote, **firebase},
        "legacy_conflict": {**legacy, "uses_cleartext_traffic": False},
        "m1_only": remote,
        "empty": {},
    }
    vectors = {}
    for index, name in enumerate(order):
        digest = f"{index + 4:064x}"
        report = {
            "schema_version": "1.3",
            "meta": {
                "sample_sha256": entry["sample_sha256"],
                "tool_version": entry["tool_version"],
                "ruleset_digest": digest,
                **revisions[name],
            },
        }
        relpath = report_relpath(report)
        path = root / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(report).encode()
        path.write_bytes(raw)
        manifest.append({
            **entry, "ruleset_digest": digest, "report_path": relpath,
            "report_bytes_sha256": hashlib.sha256(raw).hexdigest(),
        })
        vectors[name] = adapter.static_from_report(report)
        if name == "empty":
            assert vectors[name] == ()
        elif name == "m1_only":
            strict, presence = adapter.split_static_revision(vectors[name])
            assert strict == () and presence
    write_manifest()

    result = bridge_cross_view_preview(root, runtime, use_stored_reports=True)
    if winner is None:
        assert result["status"] == "not_evaluated"
        assert result["reason"] == "no_admitted_static_features"
        assert result["candidates"] == []
    else:
        query = adapter.dynamic_from_report(json.loads(runtime.read_bytes()))
        assert result["status"] == "evaluated"
        assert result["candidates"] == adapter.retrieve(
            adapter.load_policy(), [(entry["sample_sha256"], vectors[winner])],
            query.features, limit=10,
        )
