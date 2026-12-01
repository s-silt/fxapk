from fxapk.report.digest import build_digest


def test_capture_safety_digest_does_not_export_private_artifacts_or_prove_causality():
    digest = build_digest({"meta": {"capture_safety_comparison": {
        "non_interference_proven": True,
        "comparisons": [{"round": 2, "baseline_round": 1, "status": "reported_regression",
                         "regressions": ["network"], "gaps": [],
                         "causal_attribution": "proven", "path": "private.txt"}] * 14,
    }}})
    safety = digest["capture_safety"]
    assert safety["non_interference_proven"] is False
    assert safety["omitted_comparisons"] == 2
    assert safety["comparisons"][0]["status"] == "reported_regression"
    assert safety["comparisons"][0]["causal_attribution"] == "not_established"
    assert "private.txt" not in str(safety)


def test_request_digest_preserves_per_ip_roles_and_cannot_establish_operator():
    candidate = {"value": "192.0.2.10", "status": "partial", "layers": {
        "request_target": {"evidence": {
            "provider": "Synthetic Edge", "provider_role": "edge_delivery",
            "required_identifiers": ["event time window with timezone"],
            "evidence_fields": ["origin configuration"],
            "legal_request_channel_status": "verified",
        }}}, "source_context": {"internetdb": {
            "source_family": "shodan", "query_time": {"status": "unavailable"},
        }}}
    digest = build_digest({"meta": {"closure": {"status": "partial", "targets": [
        {"value": "example.test", "status": "partial", "resolved_ip_targets": [candidate]},
    ]}}})
    child = digest["closure"]["request_targets"][0]["resolved_ip_candidates"][0]
    assert child["provider_candidate"] == "Synthetic Edge"
    assert child["provider_role"] == "edge_delivery"
    assert child["service_operator"] == "unknown"
    assert child["legal_request_channel_status"] == "not_verified"
    assert child["evidence_to_obtain"] == ["origin configuration"]
    assert child["sources"][0]["same_family_counts_as_independent"] is False


def test_request_digest_deduplicates_lists_sorts_sources_and_aligns_per_ip_role() -> None:
    unanimous_target = {
        "value": "edge.example.test",
        "status": "partial",
        "layers": {
            "request_target": {
                "evidence": {
                    "provider": "Synthetic Edge",
                    "required_identifiers": [
                        "event time window with timezone",
                        "   ",
                        "event time window with timezone",
                        "IP/domain",
                    ],
                    "evidence_fields": [
                        "origin configuration",
                        "origin configuration",
                        "access and origin logs",
                    ],
                    "per_ip": {
                        "192.0.2.1": {"provider_role": "edge_delivery"},
                        "192.0.2.2": {"provider_role": "edge_delivery"},
                    },
                }
            }
        },
        "source_context": {
            "z_source": {"source_family": "rdap", "query_time": {"status": "unavailable"}},
            "bad_source": "not-a-dict",
            "a_source": {"source_family": "dns", "query_time": {"status": "unavailable"}},
        },
    }
    mixed_target = {
        "value": "mixed.example.test",
        "status": "partial",
        "layers": {
            "request_target": {
                "evidence": {
                    "provider": "Mixed Infra",
                    "per_ip": {
                        "192.0.2.10": {"provider_role": "edge_delivery"},
                        "192.0.2.11": {"provider_role": "hosting_or_network_provider"},
                    },
                }
            }
        },
    }
    oversized_target = {
        "value": "many.example.test",
        "status": "partial",
        "layers": {
            "request_target": {
                "evidence": {
                    "provider": "Bounded Edge",
                    "per_ip": {
                        f"192.0.2.{idx}": {"provider_role": "edge_delivery"}
                        for idx in range(1, 35)
                    },
                }
            }
        },
    }
    digest = build_digest(
        {
            "meta": {
                "closure": {
                    "status": "partial",
                    "targets": [unanimous_target, mixed_target, oversized_target],
                }
            }
        }
    )
    req_targets = digest["closure"]["request_targets"]
    first, second, third = req_targets[0], req_targets[1], req_targets[2]

    assert first["provider_role"] == "edge_delivery"
    assert first["required_identifiers"] == ["event time window with timezone", "IP/domain"]
    assert first["evidence_to_obtain"] == ["origin configuration", "access and origin logs"]
    assert [s["provider"] for s in first["sources"]] == ["a_source", "z_source"]
    assert first["omitted_sources"] == 1
    assert first["service_operator"] == "unknown"
    assert first["establishes_business_ownership"] is False

    assert second["provider_role"] == "unknown"
    assert second["service_operator"] == "unknown"
    assert second["legal_request_channel_status"] == "not_verified"
    assert second["establishes_business_ownership"] is False

    assert third["provider_role"] == "unknown"
    assert third["service_operator"] == "unknown"
    assert third["establishes_business_ownership"] is False
