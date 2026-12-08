from fxapk.core.framework_decode_provenance import project_static_framework_receipts


def test_static_receipts_point_to_original_successful_nodes() -> None:
    unity = {
        "basis": "derived_static", "status": "parsed", "version": 29,
        "literal_count": 1, "literal_data_bytes": 12,
    }
    hybrid = {
        "basis": "derived_static",
        "observations": [
            {"framework": "cordova", "marker": "cordova_bridge", "status": "path_only"},
            {"framework": "capacitor", "marker": "capacitor_config", "status": "parsed"},
            {"framework": "cocos", "marker": "cocos_settings", "status": "unreadable"},
        ],
    }
    report = {"meta": {"unity_il2cpp": unity, "hybrid_container": hybrid}}
    projected = project_static_framework_receipts(report["meta"])
    assert projected == [
        {"framework": "unity_il2cpp", "receipt_pointer": "/meta/unity_il2cpp"},
        {"framework": "capacitor", "receipt_pointer": "/meta/hybrid_container/observations/1"},
    ]


def test_unverified_or_malformed_receipts_emit_no_pointers() -> None:
    assert project_static_framework_receipts({}) == []
    assert project_static_framework_receipts({
        "unity_il2cpp": {"basis": "derived_static", "status": "unsupported_version"},
        "hybrid_container": {
            "basis": "derived_static",
            "observations": [{"framework": "uniapp", "marker": "uniapp_config", "status": "parsed"}],
        },
        "decode_provenance": {"receipt_pointer": "/raw_case_value"},
    }) == []
    assert project_static_framework_receipts({
        "unity_il2cpp": {
            "basis": "derived_static", "status": "parsed", "version": 29,
            "literal_count": 1, "literal_data_bytes": 12, "source": "synthetic_unexpected_value",
        },
        "hybrid_container": {
            "basis": "derived_static",
            "observations": [
                {"framework": "capacitor", "marker": "capacitor_config", "status": "parsed"},
                {"framework": "capacitor", "marker": "capacitor_config", "status": "parsed"},
            ],
        },
    }) == []
