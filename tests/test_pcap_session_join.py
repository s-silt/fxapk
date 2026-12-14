from fxapk.dynamic.pcap_session_join import CaptureOverlap, compare_capture_summaries

A = "1" * 64
B = "2" * 64
EXAMPLE = "t13d120900_" + "1" * 12 + "_" + "2" * 12


def summary(values):
    return {"parse_status": "ok", "remote_endpoints": [{"ja4": values}]}


def test_counts_once_per_capture_without_echo_or_attribution():
    first = summary([EXAMPLE, EXAMPLE])
    first["remote_endpoints"] *= 2
    assert compare_capture_summaries({A: first, B: summary([])}) == CaptureOverlap(
        "review_only", 2, 0
    )
    assert compare_capture_summaries({B: summary([EXAMPLE]), A: first}) == CaptureOverlap(
        "review_only", 2, 1, matched_ja4=(EXAMPLE,)
    )


def test_preserves_matched_ja4_and_shared_remote_endpoints():
    cap_a = {
        "parse_status": "ok",
        "remote_endpoints": [
            {"ip": "198.51.100.10", "port": 443, "proto": "tcp", "ja4": [EXAMPLE]},
            {"ip": "198.51.100.11", "port": 8443, "proto": "tcp", "ja4": []},
        ],
    }
    cap_b = {
        "parse_status": "ok",
        "remote_endpoints": [
            {"ip": "198.51.100.10", "port": 443, "proto": "tcp", "ja4": [EXAMPLE]},
            {"ip": "203.0.113.20", "port": 443, "proto": "tcp", "ja4": []},
        ],
    }
    res = compare_capture_summaries({A: cap_a, B: cap_b})
    assert res == CaptureOverlap(
        "review_only",
        2,
        1,
        matched_ja4=(EXAMPLE,),
        shared_remote_endpoints=("198.51.100.10:443",),
    )


def test_partial_bad_or_over_budget_input_discards_all_counts():
    cases = [
        summary(["unparsed"]),
        summary([EXAMPLE] * 33),
        summary([]) | {"parse_status": "truncated"},
        {"parse_status": "ok", "remote_endpoints": [{}] * 257},
    ]
    for bad in cases:
        assert compare_capture_summaries({A: summary([EXAMPLE]), B: bad}) == CaptureOverlap(
            "unavailable"
        )
    assert compare_capture_summaries({A: summary([EXAMPLE])}) == CaptureOverlap("unavailable")
