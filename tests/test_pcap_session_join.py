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
        "review_only", 2, 1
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
