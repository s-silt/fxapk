from copy import deepcopy

from fxapk.core.subpoena_return_session import ReturnPathReview, review_return_path

SAMPLE = "a" * 64
PINS = {"r1": ("1" * 64, "2" * 64), "r2": ("3" * 64, "4" * 64)}


def path():
    return [
        {
            "return_id": rid,
            "case_id": "synthetic",
            "sample_sha256": SAMPLE,
            "source_sha256": PINS[rid][0],
            "report_sha256": PINS[rid][1],
            "chain_hop_index": i,
            "parent_return_id": parent,
            "parent_target": {"kind": "domain", "value": target},
            "hops": [{"target_kind": "domain", "target_value": "next.invalid"}] if i == 1 else [],
            "independently_authenticated": True,
        }
        for i, rid, parent, target in [
            (1, "r1", None, "root.invalid"),
            (2, "r2", "r1", "next.invalid"),
        ]
    ]


def review(rows):
    return review_return_path(
        rows,
        case_id="synthetic",
        sample_sha256=SAMPLE,
        root_kind="domain",
        root_value="root.invalid",
        source_and_report_pins=PINS,
    )


def test_multi_hop_match_never_authenticates_and_does_not_mutate_input():
    rows = path()
    before = deepcopy(rows)
    assert review(rows) == ReturnPathReview("review_only", 2)
    assert rows == before


def test_each_binding_is_required_even_for_self_asserted_records():
    for key, bad in [
        ("return_id", "r1"),
        ("source_sha256", PINS["r1"][0]),
        ("report_sha256", PINS["r1"][1]),
        ("parent_return_id", None),
        ("case_id", "other"),
        ("sample_sha256", "f" * 64),
        ("chain_hop_index", True),
        ("parent_target", {"kind": "domain", "value": "wrong.invalid"}),
    ]:
        rows = path()
        rows[1][key] = bad
        assert review(rows) == ReturnPathReview("unavailable")


def test_ambiguous_target_missing_data_and_budgets_are_unavailable():
    for size in (0, 2, 65):
        rows = path()
        rows[0]["hops"] *= size
        assert review(rows) == ReturnPathReview("unavailable")
    assert review(path() * 9) == ReturnPathReview("unavailable")


def test_explicit_parent_hop_cannot_fall_back_to_target_only():
    rows = path()
    rows[0]["hops"][0]["hop_id"] = "hop-1"
    rows[1]["parent_hop_id"] = "hop-2"
    assert review(rows) == ReturnPathReview("unavailable")
    rows[1]["parent_hop_id"] = "hop-1"
    assert review(rows) == ReturnPathReview("review_only", 2)
