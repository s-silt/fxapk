"""Adversarial checks for the HTML and digest consumers of iOS boundary receipts."""

from __future__ import annotations

import pytest

from fxapk.core.upload_config.ios import _entry_scan
from fxapk.core.upload_config.ios_boundary import review_boundary
from fxapk.core.upload_config.model import Row
from tests.test_upload_boundaries import (
    _IMPORT,
    _lifecycle_image,
    _lifecycle_row,
    _registration_image,
)
from tests.test_upload_initializers import ENTRY, _call
from tests.test_upload_objc import _strict
from tests.test_upload_projection import _outputs


def test_engine_name_must_match_the_verified_precommit_runtime():
    raw = _fixture(precommit=True)
    raw["libraries"][0]["engine"] = "none"
    assert _outputs(raw)[0]["initializer_precommit_verified_libraries"] == 0


def _fixture(*, registration: bool = False, precommit: bool = False) -> Row:
    raw: Row = _strict()
    lib = raw["libraries"][0]
    lib["engine_runtime"] = {
        "runtime": "windows_precommit" if precommit else "default",
        "tcg_precommit_verified": precommit,
    }
    if registration:
        image, boundary = _registration_image(
            [
                _call(ENTRY, _IMPORT),
                _call(ENTRY + 4, _IMPORT),
                _call(ENTRY + 8, _IMPORT) & 0x7FFFFFFF,
            ]
        )
    else:
        image = _lifecycle_image()
        boundary = _lifecycle_row(image)
    first, _ = lib["initializer_runs"]
    first.update(boundary)
    first.update(entry=hex(ENTRY), static_scan=_entry_scan(image, ENTRY, first["stop_site"]))
    first["boundary_review"] = review_boundary(image, ENTRY, first, set())
    return raw


def _reject(raw: Row):
    compact, html = _outputs(raw)
    assert compact["status"] == "unknown" and compact["candidate_ips"] == []
    assert compact["initializers_return_verified"] == 0
    assert compact["initializer_boundary_observations"] == 0
    assert compact["initializer_precommit_verified_libraries"] == 0
    assert "已隐藏候选地址" in html and raw["targets"][0]["url"] not in html


def test_distinct_static_and_observed_counts():
    compact, html = _outputs(_fixture())
    assert compact["initializers_started"] == 2 and compact["initializers_completed"] == 1
    assert compact["initializer_boundary_observations"] == 1
    assert (
        compact["initializer_static_boundaries"]
        == compact["initializer_static_after_stop_calls"]
        == 1
    )
    assert compact["initializer_static_registrations"] == 0
    assert "正常返回 1 个" in html and "中断后的静态检查，不能计为已执行或已返回" in html
    assert "静态核查中断后的 2 条指令" in html and "顺序执行" in html
    assert hex(ENTRY + 4) in html and "Windows 离线引擎的内存预提交" not in html
    compact, html = _outputs(_fixture(registration=True, precommit=True))
    assert compact["initializer_static_registrations"] == 3
    assert compact["initializer_static_after_stop_calls"] == 1
    assert compact["initializer_precommit_verified_libraries"] == 1
    assert "静态发现 3 处方法注册引用，其中 2 处在中断后" in html
    assert "未执行方法注册" in html and "Windows 离线引擎的内存预提交" in html


def test_legacy_and_reduced_precision_do_not_claim_range_validation():
    compact, html = _outputs(_strict())
    assert (
        compact["initializers_return_verified"] == 1
        and compact["initializer_static_boundaries"] == 0
    )
    assert "缺少外部方法注册服务" in html
    raw = _fixture()
    first = raw["libraries"][0]["initializer_runs"][0]
    first["boundary_review"].pop("after_stop_ranges")
    compact, html = _outputs(raw)
    assert compact["status"] == "partial" and compact["initializer_static_boundaries"] == 0
    assert "静态证据不完整" in html
    raw["libraries"][0]["engine_runtime"]["runtime"] = "external"
    compact, _ = _outputs(raw)
    assert compact["initializer_precommit_verified_libraries"] == 0


@pytest.mark.parametrize("mutation", ["stop", "call", "terminal"])
def test_return_cannot_contradict_existing_coverage(mutation):
    raw = _fixture()
    lib = raw["libraries"][0]
    last = lib["initializer_runs"][-1]
    if mutation == "stop":
        lib["stop"] = "returned"
    elif mutation == "call":
        last["static_scan"]["stop_call"] = {"site": last["return_site"]}
    else:
        last["static_scan"]["stop"] = "return"
    _reject(raw)


@pytest.mark.parametrize(
    "runtime,flag",
    [
        ("external", True),
        ("default", True),
        ("windows_precommit", False),
        ("windows_precommit", 1),
        ("external", 0),
        ("unknown", False),
        (None, False),
    ],
)
def test_untrusted_runtime_and_boolean_coercion(runtime, flag):
    raw = _fixture()
    raw["libraries"][0]["engine_runtime"].update(runtime=runtime, tcg_precommit_verified=flag)
    _reject(raw)


@pytest.mark.parametrize(
    "key,value",
    [
        ("branch_taken", True),
        ("branch_taken", 0),
        ("branch_next", hex(ENTRY + 24)),
        ("branch_target", hex(ENTRY + 20)),
        ("branch_site", hex(ENTRY + 8)),
        ("block_start", hex(ENTRY + 16)),
        ("stub", hex(ENTRY)),
        ("stub", "0x1b00"),
        ("site", hex(ENTRY + 16)),
        ("scope", "device"),
        ("runtime_observed", True),
    ],
)
def test_guest_edge_mismatch(key, value):
    raw = _fixture()
    raw["libraries"][0]["initializer_runs"][0]["boundary_observation"][key] = value
    _reject(raw)


@pytest.mark.parametrize(
    "key,value",
    [
        ("instruction_count", 6),
        ("after_stop_instructions", 3),
        ("after_stop_calls", False),
        ("function_limit", hex(ENTRY + 24)),
        ("function_start", hex(ENTRY + 4)),
        ("site", hex(ENTRY)),
        ("conditionals", 0),
        ("relation", "nested"),
        ("destination_refs", 1),
        ("application_calls", 0),
        ("branch_around_stop", 1),
        ("timer_calls", 1),
        ("registrations", 1),
        ("registration_tail_calls", 1),
        ("scope", "runtime_observation"),
        ("status", "returned"),
        ("runtime_observed", True),
        ("reachability", "confirmed"),
        ("issues", ["unexpected"]),
        ("extra", "private marker"),
    ],
)
def test_static_inconsistency_is_not_projected(key, value):
    raw = _fixture()
    raw["libraries"][0]["initializer_runs"][0]["boundary_review"][key] = value
    _reject(raw)


@pytest.mark.parametrize(
    "mode",
    [
        "duplicated_call",
        "duplicate_range",
        "wrong_edge",
        "outside",
        "unaligned",
        "post_call",
        "missing_static",
        "missing_observed",
        "changed_to_return",
        "not_started",
        "old_marker",
        "no_branch_record",
        "extra_runtime_claim",
        "overlap",
    ],
)
def test_cross_record_mutations(mode):
    raw = _fixture()
    lib = raw["libraries"][0]
    first, last = lib["initializer_runs"]
    proof = first["boundary_review"]
    if mode == "duplicated_call":
        proof["call_sites"][1]["site"] = first["stop_site"]
    elif mode == "duplicate_range":
        proof["after_stop_ranges"] *= 2
    elif mode == "wrong_edge":
        proof["branch_sites"][0]["target"] = hex(ENTRY + 8)
    elif mode == "outside":
        proof["call_sites"][1]["site"] = proof["function_limit"]
    elif mode == "unaligned":
        proof["after_stop_ranges"][0]["start"] = hex(ENTRY + 17)
    elif mode == "post_call":
        proof["call_sites"][1]["after_stop"] = False
        proof["after_stop_calls"] = 0
    elif mode == "missing_static":
        first.pop("boundary_review")
    elif mode == "missing_observed":
        first.pop("boundary_observation")
    elif mode == "changed_to_return":
        lib["initializers_completed"] = 2
        first.update(
            completed=True,
            stop="returned",
            return_kind="ret",
            return_site=hex(ENTRY + 20),
            return_limit=hex(ENTRY + 28),
        )
        first.pop("stop_site")
        first.pop("runtime_boundary")
        last["context"] = "sequential"
    elif mode == "not_started":
        first["started"] = False
    elif mode == "old_marker":
        lib.pop("return_check")
    elif mode == "no_branch_record":
        first["boundary_observation"].pop("branch_next")
    elif mode == "extra_runtime_claim":
        lib["engine_runtime"]["runtime_observed"] = True
    else:
        proof["after_stop_ranges"][0].update(start=hex(ENTRY + 12), limit=hex(ENTRY + 20))
    _reject(raw)


@pytest.mark.parametrize("kind", ["ret", "modeled_tail_call"])
def test_proven_exit_cannot_precede_last_linear_instruction(kind):
    raw = _fixture()
    last = raw["libraries"][0]["initializer_runs"][-1]
    last.update(return_kind=kind, return_site=last["entry"])
    last["static_scan"]["stop"] = "branch"
    if kind == "ret":
        last.pop("return_stub")
        last.pop("return_service")
    _reject(raw)


def test_other_branch_can_return_beyond_linear_scan():
    raw = _fixture()
    last = raw["libraries"][0]["initializer_runs"][-1]
    last["static_scan"].update(stop="branch", instruction_count=1, direct_calls=0)
    compact, _ = _outputs(raw)
    assert compact["initializers_return_verified"] == 1
    assert compact["initializers_completed"] == 1


@pytest.mark.parametrize("change", [
    {"stop": "unsupported_initializer"},
    {"stop": "window_limit"},
    {"direct_calls": 7},
    {"direct_calls": 6},  # the sixth and final instruction is a RET
    {"direct_calls": True},
])
def test_invalid_linear_scan_cannot_be_counted(change):
    raw = _fixture()
    raw["libraries"][0]["initializer_runs"][0]["static_scan"].update(change)
    _reject(raw)


def test_linear_scan_requires_a_real_entry_but_does_not_require_guest_execution():
    raw = _fixture()
    lib = raw["libraries"][0]
    lib.update(initializers_started=1, initializers_completed=0)
    raw["gaps"].append("additional_initializers_not_run")
    raw["targets"][0].pop("additional_writes")
    last = lib["initializer_runs"][-1]
    for key in ("return_kind", "return_limit", "return_site", "return_service", "return_stub",
                "guest_method_count", "once_completed"):
        last.pop(key)
    last.update(started=False, completed=False, stop="initializer_budget",
                context="not_started", target_indices=[])
    compact, _ = _outputs(raw)
    assert compact["initializers_statically_checked"] == 2
    assert compact["initializers_started"] == 1
    assert compact["initializers_return_verified"] == compact["initializers_completed"] == 0
    last.update(entry=None, stop="unsupported_initializer")
    _reject(raw)


def test_blocked_direct_call_cannot_drop_its_in_function_successor():
    raw = _fixture()
    review = raw["libraries"][0]["initializer_runs"][0]["boundary_review"]
    review.update(after_stop_ranges=[], after_stop_instructions=0, after_stop_calls=0)
    review["call_sites"][1]["after_stop"] = False
    _reject(raw)
