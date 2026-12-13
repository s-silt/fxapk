"""用合成的 GitHub 回执验证实际工作流入口。"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from tools import devin_review_receipt as mod

SHA = "a" * 40
MAIN = "Devin Review"
CUSTOM = "Devin Review / fxapk 证据与回归审查"
CHECK = "fxapk / Devin review receipt"
EXHAUSTED = "Full review skipped: trial expired and no credits remaining"


def status(
    context: str = MAIN, text: str = "No comments", state: str = "success"
) -> dict[str, Any]:
    return {
        "context": context,
        "created_at": "2026-01-01T12:00:00Z"
        if text in mod.STARTS.values()
        else "2026-01-01T12:01:00Z",
        "description": text,
        "state": state,
        "creator": {"id": 424242, "login": "fixture-reviewer[bot]"},
        "target_url": "https://example.com/review/pull/"
        + "42"
        + ("#check-reviewer-test" if context == CUSTOM else ""),
    }


def starts() -> list[dict[str, Any]]:
    return [
        status(CUSTOM, "Reviewing your changes", "pending"),
        status(MAIN, "Analyzing your changes", "pending"),
    ]


@pytest.fixture
def live_pr() -> dict[str, Any]:
    return {
        "headRefOid": SHA,
        "baseRefName": "master",
        "timelineItems": {"nodes": []},
        "reviewThreads": {"nodes": [], "pageInfo": {"hasNextPage": False}},
    }


@pytest.fixture
def history(
    monkeypatch: pytest.MonkeyPatch, live_pr: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    monkeypatch.setattr(mod.time, "sleep", lambda _: None)
    monkeypatch.setattr(mod, "TRUSTED_CREATOR_ID", 424242)
    monkeypatch.setattr(mod, "TRUSTED_CREATOR_LOGIN", "fixture-reviewer[bot]")
    monkeypatch.setattr(mod, "TRUSTED_TARGET_URL_PREFIX", "https://example.com/review/pull/")
    rows: list[dict[str, Any]] = []
    writes: list[dict[str, str]] = []

    def read(cmd: list[str], **kwargs: Any) -> bytes:
        assert cmd[:2] == ["gh", "api"]
        if cmd[2] == "graphql":
            assert "pr=42" in cmd
            return json.dumps({"data": {"repository": {"pullRequest": live_pr}}}).encode()
        if cmd[2] == f"repos/s-silt/fxapk/commits/{SHA}/pulls?per_page=100":
            return json.dumps(
                [{"number": 42, "head": {"sha": SHA}, "base": {"ref": "master"}}]
            ).encode()
        assert cmd[2].startswith(f"repos/s-silt/fxapk/commits/{SHA}/statuses?per_page=100&page=")
        offset = (int(cmd[2].split("=")[-1]) - 1) * 100
        return json.dumps(rows[offset : offset + 100]).encode()

    def publish(cmd: list[str], **kwargs: Any) -> None:
        assert cmd[:3] == ["gh", "api", f"repos/s-silt/fxapk/statuses/{SHA}"]
        assert kwargs["check"]
        data = json.loads(kwargs["input"])
        assert data["context"] == CHECK
        rows.insert(0, {**data, "creator": {"login": "github-actions[bot]"}})
        writes.append(data)

    monkeypatch.setenv("TARGET_SHA", SHA)
    monkeypatch.setenv("GITHUB_REPOSITORY", "s-silt/fxapk")
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://example.com")
    monkeypatch.setenv("GITHUB_RUN_ID", "7")
    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.setattr(subprocess, "check_output", read)
    monkeypatch.setattr(subprocess, "run", publish)
    return rows, writes


@pytest.mark.parametrize("text", ["Completed analysis in 42s", "Completed analysis in 1m 43s"])
def test_duration_alone_does_not_confirm_a_separate_review(history, text: str) -> None:
    rows, writes = history
    rows.extend([status(text=text), *starts()])
    mod.main()
    assert writes[0]["state"] == "pending"
    rows.insert(0, status(CUSTOM, text))
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows.insert(0, status(CUSTOM))
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows.insert(0, status())
    mod.main()
    assert writes[-1]["state"] == "success"


def test_latest_retry_for_same_commit_and_distinct_quota_skip(history) -> None:
    rows, writes = history
    rows.append(status(text=EXHAUSTED))
    mod.main()
    assert writes[0]["description"] == "Quota exhausted - review skipped"
    rows.insert(0, status(state="pending"))
    mod.main()
    rows[:0] = [status(), *starts()]
    mod.main()
    rows.insert(0, status(CUSTOM))
    mod.main()
    mod.main()  # 迟到的事件重读同一组状态，不再重复发布
    assert writes[-1]["description"] == "Both Devin reviews completed"
    rows.insert(0, status(text="Full review skipped: unspecified"))
    mod.main()
    assert [data["state"] for data in writes] == [
        "success",
        "pending",  # 相同等待状态只写一次
        "success",
        "failure",
    ]


@pytest.mark.parametrize("context", [MAIN, CUSTOM])
@pytest.mark.parametrize(
    "bad",
    [
        {"creator": {"id": 8, "login": "fixture-reviewer[bot]"}},
        {"target_url": "https://example.com/pull/42"},
        {"state": "failure", "description": EXHAUSTED},
        {"description": "Full review skipped: unknown"},
    ],
)
def test_invalid_latest_never_inherits_old_green(history, context: str, bad: dict) -> None:
    rows, writes = history
    rows.extend([{**status(context), **bad}, status(), status(CUSTOM)])
    mod.main()
    assert writes[-1]["state"] == "failure"


def test_different_pr_for_custom_check(history) -> None:
    rows, writes = history
    rows.extend(
        [status(), {**status(CUSTOM), "target_url": "https://example.com/review/pull/" + "99"}]
    )
    mod.main()
    assert writes[-1]["state"] == "failure"


def test_missing_checker_and_pagination(history) -> None:
    rows, writes = history
    rows.extend([status("other")] * 100 + [status(), *starts()])
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows.insert(0, status(CUSTOM))
    mod.main()
    assert writes[-1]["state"] == "success"


def test_dry_run_and_invalid_request(history, monkeypatch: pytest.MonkeyPatch) -> None:
    rows, writes = history
    rows.extend([status(), status(CUSTOM)])
    monkeypatch.setenv("DRY_RUN", "true")
    mod.main()
    monkeypatch.setenv("DRY_RUN", "false")
    with pytest.raises(ValueError):
        monkeypatch.setenv("TARGET_SHA", "master")
        mod.main()
    monkeypatch.setenv("TARGET_SHA", SHA)
    with pytest.raises(ValueError):
        monkeypatch.setenv("GITHUB_REPOSITORY", "other/fxapk")
        mod.main()
    assert not writes


@pytest.mark.parametrize("dry_run", ["true", "false"])
def test_read_failure_replaces_stale_success(
    history, monkeypatch: pytest.MonkeyPatch, dry_run: str
) -> None:
    history[0].append(status(CHECK))
    monkeypatch.setenv("DRY_RUN", dry_run)

    def unavailable(*args: object, **kwargs: object) -> bytes:
        raise subprocess.CalledProcessError(1, ["gh"])

    monkeypatch.setattr(subprocess, "check_output", unavailable)
    with pytest.raises(subprocess.CalledProcessError):
        mod.main()
    if dry_run == "true":
        assert not history[1]
    else:
        assert history[0][0]["state"] == "error"


def test_workflow_trust_boundary() -> None:
    path = Path(__file__).resolve().parents[1] / ".github/workflows/devin-review-receipt.yml"
    workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert set(workflow["on"]) == {"status", "pull_request_target", "workflow_dispatch"}
    assert workflow["permissions"] == {}
    job = workflow["jobs"]["verify-and-publish"]
    assert job["permissions"] == {"contents": "read", "pull-requests": "read", "statuses": "write"}
    assert "github.ref == 'refs/heads/master'" in job["if"]
    assert CHECK not in job["if"]
    assert all(f"github.event.context == '{name}'" in job["if"] for name in [MAIN, CUSTOM])
    checkout, verify = job["steps"]
    assert checkout["with"]["ref"] == "${{ github.sha }}"
    assert checkout["with"]["persist-credentials"] == "false"
    assert (
        verify["env"]["TARGET_SHA"]
        == "${{ github.event.sha || github.event.pull_request.head.sha || inputs.sha }}"
    )
    assert verify["run"] == "python3 -I tools/devin_review_receipt.py"


@pytest.mark.parametrize(
    ("state", "expected"), [("pending", "pending"), ("failure", "failure"), ("success", "success")]
)
def test_quota_does_not_hide_a_separate_blocker(history, state: str, expected: str) -> None:
    rows, writes = history
    rows.extend([status(text=EXHAUSTED), status(CUSTOM, EXHAUSTED, state)])
    mod.main()
    assert writes[0]["state"] == expected
    if expected == "success":
        assert writes[0]["description"] == "Quota exhausted - review skipped"


def test_new_run_does_not_reuse_previous_success(history) -> None:
    rows, writes = history
    rows.extend(
        [status(), status(MAIN, "Analyzing your changes", "pending"), status(CUSTOM), status()]
    )
    mod.main()
    assert writes[0]["state"] == "pending"
    rows.insert(0, status(CUSTOM))  # 上一轮的成功迟到，尚未见到本轮专属启动
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows[:0] = [status(), status(CUSTOM), *starts()]
    mod.main()
    assert writes[-1]["state"] == "success"


def old_discussion(context: str) -> dict[str, Any]:
    return {
        "isResolved": False,
        "comments": {
            "nodes": [
                {
                    "author": {"login": "fixture-reviewer"},
                    "originalCommit": {"oid": SHA},
                    "createdAt": "2026-01-01T12:00:30Z",
                    "body": mod.REVIEW_MARKERS[context] + "fixture",
                }
            ]
        },
    }


@pytest.mark.parametrize("blocked", [MAIN, CUSTOM])
def test_exhausted_retry_cannot_clear_threads(history, blocked: str, live_pr: dict) -> None:
    thread = old_discussion(blocked)
    live_pr["reviewThreads"]["nodes"].append(thread)
    rows, writes = history
    rows.extend(
        [
            status(text=EXHAUSTED),
            status(MAIN, "Analyzing your changes", "pending"),
            status(blocked, "1 of 1 comment unresolved", "pending"),
            status(MAIN if blocked == CUSTOM else CUSTOM),
            *starts(),
        ]
    )
    mod.main()
    assert writes[0]["state"] == "pending"
    thread["isResolved"] = True
    if blocked == CUSTOM:
        rows.insert(0, status(CUSTOM, "All comments resolved"))
    mod.main()
    assert writes[-1]["state"] == "success"
    assert writes[-1]["description"] == "Quota exhausted - review skipped"


def test_previous_separate_review_cannot_be_replaced_by_timing(history) -> None:
    rows, writes = history
    rows.extend(
        [
            status(text="Completed analysis in 40s"),
            status(MAIN, "Analyzing your changes", "pending"),
            status(CUSTOM),
            status(),
        ]
    )
    mod.main()
    assert writes[0]["state"] == "pending"


@pytest.mark.parametrize("numbers", [[43], [42, 43], []])
def test_commit_must_bind_one_matching_pr(
    history, monkeypatch: pytest.MonkeyPatch, numbers: list[int]
) -> None:
    rows, writes = history
    rows.extend([status(), status(CUSTOM)])
    read = subprocess.check_output

    def associated(cmd: list[str], **kwargs: Any) -> bytes:
        if "/pulls?" in cmd[2]:
            return json.dumps(
                [{"number": n, "head": {"sha": SHA}, "base": {"ref": "master"}} for n in numbers]
            ).encode()
        return read(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "check_output", associated)
    if len(numbers) != 1:
        with pytest.raises(ValueError):
            mod.main()
    else:
        mod.main()
    assert writes[-1]["state"] in {"failure", "error"}


def test_retarget_requires_new_analysis_not_just_resolution(history, live_pr: dict) -> None:
    rows, writes = history
    started = status(MAIN, "Analyzing your changes", "pending")
    started["created_at"] = "2026-01-01T12:00:00Z"
    rows.extend([status(), status(CUSTOM), starts()[0], started])
    mod.main()
    assert writes[-1]["state"] == "success"
    live_pr["timelineItems"]["nodes"] = [{"createdAt": "2026-01-02T12:00:00Z"}]
    rows.insert(0, status(text="All comments resolved"))
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows[:0] = [
        status(),
        status(CUSTOM),
        {
            **status(CUSTOM, "Reviewing your changes", "pending"),
            "created_at": "2026-01-03T12:00:01Z",
        },
        {**started, "created_at": "2026-01-03T12:00:00Z"},
    ]
    mod.main()
    assert writes[-1]["state"] == "success"


def test_retarget_blocks_old_quota_skip(history, live_pr: dict) -> None:
    rows, writes = history
    live_pr["timelineItems"]["nodes"] = [{"createdAt": "2026-01-02T12:00:00Z"}]
    rows.extend(
        [
            {**status(text=EXHAUSTED), "created_at": "2026-01-01T12:00:00Z"},
            status(CUSTOM),
            {
                **status(CUSTOM, "Reviewing your changes", "pending"),
                "created_at": "2026-01-01T11:00:00Z",
            },
        ]
    )
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows.insert(0, {**status(text=EXHAUSTED), "created_at": "2026-01-03T12:00:00Z"})
    mod.main()
    assert writes[-1]["description"] == "Quota exhausted - review skipped"


def test_custom_only_quota_skip_requires_actual_thread_resolution(history, live_pr: dict) -> None:
    rows, writes = history
    thread = old_discussion(CUSTOM)
    live_pr["reviewThreads"]["nodes"].append(thread)
    rows.extend(
        [
            status(),
            status(CUSTOM, "Skipped: spend limit reached"),
            status(MAIN, "Analyzing your changes", "pending"),
            status(CUSTOM, "1 of 1 comment unresolved", "pending"),
            *starts(),
        ]
    )
    mod.main()
    assert writes[-1]["state"] == "pending"
    thread["isResolved"] = True
    mod.main()
    assert writes[-1]["state"] == "success"
    assert "reviewer skipped" in writes[-1]["description"]


def test_old_blocker_on_second_page_and_non_devin_thread(
    history, live_pr: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows, writes = history
    rows.append(status(text=EXHAUSTED))
    live_pr["reviewThreads"] = {
        "nodes": [
            {"isResolved": False, "comments": {"nodes": [{"author": {"login": "fixture-other"}}]}}
        ],
        "pageInfo": {"hasNextPage": True, "endCursor": "next"},
    }
    read = subprocess.check_output

    def read_page(cmd: list[str], **kwargs: Any) -> bytes:
        if "cursor=next" in cmd:
            live_pr["reviewThreads"] = {
                "nodes": [
                    {
                        "isResolved": False,
                        "comments": {"nodes": [{"author": {"login": "fixture-reviewer"}}]},
                    }
                ],
                "pageInfo": {"hasNextPage": False},
            }
        return read(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "check_output", read_page)
    mod.main()
    assert writes[-1]["state"] == "pending"
    live_pr["reviewThreads"]["nodes"][0]["comments"]["nodes"][0]["author"]["login"] = (
        "fixture-other"
    )
    mod.main()
    assert writes[-1]["state"] == "success"


def test_thread_resolved_without_new_status_in_same_run(
    history, live_pr: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows, writes = history
    rows.append(status(text=EXHAUSTED))
    thread = {
        "isResolved": False,
        "comments": {"nodes": [{"author": {"login": "fixture-reviewer"}}]},
    }
    live_pr["reviewThreads"]["nodes"].append(thread)

    def resolve_on_wait(_: int) -> None:
        thread["isResolved"] = True

    monkeypatch.setattr(mod.time, "sleep", resolve_on_wait)
    mod.main()
    assert [row["state"] for row in writes] == ["pending", "success"]
    assert writes[-1]["description"] == "Quota exhausted - review skipped"


def test_wait_always_bounded_and_dry_run_never_sleeps(
    history, live_pr: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows, writes = history
    rows.append(status(text=EXHAUSTED))
    live_pr["reviewThreads"]["nodes"].append(
        {"isResolved": False, "comments": {"nodes": [{"author": {"login": "fixture-reviewer"}}]}}
    )
    waits: list[int] = []
    monkeypatch.setattr(mod.time, "sleep", waits.append)
    monkeypatch.setenv("DRY_RUN", "true")
    mod.main()
    assert not waits and not writes
    monkeypatch.setenv("DRY_RUN", "false")
    mod.main()
    assert waits == [30, 30, 30]
    assert [row["state"] for row in writes] == ["pending"]
    assert "re-run" in writes[0]["description"]


@pytest.mark.parametrize("state", ["failure", "error"])
@pytest.mark.parametrize("new_skip", [True, False])
def test_quota_retry_preserves_prior_custom_failure(history, state: str, new_skip: bool) -> None:
    rows, writes = history
    rows.extend(
        [
            status(text=EXHAUSTED),
            status(MAIN, "Analyzing your changes", "pending"),
            status(CUSTOM, "Review failed", state),
        ]
    )
    if new_skip:
        rows.insert(0, status(CUSTOM, EXHAUSTED))
    mod.main()
    assert writes[-1]["state"] == "failure"
    rows[:0] = [status(), status(CUSTOM), *starts()]
    mod.main()
    assert writes[-1]["state"] == "success"


@pytest.mark.parametrize("started", [True, False])
def test_late_resolution_after_retarget_is_not_a_new_result(
    history, live_pr: dict, started: bool
) -> None:
    rows, writes = history
    live_pr["timelineItems"]["nodes"] = [{"createdAt": "2026-01-02T12:00:00Z"}]
    rows.extend(
        [
            status(),
            status(CUSTOM, "All comments resolved"),
            {
                **status(MAIN, "Analyzing your changes", "pending"),
                "created_at": "2026-01-03T12:00:00Z",
            },
            status(CUSTOM, "1 of 1 comment unresolved", "pending"),
            *starts(),
        ]
    )
    live_pr["reviewThreads"]["nodes"].append({**old_discussion(CUSTOM), "isResolved": True})
    if started:
        rows.insert(
            2,
            {
                **status(CUSTOM, "Reviewing your changes", "pending"),
                "created_at": "2026-01-03T12:00:01Z",
            },
        )
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows.insert(0, status(CUSTOM))
    mod.main()
    assert writes[-1]["state"] == ("success" if started else "pending")


@pytest.mark.parametrize("context", [MAIN, CUSTOM])
def test_resolved_review_requires_matching_threads_in_this_run(
    history, live_pr: dict, context: str
) -> None:
    rows, writes = history
    other = MAIN if context == CUSTOM else CUSTOM
    rows.extend(
        [
            {
                **status(context, "1 of 1 comment unresolved", "pending"),
                "created_at": "2026-01-01T12:00:15Z",
            },
            status(other),
            {
                **status(CUSTOM, "Reviewing your changes", "pending"),
                "created_at": "2026-01-01T12:00:02Z",
            },
            {
                **status(MAIN, "Analyzing your changes", "pending"),
                "created_at": "2026-01-01T12:00:01Z",
            },
        ]
    )
    rows.append(status(context, "Review failed", "failure"))
    comment = {
        "author": {"login": "fixture-reviewer"},
        "originalCommit": {"oid": SHA},
        "createdAt": "2026-01-01T12:00:10Z",
        "body": mod.REVIEW_MARKERS[context] + "fixture",
    }
    thread = {"isResolved": False, "comments": {"nodes": [comment]}}
    live_pr["reviewThreads"]["nodes"].append(thread)
    mod.main()
    assert "Resolve Devin threads" in writes[-1]["description"]
    thread["isResolved"] = True
    for field, wrong in [
        ("originalCommit", {"oid": "b" * 40}),
        ("createdAt", "2026-01-01T12:00:00Z"),
        ("createdAt", "2026-01-02T12:00:00Z"),
        ("body", mod.REVIEW_MARKERS[other]),
        ("author", {"login": "other"}),
    ]:
        original = comment[field]
        comment[field] = wrong
        mod.main()
        assert writes[-1]["state"] == "pending"
        comment[field] = original
    mod.main()
    assert writes[-1]["state"] == "success"
    rows.insert(0, status(context, "All comments resolved"))
    mod.main()
    assert writes[-1]["state"] == "success"

    rows[:0] = [status(text=EXHAUSTED), status(MAIN, "Analyzing your changes", "pending")]
    mod.main()
    assert writes[-1]["description"] == "Quota exhausted - review skipped"
    thread["isResolved"] = False
    mod.main()
    assert writes[-1]["state"] == "pending"
    thread["isResolved"] = True
    comment["originalCommit"] = {"oid": "b" * 40}
    mod.main()
    assert writes[-1]["state"] == "pending"


def test_duration_and_stale_resolution_do_not_clear_old_failure(history) -> None:
    rows, writes = history
    rows.extend(
        [
            status(text=EXHAUSTED),
            status(MAIN, "Analyzing your changes", "pending"),
            status(CUSTOM, "All comments resolved"),
            status(CUSTOM, "Completed analysis in 30s"),
            status(CUSTOM, "Review failed", "failure"),
        ]
    )
    mod.main()
    assert writes[-1]["state"] == "failure"


def test_global_deadline_leaves_time_to_revoke_old_green(
    history, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows, writes = history
    rows.extend([status(CHECK), status(), status(CUSTOM)] + [status("other")] * 1000)
    clock = [0.0]
    monkeypatch.setattr(mod.time, "monotonic", lambda: clock[0])
    read = subprocess.check_output

    def slow_read(cmd: list[str], **kwargs: Any) -> bytes:
        assert kwargs["timeout"] <= 30
        clock[0] += 25
        return read(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "check_output", slow_read)
    with pytest.raises(TimeoutError):
        mod.main()
    assert 180 <= clock[0] < 220
    assert [item["state"] for item in writes] == ["error"]


def test_quota_skip_must_verify_current_custom_report_even_after_resolution(
    history, live_pr: dict
) -> None:
    rows, writes = history
    rows.extend(
        [
            status(text=EXHAUSTED),
            status(CUSTOM, "All comments resolved"),
            status(CUSTOM, "1 of 1 comment unresolved", "pending"),
            *starts(),
        ]
    )
    comment = {
        "author": {"login": "fixture-reviewer"},
        "originalCommit": {"oid": "b" * 40},
        "createdAt": "2026-01-01T12:00:30Z",
        "body": mod.REVIEW_MARKERS[CUSTOM] + "fixture",
    }
    live_pr["reviewThreads"]["nodes"].append({"isResolved": True, "comments": {"nodes": [comment]}})
    mod.main()
    assert writes[-1]["state"] == "pending"
    comment["originalCommit"] = {"oid": SHA}
    mod.main()
    assert writes[-1]["description"] == "Quota exhausted - review skipped"


def test_full_quota_skip_with_timing_only_still_checks_trust_and_failures(history) -> None:
    rows, writes = history
    rows.extend([status(text=EXHAUSTED), status(CUSTOM, "Completed analysis in 42s")])
    mod.main()
    assert writes[-1]["description"] == "Quota exhausted - review skipped"
    rows.insert(0, {**status(CUSTOM, "Completed analysis in 42s"), "creator": {}})
    mod.main()
    assert writes[-1]["state"] == "failure"
    rows[:0] = [
        status(text=EXHAUSTED),
        status(CUSTOM, "Completed analysis in 42s"),
        *starts(),
        status(CUSTOM, "Review failed", "failure"),
    ]
    mod.main()
    assert writes[-1]["state"] == "failure"


def test_late_green_without_new_start_cannot_clear_failure(history) -> None:
    rows, writes = history
    rows.extend(
        [
            status(),
            status(CUSTOM),
            starts()[1],
            status(CUSTOM, "Review failed", "failure"),
            *starts(),
        ]
    )
    mod.main()
    assert writes[-1]["state"] == "failure"
    rows[:0] = [status(text=EXHAUSTED), starts()[1]]
    mod.main()
    assert writes[-1]["state"] == "failure"


@pytest.mark.parametrize("reverse", [True, False])
def test_both_start_orders_bind_the_same_run(history, reverse: bool) -> None:
    rows, writes = history
    pair = starts()
    if reverse:
        pair.reverse()
    rows.extend([status(), status(CUSTOM), *pair])
    mod.main()
    assert writes[-1]["description"] == "Both Devin reviews completed"
    rows[:0] = [status(), status(CUSTOM), *pair[:1]]
    mod.main()
    assert writes[-1]["state"] == "pending"


def test_missing_reported_thread_cannot_be_erased_by_quota_retry(history, live_pr: dict) -> None:
    rows, writes = history
    rows.extend(
        [
            status(text=EXHAUSTED),
            starts()[1],
            status(CUSTOM, "1 of 1 comment unresolved", "pending"),
            *starts(),
        ]
    )
    mod.main()
    assert writes[-1]["state"] == "pending"
    thread = old_discussion(CUSTOM)
    thread["isResolved"] = True
    live_pr["reviewThreads"]["nodes"].append(thread)
    mod.main()
    assert writes[-1]["description"] == "Quota exhausted - review skipped"
    thread["isResolved"] = False
    mod.main()
    assert writes[-1]["state"] == "pending"


@pytest.mark.parametrize("first,second", [(MAIN, CUSTOM), (CUSTOM, MAIN)])
def test_sequential_reviews_and_late_terminal_are_distinct(
    history, first: str, second: str
) -> None:
    rows, writes = history
    first_start = status(first, mod.STARTS[first], "pending")
    second_start = status(second, mod.STARTS[second], "pending")
    rows.extend([status(second), second_start, status(first), first_start])
    mod.main()
    assert writes[-1]["description"] == "Both Devin reviews completed"
    rows[:0] = [status(second), status(first), first_start]
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows[:0] = [status(second), second_start]
    mod.main()
    assert writes[-1]["state"] == "success"


def test_repeated_unresolved_count_uses_original_review_window(history, live_pr: dict) -> None:
    rows, writes = history
    rows.extend(
        [
            {
                **status(CUSTOM, "1 of 1 comment unresolved", "pending"),
                "created_at": "2026-01-02T12:00:00Z",
            },
            status(text=EXHAUSTED),
            starts()[1],
            status(CUSTOM, "All comments resolved"),
            status(CUSTOM, "1 of 1 comment unresolved", "pending"),
            *starts(),
        ]
    )
    mod.main()
    assert writes[-1]["state"] == "pending"
    thread = old_discussion(CUSTOM)
    live_pr["reviewThreads"]["nodes"].append(thread)
    thread["isResolved"] = True
    comment = thread["comments"]["nodes"][0]
    comment["createdAt"] = "2026-01-02T11:59:00Z"
    mod.main()
    assert writes[-1]["state"] == "pending"
    comment["createdAt"] = "2026-01-01T12:00:30Z"
    mod.main()
    assert writes[-1]["description"] == "Quota exhausted - review skipped"
    thread["isResolved"] = False
    mod.main()
    assert writes[-1]["state"] == "pending"
    thread["isResolved"] = True
    rows.insert(0, status(CUSTOM, "2 of 2 comments unresolved", "pending"))
    mod.main()
    assert writes[-1]["state"] == "pending"


@pytest.mark.parametrize("skipped,reviewed", [(MAIN, CUSTOM), (CUSTOM, MAIN)])
@pytest.mark.parametrize("skip_first", [True, False])
def test_direct_skip_belongs_to_one_round_only(
    history, skipped: str, reviewed: str, skip_first: bool
) -> None:
    rows, writes = history
    reviewed_result = [status(reviewed), status(reviewed, mod.STARTS[reviewed], "pending")]
    direct_skip = status(skipped, EXHAUSTED)
    rows.extend([*reviewed_result, direct_skip] if skip_first else [direct_skip, *reviewed_result])
    mod.main()
    assert writes[-1]["state"] == "success"
    assert "skipped" in writes[-1]["description"]
    rows[:0] = [status(skipped), status(skipped, mod.STARTS[skipped], "pending")]
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows[:0] = reviewed_result
    mod.main()
    assert writes[-1]["description"] == "Both Devin reviews completed"


@pytest.mark.parametrize("skipped", [MAIN, CUSTOM])
@pytest.mark.parametrize("reverse", [True, False])
def test_both_reviewers_restart_after_a_direct_skip(history, skipped: str, reverse: bool) -> None:
    rows, writes = history
    pair = starts()
    if reverse:
        pair.reverse()
    rows.extend([status(), status(CUSTOM), *pair, status(skipped, EXHAUSTED)])
    mod.main()
    assert writes[-1]["description"] == "Both Devin reviews completed"


@pytest.mark.parametrize("skipped,active", [(MAIN, CUSTOM), (CUSTOM, MAIN)])
def test_timing_does_not_split_the_new_review_after_skip(
    history, skipped: str, active: str
) -> None:
    rows, writes = history
    rows.extend(
        [
            status(skipped),
            status(skipped, mod.STARTS[skipped], "pending"),
            status(active, "Completed analysis in 42s"),
            status(active, mod.STARTS[active], "pending"),
            status(skipped, EXHAUSTED),
        ]
    )
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows.insert(0, status(active))
    mod.main()
    assert writes[-1]["description"] == "Both Devin reviews completed"


@pytest.mark.parametrize(
    "label", ["2 comments resolved", "All comments resolved", "All 2 comments resolved"]
)
def test_quota_does_not_waive_evidence_of_claimed_resolutions(
    history, label: str, live_pr: dict
) -> None:
    rows, writes = history
    rows.extend([status(text=EXHAUSTED), status(CUSTOM, label)])
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows.extend([status(CUSTOM, "1 of 1 comment unresolved", "pending"), *starts()])
    live_pr["reviewThreads"]["nodes"].append({**old_discussion(CUSTOM), "isResolved": True})
    mod.main()
    assert writes[-1]["state"] == ("success" if label == "All comments resolved" else "pending")


@pytest.mark.parametrize("failed,other", [(MAIN, CUSTOM), (CUSTOM, MAIN)])
@pytest.mark.parametrize("state", ["failure", "error"])
def test_failure_then_single_retry_does_not_reuse_old_success(
    history, failed: str, other: str, state: str
) -> None:
    rows, writes = history
    rows.extend([status(failed, "Review failed", state), status(other), *starts()])
    mod.main()
    assert writes[-1]["state"] == "failure"
    rows[:0] = [status(failed), status(failed, mod.STARTS[failed], "pending")]
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows[:0] = [status(other), status(other, mod.STARTS[other], "pending")]
    mod.main()
    assert writes[-1]["description"] == "Both Devin reviews completed"


def test_main_restart_cannot_hide_running_custom_review(history) -> None:
    rows, writes = history
    rows.extend([status(text=EXHAUSTED), starts()[1], *starts()])
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows[:0] = [status(text=EXHAUSTED), starts()[1]]
    mod.main()
    assert writes[-1]["state"] == "pending"
    rows.insert(0, status(CUSTOM))
    mod.main()
    assert writes[-1]["description"] == "Quota exhausted - review skipped"


@pytest.mark.parametrize("retry,other", [(MAIN, CUSTOM), (CUSTOM, MAIN)])
@pytest.mark.parametrize("fresh", [True, False])
@pytest.mark.parametrize("terminal", ["failure", "error", "quota"])
def test_retry_only_keeps_review_started_after_terminal(
    history, retry: str, other: str, fresh: bool, terminal: str
) -> None:
    rows, writes = history
    retry_start = status(retry, mod.STARTS[retry], "pending")
    other_start = status(other, mod.STARTS[other], "pending")
    end = (
        status(retry, EXHAUSTED)
        if terminal == "quota"
        else status(retry, "Review failed", terminal)
    )
    end["created_at"] = retry_start["created_at"]
    pair = [other_start, end] if fresh else [end, other_start]
    rows.extend([status(retry), status(other), retry_start, *pair, retry_start])
    mod.main()
    assert writes[-1]["state"] == ("success" if fresh else "pending")


@pytest.mark.parametrize("context", [MAIN, CUSTOM])
@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "other_parent",
        "merge",
        "wrong_count",
        "other_sha",
        "missing",
        "unresolved",
        "retry",
        "retarget",
        "other_pr",
        "missing_earlier_thread",
    ],
)
@pytest.mark.parametrize(
    "label", ["All 1 comment resolved", "All comments resolved", "1 comment resolved"]
)
@pytest.mark.parametrize("same_second", [True, False])
def test_first_review_can_confirm_resolved_parent_discussions(
    history,
    live_pr: dict,
    monkeypatch: pytest.MonkeyPatch,
    context: str,
    invalid: str,
    label: str,
    same_second: bool,
) -> None:
    rows, writes = history
    other = MAIN if context == CUSTOM else CUSTOM
    result = status(context, label)
    if same_second:
        result["created_at"] = starts()[0]["created_at"]
    rows.extend([result, status(other), *starts()])
    if invalid == "retry":
        rows.extend(starts())
    if invalid == "retarget":
        live_pr["timelineItems"]["nodes"] = [{"createdAt": "2025-12-31T17:00:00Z"}]
    parent = "b" * 40
    parents = [{"oid": "c" * 40 if invalid == "other_parent" else parent}]
    if invalid == "merge":
        parents.append({"oid": "d" * 40})
    live_pr["commits"] = {
        "nodes": [
            {"commit": {"oid": parent}},
            {"commit": {"oid": SHA, "parents": {"nodes": parents}}},
        ]
    }
    thread = old_discussion(context)
    thread["isResolved"] = invalid != "unresolved"
    thread["comments"]["nodes"][0].update(
        originalCommit={"oid": SHA if invalid == "other_sha" else parent},
        createdAt="2025-12-31T12:00:30Z",
    )
    if invalid != "missing":
        live_pr["reviewThreads"]["nodes"].append(thread)
    original_read = subprocess.check_output

    def read(cmd: list[str], **kwargs: Any) -> bytes:
        if f"/commits/{parent}/statuses?" in cmd[2]:
            count = 2 if invalid == "wrong_count" and label != "All comments resolved" else 1
            prior = [status(context, f"1 of {count} comment unresolved", "pending"), *starts()]
            for row in prior:
                row["created_at"] = row["created_at"].replace("2026-01-01", "2025-12-31")
                if invalid == "other_pr":
                    row["target_url"] = row["target_url"].replace("/42", "/43")
            if invalid == "wrong_count" and label == "All comments resolved":
                prior[0]["description"] = "1 of 2 comments unresolved"
            if invalid == "missing_earlier_thread":
                prior.extend(
                    [
                        {**r, "created_at": r["created_at"].replace("2025-12-31", "2025-12-30")}
                        for r in prior
                    ]
                )
            return json.dumps(prior).encode()
        return original_read(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "check_output", read)
    mod.main()
    assert writes[-1]["state"] == ("pending" if invalid else "success")


@pytest.mark.parametrize("context,other", [(MAIN, CUSTOM), (CUSTOM, MAIN)])
def test_first_report_after_other_restart_uses_original_window(
    history, live_pr: dict, context: str, other: str
) -> None:
    rows, writes = history
    rows.extend(
        [
            status(),
            status(CUSTOM),
            *starts(),
            status(context, "1 of 1 comment unresolved", "pending"),
            status(other, mod.STARTS[other], "pending"),
            *starts(),
        ]
    )
    mod.main()
    assert writes[-1]["state"] == "pending"
    thread = old_discussion(context)
    thread["isResolved"] = True
    live_pr["reviewThreads"]["nodes"].append(thread)
    mod.main()
    assert writes[-1]["state"] == "success"
    thread["comments"]["nodes"][0]["createdAt"] = "2026-01-02T12:00:20Z"
    mod.main()
    assert writes[-1]["state"] == "pending"
