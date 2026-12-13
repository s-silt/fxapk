"""核验最新的 Devin 提交状态。只读取 GitHub 回执，不发起审查或购买额度。"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from typing import Any, NamedTuple

ALLOWED_REPOSITORY = "s-silt/fxapk"
SOURCE_CONTEXT = "Devin Review"
RECEIPT_CONTEXT = "fxapk / Devin review receipt"

TRUSTED_CREATOR_ID = 158243242
TRUSTED_CREATOR_LOGIN = "devin-ai-integration[bot]"
TRUSTED_TARGET_URL_PREFIX = "https://app.devin.ai/review/s-silt/fxapk/pull/"

QUOTA_SKIPS = {
    "Full review skipped: trial expired and no credits remaining",
    "Full review skipped: no credits remaining",
    "Full review skipped: quota exhausted",
    "Full review skipped: spend limit reached",
    "Skipped: spend limit reached",
}
SKIPPED = "Quota exhausted - review skipped"
CUSTOM_CONTEXT = "Devin Review / fxapk 证据与回归审查"

COMPLETED = re.compile(r"Completed analysis in (?:[0-9]+m(?: [0-9]+s)?|[0-9]+s)")
RESOLVED = re.compile(r"(?:No comments|(?:All (?:[0-9]+ )?|[0-9]+ )comments? resolved)")
Status = dict[str, Any]


class Decision(NamedTuple):
    state: str
    description: str


def is_trusted_creator(creator: Any) -> bool:
    return (
        isinstance(creator, dict)
        and creator.get("id") == TRUSTED_CREATOR_ID
        and creator.get("login") == TRUSTED_CREATOR_LOGIN
    )


class History(NamedTuple):
    latest: dict[str, Status]
    starts: dict[str, str]
    findings: dict[str, Status]
    failed: set[str]


STARTS = {SOURCE_CONTEXT: "Analyzing your changes", CUSTOM_CONTEXT: "Reviewing your changes"}
UNRESOLVED = re.compile(r"[1-9][0-9]* of ([1-9][0-9]*) comments? unresolved")
REVIEW_MARKERS = {
    SOURCE_CONTEXT: '<!-- devin-review-comment {"id": "BUG_pr-review-job-',
    CUSTOM_CONTEXT: '<!-- devin-review-comment {"id": "REVIEWER_pr-review-job-',
}


def valid_source(row: Status, number: int) -> bool:
    context = row["context"]
    url = f"{TRUSTED_TARGET_URL_PREFIX}{number}"
    link = row.get("target_url") or ""
    if context == CUSTOM_CONTEXT:
        link = link.partition("#")[0]
    return is_trusted_creator(row.get("creator")) and link == url


def check_status(row: Status, number: int) -> Decision | None:
    if not valid_source(row, number):
        return Decision("failure", "Invalid Devin reviewer source or PR link")
    detail = row.get("description") or ""
    if row.get("state") == "pending":
        if not UNRESOLVED.fullmatch(detail):
            return Decision("pending", "Waiting for Devin analysis")
        # 等待解决的意见只能由下方 GitHub 实时讨论逐项佐证。
    elif row.get("state") != "success":
        return Decision("failure", "Devin reviewer did not pass")
    elif not (detail in QUOTA_SKIPS or RESOLVED.fullmatch(detail) or COMPLETED.fullmatch(detail)):
        return Decision("failure", "Unrecognized Devin reviewer result")
    return None


def evaluate(history: History, pr_number: int) -> Decision:
    main = history.latest.get(SOURCE_CONTEXT)
    custom = history.latest.get(CUSTOM_CONTEXT)
    if main is None:
        return Decision("pending", "Waiting for Devin Review")
    for row in (main, custom):
        if row is None:
            continue
        problem = check_status(row, pr_number)
        if problem:
            return problem
    if any(
        context not in history.findings
        or not history.starts.get(context)
        or history.latest[context]["description"] in QUOTA_SKIPS
        for context in history.failed
    ):
        return Decision("failure", "Previous reviewer failure needs a fresh review")
    if main["description"] in QUOTA_SKIPS:
        return Decision("success", SKIPPED)
    if custom is None:
        return Decision("pending", "Waiting for fxapk reviewer")
    if custom["description"] in QUOTA_SKIPS:
        return Decision("success", "Devin reviewed, fxapk reviewer skipped (quota exhausted)")
    return Decision("success", "Both Devin reviews completed")


def pull_number(sha: str) -> int:
    # 状态是提交级的。多个基线共用 HEAD 时不能将一个 PR 的审查授予另一个。
    path = f"repos/{ALLOWED_REPOSITORY}/commits/{sha}/pulls?per_page=100"
    pulls = json.loads(subprocess.check_output(["gh", "api", path], timeout=30))
    if not isinstance(pulls, list) or len(pulls) >= 100:
        raise ValueError("Incomplete PR association")
    matches = [pr for pr in pulls if pr["head"]["sha"] == sha]
    if len(matches) != 1 or matches[0]["base"]["ref"] != "master":
        raise ValueError("Expected one matching pull request into master")
    number = matches[0]["number"]
    if type(number) is not int or number < 1:
        raise ValueError("Invalid PR number")
    return number


def latest_statuses(sha: str, number: int) -> History:
    # API 按时间倒序。旧轮的成功不能放行，失败只能由后续实际审查清除。
    latest: dict[str, Status] = {}
    starts: dict[str, str] = {}
    findings: dict[str, Status] = {}
    failed: set[str] = set()
    decided: set[str] = set()
    for page in range(1, 21):
        path = f"repos/{ALLOWED_REPOSITORY}/commits/{sha}/statuses?per_page=100&page={page}"
        rows = json.loads(subprocess.check_output(["gh", "api", path], timeout=30))
        if not isinstance(rows, list):
            raise ValueError("Invalid commit status response")
        for row in rows:
            context = row["context"]
            if context == RECEIPT_CONTEXT:
                latest.setdefault(context, row)
            if context not in STARTS:
                continue
            detail = row.get("description") or ""
            trusted = valid_source(row, number)
            if context not in decided and trusted:
                if row.get("state") in {"failure", "error"}:
                    failed.add(context)
                    decided.add(context)
                elif row.get("state") == "success" and (
                    detail == "No comments" or COMPLETED.fullmatch(detail)
                ):
                    decided.add(context)
            if SOURCE_CONTEXT in starts or context in starts:
                continue
            latest.setdefault(context, row)
            if row.get("state") == "pending" and trusted:
                if detail == STARTS[context]:
                    starts[context] = row.get("created_at") or ""
                elif context not in failed and UNRESOLVED.fullmatch(detail):
                    findings.setdefault(context, row)
        if len(rows) < 100:
            return History(latest, starts, findings, failed)
    raise RuntimeError("Commit status pagination limit exceeded")


# 仅在内存中匹配首条评论的审查标记，不输出评论正文。
PR_QUERY = """
query($pr: Int!, $cursor: String) {
  repository(owner: "s-silt", name: "fxapk") {
    pullRequest(number: $pr) {
      baseRefName headRefOid
      timelineItems(last: 1, itemTypes: [BASE_REF_CHANGED_EVENT]) {
        nodes { ... on BaseRefChangedEvent { createdAt } }
      }
      reviewThreads(first: 100, after: $cursor) {
        nodes { isResolved comments(first: 1) { nodes { author { login } originalCommit { oid } createdAt body } } }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
"""


OPEN_THREADS = Decision(
    "pending", "Resolve Devin threads, then re-run the linked Actions job if still pending"
)


def check_live_pr(sha: str, number: int, history: History, decision: Decision) -> Decision:
    if decision.state != "success":
        return decision
    expected: dict[str, int] = {}
    matched = dict.fromkeys(STARTS, 0)
    for context in STARTS:
        row = history.latest.get(context)
        if not row:
            continue
        detail = row["description"]
        if detail == "No comments" or detail in QUOTA_SKIPS or COMPLETED.fullmatch(detail):
            continue
        # 迟到的「已解决」不能充当本轮分析。先找本轮的意见回执，再核对对应讨论。
        finding = history.findings.get(context)
        count = UNRESOLVED.fullmatch(finding["description"]) if finding else None
        if not count or not history.starts.get(context):
            if (
                decision.description == SKIPPED
                and context == CUSTOM_CONTEXT
                and row["state"] == "success"
            ):
                continue  # 整轮已明确跳过，仍需下方的实时讨论核验。
            return Decision("pending", "Waiting for matching review evidence")
        expected[context] = int(count[1])
    cmd = ["gh", "api", "graphql", "-f", f"query={PR_QUERY}", "-F", f"pr={number}"]
    cursor_args: list[str] = []
    for _ in range(20):
        raw = subprocess.check_output(cmd + cursor_args, timeout=30)
        pr = json.loads(raw)["data"]["repository"]["pullRequest"]
        if pr["headRefOid"] != sha or pr["baseRefName"] != "master":
            return Decision("failure", "PR head or base changed during verification")
        changes = pr["timelineItems"]["nodes"]
        if changes:
            # 改投后分别核对两项审查的启动时间。跳过只认改投后的额度回执。
            for context in STARTS:
                row = history.latest.get(context)
                if not row:
                    continue
                observed = (
                    row.get("created_at")
                    if row["description"] in QUOTA_SKIPS
                    else history.starts.get(context)
                )
                if not observed or observed <= changes[0]["createdAt"]:
                    return Decision("pending", "Waiting for a new review after PR base change")
        threads = pr["reviewThreads"]
        for thread in threads["nodes"]:
            comment = thread["comments"]["nodes"][0]
            author = comment["author"]
            if not author or author["login"] != TRUSTED_CREATOR_LOGIN.removesuffix("[bot]"):
                continue
            if not thread["isResolved"]:
                return OPEN_THREADS
            for context in expected:
                if (
                    (comment.get("originalCommit") or {}).get("oid") == sha
                    and history.starts[context]
                    <= comment["createdAt"]
                    <= history.findings[context].get("created_at", "")
                    and comment["body"].startswith(REVIEW_MARKERS[context])
                ):
                    matched[context] += 1
        info = threads["pageInfo"]
        if not info["hasNextPage"]:
            if any(matched[key] < value for key, value in expected.items()):
                return Decision("pending", "Waiting for matching resolved Devin threads")
            return decision
        cursor_args = ["-f", "cursor=" + info["endCursor"]]
    raise RuntimeError("Review thread pagination limit exceeded")


def publish(sha: str, decision: Decision) -> None:
    payload = {
        "context": RECEIPT_CONTEXT,
        "state": decision.state,
        "description": decision.description,
        "target_url": f"{os.environ['GITHUB_SERVER_URL']}/{ALLOWED_REPOSITORY}/actions/runs/{os.environ['GITHUB_RUN_ID']}",
    }
    subprocess.run(
        ["gh", "api", f"repos/{ALLOWED_REPOSITORY}/statuses/{sha}", "--input", "-", "--silent"],
        input=json.dumps(payload).encode(),
        check=True,
        timeout=30,
    )


def main() -> None:
    sha = os.environ["TARGET_SHA"]
    if os.environ["GITHUB_REPOSITORY"] != ALLOWED_REPOSITORY or not re.fullmatch(
        "[0-9a-f]{40}", sha
    ):
        raise ValueError("Unexpected repository or commit")
    dry_run = os.environ.get("DRY_RUN") != "false"
    try:
        # 解决 GitHub 讨论不一定会产生新的 Devin 状态。有限次重读，始终重新核对 PR 和当前轮次。
        for attempt in range(4):
            if attempt:
                time.sleep(30)
            pr_number = pull_number(sha)
            history = latest_statuses(sha, pr_number)
            decision = check_live_pr(sha, pr_number, history, evaluate(history, pr_number))
            previous = history.latest.get(RECEIPT_CONTEXT, {})
            print(sha, pr_number, decision.state, decision.description, flush=True)
            if dry_run:
                return
            if not (
                (previous.get("creator") or {}).get("login") == "github-actions[bot]"
                and previous.get("state") == decision.state
                and previous.get("description") == decision.description
            ):
                publish(sha, decision)
            if decision != OPEN_THREADS:
                return
    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        KeyError,
        RuntimeError,
        TypeError,
        AttributeError,
        IndexError,
    ):
        if not dry_run:
            # 若 GitHub 连写入也不可用，工作流保持失败，待恢复后手动重算。
            publish(sha, Decision("error", "Unable to verify Devin status or PR association"))
        raise


if __name__ == "__main__":
    main()
