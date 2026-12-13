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


class Evidence(NamedTuple):
    start: str
    end: str
    count: int


class History(NamedTuple):
    latest: dict[str, Status]
    starts: dict[str, str]
    findings: dict[str, Evidence]
    failed: set[str]
    reported: list[tuple[str, Evidence]]
    repeated: bool


def remaining(deadline: float) -> float:
    # 作业另留检出和写回 error 的时间，不依赖 Actions 强制中止。
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("Verification budget exhausted")
    return min(30.0, left)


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


def check_status(row: Status, number: int, *, full_skip: bool) -> Decision | None:
    if not valid_source(row, number):
        return Decision("failure", "Invalid Devin reviewer source or PR link")
    detail = row.get("description") or ""
    if row.get("state") == "pending":
        if not UNRESOLVED.fullmatch(detail):
            return Decision("pending", "Waiting for Devin analysis")
        # 等待解决的意见只能由下方 GitHub 实时讨论逐项佐证。
    elif row.get("state") != "success":
        return Decision("failure", "Devin reviewer did not pass")
    elif COMPLETED.fullmatch(detail):
        if not full_skip:
            return Decision("pending", "Waiting for a verdict beyond elapsed time")
    elif detail not in QUOTA_SKIPS and not RESOLVED.fullmatch(detail):
        return Decision("failure", "Unrecognized Devin reviewer result")
    return None


def evaluate(history: History, pr_number: int) -> Decision:
    main = history.latest.get(SOURCE_CONTEXT)
    custom = history.latest.get(CUSTOM_CONTEXT)
    if main is None:
        return Decision("pending", "Waiting for Devin Review")
    problem = check_status(main, pr_number, full_skip=False)
    if problem:
        return problem
    full_skip = main["description"] in QUOTA_SKIPS
    if custom:
        problem = check_status(custom, pr_number, full_skip=full_skip)
        if problem:
            return problem
    if history.failed:
        return Decision("failure", "Previous reviewer failure needs a fresh review")
    if full_skip:
        return Decision("success", SKIPPED)
    if custom is None:
        return Decision("pending", "Waiting for fxapk reviewer")
    # 非跳过的两项结论都要能追溯到本轮各自的开始记录。
    if any(
        not history.starts.get(row["context"]) and row["description"] not in QUOTA_SKIPS
        for row in (main, custom)
    ):
        return Decision("pending", "Waiting for both reviewer start markers")
    if custom["description"] in QUOTA_SKIPS:
        return Decision("success", "Devin reviewed, fxapk reviewer skipped (quota exhausted)")
    return Decision("success", "Both Devin reviews completed")


def pull_number(sha: str, deadline: float) -> int:
    # 状态是提交级的。多个基线共用 HEAD 时不能将一个 PR 的审查授予另一个。
    path = f"repos/{ALLOWED_REPOSITORY}/commits/{sha}/pulls?per_page=100"
    pulls = json.loads(subprocess.check_output(["gh", "api", path], timeout=remaining(deadline)))
    if not isinstance(pulls, list) or len(pulls) >= 100:
        raise ValueError("Incomplete PR association")
    matches = [pr for pr in pulls if pr["head"]["sha"] == sha]
    if len(matches) != 1 or matches[0]["base"]["ref"] != "master":
        raise ValueError("Expected one matching pull request into master")
    number = matches[0]["number"]
    if type(number) is not int or number < 1:
        raise ValueError("Invalid PR number")
    return number


def latest_statuses(sha: str, number: int, deadline: float) -> History:
    # API 倒序分页，按发生顺序还原独立审查轮次。
    records: list[Status] = []
    for page in range(1, 21):
        path = f"repos/{ALLOWED_REPOSITORY}/commits/{sha}/statuses?per_page=100&page={page}"
        raw = subprocess.check_output(["gh", "api", path], timeout=remaining(deadline))
        rows = json.loads(raw)
        if not isinstance(rows, list):
            raise ValueError("Invalid commit status response")
        records.extend(row for row in rows if row["context"] in (*STARTS, RECEIPT_CONTEXT))
        if len(rows) < 100:
            break
    else:
        raise RuntimeError("Commit status pagination limit exceeded")

    latest: dict[str, Status] = {}
    starts: dict[str, str] = {}
    findings: dict[str, Evidence] = {}
    failed: set[str] = set()
    reported: list[tuple[str, Evidence]] = []
    # 使用 API 中的相对顺序，避免同一秒的启动和失败时间相等。
    ended: dict[str, int] = {}
    running: dict[str, int] = {}
    last_start: dict[str, int] = {}
    previous: dict[str, Evidence] = {}
    windows: dict[str, str] = {}
    seen: set[str] = set()
    repeated = False
    for order, row in enumerate(reversed(records)):
        context = row["context"]
        latest[context] = row
        if context == RECEIPT_CONTEXT or not valid_source(row, number):
            continue
        detail = row.get("description") or ""
        state = row.get("state")
        is_start = state == "pending" and detail == STARTS[context]
        # 进行中的审查可能先上报耗时。只有明确的结论能结束这一阶段。
        if (
            state in {"failure", "error"}
            or detail in QUOTA_SKIPS
            or RESOLVED.fullmatch(detail)
            or UNRESOLVED.fullmatch(detail)
        ):
            running.pop(context, None)
        if state == "success" and detail in QUOTA_SKIPS:
            # 跳过可直接到达。它占用本轮该审查器的位置，但永远不能当作分析启动。
            ended[context] = order
        elif state in {"failure", "error"}:
            failed.add(context)
            # 失败撤销结论资格，重试时依据失败的顺序核对另一项的启动记录。
            ended[context] = order
            starts.pop(context, None)
            findings.pop(context, None)
        elif (
            state == "success"
            and detail == "No comments"
            and starts.get(context)
            and context not in findings
        ):
            failed.discard(context)
        elif is_start:
            repeated |= context in seen
            seen.add(context)
            # 按审查器分别记录本轮启动。首次启动另一项时允许前一项已给出结论。
            # 同一项再次启动才重置两项的放行资格，历史待核对的讨论独立保存。
            other = CUSTOM_CONTEXT if context == SOURCE_CONTEXT else SOURCE_CONTEXT
            # 只保留晚于本项上一轮边界启动且仍在运行的另一项。
            if context in ended or context in starts:
                boundary = ended.get(context, last_start.get(context, -1))
                reset = running.get(other, -1) <= boundary
            else:
                reset = not (starts or ended)
            if reset:
                # 重置的是旧轮的通过资格，另一项仍在运行时保留其阻塞状态。
                if latest.get(other, {}).get("state") != "pending":
                    latest.pop(other, None)
                starts.clear()
                findings.clear()
                ended.clear()
                running.clear()
            ended.pop(context, None)
            running[context] = order
            last_start[context] = order
            previous.pop(context, None)
            findings.pop(context, None)
            starts[context] = row.get("created_at") or ""
            # 历史讨论的时间窗口独立于本轮结论资格，只由同一审查器的新启动替换。
            windows[context] = starts[context]
        elif state == "pending" and (count := UNRESOLVED.fullmatch(detail)):
            current = starts.get(context)
            start = current or windows.get(context)
            end = row.get("created_at")
            if start and end and start <= end and (current or context not in previous):
                evidence = Evidence(start, end, int(count[1]))
                previous[context] = evidence
                if current:
                    findings[context] = evidence
                    failed.discard(context)
                # 这条意见不会因后来的重审或额度跳过而消失。放行仍需匹配原轮次的讨论。
                reported.append((context, evidence))
            else:
                # 另一项重启后，原讨论可能被重开并重报。只能回查该审查器原有的
                # 时间窗口，不能用重报时间延长它，也不能替代新一轮的启动记录。
                old = previous.get(context)
                if not (old and old.count == int(count[1]) and end and old.end <= end):
                    reported.append((context, Evidence("", "", int(count[1]))))
    return History(latest, starts, findings, failed, reported, repeated)


# 仅在内存中匹配首条评论的审查标记，不输出评论正文。
PR_QUERY = """
query($pr: Int!, $cursor: String) {
  repository(owner: "s-silt", name: "fxapk") {
    pullRequest(number: $pr) {
      baseRefName headRefOid
      commits(last: 2) { nodes { commit { oid parents(first: 2) { nodes { oid } } } } }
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


def prior_review(pr: Status, number: int, deadline: float) -> tuple[str, History] | None:
    # 推送修复时 Devin 可能在新提交首轮直接报告上一提交的意见均已解决。
    # 仅回查同一 PR 紧邻的唯一父提交，不接受合并提交或其他 PR 的讨论。
    commits = pr.get("commits", {}).get("nodes", [])
    if len(commits) != 2:
        return None
    parent = commits[0]["commit"]["oid"]
    head = commits[1]["commit"]
    if (
        not re.fullmatch("[0-9a-f]{40}", parent)
        or head["oid"] != pr["headRefOid"]
        or head["parents"]["nodes"] != [{"oid": parent}]
    ):
        return None
    return parent, latest_statuses(parent, number, deadline)


def check_live_pr(
    sha: str, number: int, history: History, decision: Decision, deadline: float
) -> Decision:
    if decision.state != "success":
        return decision
    # 跳过只免除缺少结论的要求。已报告的意见和历史失败仍需由本轮或对应重试的讨论佐证。
    matched = {(sha, context, ev): 0 for context, ev in history.reported}
    carried: dict[str, int | None] = {}
    for context in STARTS:
        row = history.latest.get(context)
        if not row:
            continue
        detail = row["description"]
        if detail == "No comments" or detail in QUOTA_SKIPS or COMPLETED.fullmatch(detail):
            continue
        # 已声称解决的意见必须有可复核的讨论，即使主审报告额度跳过。
        evidence = history.findings.get(context)
        if not evidence and decision.description == SKIPPED and context == CUSTOM_CONTEXT:
            evidence = next(
                (ev for name, ev in reversed(history.reported) if name == context), None
            )
        claimed = re.search(r"[0-9]+", detail) if RESOLVED.fullmatch(detail) else None
        if (
            not evidence
            and RESOLVED.fullmatch(detail)
            and not history.repeated
            and decision.description != SKIPPED
            and history.starts.get(context)
            and row.get("created_at", "") >= history.starts[context]
        ):
            carried[context] = int(claimed[0]) if claimed else None
        elif not evidence or (claimed and evidence.count != int(claimed[0])):
            return Decision("pending", "Waiting for matching review evidence")
    cmd = ["gh", "api", "graphql", "-f", f"query={PR_QUERY}", "-F", f"pr={number}"]
    cursor_args: list[str] = []
    for _ in range(20):
        raw = subprocess.check_output(cmd + cursor_args, timeout=remaining(deadline))
        pr = json.loads(raw)["data"]["repository"]["pullRequest"]
        if pr["headRefOid"] != sha or pr["baseRefName"] != "master":
            return Decision("failure", "PR head or base changed during verification")
        changes = pr["timelineItems"]["nodes"]
        if changes:
            # 改投后分别核对两项审查的启动时间。跳过只认改投后的额度回执。
            for context in STARTS:
                row = history.latest.get(context)
                if not row or (context == CUSTOM_CONTEXT and decision.description == SKIPPED):
                    continue
                observed = (
                    row.get("created_at")
                    if row["description"] in QUOTA_SKIPS
                    else history.starts.get(context)
                )
                if not observed or observed <= changes[0]["createdAt"]:
                    return Decision("pending", "Waiting for a new review after PR base change")
        if carried:
            prior = prior_review(pr, number, deadline)
            if not prior:
                return Decision("pending", "Waiting for matching review evidence")
            parent, old = prior
            for context, count in carried.items():
                ev = old.findings.get(context)
                if (
                    not ev
                    or (count is not None and ev.count != count)
                    or ev.end >= history.starts[context]
                    or (changes and ev.start <= changes[0]["createdAt"])
                    or context in old.failed
                ):
                    return Decision("pending", "Waiting for matching review evidence")
                for name, prior_evidence in old.reported:
                    if name == context:
                        matched[parent, context, prior_evidence] = 0
            carried.clear()
        threads = pr["reviewThreads"]
        for thread in threads["nodes"]:
            comment = thread["comments"]["nodes"][0]
            author = comment["author"]
            if not author or author["login"] != TRUSTED_CREATOR_LOGIN.removesuffix("[bot]"):
                continue
            if not thread["isResolved"]:
                return OPEN_THREADS
            for original, context, evidence in matched:
                if (
                    (comment.get("originalCommit") or {}).get("oid") == original
                    and evidence.start <= comment["createdAt"] <= evidence.end
                    and comment["body"].startswith(REVIEW_MARKERS[context])
                ):
                    matched[original, context, evidence] += 1
        info = threads["pageInfo"]
        if not info["hasNextPage"]:
            if any(seen < evidence.count for (_, _, evidence), seen in matched.items()):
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
    deadline = time.monotonic() + 180
    dry_run = os.environ.get("DRY_RUN") != "false"
    try:
        # 解决 GitHub 讨论不一定会产生新的 Devin 状态。有限次重读，始终重新核对 PR 和当前轮次。
        for attempt in range(4):
            if attempt:
                time.sleep(remaining(deadline))
            pr_number = pull_number(sha, deadline)
            history = latest_statuses(sha, pr_number, deadline)
            decision = check_live_pr(
                sha, pr_number, history, evaluate(history, pr_number), deadline
            )
            remaining(deadline)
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
