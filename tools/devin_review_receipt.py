"""核验最新的 Devin 提交状态。只读取 GitHub 回执，不发起审查或购买额度。"""

from __future__ import annotations

import json
import os
import re
import subprocess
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
    prior_custom: Status | None
    prior_main: Status | None


def evaluate(history: History, pr_number: int) -> Decision:
    statuses = history.latest
    main = statuses.get(SOURCE_CONTEXT)
    if main is None:
        return Decision("pending", "Waiting for Devin Review")
    url = main.get("target_url") or ""
    if (
        not is_trusted_creator(main.get("creator"))
        or url != f"{TRUSTED_TARGET_URL_PREFIX}{pr_number}"
    ):
        return Decision("failure", "Invalid Devin Review source or PR link")

    detail = main.get("description") or ""
    if main.get("state") == "pending":
        return Decision("pending", "Devin Review running or comments unresolved")
    if main.get("state") != "success":
        return Decision("failure", "Devin Review did not pass")
    # 只有明确的额度耗尽回执可以跳过。不能把未知跳过、失败或缺失当成完成。
    skipped = detail in QUOTA_SKIPS
    custom = statuses.get(CUSTOM_CONTEXT)
    if skipped:
        # 额度不足时不发起重审，旧一轮未解决的评论仍需处理。
        for prior in (history.prior_main, history.prior_custom):
            if prior and "unresolved" in (prior.get("description") or ""):
                return Decision("pending", "Quota exhausted, existing comments unresolved")
        if custom is None:
            return Decision("success", SKIPPED)
    if COMPLETED.fullmatch(detail) and custom is None and history.prior_custom is None:
        # 启用独立检查前已审的在途提交只有合并的计时回执。
        return Decision("success", "Devin review completed (combined check)")
    if not skipped and not RESOLVED.fullmatch(detail) and not COMPLETED.fullmatch(detail):
        return Decision("failure", "Unrecognized Devin Review result")
    if custom is None:
        return Decision("pending", "Waiting for fxapk reviewer")
    link = custom.get("target_url") or ""
    if not is_trusted_creator(custom.get("creator")) or link.partition("#")[0] != url:
        return Decision("failure", "Invalid fxapk reviewer source or PR link")
    if custom.get("state") == "pending":
        return Decision("pending", "fxapk review running or comments unresolved")
    if custom.get("state") != "success":
        return Decision("failure", "fxapk reviewer did not pass")
    comment = custom.get("description") or ""
    if comment in QUOTA_SKIPS:
        if skipped:
            return Decision("success", SKIPPED)
        return Decision("success", "Devin reviewed, fxapk reviewer skipped (quota exhausted)")
    if not RESOLVED.fullmatch(comment) and not COMPLETED.fullmatch(comment):
        return Decision("failure", "Unrecognized fxapk reviewer result")
    if skipped:
        return Decision("success", SKIPPED)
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


def latest_statuses(sha: str) -> History:
    # API 按时间倒序，同名记录只认最新一条。旧轮次只能阻止误放行。
    latest: dict[str, Status] = {}
    prior: dict[str, Status] = {}
    current_run = True
    for page in range(1, 21):
        path = f"repos/{ALLOWED_REPOSITORY}/commits/{sha}/statuses?per_page=100&page={page}"
        rows = json.loads(subprocess.check_output(["gh", "api", path], timeout=30))
        if not isinstance(rows, list):
            raise ValueError("Invalid commit status response")
        for row in rows:
            context = row["context"]
            if context == RECEIPT_CONTEXT:
                latest.setdefault(context, row)
            elif context in (SOURCE_CONTEXT, CUSTOM_CONTEXT):
                if not current_run:
                    prior.setdefault(context, row)
                else:
                    latest.setdefault(context, row)
                if (
                    context == SOURCE_CONTEXT
                    and row.get("state") == "pending"
                    and row.get("description") == "Analyzing your changes"
                    and is_trusted_creator(row.get("creator"))
                ):
                    current_run = False
        if len(rows) < 100 or (len(latest) == 3 and len(prior) == 2):
            return History(latest, prior.get(CUSTOM_CONTEXT), prior.get(SOURCE_CONTEXT))
    raise RuntimeError("Commit status pagination limit exceeded")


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
        pr_number = pull_number(sha)
        history = latest_statuses(sha)
        decision = evaluate(history, pr_number)
        previous = history.latest.get(RECEIPT_CONTEXT, {})
        print(sha, pr_number, decision.state, decision.description)
        if dry_run or (
            (previous.get("creator") or {}).get("login") == "github-actions[bot]"
            and previous.get("state") == decision.state
            and previous.get("description") == decision.description
        ):
            return
        publish(sha, decision)
    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        KeyError,
        RuntimeError,
        TypeError,
        AttributeError,
    ):
        if not dry_run:
            # 若 GitHub 连写入也不可用，工作流保持失败，待恢复后手动重算。
            publish(sha, Decision("error", "Unable to verify Devin status or PR association"))
        raise


if __name__ == "__main__":
    main()
