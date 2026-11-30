"""批量富化 CLI 子命令（``enrich_app``）：目标清单 → 被动富化 → CSV 回灌 + NDJSON 明细。

``enrich_app`` 由 cli.py ``app.add_typer(enrich_app, name="enrich")`` 挂到主 app（add_typer 留
cli.py 以引用主 app、避免本模块反向 import cli 造成循环）。纯逻辑在 core/batch_enrich.py，
本层只做 IO / 打印 / 退出码。

★配额闸门：``--dry-run``（**默认开**）只静态估算、代码路径上不碰富化调度，必须显式
``--no-dry-run`` 才真发请求。宁可让人多敲一个参数，也不让"手一抖烧掉整天配额"发生。

★本命令只用 ``active=False`` 的富化器，不直接连接目标业务服务；查询会把目标标识提交给第三方
数据源，DNS 查询还可能被解析服务或权威 DNS 观察。
"""

from __future__ import annotations

import csv
import json as _json
import logging
import os
from contextlib import ExitStack
from pathlib import Path
from typing import Annotated
from uuid import uuid4

import typer

from fxapk.core import batch_enrich as _batch
from fxapk.core.json_io import SMALL_JSON_MAX_BYTES, load_json_file
from fxapk.core.models import ANALYSIS_MODE_PASSIVE

logger = logging.getLogger(__name__)


enrich_app = typer.Typer(
    add_completion=False,
    help="批量被动富化：目标清单（每行一个 IP/域名）→ 各源查询 → CSV 回灌 + NDJSON 明细。",
)


def _print(obj: object) -> None:
    """统一打印稳定 JSON（UTF-8、缩进 2）。"""
    typer.echo(_json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False))


def _write_csv(rows: list[dict[str, str]], columns: list[str], path: Path) -> None:
    """原子写 CSV：同目录临时文件写完 → ``os.replace`` 替换。

    编码 utf-8-sig：Excel 默认按本地代码页解，无 BOM 的中文会乱码（同 report/ioc.py）。

    ★为什么必须原子：这份 CSV 是**每轮全量重建**的人工台账快照（不是 append），直接
    ``open(path,"w")`` 一旦在写中途失败（磁盘满 / 进程被杀），上一轮完整的快照就被截成半截，
    而它的重建源（NDJSON 账本）里那些 ``failed`` 记录会在下一轮**重新花配额查**。
    同目录 tmp + ``os.replace`` 保证：要么旧快照完整、要么新快照完整，绝不留半截。
    与 :mod:`fxapk.core.atomic` 同一不变式（此处自持一份是因为要走 csv.DictWriter 的
    文件句柄 + utf-8-sig，不是文本整体写入）。
    """
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.{uuid4().hex}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns)
            writer.writeheader()
            for row in rows:
                writer.writerow({column: row.get(column, "") for column in columns})
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            logger.debug("[enrich] 清理 CSV 临时文件失败：%s", tmp, exc_info=True)
        raise


def _note_ledger_limits(summary: dict[str, object], warnings: "tuple[str, ...]") -> None:
    """把账本读取的超限告警放进摘要。

    ★为什么必须出现在摘要里：超限意味着账本没被完整读回，续跑判据不完整、本轮会**重查**
    一部分已完成来源（花配额）。只体现在"怎么又查了一遍"里是看不见的。
    """
    if warnings:
        summary["ledger_limit_warnings"] = list(warnings)


def _rebuild_csv_from_ledger(
    ndjson_path: Path, csv_path: Path, warnings_out: list[str] | None = None
) -> int | None:
    """从 NDJSON 账本全量重建 CSV 快照，返回跳过的坏行数；账本不存在 → ``None``（不建空表）。

    ★为什么"没有待处理目标"也要重建：NDJSON 是 append-only 事件账本，CSV 是它的当前快照。
    两者会失同步——上一轮写 CSV 时磁盘满、或人只拿到 NDJSON 而 CSV 丢了。此时若因
    ``capped`` 为空就直接返回，账本里明明有数据，CSV 却缺失/过期，而重跑又会被续跑逻辑
    判为"都已完成"从而永远不再重建。这一支不发任何请求，纯本地重建，没有配额代价。

    ``warnings_out``：账本读取的超限告警回填口。★重建 CSV 时超限尤其要说：快照会**少**
    那部分目标，而少了的行与"这个目标从没查过"在表里长得一模一样。
    """
    if not ndjson_path.exists():
        return None
    scan = _batch.scan_ledger(ndjson_path)
    if warnings_out is not None:
        warnings_out.extend(scan.limit_warnings)
    _write_csv(
        _batch.records_to_csv_rows(scan.records), _batch.csv_columns(scan.records), csv_path
    )
    return scan.bad_lines


def _append_ndjson(records: list[dict[str, object]], path: Path) -> None:
    """明细按行 append（**不覆盖**）——它同时是续跑账本，覆盖等于把已完成记录丢掉。"""
    with open(path, "ab+") as handle:
        # A killed process may leave a partial final JSON/UTF-8 line. Preserve it
        # as a bad line, but never concatenate the next valid record onto it.
        handle.seek(0, os.SEEK_END)
        if handle.tell():
            handle.seek(-1, os.SEEK_END)
            if handle.read(1) != b"\n":
                handle.write(b"\n")
        for record in records:
            handle.write(
                _json.dumps(
                    record,
                    ensure_ascii=False,
                    sort_keys=True,
                    allow_nan=False,
                ).encode("utf-8")
                + b"\n"
            )


def _has_coverage_gaps(value: object) -> bool:
    if isinstance(value, dict):
        if "coverage_complete" in value and value["coverage_complete"] is not True:
            return True
        if any((key.endswith("_status") and isinstance(item, str) and item.startswith("failed"))
               or ((key == "truncated" or key.endswith("_truncated")) and item is True)
               for key, item in value.items()):
            return True
        return any(_has_coverage_gaps(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_coverage_gaps(item) for item in value)
    return False


_BUDGET_SCHEMA = "enrichment-budget-1"


def _load_approved_budget(
    path: Path, *, case_id: str, target_sha: str, providers: list[str]
) -> tuple[dict[str, int], str] | None:
    """读首轮真跑落盘的批准预算及其原始字节哈希；任何字段缺失或不符 → ``None``（调用方 fail closed）。

    该文件是未签名的本地记录：哈希只证明与预留账本本地一致，不证明授权来源。
    """
    import hashlib

    from fxapk.core.json_io import loads_bounded, read_bytes_bounded

    try:
        raw = read_bytes_bounded(path, SMALL_JSON_MAX_BYTES)
        data = loads_bounded(raw.decode("utf-8"))
    except (OSError, ValueError):
        return None
    if (not isinstance(data, dict) or data.get("schema") != _BUDGET_SCHEMA
            or data.get("case_id") != case_id or data.get("target_list_sha256") != target_sha
            or data.get("providers") != providers):
        return None
    approved = data.get("approved_units")
    if not isinstance(approved, dict) or sorted(approved) != providers:
        return None
    if any(type(value) is not int or value < 0 for value in approved.values()):
        return None
    return dict(approved), hashlib.sha256(raw).hexdigest()


def _ledger_stamp(path: Path) -> tuple[int, int] | None:
    """账本大小与修改时间；不存在 → ``None``，其他读错误上抛。"""
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    return info.st_size, info.st_mtime_ns


@enrich_app.command(name="batch")
def batch(
    targets_file: str = typer.Option(..., "--targets", "-t", help="目标清单文件，每行一个 IP 或域名（# / // 开头为注释）。"),
    out_dir: str = typer.Option(".", "--out", "-o", help="输出目录（写 enrich.csv 与 enrich.ndjson）。"),
    dry_run: bool = typer.Option(True, "--dry-run/--no-dry-run", help="默认只估算配额、不发任何请求；确认后加 --no-dry-run 才真跑。"),
    max_targets: int = typer.Option(
        _batch.DEFAULT_MAX_TARGETS,
        "--max-targets",
        min=1,
        max=_batch.MAX_BATCH_TARGETS,
        help="单次运行目标上限；不得超过内置硬顶，因该入口会执行 Shodan 等额度型来源。",
    ),
    resume: bool = typer.Option(True, "--resume/--no-resume", help="续跑：跳过明细 NDJSON 里已完成的目标（默认开）。"),
    stage: str = typer.Option("all", "--stage", help="baseline=免 Key 基础核验；api=按配置补充；all=两类来源。"),
    providers: str = typer.Option("", "--providers", help="可选，逗号分隔的精确源名；显式选择产品源表示已核本次查询范围。"),
    credential_slot: int = typer.Option(0, "--credential-slot", min=0, max=2, help="Quake/DayDayMap 凭据槽：0=首个已配置；1/2=明确选择。不会因限频自动换账户。"),
    case_id: str = typer.Option("", "--case-id", help="显式绑定覆盖回执的稳定身份；不从路径猜测。"),
    retain_responses: bool = typer.Option(False, "--retain-responses", help="在输出目录受控保存原始HTTP响应正文及哈希；可能含敏感内容。"),
    recover_transient: Annotated[bool, typer.Option("--recover-transient", help="预算内按来源节流；瞬时故障冷却后每源最多补试一次，保留全部回执。")] = False,
    retry_delay: Annotated[float, typer.Option("--retry-delay", min=1, max=60, help="恢复前等待秒数；同时遵守服务端 Retry-After，超过60秒则延后。")] = 15,
    provider_interval: Annotated[float, typer.Option("--provider-interval", min=0, max=60, help="恢复模式下同一来源两次目标调用之间的最小间隔秒数。")] = 2,
    recheck_gaps: Annotated[bool, typer.Option("--recheck-gaps", help="仅对本案账本里已记录的 failed/skipped 目标×来源补查一次；受首轮批准预算剩余额度与 --max-targets 约束，需 --case-id。")] = False,
) -> None:
    """批量富化一份目标清单。

    退出码：0 正常；2 输入/输出不可用（清单缺失、无可用目标、目录不可写）。
    """
    with ExitStack() as locks:
        _run_batch(locks, targets_file, out_dir, dry_run, max_targets, resume, stage, providers,
                   credential_slot, case_id, retain_responses, recover_transient, retry_delay,
                   provider_interval, recheck_gaps)


def _run_batch(
    locks: ExitStack, targets_file: str, out_dir: str, dry_run: bool, max_targets: int, resume: bool,
    stage: str, providers: str, credential_slot: int, case_id: str, retain_responses: bool,
    recover_transient: bool, retry_delay: float, provider_interval: float, recheck_gaps: bool,
) -> None:
    """``batch`` 主体；``locks`` 持有本输出目录的变更锁直到命令结束。"""
    if max_targets > _batch.MAX_BATCH_TARGETS:
        typer.echo(
            f"--max-targets 不得超过批量富化硬顶 {_batch.MAX_BATCH_TARGETS}。",
            err=True,
        )
        raise typer.Exit(2)
    source = Path(targets_file)
    try:
        target_bytes = source.read_bytes()
        raw = target_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        typer.echo(f"读不了目标清单 {targets_file}：{type(exc).__name__}", err=True)
        raise typer.Exit(2)

    targets, skipped = _batch.parse_targets(raw)
    if not targets:
        typer.echo("目标清单里没有可识别的 IP / 域名（每行一个；# 开头为注释）。", err=True)
        raise typer.Exit(2)

    destination = Path(out_dir)
    csv_path = destination / "enrich.csv"
    ndjson_path = destination / "enrich.ndjson"
    scope_path = destination / "enrichment-scope.json"
    budget_path = destination / "enrichment-budget.json"
    import hashlib

    target_sha = hashlib.sha256(target_bytes).hexdigest()
    try:
        if scope_path.exists():
            scope = load_json_file(scope_path, limit=SMALL_JSON_MAX_BYTES)
            if not isinstance(scope, dict) or scope.get("schema") != "enrichment-scope-1" or scope.get("case_id") != case_id:
                raise ValueError("case_scope_mismatch")
        elif case_id and ndjson_path.exists():
            raise ValueError("legacy_ledger_has_no_case_binding")
    except (OSError, ValueError):
        typer.echo("富化目录与本案未绑定或身份不符；请用新的本案输出目录，保留旧证据。", err=True)
        raise typer.Exit(2)

    from fxapk.core.registry import discover_enrichers

    enrichers = [e for e in discover_enrichers() if getattr(e, "active", False) is False]
    from fxapk.core.enrichment_profiles import configuration_issues, select_enrichers

    try:
        enrichers = select_enrichers(enrichers, stage, providers)
        for enricher in enrichers:
            if retain_responses:
                enricher.raw_response_dir = destination / "raw-responses"
            if enricher.name in {"quake", "daydaymap", "daydaymap_profile"}:
                enricher.credential_slot = credential_slot
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc

    from fxapk.core import enrichment_recovery as _recovery

    config_issues = configuration_issues(enrichers, os.environ)
    completed: dict[str, set[str]] = {}
    ledger_warnings: tuple[str, ...] = ()
    resume_incomplete = False
    resume_complete = True
    resume_bad_lines = 0
    # 规划所依据的账本版本；真跑取得目录锁后若已变化（并发调用写入）则拒绝联网。
    try:
        planned_stamp: tuple[int, int] | None | bool = _ledger_stamp(ndjson_path)
    except OSError:
        planned_stamp = False
    if resume:
        # 只扫一遍账本：同时拿到续跑判据与超限告警（分两次读会白读一遍大文件）。
        scan = _batch.scan_ledger(ndjson_path)
        resume_bad_lines = scan.bad_lines
        completed = _batch.completed_from_records(scan.records)
        ledger_warnings = scan.limit_warnings
        resume_incomplete = scan.resume_incomplete
        resume_complete = scan.resume_complete

    eligible = [
        target
        for target in targets
        if _batch.pending_enrichers(target, enrichers, os.environ)
    ]
    pending = [
        target
        for target in eligible
        if _batch.pending_enrichers(target, enrichers, os.environ, completed)
    ]
    capped = pending[:max_targets]
    over_cap = len(pending) - len(capped)

    # 预算使用完整输入，保留 disabled / already_done / not_applicable 的区别。
    #   ``completed`` 一并传进去，``estimate_budget`` 内部会把已完成的从 ``matched`` 里扣掉，
    #   所以 ``estimated_requests`` 不受影响；差别只在**逐源状态说得对不对**：
    #   若只喂 ``capped``，全部源都已完成时 ``capped`` 为空，于是每个源都被算成
    #   ``not_applicable``——一个只吃 ip 的源、目标就是 IP、上轮刚查成功，却报"不吃这种目标"。
    #   不能预先过滤未配置的目标，否则 disabled 会错报为 not_applicable。
    #   ★被 ``--max-targets`` 截掉的那部分仍如实计入预算行（它们确实还要查），
    #     顶层的 ``over_max_targets`` 单独说明本次只处理前 N 个。
    budget = _batch.estimate_budget(targets, enrichers, os.environ, completed)
    extra_budget = _recovery.recovery_budget(budget, enrichers) if recover_transient else {}
    summary: dict[str, object] = {
        "case_id": case_id,
        "raw_response_retention": retain_responses,
        "targets_in_list": len(targets),
        "skipped_unparseable": skipped,
        "no_configured_provider_skipped": len(targets) - len(eligible),
        "already_done_skipped": len(eligible) - len(pending),
        "will_process": len(capped),
        "over_max_targets": over_cap,
        "estimated_requests": _batch.budget_total(budget) + sum(extra_budget.values()),
        "stage": stage,
        "selected_providers": [e.name for e in enrichers],
        "request_estimate_note": "含已建模辅助调用的请求预算上界；DNS按8次、RIPEstat按5次、VT/OTX及Hunter按2次、Shodan域名按2次及IP按1次；不是计费次数。Hunter每次先核账户免费余额，账户每日最多500积分，单页预留10积分。",
        "resume_complete": resume_complete,
        "ledger_bad_lines_skipped": resume_bad_lines,
        "safe_to_execute": resume_complete and not config_issues,
        "configuration_issues": config_issues,
        "budget_reliable": resume_complete,
        "budget": [
            {
                "provider": line.provider,
                "status": line.status,
                "targets": line.targets,
                "request_units_per_target": line.request_units,
                "estimated_requests": line.requests if line.requests is not None else line.targets * line.request_units,
                **({"reason": line.reason} if line.reason else {}),
            }
            for line in budget
        ],
    }
    if recover_transient:
        summary["recovery_policy"] = {
            "max_extra_calls_per_provider": 1, "extra_request_budget": extra_budget,
            "retry_delay_seconds": retry_delay, "provider_interval_seconds": provider_interval,
            "authentication_or_quota_retry": False,
        }
    if any(line.provider == "hunter" for line in budget):
        summary["hunter_free_credit_policy"] = {
            "daily_limit": 500, "reservation_per_search": 10,
            "remaining_balance": "checked_live_before_each_search",
            "scope": "account_shared_local_store", "dry_run_reserves_credits": False,
        }

    provider_names = sorted(str(e.name) for e in enrichers)

    def coverage_ledger_ok(scan: _batch.LedgerScan) -> bool:
        return scan.resume_complete and scan.bad_lines == 0

    def write_coverage() -> None:
        from uuid import uuid4
        from fxapk.core.enrichment_coverage import build_coverage

        scan = _batch.scan_ledger(ndjson_path)
        coverage = build_coverage(targets, enrichers, scan.records, os.environ, case_id=case_id)
        if retain_responses:
            observed = [state for row in coverage["targets"] for state in row["source_status"].values()
                        if state["status"] in {"hit", "no_record", "failed"}]
            from fxapk.core.response_evidence import verify_retention
            archive_checks = [verify_retention(state.get("raw_response_evidence"), destination)
                              for state in observed]
            coverage["response_archive_complete"] = bool(observed) and all(archive_checks)
            summary["response_archive_complete"] = coverage["response_archive_complete"]
            summary["completed_with_gaps"] = bool(summary.get("completed_with_gaps")) or not coverage["response_archive_complete"]
        coverage["target_list_sha256"] = target_sha
        target_keys = {(target.value, target.kind) for target in targets}
        gap_categories = _recovery.summarize_gaps(
            [record for record in scan.records if (record.get("target"), record.get("kind")) in target_keys],
            provider_names=frozenset(coverage["providers"]))
        coverage["gap_categories"] = gap_categories
        coverage["gap_total"] = sum(gap_categories.values())
        summary["gap_categories"] = gap_categories
        summary["gap_total"] = coverage["gap_total"]
        loaded = _load_approved_budget(
            budget_path, case_id=case_id, target_sha=target_sha, providers=provider_names)
        if loaded is None:
            coverage["request_budget"] = {"provenance": "missing"}
        else:
            approved_units, budget_sha = loaded
            spent: dict[str, int] | None
            unsettled: dict[str, int] | None
            try:
                spent = _recovery.consumed_units(scan.records, targets, enrichers)
                unsettled = _recovery.unsettled_units(_recovery.load_reservations(
                    destination / _recovery.RESERVATIONS_NAME,
                    _recovery.budget_binding(case_id, target_sha, budget_sha), enrichers), scan.records, enrichers)
            except (OSError, ValueError):
                spent = unsettled = None
            request_budget: dict[str, object] = {
                "provenance": ("reservation_ledger_unverified" if unsettled is None
                               else "locally_consistent" if coverage_ledger_ok(scan) else "ledger_unverified"),
                "authority": "unsigned_local_record",
                "budget_relpath": budget_path.name,
                "budget_sha256": budget_sha,
                "approved_units": approved_units,
                **({"consumed_units_upper_bound": spent} if spent is not None else {}),
            }
            if spent is not None and unsettled is not None:
                request_budget["reserved_unsettled_units"] = unsettled
                request_budget["remaining_units"] = {
                    name: max(0, approved_units[name] - spent[name] - unsettled[name]) for name in approved_units}
            coverage["request_budget"] = request_budget
        coverage["ledger_complete"] = scan.resume_complete and scan.bad_lines == 0
        coverage["ledger_bad_lines"] = scan.bad_lines
        if not coverage["ledger_complete"]:
            coverage["coverage_complete"] = False
        destination.mkdir(parents=True, exist_ok=True)
        receipt_id = uuid4().hex
        selected_values = {target.value for target in targets}
        snapshot = "".join(_json.dumps(record, ensure_ascii=False) + "\n" for record in scan.records
                           if record.get("target") in selected_values).encode("utf-8")
        snapshot_path = destination / f"records-{receipt_id}.ndjson"
        with snapshot_path.open("xb") as stream:
            stream.write(snapshot)
        coverage["ledger_relpath"] = snapshot_path.name
        coverage["ledger_sha256"] = hashlib.sha256(snapshot).hexdigest()
        path = destination / f"coverage-{receipt_id}.json"
        with path.open("x", encoding="utf-8") as stream:
            _json.dump(coverage, stream, ensure_ascii=False, indent=2)
        summary["coverage"] = str(path)
        summary["coverage_complete"] = coverage["coverage_complete"]
        summary["completed_with_gaps"] = bool(summary.get("completed_with_gaps")) or not coverage["coverage_complete"]
    _note_ledger_limits(summary, ledger_warnings)

    if recheck_gaps:
        summary["recheck"] = True
        if not dry_run and destination.is_dir():
            try:
                locks.enter_context(_recovery.output_lock(destination))
            except OSError:
                summary["recheck_blocked"] = "output_directory_busy"
                summary["error"] = "同一输出目录有其他富化或补查正在执行；未发送请求。"
                _print(summary)
                raise typer.Exit(2)
        # 真跑时在锁内读账本与预留，规划与预留基于同一版本。
        old_scan = _batch.scan_ledger(ndjson_path)
        loaded = (_load_approved_budget(budget_path, case_id=case_id, target_sha=target_sha,
                                        providers=provider_names)
                  if case_id and scope_path.exists() else None)
        reservations_path = destination / _recovery.RESERVATIONS_NAME
        unsettled_now: dict[str, int] | None = None
        spent_now: dict[str, int] | None = None
        if loaded is not None:
            try:
                spent_now = _recovery.consumed_units(old_scan.records, targets, enrichers)
                unsettled_now = _recovery.unsettled_units(_recovery.load_reservations(
                    reservations_path, _recovery.budget_binding(case_id, target_sha, loaded[1]), enrichers),
                    old_scan.records, enrichers)
            except (OSError, ValueError):
                spent_now = unsettled_now = None
        blocked = ""
        if recover_transient or not resume:
            blocked = "recheck_incompatible_options"
        elif loaded is None:
            blocked = "original_budget_provenance_missing"
        elif not coverage_ledger_ok(old_scan):
            blocked = "ledger_unverified"
        elif unsettled_now is None or spent_now is None:
            blocked = "reservation_ledger_unverified"
        if blocked or loaded is None or unsettled_now is None or spent_now is None:
            summary["recheck_blocked"] = blocked
            summary["error"] = "补查需本案已绑定的完整账本、首轮批准预算与可核对的预留记录；未发送请求。"
            _print(summary)
            raise typer.Exit(2)
        approved, budget_sha = loaded
        binding = _recovery.budget_binding(case_id, target_sha, budget_sha)
        spent = spent_now
        remaining = {name: max(0, approved[name] - spent[name] - unsettled_now[name]) for name in approved}
        plan = _recovery.select_recheck(old_scan.records, targets, enrichers, remaining, max_targets=max_targets)
        planned: dict[str, int] = {}
        for target, enricher in plan:
            name = str(getattr(enricher, "name"))
            planned[name] = planned.get(name, 0) + _recovery.pair_units(enricher, target.kind)
        summary["recheck_budget"] = {"provenance": "locally_consistent", "authority": "unsigned_local_record",
                                     "budget_sha256": budget_sha, "approved_units": approved,
                                     "consumed_units_upper_bound": spent,
                                     "reserved_unsettled_units": unsettled_now, "remaining_units": remaining}
        summary["recheck_planned_pairs"] = len(plan)
        summary["recheck_planned_units"] = dict(sorted(planned.items()))
        summary["estimated_requests"] = sum(planned.values())
        if dry_run:
            summary["dry_run"] = True
            summary["note"] = "未发任何请求。确认补查计划后加 --no-dry-run 真跑。"
            _print(summary)
            return
        if config_issues:
            summary["error"] = "配置校验未通过，未发送请求；只输出变量名，不回显配置值。"
            _print(summary)
            raise typer.Exit(2)
        recheck_warnings: list[str] = []
        try:
            rechecked = _recovery.targeted_recheck(
                old_scan.records, targets, enrichers, budget=remaining, mode=ANALYSIS_MODE_PASSIVE,
                env=os.environ, on_record=lambda record: _append_ndjson([record], ndjson_path),
                reserve=lambda target, enricher, units: _recovery.append_reservation(
                    reservations_path, binding, target, enricher, units),
                user_confirmed=True, max_targets=max_targets,
            )
            recheck_bad_lines = _rebuild_csv_from_ledger(ndjson_path, csv_path, recheck_warnings)
            write_coverage()
        except OSError as exc:
            typer.echo(f"补查写输出失败：{type(exc).__name__}", err=True)
            raise typer.Exit(2) from exc
        summary["dry_run"] = False
        summary["recheck_attempt_records"] = len(rechecked)
        summary["ledger_bad_lines_skipped"] = recheck_bad_lines or 0
        _note_ledger_limits(summary, (*ledger_warnings, *recheck_warnings))
        summary["csv"] = str(csv_path)
        summary["ndjson"] = str(ndjson_path)
        _print(summary)
        return

    if dry_run:
        # ★这一支**绝不**调 enrich_targets——dry-run 是防误烧配额的闸门，不是提示。
        summary["dry_run"] = True
        if resume_incomplete:
            # dry-run 可以照常报告，但**不许**声称这份预算是可信的：账本没读全，
            # "已完成"集合就是残缺的，估算出的请求数只会偏低（真跑会多花）。
            summary["resume_incomplete"] = True
            summary["note"] = (
                "未发任何请求。★账本未被完整读回（见 ledger_limit_warnings），"
                "本预算不可信、真实请求数会更多；真跑会被拒绝，请先按告警处理账本。"
            )
        else:
            summary["note"] = "未发任何请求。确认预算后加 --no-dry-run 真跑。"
        _print(summary)
        return

    if config_issues:
        summary["error"] = "配置校验未通过，未发送请求；只输出变量名，不回显配置值。"
        _print(summary)
        raise typer.Exit(2)

    if resume_incomplete:
        # ★fail closed：账本没被完整读回 → "哪些已经查过"这个判据是残缺的。
        #   此处若只告警后继续（旧行为），后果不是一次性的：本轮会重查账本里看不见的那批
        #   provider（真金白银的配额），而新记录仍 append 到同一份账本尾部 —— 账本越长、
        #   越早触发上限、每轮重查得越多，形成永久性的重复烧钱循环。
        #   故在**任何网络调用之前**退出；账本一个字节都不追加。
        summary["dry_run"] = False
        summary["resume_incomplete"] = True
        summary["error"] = "账本未被完整读回，已在联网前中止（拒绝重复消耗配额）。"
        summary["recovery"] = [
            f"账本：{ndjson_path}",
            "1) 先备份该文件；",
            "2) 用 --dry-run 查看 ledger_limit_warnings 判断是哪一维超限；",
            "3) 不要直接归档或删除旧记录：这会让其中的完成状态不可见，后续可能重新查询并消耗额度；",
            "4) 安全恢复：离线压缩为新的 enrich.ndjson，"
            "对每个 (target, provider) 保留最新终态记录；",
            "5) 先用 --dry-run 确认 resume_complete=true，再执行真跑；",
            "6) 或加 --no-resume 明确接受「不跳过已完成目标」（会重新查询并重花配额）。",
        ]
        _print(summary)
        raise typer.Exit(2)

    # 真跑：与同目录的其他真跑/补查串行；规划后账本若被改动则在联网前拒绝。
    try:
        destination.mkdir(parents=True, exist_ok=True)
        locks.enter_context(_recovery.output_lock(destination))
        ledger_changed = planned_stamp is False or _ledger_stamp(ndjson_path) != planned_stamp
    except OSError:
        summary["dry_run"] = False
        summary["error"] = "输出目录不可用或有其他富化/补查正在执行；未发送请求。"
        _print(summary)
        raise typer.Exit(2)
    if ledger_changed:
        summary["dry_run"] = False
        summary["blocked"] = "ledger_changed_concurrently"
        summary["error"] = "账本在规划后被其他调用修改；未发送请求，请重新运行。"
        _print(summary)
        raise typer.Exit(2)

    if case_id:
        try:
            destination.mkdir(parents=True, exist_ok=True)
            if not scope_path.exists():
                with scope_path.open("x", encoding="utf-8") as stream:
                    _json.dump({"schema": "enrichment-scope-1", "case_id": case_id}, stream, ensure_ascii=False)
        except OSError as exc:
            typer.echo(f"案件绑定写入失败：{type(exc).__name__}", err=True)
            raise typer.Exit(2) from exc
        try:
            if not budget_path.exists():
                # 首轮真跑前落盘批准预算，供日后补查核对剩余额度；已存在则绝不覆盖。
                approved_now = dict.fromkeys(provider_names, 0)
                for line in budget:
                    if line.status == "would_query":
                        approved_now[line.provider] = (
                            line.requests if line.requests is not None else line.targets * line.request_units)
                for name, extra in extra_budget.items():
                    approved_now[name] = approved_now.get(name, 0) + extra
                with budget_path.open("x", encoding="utf-8") as stream:
                    _json.dump({"schema": _BUDGET_SCHEMA, "case_id": case_id, "target_list_sha256": target_sha,
                                "providers": provider_names, "approved_units": approved_now},
                               stream, ensure_ascii=False, sort_keys=True)
                # 既有非空账本存在时，预算晚于既往花费落盘且既往花费无法核对：
                # 不建预留日志，普通执行照常，补查因缺日志永久 fail closed。
                # 仅当无既有非空账本时才在任何扣费前建立带范围头的预留日志（未签名，仅本地一致性）；
                # 日志已存在或预算回读不符 → 联网前失败，绝不覆盖。
                has_preexisting_ledger = isinstance(planned_stamp, tuple) and planned_stamp[0] > 0
                if not has_preexisting_ledger:
                    fresh = _load_approved_budget(
                        budget_path, case_id=case_id, target_sha=target_sha, providers=provider_names)
                    if fresh is None:
                        raise OSError("approved_budget_unreadable")
                    journal_path = destination / _recovery.RESERVATIONS_NAME
                    fresh_binding = _recovery.budget_binding(case_id, target_sha, fresh[1])
                    _recovery.init_reservation_journal(journal_path, fresh_binding)
        except OSError as exc:
            typer.echo(f"预算记录写入失败：{type(exc).__name__}", err=True)
            raise typer.Exit(2) from exc

    if not capped:
        # ★没有待查目标 ≠ 无事可做：账本在、CSV 缺失或过期时必须重建快照（纯本地、零配额）。
        #   否则续跑逻辑会永久判定"都已完成"，CSV 再也不会被生成。
        summary["dry_run"] = False
        summary["note"] = "没有待处理目标（可能都已在明细账本里）。"
        rebuild_warnings: list[str] = []
        try:
            bad_ledger_lines = _rebuild_csv_from_ledger(
                ndjson_path, csv_path, rebuild_warnings
            )
        except OSError as exc:
            typer.echo(f"重建 CSV 失败：{type(exc).__name__}", err=True)
            raise typer.Exit(2)
        _note_ledger_limits(summary, (*ledger_warnings, *rebuild_warnings))
        if bad_ledger_lines is None:
            summary["csv_rebuilt"] = False
        else:
            summary["csv_rebuilt"] = True
            summary["ledger_bad_lines_skipped"] = bad_ledger_lines
            summary["csv"] = str(csv_path)
            summary["ndjson"] = str(ndjson_path)
        try:
            write_coverage()
        except OSError as exc:
            typer.echo(f"覆盖回执写入失败：{type(exc).__name__}", err=True)
            raise typer.Exit(2) from exc
        _print(summary)
        return

    try:
        destination.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        typer.echo(f"输出目录不可用 {out_dir}：{type(exc).__name__}", err=True)
        raise typer.Exit(2)

    rebuild_warnings = []
    # 联网前在预留日志落盘 begin；账本 fsync 后才写匹配的 end。中途中断 → 补查永久拒绝。
    #   无日志（旧目录/未绑定案件）保持原有普通行为；补查本就因缺日志拒绝。
    run_journal = destination / _recovery.RESERVATIONS_NAME
    run_binding: dict[str, str] | None = None
    run_id = ""
    try:
        run_journal.stat()
        journal_exists = True
    except FileNotFoundError:
        journal_exists = False
    except OSError as exc:
        summary["dry_run"] = False
        summary["blocked"] = "reservation_journal_unreadable"
        summary["error"] = f"无法确认预留日志状态，未发送请求：{type(exc).__name__}"
        _print(summary)
        raise typer.Exit(2) from exc
    if journal_exists:
        run_loaded = (
            _load_approved_budget(
                budget_path, case_id=case_id, target_sha=target_sha, providers=provider_names)
            if case_id else None
        )
        if run_loaded is None:
            summary["dry_run"] = False
            summary["blocked"] = "budget_scope_mismatch"
            summary["error"] = "输出目录已存在预留日志，但当前案件、目标清单、来源或预算记录不匹配；未发送请求，请改用新的输出目录。"
            _print(summary)
            raise typer.Exit(2)
        from uuid import uuid4

        run_binding = _recovery.budget_binding(case_id, target_sha, run_loaded[1])
        run_id = uuid4().hex
        try:
            _recovery.append_normal_run_event(run_journal, run_binding, "begin", run_id)
        except OSError as exc:
            typer.echo(f"预留日志写入失败，未发送请求：{type(exc).__name__}", err=True)
            raise typer.Exit(2) from exc
    try:
        if recover_transient:
            records = _recovery.enrich_with_recovery(
                capped, enrichers, mode=ANALYSIS_MODE_PASSIVE, env=os.environ,
                completed=completed, on_record=lambda record: _append_ndjson([record], ndjson_path),
                retry_delay=retry_delay, provider_interval=provider_interval,
            )
        else:
            records = _batch.enrich_targets(
                capped, enrichers, mode=ANALYSIS_MODE_PASSIVE, env=os.environ,
                completed=completed, on_record=lambda record: _append_ndjson([record], ndjson_path),
            )
        if run_binding is not None:
            if records or ndjson_path.exists():
                _recovery.fsync_path(ndjson_path)
            _recovery.append_normal_run_event(run_journal, run_binding, "end", run_id)
        # CSV 从账本全量重建（不是只写本轮记录）：账本是 append-only 事件流，CSV 是当前快照。
        bad_ledger_lines = _rebuild_csv_from_ledger(
            ndjson_path, csv_path, rebuild_warnings
        )
    except OSError as exc:
        typer.echo(f"写输出失败：{type(exc).__name__}", err=True)
        raise typer.Exit(2)

    summary["dry_run"] = False
    summary["processed"] = len({record["target"] for record in records})
    if recover_transient:
        summary["attempt_records"] = len(records)
    from collections import Counter

    outcomes: dict[str, Counter] = {}
    for record in records:
        for provider, status in record.get("source_status", {}).items():
            outcomes.setdefault(provider, Counter())[status["status"]] += 1
    summary["source_outcomes"] = {p: dict(c) for p, c in sorted(outcomes.items())}
    # DNS 命中仍可能截断或拒收部分记录；不能仅凭 hit 判定覆盖完整。
    summary["completed_with_gaps"] = any(
        any(status in c for status in ("failed", "skipped", "disabled")) for c in outcomes.values()
    ) or any(
        _has_coverage_gaps(data)
        for r in records for data in r.get("enrichment", {}).values()
    )
    summary["ledger_bad_lines_skipped"] = bad_ledger_lines or 0
    _note_ledger_limits(summary, (*ledger_warnings, *rebuild_warnings))
    summary["csv"] = str(csv_path)
    summary["ndjson"] = str(ndjson_path)
    try:
        write_coverage()
    except OSError as exc:
        typer.echo(f"覆盖回执写入失败：{type(exc).__name__}", err=True)
        raise typer.Exit(2) from exc
    _print(summary)


@enrich_app.command(name="inventory")
def inventory() -> None:
    """零联网盘点已实现来源和凭据配置状态，不输出任何值。"""
    import os
    from fxapk.core.enrichment_profiles import api_inventory
    from fxapk.core.registry import discover_enrichers

    _print(api_inventory(discover_enrichers(), os.environ))
