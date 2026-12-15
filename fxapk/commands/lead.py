"""线索档位的人工恢复 CLI（``lead_app``）：看谁压着、放行、跨重跑重放。

``lead_app`` 由 cli.py ``app.add_typer(lead_app, name="lead")`` 挂到主 app。

**这个命令组解决什么**：抑制是自动的，每次分析都会重新压。人工核实放行之后，只要重跑一次
分析（换版本、补证据——常态），同一条线索又被压回去。于是放行这件事必须留下**跨运行**的
凭据：写进报告自身的 ``meta.manual_restores``（本次报告立即生效），并可选地存进样本库
（按样本哈希索引，重跑出新报告后用 ``replay`` 一次性放回）。

★与核心层的边界：核心层只认 ``report.meta`` 里的墓碑，不知道样本库存在。样本库的读写全在
  本模块——所以核心层可以在没有样本库的环境里照常跑。
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

import typer

from fxapk.commands.corpus import ENV_CORPUS, resolve_corpus
from fxapk.core import corpus as _corpus
from fxapk.core.redact import warn_unredacted_agent_output
from fxapk.core import report_io
from fxapk.core.json_io import (
    REPORT_JSON_MAX_BYTES,
    BoundedJsonError,
    load_json_file,
    loads_bounded,
    read_text_bounded,
)
from fxapk.core.models import Lead, lift_downgrade
from fxapk.core.restore import (
    MANUAL_RESTORES_KEY,
    is_revocable_source,
    norm_component,
    norm_restore_value,
    record_restore,
)

logger = logging.getLogger(__name__)

lead_app = typer.Typer(
    help="线索档位的人工恢复：查看抑制来源 / 放行 / 跨重跑重放。",
    no_args_is_help=True,
)

#: 样本库里存放恢复凭据的文件名（与 manifest.jsonl 并列）。
RESTORES_NAME = "restores.jsonl"


def _fail(message: str, code: int = 2) -> None:
    typer.secho(message, fg=typer.colors.RED, err=True)
    raise typer.Exit(code)


def _load_report_payload(path: Path) -> dict:
    try:
        payload = load_json_file(path, limit=REPORT_JSON_MAX_BYTES)
    except FileNotFoundError:
        _fail(f"错误：报告不存在：{path}", 1)
    except (OSError, ValueError) as exc:
        _fail(f"错误：报告读取/解析失败：{exc}", 1)
    if not isinstance(payload, dict):  # type: ignore[possibly-unbound]
        _fail("错误：报告顶层不是对象。", 1)
    return payload  # type: ignore[return-value]


def _now_iso() -> str:
    from datetime import datetime

    return datetime.now().astimezone().isoformat(timespec="seconds")


def restores_path(corpus_dir: str | Path) -> Path:
    """样本库里恢复凭据文件的完整路径。"""
    return Path(corpus_dir) / RESTORES_NAME


def load_restores(corpus_dir: str | Path) -> list[dict]:
    """读 restores.jsonl → 记录列表。

    文件不存在 → 空列表；坏行跳过并 warning。
    文件不可读或超限抛出，由调用方在写任何东西之前处理。
    """
    path = restores_path(corpus_dir)
    if not path.exists():
        return []
    out: list[dict] = []
    for lineno, line in enumerate(read_text_bounded(path, REPORT_JSON_MAX_BYTES).splitlines(), 1):
        text = line.strip()
        if not text:
            continue
        try:
            item = loads_bounded(text)
        except ValueError:
            logger.warning("恢复凭据第 %d 行不是合法 JSON，跳过", lineno)
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def save_restores(corpus_dir: str | Path, entries: list[dict]) -> None:
    """原子全量重写 restores.jsonl（与 manifest 同策略：要么旧内容完整、要么新内容完整）。

    超限会导致下次 load_restores 必然失败，所以写前拒绝、账本保持旧内容。
    """
    from fxapk.core.atomic import atomic_write_text

    body = "".join(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n" for e in entries)
    encoded = body.encode("utf-8")
    if len(encoded) > REPORT_JSON_MAX_BYTES:
        raise BoundedJsonError(f"restores ledger exceeds {REPORT_JSON_MAX_BYTES} bytes")
    atomic_write_text(str(restores_path(corpus_dir)), body)


def _restore_key(item: dict[str, Any]) -> tuple[str, str, str, str]:
    cat = item.get("category", "")
    return (
        norm_component(item.get("sample_sha256", "")),
        norm_component(cat),
        norm_restore_value(cat, item.get("value", "")),
        norm_component(item.get("source", "")),
    )


def upsert_restore(entries: list[dict], record: dict) -> list[dict]:
    """按 ``(sample_sha256, category, value, source)`` 去重写入；同键覆盖。

    键里带 ``sample_sha256``：凭据是对**某个样本**的判断，不能跨样本生效——不同样本上的同名
    域名可能来源完全不同，一次放行就放行所有样本是越界。
    """
    key = _restore_key(record)
    out = [e for e in entries if _restore_key(e) != key]
    out.append(record)
    return out


def _match(lead: Lead, value: str, category: str | None) -> bool:
    if category and (want_cat := norm_component(category)) and norm_component(lead.category.value) != want_cat:
        return False
    return norm_restore_value(lead.category.value, lead.value) == norm_restore_value(lead.category.value, value)


def _replay_payload(
    sha: str,
    *,
    entries: list[dict[str, Any]],
    results: list[dict[str, Any]],
    lifted: int,
    written: list[str],
    dry_run: bool,
    note: str = "",
) -> str:
    """把 ``replay`` 的输出**在一处**构造出来，让每个出口的键集合与类型天然一致。

    ★为什么不让早退分支自己拼一个短的：它曾经就是自己拼的，于是「样本库里没有该样本凭据」
      这条出口少了 ``results`` / ``written`` / ``dry_run`` 三个键，``lifted`` 还是 ``[]``
      而正常出口是整数——同一个键在两个分支类型都不同。消费方按工作流是 AI 或脚本，
      ``payload["written"]`` 会 KeyError、``payload["lifted"] + 1`` 会 TypeError，而这条分支
      恰恰是最常走到的（新样本第一次重放时库里当然没凭据）。分支形状漂移是机器契约最容易
      伤下游的一种，靠人盯着两处写一样是盯不住的，得让它们没法不一样。

    ``note`` 只在有话要说时出现——它是给人看的补充说明，不是消费方该分支判断的依据。
    """
    payload: dict[str, Any] = {
        "sample_sha256": sha,
        "candidates": len(entries),
        "lifted": lifted,
        "results": results,
        "written": written,
        "dry_run": dry_run,
    }
    if note:
        payload["note"] = note
    return json.dumps(payload, ensure_ascii=False, indent=2)


@lead_app.command("show")
def lead_show(
    report: str = typer.Argument(..., help="report.json 路径。"),
    suppressed_only: bool = typer.Option(
        True, "--suppressed-only/--all", help="只列被抑制的线索（默认）。"
    ),
) -> None:
    """列出线索的档位与**抑制来源**：谁压着它、为什么、还能不能撤。"""
    warn_unredacted_agent_output("lead show")
    rep = report_io.load_report(Path(report))
    restored_raw = rep.meta.get(MANUAL_RESTORES_KEY)
    restored_n = len(restored_raw) if isinstance(restored_raw, list) else 0
    rows: list[dict[str, Any]] = []
    for lead in rep.leads:
        if suppressed_only and not lead.downgrades:
            continue
        rows.append({
            "category": lead.category.value,
            "value": lead.value,
            "advice": lead.advice,
            "base_advice": lead.base_advice,
            "legacy_effective_advice": lead.legacy_effective_advice,
            # 有锚点才撤得动；两个锚点都没有的（从未被本机制碰过的旧数据）撤销会被拒。
            "revocable": bool(lead.base_advice or lead.legacy_effective_advice)
            and any(is_revocable_source(source) for source in lead.downgrades),
            "downgrades": dict(lead.downgrades),
        })
    typer.echo(json.dumps(
        {"leads": rows, "manual_restores": restored_n}, ensure_ascii=False, indent=2
    ))


def _rollback_report(
    path: Path,
    report_before: bytes,
    html_path: Path,
    html_before: bytes | None,
) -> list[Path]:
    """把报告与既有 HTML 写回快照。返回回滚失败的路径；空列表表示全部恢复。"""
    from fxapk.core.atomic import atomic_write_bytes

    failed: list[Path] = []
    try:
        atomic_write_bytes(path, report_before)
    except OSError as exc:
        logger.warning("报告回滚失败：%s（%s）", path, exc)
        logger.debug("报告回滚失败：%s", path, exc_info=True)
        failed.append(path)
    if html_before is not None:
        try:
            # report_html.render 是 Path.write_text 原地写，回滚用同一方式才能把硬链接/符号链接指向的同一文件一并恢复，原子替换会断开链接、外部别名仍留新内容。
            html_path.write_bytes(html_before)
        except OSError as exc:
            logger.warning("报告回滚失败：%s（%s）", html_path, exc)
            logger.debug("报告回滚失败：%s", html_path, exc_info=True)
            failed.append(html_path)
    return failed


def _rollback_message(failed: list[Path]) -> str:
    """把回滚结果收成一句给用户的话。"""
    if not failed:
        return "报告已回滚、未修改"
    return (
        "报告回滚失败，以下文件可能已解除抑制但账本无凭据，请手工核对："
        + "、".join(str(p) for p in failed)
    )


@lead_app.command("restore")
def lead_restore(
    report: str = typer.Argument(..., help="report.json 路径（**原地**改写）。"),
    value: str = typer.Option(..., "--value", help="线索值（大小写不敏感）。"),
    source: str = typer.Option(..., "--source", help="要撤销的抑制来源 id，如 repack_identity。"),
    note: str = typer.Option(..., "--note", help="放行依据，必填——留痕给复核的人看。"),
    category: str = typer.Option("", "--category", help="限定类别（DOMAIN/IP…），默认匹配全部类别。"),
    corpus: str = typer.Option("", "--corpus", help=f"同时把凭据存进样本库（重跑后可 replay）；默认取环境变量 {ENV_CORPUS}。"),
) -> None:
    """撤销一条抑制来源并留下凭据：本报告立即生效，可选同时存进样本库供重跑重放。"""
    warn_unredacted_agent_output("lead restore")
    if not is_revocable_source(source):
        _fail(
            f"错误：{source!r} 是当前案件直接证据资格，不可撤销；"
            "必须补采 case_evidence 后重新分析。",
        )
    # ★corpus 的解析必须赶在**任何**报告改动之前：解析会因「落在 git 工作树内」而 exit 2，
    #   若排在写盘之后，拒跑时报告已经被改写（甚至连带刷新了 HTML）——那不是原子失败，
    #   而是"一半生效"。另：与 replay 同口径地认 FXAPK_CORPUS，否则两个命令行为不一致。
    want_corpus = bool(corpus.strip() or os.environ.get(ENV_CORPUS, "").strip())
    corpus_root = resolve_corpus(corpus) if want_corpus else None

    path = Path(report)
    rep, null_health = report_io.load_report_for_update(path)
    hits = [ld for ld in rep.leads if _match(ld, value, category or None)]
    if not hits:
        _fail(f"错误：报告里没有值为 {value!r} 的线索（--category={category or '不限'}）。", 1)

    lifted: list[Lead] = []
    refused: list[Lead] = []
    for lead in hits:
        if source not in lead.downgrades:
            continue
        prior = lead.advice
        if lift_downgrade(lead, source):
            lifted.append(lead)
            record_restore(
                rep.meta,
                category=lead.category.value,
                value=lead.value,
                source=source,
                note=note,
                at=_now_iso(),
                prior_advice=prior,
                new_advice=lead.advice,
            )
        else:
            refused.append(lead)

    if not lifted and not refused:
        _fail(f"错误：这些线索上没有 {source!r} 这条抑制来源。可先用 `fxapk lead show` 看有哪些。", 1)
    if refused and not lifted:
        _fail(
            f"错误：{len(refused)} 条无法撤销——两个档位锚点都不可考（第一刀之前的旧报告，"
            f"算不出该恢复到哪一档）。这类只能重新分析一次，让判据链给出结论。",
            1,
        )

    # ★账本超限/不可读必须发生在写报告之前。写完再读，失败时报告已改；
    #   超限若被吞成残缺列表，随后的 save_restores 还会覆盖账本。
    entries: list[dict] = []
    if corpus_root is not None:
        try:
            entries = load_restores(corpus_root)
        except (OSError, UnicodeError, ValueError):
            _fail(
                f"错误：样本库恢复凭据读取失败，未修改报告：{restores_path(corpus_root)}",
                1,
            )
            raise

    stored = 0
    if corpus_root is None:
        written = report_io.write_report(rep, path, preserve_null_health=null_health)
    else:
        try:
            report_before = path.read_bytes()
            html_path = path.with_suffix(".html")
            html_before = html_path.read_bytes() if html_path.is_file() else None
        except OSError:
            _fail(f"错误：报告读取失败，未修改报告：{path}", 1)
            raise
        # ★账本写失败时报告必须回滚，否则报告已解除抑制而账本无凭据；身份依赖写出后的报告，所以无法先算账本。
        try:
            written = report_io.write_report(rep, path, preserve_null_health=null_health)
            raw = _load_report_payload(path)
            sha, synthetic = _corpus.sample_identity(raw)
            stored_keys: set[tuple[str, str, str, str]] = set()
            for lead in lifted:
                rec = {
                    "sample_sha256": sha,
                    "sample_sha256_synthetic": synthetic,
                    "category": lead.category.value,
                    "value": lead.value,
                    "source": source,
                    "note": note,
                    "at": _now_iso(),
                }
                entries = upsert_restore(entries, rec)
                stored_keys.add(_restore_key(rec))
            stored = len(stored_keys)
            save_restores(corpus_root, entries)
        except (OSError, ValueError) as exc:
            failed = _rollback_report(path, report_before, html_path, html_before)
            _fail(
                f"错误：报告或样本库恢复凭据写入失败，{_rollback_message(failed)}。"
                f"恢复凭据：{restores_path(corpus_root)}（{exc}）",
                1,
            )
            raise
        except BaseException:
            # typer.Exit（_load_report_payload 已提示原因）、Ctrl-C 等中断也必须回滚，并告诉用户回滚结果。
            failed = _rollback_report(path, report_before, html_path, html_before)
            try:
                typer.secho(f"{_rollback_message(failed)}。", fg=typer.colors.RED, err=True)
            except OSError:
                # stderr 不可写时不能让提示失败顶替原异常（Ctrl-C 的退出语义会变）。
                logger.debug("回滚结果提示输出失败", exc_info=True)
            raise

    typer.echo(json.dumps({
        "lifted": [
            {"category": ld.category.value, "value": ld.value, "advice": ld.advice,
             "remaining_downgrades": sorted(ld.downgrades)}
            for ld in lifted
        ],
        "refused_no_anchor": [ld.value for ld in refused],
        "written": written,
        "stored_in_corpus": stored,
    }, ensure_ascii=False, indent=2))


@lead_app.command("replay")
def lead_replay(
    report: str = typer.Argument(..., help="report.json 路径（**原地**改写）。"),
    corpus: str = typer.Option("", "--corpus", help=f"样本库根目录（读恢复凭据）；默认取环境变量 {ENV_CORPUS}。"),
    dry_run: bool = typer.Option(False, "--dry-run", help="只报会做什么，不写盘。"),
) -> None:
    """把样本库里该样本的历史放行凭据重放到这份新报告上。

    ★重放的是**放行这个动作**，不是当时的档位：逐条走 lift_downgrade 重新算，所以判据链结论
      变了的新报告不会被旧档位覆盖。
    """
    warn_unredacted_agent_output("lead replay")
    corpus_root = resolve_corpus(corpus)   # 同上：统一走 corpus 的 PII 硬防线
    path = Path(report)
    raw = _load_report_payload(path)
    sha, _synthetic = _corpus.sample_identity(raw)
    # 先读账本再改报告。这里只读，失败时报告尚未改写。
    try:
        loaded_entries = load_restores(corpus_root)
    except (OSError, UnicodeError, ValueError):
        _fail(
            f"错误：样本库恢复凭据读取失败，未修改报告：{restores_path(corpus_root)}",
            1,
        )
        raise
    entries = [e for e in loaded_entries
               if str(e.get("sample_sha256", "")).strip().lower() == sha.lower()]
    if not entries:
        typer.echo(_replay_payload(sha, entries=[], results=[], lifted=0, written=[],
                                   dry_run=dry_run, note="样本库里没有该样本的凭据"))
        return

    rep, null_health = report_io.load_report_for_update(path)
    # ★每条凭据**恰好**产出一条结果，状态显式区分。消费方按工作流是 AI：只给 lifted/skipped
    #   两个列表的话，「凭据对应的线索本轮根本不存在」会落进两个列表之外（candidates>0 却
    #   两列表皆空），而「撤了一条但仍被别的来源压着」与「已完全恢复」在输出上分不开。
    results: list[dict[str, Any]] = []
    changed = 0
    for entry in entries:
        value = str(entry.get("value", ""))
        source = str(entry.get("source", ""))
        category = str(entry.get("category", "")) or None
        note = str(entry.get("note", ""))
        row: dict[str, Any] = {"category": category, "value": value, "source": source}
        if not is_revocable_source(source):
            row["status"] = "non_revocable_scope"
            results.append(row)
            continue
        matched = [ld for ld in rep.leads if _match(ld, value, category)]
        if not matched:
            row["status"] = "lead_missing"          # 本轮报告里没有这条线索（判据/样本变了）
            results.append(row)
            continue

        # ★一条凭据**恰好**一条结果：同值可能命中多条 lead（凭据没写 category 时跨类别匹配、
        #   报告里存在重复条目）。逐条 append 会让 len(results) > candidates，消费方（AI）
        #   没法把结果与凭据一一对上。故此处逐条处理、最后**聚合**成一条。
        per_lead: list[dict[str, Any]] = []
        for lead in matched:
            one: dict[str, Any] = {"category": lead.category.value, "value": lead.value}
            prior = lead.advice                     # 必须在 lift 之前取：之后 advice 已经变了
            if source not in lead.downgrades:
                one["status"] = "source_absent"     # 本轮没被该来源压着，无需放行
            elif not lift_downgrade(lead, source):
                one["status"] = "no_anchor"         # 两个锚点都不可考，算不出恢复到哪一档
            else:
                record_restore(
                    rep.meta, category=lead.category.value, value=lead.value, source=source,
                    note=note, at=_now_iso(), prior_advice=prior, new_advice=lead.advice,
                )
                changed += 1
                one["remaining_downgrades"] = sorted(lead.downgrades)
                # 撤掉一条 ≠ 档位回升：其余来源还压着时 advice 不动，这两种必须分得开。
                one["status"] = (
                    "lifted_still_suppressed" if lead.downgrades else "lifted_fully_restored"
                )
            one["advice"] = lead.advice
            per_lead.append(one)

        if len(per_lead) == 1:
            row.update(per_lead[0])
        else:
            # 歧义：一条凭据命中多条 lead。不合并成单一状态（那会掩盖其中一条没放行成功），
            # 而是给出显式的歧义状态 + 每条的明细，让消费方知道这条凭据需要人再看一眼。
            row["status"] = "ambiguous_multiple_leads"
            row["matches"] = per_lead
        results.append(row)

    written: list[str] = []
    if changed and not dry_run:
        written = report_io.write_report(rep, path, preserve_null_health=null_health)
    typer.echo(_replay_payload(sha, entries=entries, results=results, lifted=changed,
                               written=written, dry_run=dry_run))


__all__ = ["RESTORES_NAME", "lead_app", "load_restores", "restores_path", "save_restores", "upsert_restore"]
