"""探针与流量线索子命令：probe-leads、pcap-leads、config-channel、port-normalize（自 ``fxapk.cli`` 拆出）。"""

from __future__ import annotations

import importlib
import logging
from pathlib import Path
import typer
from fxapk.core.redact import safe_exception_text
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.cli as _facade_module

logger = logging.getLogger("fxapk.cli")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.cli``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.cli``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.cli")


def probe_leads_impl(
    log: Path,
    md: str,
    json_out: str,
    into: str,
    sample_sha: str,
) -> None:
    import json as _json

    from fxapk.core.redact import warn_unredacted_agent_output

    warn_unredacted_agent_output("probe-leads")

    from fxapk.dynamic import probe_ingest

    try:
        try:
            parsed_leads = probe_ingest.load_probe_log(log)
        except probe_ingest.ProbeLogLimitError as exc:
            typer.echo(f"错误：探针日志超过导入预算，未生成部分线索：{exc}", err=True)
            raise typer.Exit(code=2) from exc
        except FileNotFoundError:
            typer.echo(f"错误：找不到探针日志：{log}", err=True)
            raise typer.Exit(code=1) from None
        except OSError as exc:
            typer.echo(f"错误：读取探针日志失败：{log}（{safe_exception_text(exc)}）", err=True)
            raise typer.Exit(code=1) from exc

        leads = probe_ingest.dedup(parsed_leads)
        typer.echo(f"解析出 {len(leads)} 条去重调证线索。")

        ledger_md = probe_ingest.build_ledger_md(leads)
        if md:
            try:
                Path(md).write_text(ledger_md, encoding="utf-8")
                typer.echo(f"台账(markdown) → {md}")
            except OSError as exc:
                typer.echo(f"错误：写台账失败：{md}（{safe_exception_text(exc)}）", err=True)
                raise typer.Exit(code=1) from exc
        if json_out:
            try:
                Path(json_out).write_text(
                    _json.dumps(probe_ingest.to_ledger_dict(leads), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                typer.echo(f"台账(JSON) → {json_out}")
            except OSError as exc:
                typer.echo(f"错误：写台账 JSON 失败：{json_out}（{safe_exception_text(exc)}）", err=True)
                raise typer.Exit(code=1) from exc
        if into:
            # ★样本身份门（fail-closed）：探针日志本身不含任何样本标识（[LEAD] 行无 sha/包名），
            #   无法自证归属，只能由操作者用 --sample-sha 显式断言、再与目标报告核对。
            #   不核对就合并的后果不止"混进别人的线索"——merge_into_report_json 对命中已有
            #   (category, value) 的线索会升 confidence 到 HIGH（两源印证语义），跨样本回灌
            #   等于制造假印证。校验必须在 _warn_report_path_revision / 合并之前。
            their = _facade()._sample_id_of(into)  # 读 into 的 meta.sample_sha256，读不到返回 ""
            if not sample_sha:
                typer.echo(
                    "错误：--into 需配 --sample-sha 显式声明日志所属样本"
                    "（探针日志本身不含样本标识）。",
                    err=True,
                )
                raise typer.Exit(code=2)
            if not their or str(their) != str(sample_sha):
                typer.echo(
                    f"错误：--sample-sha 与目标报告不符（报告={their or '缺失'}）。"
                    f"探针线索只能写回同一样本的报告。",
                    err=True,
                )
                raise typer.Exit(code=2)
            _facade()._warn_report_path_revision(into)
            added = probe_ingest.merge_into_report_json(into, leads)
            typer.echo(f"已追加 {added} 条探针线索进 {into}（去重）。")
            # report.json 被改后，若同目录有 report.html 则重渲，让人读报告随台账更新。
            rerendered = _facade()._rerender_html_if_present(into)
            if rerendered:
                typer.echo(f"已重渲 HTML 报告：{rerendered}")
        if not (md or json_out or into):
            typer.echo("")
            typer.echo(ledger_md)
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] probe-leads 聚合台账异常")
        typer.echo(f"错误：聚合台账失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


#: capture 落在 pcap 旁边的 socket 快照文件名（含时间线采样）。
_SOCKET_SNAPSHOT_GLOBS = ("uid_sockets.txt", "socket_timeline.*")


def _discover_socket_snapshots(where: Path) -> list[Path]:
    """在 pcap 同目录找 socket 快照。找不到返回空列表——**绝不向上级目录递归**。

    ★不递归是有意的：往上翻可能捞到**另一次采集**的快照，把 A 次的 UID 表配到 B 次的 pcap 上，
      归因结果看着齐全、实则张冠李戴。这类错误比"没归因"严重得多——没归因只是缺信息，
      配错则是**造出一条不存在的归属**。宁可让人显式传 --uid-sockets。
    """
    try:
        found: list[Path] = []
        for pattern in _SOCKET_SNAPSHOT_GLOBS:
            found.extend(sorted(p for p in where.glob(pattern) if p.is_file()))
        return found
    except OSError:
        return []


def pcap_leads_impl(
    pcap: Path,
    md: str,
    json_out: str,
    into: str,
    uid_sockets: list[str],
    auto_uid_sockets: bool,
) -> None:
    import json as _json

    from fxapk.core.redact import warn_unredacted_agent_output

    warn_unredacted_agent_output("pcap-leads")

    try:
        from fxapk.core.models import LeadCategory
        from fxapk.dynamic import pcap_ingest

        summary = pcap_ingest.parse_pcap(str(pcap))

        # ── UID 归因：把整机 pcap 里的接入节点绑到目标 app ─────────────────
        # ★``None`` = 本次**没做** UID 归因；``{}`` = 做了、但这份 pcap 里没有可归因的远端
        #   （例如纯 DNS 采集）。两者含义相反，不能都塌成假值——下游的 "uid_attributed" 与
        #   台账抬头那句警示全靠这个区别，塌了就会出现"终端说归因了 0 个接入节点、
        #   台账却写本次未做归因"的自相矛盾。
        app_attr: dict[str, dict] | None = None
        snap_paths = [Path(p) for p in (uid_sockets or [])]
        if not snap_paths and auto_uid_sockets:
            # capture 把 pcap 与快照落在同一个目录，这是最常见的形态。
            if "::" in str(pcap):
                from fxapk.core.evidence_archive import archived_siblings

                snap_paths = archived_siblings(pcap, _SOCKET_SNAPSHOT_GLOBS)
            else:
                snap_paths = _discover_socket_snapshots(pcap.parent)
            if snap_paths:
                typer.echo(f"自动探测到 socket 快照：{', '.join(p.name for p in snap_paths)}"
                           f"（--no-uid-sockets 可关闭探测）")
        if snap_paths:
            from fxapk.dynamic import socket_attr

            table, used = socket_attr.load_socket_tables(snap_paths)
            if table is None:
                typer.echo("警告：给定的 socket 快照解析不出任何记录，本次不做 UID 归因。", err=True)
            else:
                app_attr = socket_attr.attribute_remote_endpoints(
                    pcap_ingest.remote_endpoints(summary), table
                )
                c = socket_attr.attribution_counts(app_attr)
                typer.echo(
                    f"UID 归因（来源 {'+'.join(used)}，目标 uid={table.target_uid}）："
                    f"{c['total']} 个接入节点 → confirmed {c['confirmed']} / probable {c['probable']} / "
                    f"ambiguous {c['ambiguous']} / unattributed {c['unattributed']}；"
                    f"其中 {c['target_app']} 个属目标 app"
                    + (f"，另有 {c['target_among_candidates']} 个目标也连过（歧义未定夺）"
                       if c["target_among_candidates"] else "")
                )
        else:
            typer.echo(
                "提示：未给 socket 快照 → **不做 UID 归因**。带外 pcap 抓的是整机流量，"
                "无快照时无法区分目标 app 的真后端与背景噪音；报告里这些端点将不带 "
                "target_attributed —— 那是「未归因」，不是「不属目标」。"
            )

        # ★三处产物（计数 / md 台账 / json 台账）必须与 --into 用**同一份**归因结论。
        #   此前只有 --into 传了 app_attr，于是一条命令同时带 --md --into 时，
        #   报告里已判非目标的节点，台账里仍列在调证锚点下——两份产物结论相反。
        leads = pcap_ingest.to_report_leads(summary, app_attr)
        n_ip = sum(1 for lead in leads if lead.category == LeadCategory.IP)
        n_dom = sum(1 for lead in leads if lead.category == LeadCategory.DOMAIN)
        n_unattributed = sum(1 for lead in leads if pcap_ingest.is_attribution_denied(lead))
        typer.echo(
            f"解析出 {len(summary.flows)} 条流、{n_ip} 个公网接入节点、{n_dom} 个域名、"
            f"{len(summary.dns_queries)} 条 DNS 查询。"
            + (f"其中 {n_unattributed} 条经归因判定不属于目标应用（台账已标注）。"
               if app_attr is not None and n_unattributed else "")
        )
        if getattr(summary, "parse_status", "ok") != "ok":
            typer.echo(
                f"警告：pcap 解析未成功（{summary.parse_status}：{summary.error}）——"
                "空结果**不代表零流量**，请核对文件完整性/格式后重抓。",
                err=True,
            )
        elif not summary.flows and not summary.dns_queries:
            typer.echo("提示：没解析出流量——确认是 pcap/pcapng、且为 Ethernet/RAW/Linux-SLL 链路（pcapng 也支持）。")

        ledger = pcap_ingest.build_ledger_md(summary, app_attr)
        if md:
            try:
                Path(md).write_text(ledger, encoding="utf-8")
                typer.echo(f"台账(markdown) → {md}")
            except OSError as exc:
                typer.echo(f"错误：写台账失败：{md}（{safe_exception_text(exc)}）", err=True)
                raise typer.Exit(code=1) from exc
        if json_out:
            try:
                Path(json_out).write_text(
                    _json.dumps(pcap_ingest.to_ledger_dict(summary, app_attr), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                typer.echo(f"台账(JSON) → {json_out}")
            except OSError as exc:
                typer.echo(f"错误：写台账 JSON 失败：{json_out}（{safe_exception_text(exc)}）", err=True)
                raise typer.Exit(code=1) from exc
        if into:
            _facade()._warn_report_path_revision(into)
            added = pcap_ingest.merge_into_report_json(into, summary, app_attr)
            typer.echo(f"已追加 {added} 条带外线索进 {into}（去重）。")
            # report.json 被改后，若同目录有 report.html 则重渲，让人读报告随台账更新。
            rerendered = _facade()._rerender_html_if_present(into)
            if rerendered:
                typer.echo(f"已重渲 HTML 报告：{rerendered}")
        if not (md or json_out or into):
            typer.echo("")
            typer.echo(ledger)
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] pcap-leads 聚合台账异常")
        typer.echo(f"错误：聚合台账失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


def config_channel_cmd_impl(
    prefix: str,
    domain: str,
    path: str,
    day: str,
    back: int,
    fwd: int,
) -> None:
    from datetime import date as _date

    from fxapk.config.algo_channel import date_window, md5_date_subdomains

    try:
        center = _date.fromisoformat(day.strip()) if day.strip() else _date.today()
    except ValueError:
        typer.echo(f"错误：--date 格式应为 YYYY-MM-DD：{day!r}", err=True)
        raise typer.Exit(code=2) from None
    days = date_window(center, back=back, fwd=fwd)
    candidates = md5_date_subdomains(prefix, domain, days, path=path)
    _facade()._echo_pretty_json(
        {"center": center.isoformat(), "count": len(candidates), "candidates": candidates}
    )


def _config_probe_evidence_key(evidence: dict) -> tuple:
    """Exact observation identity for this merge; provenance/locator order is immaterial."""
    import json

    return (
        evidence.get("source"), evidence.get("location"), evidence.get("snippet"),
        evidence.get("scope"), evidence.get("observed_at"),
        json.dumps(evidence.get("provenance") or {}, sort_keys=True),
        json.dumps(evidence.get("locator") or {}, sort_keys=True),
    )


def port_normalize_cmd_impl(
    declared_path: str,
    report_path: str,
    observed_path: str,
    min_support: int,
) -> None:
    from pathlib import Path as _Path

    from fxapk.config.port_norm import (
        build_pairs,
        infer_port_transform,
        observed_ports_from_report,
    )

    from fxapk.core.json_io import SMALL_JSON_MAX_BYTES, load_json_file

    def _load(path: str, what: str) -> object:
        try:
            return load_json_file(_Path(path), limit=SMALL_JSON_MAX_BYTES)
        except Exception as exc:  # noqa: BLE001 — CLI 边界：坏输入give 明确退出码
            typer.echo(f"错误：读取{what}失败（{path}）：{safe_exception_text(exc)}", err=True)
            raise typer.Exit(code=2) from None

    raw_declared = _load(declared_path, "--declared")
    declared: dict[str, int] = {}
    if isinstance(raw_declared, dict):
        declared = {str(k): v for k, v in raw_declared.items() if isinstance(v, int)}
    elif isinstance(raw_declared, list):
        for item in raw_declared:
            if isinstance(item, dict) and isinstance(item.get("port"), int):
                declared[str(item.get("ip") or "")] = item["port"]
    if not declared:
        typer.echo('错误：--declared 应为 {"IP": 端口} 或 [{"ip":…,"port":…}]，且端口为整数。', err=True)
        raise typer.Exit(code=2)

    if observed_path:
        raw_obs = _load(observed_path, "--observed")
        observed = {
            str(k): {p for p in v if isinstance(p, int)}
            for k, v in (raw_obs or {}).items()
            if isinstance(v, list)
        } if isinstance(raw_obs, dict) else {}
    elif report_path:
        observed = observed_ports_from_report(_load(report_path, "--report"))
    else:
        typer.echo("错误：须给 --report 或 --observed 之一（实测端口来源）。", err=True)
        raise typer.Exit(code=2)

    pairs, ambiguous, unmatched = build_pairs(declared, observed)
    res = infer_port_transform(pairs, min_support=min_support)
    best = res.best
    _facade()._echo_pretty_json({
        "pair_count": len(res.pairs),
        "degenerate": res.degenerate,
        "degenerate_reason": res.degenerate_reason,
        "ambiguous_ips": ambiguous,
        "unmatched_ips": unmatched,
        "notes": res.notes,
        "confirmed": None if best is None else {
            "form": best.form, "constant": best.constant,
            "formula": best.formula, "support": best.support_count,
        },
        "candidates": [
            {
                "form": c.form, "constant": c.constant, "formula": c.formula,
                "support": c.support_count, "contradicted": len(c.contradicted),
                "confirmed": c.confirmed,
            }
            for c in res.candidates
        ],
    })
