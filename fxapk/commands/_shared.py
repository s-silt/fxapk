"""``analyze`` 与 ``analyze-web`` 共用的报告出口：``--fmt`` 解析、报告写出、``.sha256`` 旁文件、
交付失败退出码与线索摘要打印。

为什么单独成模块：这几项是两条命令的**同一份契约**（文件名 / 格式 / 旁文件 / 退出码），各写一份
必然漂移；此前 ``commands/web.py`` 只能在函数体内反向 import ``fxapk.cli`` 取用。放进不依赖
``fxapk.cli`` 的底座后，两侧都单向 import 本模块，从结构上去掉反向依赖。
（``fxapk.cli`` 仍 re-export 这些名字，``cli._write_reports`` 等既有用法与 patch 点不变。）

★ monkeypatch 打哪里：``cli.analyze`` 等 cli 命令按 cli 模块全局名解析，patch ``fxapk.cli.<名>``；
  ``analyze-web`` 按 ``fxapk.commands.web.<名>`` 解析；``_write_reports`` 内部调用的
  ``_write_sha256_sidecar`` 按本模块解析，patch ``fxapk.commands._shared._write_sha256_sidecar``。
"""

from __future__ import annotations

import logging
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

import typer

from fxapk.core.models import LeadCategory, Report
from fxapk.core.report_delivery import ReportDelivery

# 沿用搬移前的 logger 名：日志格式带 %(name)s，报告写出失败的日志行与搬移前逐字一致。
logger = logging.getLogger("fxapk.cli")

# 合法输出格式（--fmt）。全非法时回退而非静默产出零报告。
_VALID_FORMATS = ("html", "json", "pdf")


def _parse_formats(fmt: str) -> list[str]:
    """解析 ``--fmt`` 逗号串为合法格式列表。

    无法识别的格式会告警并忽略；**全部非法 → 回退 ['html','json'] 并告警**，绝不让"格式参数
    全填错"静默产出零报告却 exit 0（调证场景最怕"以为出了报告其实没有"）。
    """
    requested = [f.strip().lower() for f in fmt.split(",") if f.strip()]
    formats = [f for f in requested if f in _VALID_FORMATS]
    invalid = [f for f in requested if f not in _VALID_FORMATS]
    if invalid:
        typer.echo(
            f"忽略无法识别的输出格式：{'、'.join(invalid)}（合法：{', '.join(_VALID_FORMATS)}）",
            err=True,
        )
    if not formats:
        typer.echo("未指定任何合法输出格式，回退为 html,json。", err=True)
        formats = ["html", "json"]
    return formats


def _exit_if_report_delivery_failed(delivery: object) -> None:
    """必需 json/html 失败，或请求了输出但一份都没写成 → 退出码 1。

    先于 analyze 的 strict 3/4 和 auto 的闭环 5/6。可选 PDF 缺工具只记 skipped，
    不单独把已写成的 canonical JSON 判失败。返回值不是写出结果时不在这里猜成功。
    """
    if not isinstance(delivery, ReportDelivery) or not delivery.blocks_success():
        return
    failed = ",".join(delivery.failed) if delivery.failed else "无成功产物"
    typer.echo(f"必需报告写出失败：{failed}", err=True)
    raise typer.Exit(code=1)


def _write_reports(
    report: Report,
    out_dir: Path,
    formats: list[str],
    base: str,
    *,
    exclusive: bool = False,
    accepted_json_sink: list[tuple[dict[str, Any], bytes]] | None = None,
) -> ReportDelivery:
    """按 formats 写出报告，文件名用 ``base``（APK 名去后缀）：``<base>.{json,html,pdf}``。

    report.html / report.json 由其它 agent 实现。``runtime_report.json`` 不在此处写
    （那是 capture 的独立契约名）。

    写完后只对本次成功产物算 sha256，落 ``<base>.sha256`` 旁文件。失败格式留在回执里，
    目录中已有的旧文件不算这次成功。PDF 缺工具记 skipped，不与 JSON 失败混成一类。
    """
    written_paths: list[Path] = []
    written: list[str] = []
    failed: list[str] = []
    skipped: list[str] = []

    if "json" in formats:
        path = out_dir / f"{base}.json"
        try:
            from fxapk.report import json as report_json

            if exclusive:
                import json as _json

                from fxapk.core.atomic import atomic_create_bytes

                payload = report_json.to_dict(report)
                raw_bytes = _json.dumps(
                    payload, ensure_ascii=False, indent=2, allow_nan=False
                ).encode("utf-8")
                if not atomic_create_bytes(path, raw_bytes):
                    typer.echo(f"未写出 JSON 报告：{path} 已存在，未覆盖。", err=True)
                    failed.append("json")
                else:
                    if accepted_json_sink is not None:
                        accepted_json_sink.append((payload, raw_bytes))
                    written_paths.append(path)
                    written.append("json")
                    typer.echo(f"已写出 JSON 报告：{path}")
            else:
                report_json.dump(report, str(path))
                written_paths.append(path)
                written.append("json")
                typer.echo(f"已写出 JSON 报告：{path}")
        except Exception:
            logger.exception("写出 JSON 报告失败（report.json 模块可能尚未就绪）")
            failed.append("json")

    html_path = out_dir / f"{base}.html"
    if "html" in formats:
        try:
            if exclusive:
                if _path_exists_lstat(html_path):
                    typer.echo(f"未写出 HTML 报告：{html_path} 已存在，未覆盖。", err=True)
                    failed.append("html")
                else:
                    from fxapk.core.atomic import atomic_create_bytes
                    from fxapk.report import html as report_html

                    with tempfile.TemporaryDirectory(prefix="fxapk-html-") as stage_dir:
                        staged_html = Path(stage_dir) / html_path.name
                        report_html.render(report, str(staged_html))
                        html_bytes = staged_html.read_bytes()
                    if not atomic_create_bytes(html_path, html_bytes):
                        typer.echo(f"未写出 HTML 报告：{html_path} 已存在，未覆盖。", err=True)
                        failed.append("html")
                    else:
                        written_paths.append(html_path)
                        written.append("html")
                        typer.echo(f"已写出 HTML 报告：{html_path}")
            else:
                from fxapk.report import html as report_html

                report_html.render(report, str(html_path))
                written_paths.append(html_path)
                written.append("html")
                typer.echo(f"已写出 HTML 报告：{html_path}")
        except Exception:
            logger.exception("写出 HTML 报告失败（report.html 模块可能尚未就绪）")
            failed.append("html")

    if "pdf" in formats:
        # PDF 派生自 HTML：html 已写则复用，否则 pdf.render 内部渲临时 HTML 再转。
        path = out_dir / f"{base}.pdf"
        try:
            if exclusive:
                if _path_exists_lstat(path):
                    typer.echo(f"未写出 PDF 报告：{path} 已存在，未覆盖。", err=True)
                    skipped.append("pdf")
                else:
                    from fxapk.core.atomic import atomic_create_bytes
                    from fxapk.report import pdf as report_pdf

                    html_source = (
                        str(html_path) if ("html" in written and html_path.is_file()) else None
                    )
                    with tempfile.TemporaryDirectory(prefix="fxapk-pdf-") as stage_dir:
                        staged_pdf = Path(stage_dir) / path.name
                        rendered = report_pdf.render(
                            report, str(staged_pdf), html_source=html_source
                        )
                        pdf_bytes = (
                            staged_pdf.read_bytes()
                            if (rendered and staged_pdf.is_file())
                            else None
                        )
                    if pdf_bytes is not None:
                        if not atomic_create_bytes(path, pdf_bytes):
                            typer.echo(f"未写出 PDF 报告：{path} 已存在，未覆盖。", err=True)
                            skipped.append("pdf")
                        else:
                            written_paths.append(path)
                            written.append("pdf")
                            typer.echo(f"已写出 PDF 报告：{path}")
                    else:
                        skipped.append("pdf")
                        typer.echo(
                            "PDF 导出跳过：未找到 Chrome/Edge/Chromium 或转换失败（详见日志）；"
                            "HTML/JSON 不受影响。"
                        )
            else:
                from fxapk.report import pdf as report_pdf

                html_source = (
                    str(html_path) if ("html" in formats and html_path.is_file()) else None
                )
                if report_pdf.render(report, str(path), html_source=html_source):
                    written_paths.append(path)
                    written.append("pdf")
                    typer.echo(f"已写出 PDF 报告：{path}")
                else:
                    skipped.append("pdf")
                    typer.echo(
                        "PDF 导出跳过：未找到 Chrome/Edge/Chromium 或转换失败（详见日志）；"
                        "HTML/JSON 不受影响。"
                    )
        except Exception:
            logger.exception("写出 PDF 报告失败")
            skipped.append("pdf")

    if exclusive:
        _write_sha256_sidecar(out_dir, base, written_paths, exclusive=True)
    else:
        _write_sha256_sidecar(out_dir, base, written_paths)
    return ReportDelivery(tuple(formats), tuple(written), tuple(failed), tuple(skipped))


def _write_sha256_sidecar(
    out_dir: Path,
    base: str,
    products: list[Path],
    *,
    exclusive: bool = False,
) -> None:
    """对每个报告产物算 sha256，落 ``<base>.sha256`` 旁文件（sha256sum 风格：``<hash>  <文件名>``）。

    工具产物自证：供调证人员 / 复核方用 sha256sum 校验报告未被篡改，**不替代司法鉴定机构的
    证据保全**。算 hash / 写旁文件全包 try/except——失败只 logging，绝不影响已产出的报告。
    """
    if not products:
        return
    try:
        import hashlib

        lines: list[str] = []
        for path in products:
            if not path.is_file():
                continue
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda f=f: f.read(1 << 20), b""):
                    h.update(chunk)
            # sha256sum 风格：哈希 + 两个空格 + 文件名（旁文件与产物同目录，用 name 即可）。
            lines.append(f"{h.hexdigest()}  {path.name}")
        if not lines:
            return
        sidecar = out_dir / f"{base}.sha256"
        content = "\n".join(lines) + "\n"
        if exclusive:
            from fxapk.core.atomic import atomic_create_bytes

            if not atomic_create_bytes(sidecar, content.encode("utf-8")):
                typer.echo(f"未写出完整性校验旁文件：{sidecar} 已存在，未覆盖。", err=True)
                return
        else:
            sidecar.write_text(content, encoding="utf-8")
        typer.echo(f"已写出完整性校验旁文件：{sidecar}")
    except Exception:
        logger.exception("[cli] 写出 .sha256 旁文件失败（已忽略，不影响报告产出）")


def _print_summary(report: Report) -> None:
    """打印线索数量摘要。"""
    typer.echo("")
    typer.echo("===== 线索摘要 =====")
    typer.echo(f"端点总数：{len(report.endpoints)}")
    typer.echo(f"技术发现：{len(report.findings)}")
    typer.echo(f"线索总数：{len(report.leads)}")

    by_cat: dict[str, int] = {}
    for lead in report.leads:
        cat = lead.category.value if isinstance(lead.category, LeadCategory) else str(lead.category)
        by_cat[cat] = by_cat.get(cat, 0) + 1
    for cat in sorted(by_cat):
        typer.echo(f"  {cat}: {by_cat[cat]}")

    ran = sum(1 for s in report.analyzer_status if s.get("status") == "ran")
    skipped = sum(1 for s in report.analyzer_status if s.get("status") == "skipped")
    errored = sum(1 for s in report.analyzer_status if s.get("status") == "error")
    typer.echo(f"分析器：ran={ran} skipped={skipped} error={errored}")


def _is_symlink_or_junction(path: Path) -> bool:
    """判断路径是否为符号链接或 Windows 目录联接（reparse point）；无法安全判定时保守返回 True。"""
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if isjunction(path):
                return True
        except OSError:
            return True
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(st, "st_file_attributes", 0) & reparse_flag))


def _path_exists_lstat(path: Path) -> bool:
    """用 lstat 检查路径是否已存在（含悬空符号链接）；出错时保守视为存在。"""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


_OFFLINE_PUBLISH_LOCK_NAME = ".fxapk-offline-publish.lock"


def _acquire_offline_single_run_lock(out_dir: Path) -> tuple[Path | None, str | None]:
    """为离线静态 analyze 获取输出目录级独占发布锁（原子 mkdir）。

    返回 ``(lock_dir, None)`` 表示已获取锁，调用方必须在 finally 中释放；
    返回 ``(None, 错误说明)`` 表示未获取锁（竞争、权限不足或路径异常），调用方不得释放。
    """
    if _is_symlink_or_junction(out_dir):
        return None, f"输出目录 {out_dir} 是符号链接或目录联接，已拒绝以免混入外部路径。"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        logger.warning("[cli] 创建离线输出目录失败：%s", out_dir)
        return None, f"无法创建输出目录 {out_dir}（权限不足或路径不可写），已拒绝写出。"
    if _is_symlink_or_junction(out_dir):
        return None, f"输出目录 {out_dir} 是符号链接或目录联接，已拒绝以免混入外部路径。"

    lock_dir = out_dir / _OFFLINE_PUBLISH_LOCK_NAME
    try:
        os.mkdir(lock_dir, 0o700)
    except FileExistsError:
        return (
            None,
            f"输出目录 {out_dir} 正在被另一离线分析占用，离线单次分析拒绝在同目录混写，"
            "请改用新的 --out 目录。",
        )
    except OSError:
        logger.warning("[cli] 创建离线输出目录锁失败：%s", lock_dir)
        return None, f"无法锁定输出目录 {out_dir}（权限不足或文件系统拒绝），已拒绝写出。"
    return lock_dir, None


def _release_offline_single_run_lock(lock_dir: Path) -> None:
    """释放已获取的离线输出目录独占锁；仅删除空锁目录，不触碰任何报告产物。"""
    try:
        os.rmdir(lock_dir)
    except OSError:
        logger.warning("[cli] 释放离线输出目录锁失败：%s", lock_dir)


def _check_offline_single_run_out_dir(
    out_dir: Path,
    formats: list[str],
    base: str,
) -> str | None:
    """离线静态 analyze 写盘前预检：拒绝符号链接/非目录或已含单次运行产物的目录。

    返回 None 表示可继续；返回非空中文说明表示应提前拒绝、不覆写任何文件。
    """
    if _is_symlink_or_junction(out_dir):
        return f"输出目录 {out_dir} 是符号链接或目录联接，已拒绝以免混入外部路径。"
    try:
        st = os.lstat(out_dir)
    except FileNotFoundError:
        return None
    except OSError:
        return f"无法安全检查输出目录 {out_dir}，已拒绝写出。"

    if not stat.S_ISDIR(st.st_mode):
        return f"输出路径 {out_dir} 已存在且不是目录，已拒绝覆盖。"

    reserved: list[Path] = [
        out_dir / "digest.json",
        out_dir / "provider-plan.json",
        out_dir / "letters",
        out_dir / f"{base}.sha256",
        *(out_dir / f"{base}.{fmt_name}" for fmt_name in formats),
    ]
    existing = [p.name for p in reserved if _path_exists_lstat(p)]
    if existing:
        names = ", ".join(dict.fromkeys(existing))
        return (
            f"输出目录 {out_dir} 已存在先前运行产物（{names}）；"
            "离线单次分析拒绝在同目录混写或覆盖，请改用新的 --out 目录。"
        )
    return None


def _publish_letter_drafts(drafts: list[dict[str, object]], letters_dir: Path) -> bool:
    """以独占建目录 + 不覆盖方式写出整组调证文书草稿与索引；任何缺口都不写新索引。"""
    from fxapk.core.atomic import AtomicCreateUnsupportedError, atomic_create_bytes
    from fxapk.report import letters as report_letters

    if _is_symlink_or_junction(letters_dir):
        typer.echo(f"未写出调证文书草稿：{letters_dir} 是符号链接或目录联接，已跳过。", err=True)
        return False

    try:
        os.mkdir(letters_dir, 0o700)
    except FileExistsError:
        typer.echo(
            f"未写出调证文书草稿：{letters_dir} 已存在，拒绝混入既有目录或生成陈旧索引。",
            err=True,
        )
        return False
    except OSError:
        typer.echo(f"未写出调证文书草稿：无法安全创建 {letters_dir}，已跳过。", err=True)
        return False

    planned: list[tuple[str, Path, bytes, str, str]] = []
    used_names: set[str] = set()
    for letter in drafts:
        category = report_letters._safe_filename(
            report_letters._str_or_empty(letter.get("category")), fallback="LEAD"
        )
        target = report_letters._str_or_empty(letter.get("target"))
        stem = f"{category}_{report_letters._safe_filename(target)}"
        name = stem
        seq = 1
        while name in used_names:
            seq += 1
            name = f"{stem}-{seq}"
        used_names.add(name)

        filename = f"{name}.md"
        file_path = letters_dir / filename
        body = report_letters._str_or_empty(letter.get("body_md")).encode("utf-8")
        recipient = report_letters._str_or_empty(letter.get("recipient"))
        planned.append((filename, file_path, body, target, recipient))

    published_entries: list[str] = []
    for filename, file_path, body, target, recipient in planned:
        try:
            created = atomic_create_bytes(file_path, body)
        except (AtomicCreateUnsupportedError, OSError):
            logger.warning("[cli] 写出调证文书草稿失败：%s", file_path)
            typer.echo(f"未写出调证文书草稿：{file_path} 写出失败，已中止索引生成。", err=True)
            return False
        if not created:
            typer.echo(f"未写出调证文书草稿：{file_path} 已存在，未覆盖，已中止索引生成。", err=True)
            return False
        published_entries.append(
            f"- [{report_letters._md_safe(target)}]({filename}) — 受文机关（候选）："
            f"{report_letters._md_safe(recipient)}"
        )

    if len(published_entries) != len(planned):
        return False

    index_path = letters_dir / "index.md"
    index_lines: list[str] = [
        f"> {report_letters.DISCLAIMER}",
        "",
        "# 调证 / 协查文书索引",
        "",
        f"共 {len(published_entries)} 份文书草稿。",
        "",
        *published_entries,
        "",
    ]
    index_data = ("\n".join(index_lines).rstrip() + "\n").encode("utf-8")
    try:
        if not atomic_create_bytes(index_path, index_data):
            typer.echo(f"未写出调证文书索引：{index_path} 已存在，未覆盖。", err=True)
            return False
    except (AtomicCreateUnsupportedError, OSError):
        logger.warning("[cli] 写出调证文书索引失败：%s", index_path)
        typer.echo(f"未写出调证文书索引：{index_path} 写出失败。", err=True)
        return False
    return True


def _publish_offline_local_artifacts(
    report: Report,
    out_dir: Path,
    *,
    accepted_report_dict: dict[str, Any] | None = None,
    accepted_report_bytes: bytes | None = None,
) -> bool:
    """离线静态 analyze 成功后，基于同一份已验收报告字节本地发布摘要、核验清单与合格文书草稿。

    全部使用 create-only 原子发布，绝不覆盖已有文件，不发起任何网络请求或设备动作。
    任一必需产物写出失败即返回 False，调用方不得声明完整成功。
    """
    import json

    from fxapk.core.atomic import AtomicCreateUnsupportedError, atomic_create_bytes
    from fxapk.core.closure.layers import assemble_target_closure
    from fxapk.core.closure.targets import _select_targets_with_stats
    from fxapk.core.integrity import sha256_hex
    from fxapk.core.provider_review import MAX_TARGETS, build_provider_review_plan
    from fxapk.core.report_io import report_from_dict
    from fxapk.report import letters as report_letters
    from fxapk.report.digest import build_digest
    from fxapk.report.json import to_dict

    if _is_symlink_or_junction(out_dir):
        typer.echo(f"未写出离线产物：{out_dir} 是符号链接或目录联接，已跳过。", err=True)
        return False

    report_dict = accepted_report_dict if accepted_report_dict is not None else to_dict(report)
    all_ok = True

    digest_path = out_dir / "digest.json"
    digest_payload = build_digest(report_dict, redact=True)
    digest_data = (
        json.dumps(digest_payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    ).encode("utf-8")
    try:
        if not atomic_create_bytes(digest_path, digest_data):
            typer.echo(f"未写出本次摘要：{digest_path} 已存在，未覆盖。", err=True)
            all_ok = False
    except (AtomicCreateUnsupportedError, OSError):
        logger.warning("[cli] 写出离线摘要失败：%s", digest_path)
        typer.echo(f"未写出本次摘要：{digest_path} 写出失败。", err=True)
        all_ok = False

    if accepted_report_bytes is not None:
        try:
            accepted_report = report_from_dict(report_dict)
            targets, selection = _select_targets_with_stats(accepted_report, MAX_TARGETS)
            plan = build_provider_review_plan(
                [assemble_target_closure(endpoint) for endpoint in targets],
                evidence_values="omit",
                max_targets=MAX_TARGETS,
            )
            plan["source_report_sha256"] = sha256_hex(accepted_report_bytes)
            plan["target_selection"] = {
                key: value
                for key, value in selection.items()
                if isinstance(value, int) and not isinstance(value, bool)
            }
            plan["truncated"] = bool(plan["truncated"] or selection.get("truncated"))
            plan_path = out_dir / "provider-plan.json"
            plan_data = (
                json.dumps(plan, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
            ).encode("utf-8")
            if not atomic_create_bytes(plan_path, plan_data):
                typer.echo(f"未写出服务商核验清单：{plan_path} 已存在，未覆盖。", err=True)
                all_ok = False
        except (
            AtomicCreateUnsupportedError,
            OSError,
            ValueError,
            TypeError,
            OverflowError,
            RecursionError,
        ):
            logger.warning("[cli] 写出自动服务商核验清单失败：%s", out_dir / "provider-plan.json")
            typer.echo("未写出服务商核验清单：生成或写出失败。", err=True)
            all_ok = False

    drafts = report_letters.build_letters(report_dict)
    if drafts:
        if not _publish_letter_drafts(drafts, out_dir / "letters"):
            all_ok = False

    return all_ok
