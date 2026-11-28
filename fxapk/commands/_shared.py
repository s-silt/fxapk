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
from pathlib import Path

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


def _write_reports(report: Report, out_dir: Path, formats: list[str], base: str) -> ReportDelivery:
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
            from fxapk.report import pdf as report_pdf

            html_source = str(html_path) if ("html" in formats and html_path.is_file()) else None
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

    _write_sha256_sidecar(out_dir, base, written_paths)
    return ReportDelivery(tuple(formats), tuple(written), tuple(failed), tuple(skipped))


def _write_sha256_sidecar(out_dir: Path, base: str, products: list[Path]) -> None:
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
        sidecar.write_text("\n".join(lines) + "\n", encoding="utf-8")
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
