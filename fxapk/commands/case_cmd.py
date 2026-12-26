"""报告消费子命令：diff、jsonl、export、digest、letters（自 ``fxapk.cli`` 拆出）。"""

from __future__ import annotations

import importlib
import logging
from pathlib import Path
from typing import Any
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


def diff_impl(
    old: Path,
    new: Path,
    online: bool,
    report_details: bool,
    jadx_cache_root: Path | None,
    jadx_index_old: str | None,
    jadx_index_new: str | None,
) -> None:
    import hashlib as _hashlib
    import re as _re

    from fxapk.core.redact import warn_unredacted_agent_output

    # 全部结构参数校验在读操作数**之前**：index 组合下 APK 不能进入 _report_dict_for
    # 的分析分支，key 也不能在语法不合法时触碰文件系统。
    index_args = (jadx_cache_root, jadx_index_old, jadx_index_new)
    has_any_index_arg = any(value is not None for value in index_args)
    if has_any_index_arg and not all(value is not None for value in index_args):
        typer.echo(
            "错误：--jadx-cache-root、--jadx-index-old、--jadx-index-new 必须同时提供。",
            err=True,
        )
        raise typer.Exit(code=2)
    if has_any_index_arg:
        if any(path.suffix.lower() != ".json" or path.is_dir() for path in (old, new)):
            typer.echo(
                "错误：提供 jadx 索引参数时，两个操作数必须是 report.json。", err=True
            )
            raise typer.Exit(code=2)
        key_pattern = _re.compile(r"^[0-9a-f]{64}$")
        assert isinstance(jadx_index_old, str) and isinstance(jadx_index_new, str)
        if not key_pattern.fullmatch(jadx_index_old):
            typer.echo("错误：--jadx-index-old 必须是 64 位小写十六进制 key。", err=True)
            raise typer.Exit(code=2)
        if not key_pattern.fullmatch(jadx_index_new):
            typer.echo("错误：--jadx-index-new 必须是 64 位小写十六进制 key。", err=True)
            raise typer.Exit(code=2)

    warn_unredacted_agent_output("diff")

    from fxapk.core.diff import diff_reports, report_package_identity

    old_dict = _facade()._report_dict_for(old, online=online)
    new_dict = _facade()._report_dict_for(new, online=online)
    output = diff_reports(old_dict, new_dict)
    old_identity = report_package_identity(old_dict)
    new_identity = report_package_identity(new_dict)
    identity_states = (old_identity.state, new_identity.state)
    if "conflict" in identity_states:
        typer.echo(
            "⚠ 报告的应用包名记录冲突。差异仅代表报告内容，不能当作同一应用的版本变化。",
            err=True,
        )
    elif "invalid" in identity_states and (old_identity.has_valid_alias or new_identity.has_valid_alias):
        typer.echo(
            "⚠ 报告的应用包名记录不可用。差异仅代表报告内容，不能当作同一应用的版本变化。",
            err=True,
        )
    elif old_identity.name is not None and new_identity.name is not None and old_identity.name != new_identity.name:
        typer.echo(
            "⚠ 两份报告记录的应用包名不同。差异仅代表报告内容，不能当作同一应用的版本变化。",
            err=True,
        )
    if report_details:
        from fxapk.core.visibility import java_coverage_observation

        output["coverage_observations"] = {"java": {
            "old": java_coverage_observation(old_dict),
            "new": java_coverage_observation(new_dict),
        }}
    else:
        output.pop("manifest_declarations")
        output.pop("analysis_notes")

    if has_any_index_arg:
        assert isinstance(jadx_cache_root, Path)
        assert isinstance(jadx_index_old, str) and isinstance(jadx_index_new, str)

        from fxapk.core.jadx_index import (
            CacheMiss,
            CacheUnavailable,
            JadxIndexError,
            JadxIndexStore,
            LoadedIndex,
        )
        from fxapk.core.jadx_structure_diff import diff_index_structure
        from fxapk.core.structure_diff_report import project_structure_diff

        class _IndexUnavailable(Exception):
            """内部控制流异常；异常文本绝不直接进 JSON。"""

            def __init__(self, reason: str) -> None:
                super().__init__(reason)
                self.reason = reason

        def _stable_reason(value: object) -> str:
            """把缓存/异常原因收敛为不泄露路径与异常文本的稳定 code。"""
            if not isinstance(value, str):
                return "index_unavailable"
            lowered = value.lower()
            if _re.fullmatch(r"[a-z][a-z0-9_]{0,63}", lowered):
                return lowered
            return "index_unavailable"

        def _manifest_digest(index_key: str) -> str:
            """读 cache 内 canonical manifest 字节算 digest（cache root 是信任边界，
            不是真实性证据——输出只带 digest，绝不带路径或"官方"语义）。"""
            from fxapk.core.json_io import SMALL_JSON_MAX_BYTES, read_bytes_bounded

            manifest_path = jadx_cache_root / index_key / "manifest.json"
            manifest_bytes = read_bytes_bounded(manifest_path, SMALL_JSON_MAX_BYTES)
            return "sha256:" + _hashlib.sha256(manifest_bytes).hexdigest()

        def _load_one(index_key: str) -> LoadedIndex:
            store = JadxIndexStore(jadx_cache_root)
            loaded = store.load_index(index_key)
            if isinstance(loaded, (CacheMiss, CacheUnavailable)):
                raise _IndexUnavailable(_stable_reason(loaded.reason))
            if not isinstance(loaded, LoadedIndex):
                raise _IndexUnavailable("index_unavailable")
            return loaded

        structure_section: dict[str, object]
        try:
            old_index = _load_one(jadx_index_old)
            new_index = _load_one(jadx_index_new)
            old_manifest_digest = _manifest_digest(jadx_index_old)
            new_manifest_digest = _manifest_digest(jadx_index_new)
            structural_diff = diff_index_structure(old_index, new_index)
            structure_section = project_structure_diff(
                structural_diff,
                left_index_key=jadx_index_old,
                right_index_key=jadx_index_new,
                left_manifest_digest=old_manifest_digest,
                right_manifest_digest=new_manifest_digest,
            )
        except _IndexUnavailable as exc:
            structure_section = {"status": "unavailable", "reason": exc.reason}
        except JadxIndexError as exc:
            structure_section = {
                "status": "unavailable",
                "reason": _stable_reason(exc.code),
            }
        except Exception:  # noqa: BLE001 — 结构索引失败必须 fail-open
            logger.exception("[diff] 结构 diff 分支异常（fail-open）")
            structure_section = {"status": "unavailable", "reason": "index_unavailable"}
        output["structure_diff"] = structure_section

    _facade()._echo_pretty_json(output)


def jsonl_impl(
    report: Path,
) -> None:
    from fxapk.core.redact import warn_unredacted_agent_output

    warn_unredacted_agent_output("jsonl")
    import json as _json

    from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file
    from fxapk.core.jsonl import report_to_events

    try:
        # parse_constant：NaN/Infinity → None，保证每行输出严格合法 JSON（见 _report_dict_for）。
        data = load_json_file(
            report, limit=REPORT_JSON_MAX_BYTES, parse_constant=lambda _c: None
        )
    except Exception as exc:  # noqa: BLE001 — 坏 JSON → 友好报错而非 traceback
        typer.echo(f"错误：无法读取报告 JSON：{report}（{safe_exception_text(exc)}）", err=True)
        raise typer.Exit(code=3) from exc
    for event in report_to_events(data):
        typer.echo(_json.dumps(event, ensure_ascii=False))


def _read_report_json(
    path: Path, *, digest_hints: bool = False, read_error: str = "读取报告文件失败",
) -> Any:
    """保留读取与解析两阶段的错误口径；export 和 capture-plan 容忍非对象。"""
    from fxapk.core.json_io import (
        REPORT_JSON_MAX_BYTES,
        BoundedJsonError,
        loads_bounded,
        read_text_bounded,
    )

    try:
        raw = read_text_bounded(path, REPORT_JSON_MAX_BYTES)
    except FileNotFoundError:
        message = f"错误：找不到报告文件：{path}"
        if digest_hints:
            message += "。下一步（离线）：请核对 report.json 路径，或先运行 `fxapk analyze <apk> --offline --out <dir>` 生成报告。"
        typer.echo(message, err=True)
        raise typer.Exit(code=1) from None
    except (BoundedJsonError, OSError) as exc:
        typer.echo(f"错误：{read_error}：{path}（{safe_exception_text(exc)}）", err=True)
        raise typer.Exit(code=1) from exc

    try:
        return loads_bounded(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        message = f"错误：报告 JSON 解析失败：{path}（{safe_exception_text(exc)}）"
        if digest_hints:
            message += (
                "。下一步（离线）：请检查报告文件是否为完整的 UTF-8 JSON，"
                "或重新运行 `fxapk analyze <apk> --offline --out <dir>` 生成报告。"
            )
        typer.echo(message, err=True)
        raise typer.Exit(code=1) from exc


def _read_report_object(path: Path, *, digest_hints: bool = False) -> dict[str, Any]:
    """digest 和 letters 只接受对象，校验通过才显示修订提示。"""
    report = _read_report_json(path, digest_hints=digest_hints)
    if not isinstance(report, dict):
        typer.echo(
            "错误：报告 JSON 必须为对象。"
            "下一步（离线）：请传入 fxapk 产出的顶层 JSON 对象报告，或重新运行 `fxapk analyze <apk> --offline --out <dir>` 生成报告。",
            err=True,
        )
        raise typer.Exit(code=1)

    _facade()._warn_report_revision(report)
    return report


def export_impl(
    report_json: Path,
    out: str,
    only_investigate: bool,
) -> None:
    try:
        report = _read_report_json(report_json)

        from fxapk.report import ioc

        rows = ioc.leads_to_ioc_rows(report, only_investigate=only_investigate)

        # 默认 out = 与 report.json 同目录的 <base>.ioc.csv（base = 去掉 .json 后缀的名）。
        out_path = Path(out) if out else report_json.with_suffix("").with_suffix(".ioc.csv")
        if out_path.parent and not out_path.parent.exists():
            out_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            ioc.write_csv(rows, str(out_path))
        except OSError as exc:
            typer.echo(f"错误：写出 CSV 失败：{out_path}（{safe_exception_text(exc)}）", err=True)
            raise typer.Exit(code=1) from exc

        scope = "（仅 建议调证）" if only_investigate else ""
        typer.echo(f"已导出 IOC CSV：{out_path}（{len(rows)} 行{scope}）")
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] export 导出 IOC CSV 异常")
        typer.echo(f"错误：导出失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


def digest_impl(
    report_json: Path,
    redact: bool,
) -> None:
    try:
        report = _read_report_object(report_json, digest_hints=True)

        from fxapk.report.digest import build_digest

        _facade()._echo_pretty_json(build_digest(report, redact=redact))
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] digest 生成摘要异常")
        typer.echo(f"错误：生成摘要失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


def letters_impl(
    report_json: Path,
    out: str,
) -> None:
    try:
        report = _read_report_object(report_json)

        from fxapk.report import letters as letters_mod

        drafts = letters_mod.build_letters(report)

        # 默认 out = report.json 同目录（其下再建 letters/ 子目录）。
        out_dir = out or str(report_json.parent)
        try:
            paths = letters_mod.write_letters(drafts, out_dir)
        except OSError as exc:
            typer.echo(f"错误：写出文书失败：{out_dir}（{safe_exception_text(exc)}）", err=True)
            raise typer.Exit(code=1) from exc

        letters_dir = Path(out_dir) / "letters"
        typer.echo(f"已生成 {len(drafts)} 份调证 / 协查文书草稿：{letters_dir}（含 index.md）")
        if not drafts:
            typer.echo("提示：本样本无可套打的调证线索（仅生成空索引 index.md）。")
        else:
            logger.info("[cli] letters 写出 %d 个文件", len(paths))
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] letters 套打调证文书异常")
        typer.echo(f"错误：套打失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc
