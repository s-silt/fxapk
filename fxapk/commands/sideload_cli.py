"""Offline dual-plane sideload assessment CLI (``fxapk recognize sideload``).

Correlates a saved offline web report and an offline APK report using the
shared zero-IO ``fxapk.core.sideload_correlator.assess_sideload`` kernel.
Heavy core/verification modules are imported lazily inside the command so
CLI startup stays lightweight and passes startup import contracts.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, NoReturn

import typer

SIDELOAD_ASSESSMENT_SCHEMA: str = "fxapk.sideload-assessment.v1"
_REPORT_JSON_LIMIT: int = 32 * 1024 * 1024
_HANDOFF_JSON_LIMIT: int = 16 * 1024 * 1024
_RECEIPT_JSON_LIMIT: int = 64 * 1024
_BINDING_MODES: frozenset[str] = frozenset({"auto", "declared-pair"})
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")


def _fail(code: str) -> NoReturn:
    """Emit a fixed opaque reason code to stderr without paths or payload excerpts."""
    typer.echo(f"error: {code}", err=True)
    raise typer.Exit(code=2) from None


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("duplicate_json_key")
        obj[key] = val
    return obj


def _read_regular_bytes_bounded(path: Path, *, limit: int, error_code: str) -> tuple[bytes, str]:
    """Read a regular non-symlink file via a single non-blocking FD and return (bytes, sha256)."""
    from fxapk.core.bounded_io import (
        has_unsafe_link_in_chain,
        is_symlink_or_reparse_stat,
        read_limited,
    )

    try:
        if has_unsafe_link_in_chain(path, allow_missing=True) or path.is_symlink():
            _fail(error_code)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        fd = os.open(path, flags)
    except typer.Exit:
        raise
    except (OSError, ValueError):
        _fail(error_code)

    try:
        stream = os.fdopen(fd, "rb")
    except OSError:
        try:
            os.close(fd)
        except OSError:
            fd = -1
        _fail(error_code)

    try:
        with stream:
            st = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(st.st_mode)
                or is_symlink_or_reparse_stat(st)
                or st.st_size <= 0
                or st.st_size > limit
            ):
                _fail(error_code)
            raw = read_limited(stream, limit)
    except typer.Exit:
        raise
    except (OSError, ValueError):
        _fail(error_code)

    if len(raw) > limit or len(raw) == 0:
        _fail(error_code)
    return raw, hashlib.sha256(raw).hexdigest()


def _read_json_object(
    path: Path,
    *,
    limit: int,
    error_code: str,
    reject_duplicate_keys: bool = False,
) -> tuple[dict[str, Any], str]:
    from fxapk.core.json_contract import (
        parse_finite_json_float,
        reject_nonfinite_json_constant,
        validate_json_depth_and_no_surrogates,
    )
    from fxapk.core.json_io import JSON_MAX_DEPTH

    raw, digest = _read_regular_bytes_bounded(path, limit=limit, error_code=error_code)
    try:
        kwargs: dict[str, Any] = {
            "parse_constant": reject_nonfinite_json_constant,
            "parse_float": parse_finite_json_float,
        }
        if reject_duplicate_keys:
            kwargs["object_pairs_hook"] = _reject_duplicate_keys
        payload = json.loads(raw.decode("utf-8"), **kwargs)
        validate_json_depth_and_no_surrogates(payload, JSON_MAX_DEPTH)
    except Exception:
        _fail(error_code)
    if not isinstance(payload, dict):
        _fail(error_code)
    return payload, digest


def _validate_out_target(out: Path) -> None:
    """Enforce create-only output path without following symlinks on target or ancestors."""
    from fxapk.core.bounded_io import has_unsafe_link_in_chain

    try:
        if out.name in {"", ".", ".."}:
            _fail("output_unwritable")
        if has_unsafe_link_in_chain(out, allow_missing=True) or out.is_symlink():
            _fail("output_unsafe_symlink")
        if out.exists():
            _fail("output_exists")
    except typer.Exit:
        raise
    except (OSError, ValueError):
        _fail("output_unwritable")


def _normalize_sha64(value: object) -> str | None:
    if isinstance(value, str):
        low = value.strip().lower()
        if _HEX64_RE.fullmatch(low) is not None:
            return low
    return None


def _validate_report_payload(
    payload: dict[str, Any], *, error_code: str, check_apk_sha: bool = False
) -> None:
    meta = payload.get("meta")
    if not isinstance(meta, dict):
        _fail(error_code)
    if meta.get("online") is True:
        _fail(error_code)
    if payload.get("analysis_status") == "failed":
        _fail(error_code)
    if meta.get("input_changed") is True:
        _fail(error_code)
    if check_apk_sha and "sample_sha256" in meta and meta.get("sample_sha256") is not None:
        if _normalize_sha64(meta.get("sample_sha256")) is None:
            _fail(error_code)


def sideload(
    web_report: Path = typer.Option(
        ...,
        "--web-report",
        help="离线网页分析 JSON 报告路径。",
    ),
    apk_report: Path = typer.Option(
        ...,
        "--apk-report",
        help="离线 APK 分析 JSON 报告路径。",
    ),
    out: Path = typer.Option(
        ...,
        "--out",
        help="新建双平面侧载评估 JSON 路径（仅新建，不覆盖已有文件）。",
    ),
    apk: Path | None = typer.Option(
        None,
        "--apk",
        help="可选原始 APK 路径（用于 V2/V3 验签与 L1 字节哈希核验）。",
    ),
    handoff: Path | None = typer.Option(
        None,
        "--handoff",
        help="可选 fxfetch.analysis-handoff.v1 JSON 路径。",
    ),
    binding_mode: str = typer.Option(
        "auto",
        "--binding-mode",
        help=(
            "归属绑定模式：auto（默认，仅 L1/L2 强核验建立归属）|"
            " declared-pair（人工同案配对，无强证时按 L3 复核，绝不触发 primary）。"
        ),
    ),
    signer_baseline: Path | None = typer.Option(
        None,
        "--signer-baseline",
        help="可选经 SHA-256 封存的正规厂商签名证书基线 JSON 路径。",
    ),
    install_source_receipt: Path | None = typer.Option(
        None,
        "--install-source-receipt",
        help="可选端侧 InstallSourceInfo 回执 JSON 路径。",
    ),
    allow_install_source_exemption: bool = typer.Option(
        False,
        "--allow-install-source-exemption/--no-allow-install-source-exemption",
        help="是否允许可信官方商店安装源回执触发第 2 层豁免（默认关闭）。",
    ),
) -> None:
    """离线评估 H5 落地页报告与 APK 报告的侧载双平面联动风险。"""
    if binding_mode not in _BINDING_MODES:
        _fail("invalid_binding_mode")
    if signer_baseline is not None and apk is None:
        _fail("signer_baseline_requires_apk")
    _validate_out_target(out)

    from fxapk.core.apk_sig_verify import MAX_APK_VERIFY_BYTES, verify_apk_v2_v3_signature
    from fxapk.core.atomic import atomic_create_bytes
    from fxapk.core.bounded_io import has_unsafe_link_in_chain
    from fxapk.core.sideload_correlator import assess_sideload
    from fxapk.core.sideload_trust import (
        MAX_BASELINE_BYTES,
        InstallSourceReceiptError,
        TrustedSignerBaselineError,
        load_trusted_signer_baseline,
        parse_install_source_receipt,
    )

    web_payload, web_report_sha256 = _read_json_object(
        web_report,
        limit=_REPORT_JSON_LIMIT,
        error_code="web_report_invalid",
        reject_duplicate_keys=True,
    )
    _validate_report_payload(web_payload, error_code="web_report_invalid")
    apk_payload, _apk_report_sha256 = _read_json_object(
        apk_report,
        limit=_REPORT_JSON_LIMIT,
        error_code="apk_report_invalid",
        reject_duplicate_keys=True,
    )
    _validate_report_payload(apk_payload, error_code="apk_report_invalid", check_apk_sha=True)

    handoff_payload: dict[str, Any] | None = None
    source_archive_sha: str | None = None
    if handoff is not None:
        handoff_payload, _handoff_sha = _read_json_object(
            handoff,
            limit=_HANDOFF_JSON_LIMIT,
            error_code="handoff_invalid",
            reject_duplicate_keys=True,
        )
        if handoff_payload.get("schema_version") != "fxfetch.analysis-handoff.v1":
            _fail("handoff_invalid")
        top_state = handoff_payload.get("state")
        src_arc = handoff_payload.get("source_archive")
        analysis = handoff_payload.get("analysis")
        if (
            (top_state is not None and top_state != "completed")
            or not isinstance(src_arc, dict)
            or src_arc.get("integrity_verified") is not True
            or not isinstance(analysis, dict)
            or analysis.get("state") != "completed"
        ):
            _fail("handoff_not_verified")
        verified_archive_sha = _normalize_sha64(src_arc.get("sha256"))
        if verified_archive_sha is None:
            _fail("handoff_not_verified")
        rep_info = analysis.get("report")
        expected_web_sha = (
            _normalize_sha64(rep_info.get("sha256")) if isinstance(rep_info, dict) else None
        )
        if expected_web_sha is None or not hmac.compare_digest(
            expected_web_sha, web_report_sha256
        ):
            _fail("handoff_web_report_mismatch")
        source_archive_sha = verified_archive_sha

    loaded_baseline = None
    if signer_baseline is not None:
        baseline_bytes, _baseline_sha = _read_regular_bytes_bounded(
            signer_baseline,
            limit=MAX_BASELINE_BYTES,
            error_code="signer_baseline_unreadable",
        )
        try:
            loaded_baseline = load_trusted_signer_baseline(baseline_bytes)
        except TrustedSignerBaselineError as exc:
            _fail(f"signer_baseline_invalid:{exc}")

    parsed_receipt = None
    if install_source_receipt is not None:
        receipt_obj, _receipt_sha = _read_json_object(
            install_source_receipt,
            limit=_RECEIPT_JSON_LIMIT,
            error_code="install_source_receipt_invalid",
            reject_duplicate_keys=True,
        )
        try:
            parsed_receipt = parse_install_source_receipt(receipt_obj)
        except InstallSourceReceiptError as exc:
            _fail(f"install_source_receipt_invalid:{exc}")

    sig_verification = None
    if apk is not None:
        if has_unsafe_link_in_chain(apk, allow_missing=True) or apk.is_symlink():
            _fail("apk_unreadable")
        apk_meta_raw = apk_payload.get("meta")
        normalized_report_sha = (
            _normalize_sha64(apk_meta_raw.get("sample_sha256"))
            if isinstance(apk_meta_raw, dict)
            else None
        )
        if normalized_report_sha is None:
            _fail("apk_report_sample_sha256_missing")

        sig_verification = verify_apk_v2_v3_signature(apk, max_bytes=MAX_APK_VERIFY_BYTES)
        if sig_verification.reason_code == "size_exceeded":
            _fail("apk_size_exceeded")
        if sig_verification.reason_code == "file_unreadable" or sig_verification.sample_sha256 is None:
            _fail("apk_unreadable")
        if not hmac.compare_digest(sig_verification.sample_sha256, normalized_report_sha):
            _fail("apk_sha256_mismatch")

    try:
        item = assess_sideload(
            web_report=web_payload,
            apk_report=apk_payload,
            apk_path=None,
            sig_verification=sig_verification,
            handoff=handoff_payload,
            declared_pair=(binding_mode == "declared-pair"),
            baseline=loaded_baseline,
            install_source_receipt=parsed_receipt,
            allow_install_source_exemption=allow_install_source_exemption,
        )
    except Exception:
        _fail("sideload_assessment_failed")

    exempt_flag = bool(item["exemption"]["exempt"])
    primary_flag = bool(item["primary"]["triggered"])
    review_flag = bool(item["review"]["triggered"])
    attr_level = str(item["attribution"]["level"])

    document: dict[str, Any] = {
        "schema_version": SIDELOAD_ASSESSMENT_SCHEMA,
        "state": "evaluated",
        "online": False,
        "runtime_observed": False,
        "binding_mode": binding_mode,
        "source_archive_sha256": source_archive_sha,
        "reason_codes": [],
        "summary": {
            "evaluated_packages": 1,
            "exempted_packages": 1 if exempt_flag else 0,
            "primary_candidates": 1 if primary_flag else 0,
            "review_only_candidates": 1 if (review_flag and not primary_flag) else 0,
        },
        "items": [item],
    }

    try:
        encoded = (
            json.dumps(
                document,
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
                allow_nan=False,
                separators=(",", ": "),
            )
            + "\n"
        ).encode("utf-8")
    except (ValueError, TypeError, UnicodeEncodeError):
        _fail("output_serialization_failed")

    try:
        published = atomic_create_bytes(out, encoded)
    except (OSError, ValueError):
        _fail("output_unwritable")
    if not published:
        _fail("output_exists")

    typer.echo(
        f"binding_mode={binding_mode} attribution={attr_level} "
        f"exempt={exempt_flag} primary={primary_flag} review={review_flag}"
    )


def seal_signer_baseline(
    inputs: list[Path] = typer.Option(
        ...,
        "--input",
        "-i",
        help="待提取签名证书的 APK/APKS/XAPK 文件或目录路径（可重复传入，离线只读）。",
    ),
    out: Path = typer.Option(
        ...,
        "--out",
        "-o",
        help="新建 SHA-256 封存签名证书基线 JSON 路径（仅新建，不覆盖已有文件）。",
    ),
    merge_baseline: Path | None = typer.Option(
        None,
        "--merge-baseline",
        help="可选既有封存基线 JSON 路径（先校验 baseline_sha256 完整性再增量合并）。",
    ),
    include_containers: bool = typer.Option(
        True,
        "--include-containers/--no-include-containers",
        help="是否同时解析目录内的 .apks / .xapk 容器包（默认开启）。",
    ),
    recursive: bool = typer.Option(
        True,
        "--recursive/--no-recursive",
        help="输入为目录时是否递归扫描子目录（默认开启，拒绝符号链接与重解析点）。",
    ),
    allow_test_signers: bool = typer.Option(
        False,
        "--allow-test-signers/--no-allow-test-signers",
        help="允许收录 Android Debug、AOSP 公开测试证书及测试夹具证书（仅限本地测试演练，默认硬拒）。",
    ),
    allow_multi_signer_merge: bool = typer.Option(
        False,
        "--allow-multi-signer-merge/--no-allow-multi-signer-merge",
        help="允许同一包名合并无 ProofOfRotation 血缘关联的多张不同签名证书（默认阻断）。",
    ),
    allow_partial: bool = typer.Option(
        False,
        "--allow-partial/--strict",
        help="存在验签失败或被拒样本时的策略：默认 --strict（拒绝落盘并退出 6）；--allow-partial 封存有效子集并退出 5。",
    ),
) -> None:
    """离线提取正版 APK/APKS/XAPK 签名证书并生成 SHA-256 封存基线 JSON。"""
    _validate_out_target(out)

    from fxapk.core.atomic import atomic_create_bytes
    from fxapk.core.sideload_sealer import (
        SignerSealerPreconditionError,
        run_signer_baseline_sealer,
    )
    from fxapk.core.sideload_trust import (
        MAX_BASELINE_BYTES,
        TrustedSignerBaselineError,
        load_trusted_signer_baseline,
    )

    loaded_merge_baseline = None
    if merge_baseline is not None:
        raw_merge, _merge_sha = _read_regular_bytes_bounded(
            merge_baseline,
            limit=MAX_BASELINE_BYTES,
            error_code="merge_baseline_unreadable",
        )
        try:
            loaded_merge_baseline = load_trusted_signer_baseline(raw_merge)
        except TrustedSignerBaselineError as exc:
            _fail(f"merge_baseline_invalid:{exc}")

    if allow_test_signers:
        typer.echo(
            "warning: allow_test_signers_enabled (test/debug signers permitted; do not use in production)",
            err=True,
        )

    try:
        result = run_signer_baseline_sealer(
            inputs,
            merge_baseline=loaded_merge_baseline,
            include_containers=include_containers,
            recursive=recursive,
            allow_test_signers=allow_test_signers,
            allow_multi_signer_merge=allow_multi_signer_merge,
            allow_partial=allow_partial,
        )
    except SignerSealerPreconditionError as exc:
        _fail(exc.code)
    except Exception:
        _fail("signer_baseline_seal_failed")

    output_written = False
    if result.sealed_bytes is not None:
        # P2-2: Re-check output target & ancestor links right before atomic publication.
        _validate_out_target(out)
        try:
            published = atomic_create_bytes(out, result.sealed_bytes)
        except (OSError, ValueError):
            _fail("output_unwritable")
        if not published:
            _fail("output_exists")
        output_written = True

    receipt_dict = result.to_receipt_dict(output_written=output_written)
    try:
        receipt_text = json.dumps(
            receipt_dict,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            allow_nan=False,
            separators=(",", ": "),
        )
    except (ValueError, TypeError):
        _fail("receipt_serialization_failed")

    typer.echo(receipt_text)
    if result.state == "ok" and output_written:
        return
    if result.state == "partial" and output_written:
        typer.echo("warning: partial_baseline_sealed", err=True)
        raise typer.Exit(code=5)
    if result.accepted_count == 0:
        typer.echo("error: no_valid_signers_accepted", err=True)
    else:
        typer.echo("error: rejected_inputs_present", err=True)
    raise typer.Exit(code=6)
