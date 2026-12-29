"""Shared gates for a verified mobile snapshot and derived forensic findings."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from fxapk.core.models import AnalysisConfig, Confidence, Evidence, Finding, Severity
from fxapk.core.sample_intake import detect_sample_kind

from . import inspect, _failure
from .model import Row
from .resources import interesting

FINDING_ID = "UPLOAD_CONFIG_CANDIDATE"


def run(ctx: Any, config: AnalysisConfig, platform: str, expected: object) -> Row | None:
    """Only the coordinator gets to attach external observations, never the package."""
    mode = config.upload_config
    paths = (config.upload_peer, config.upload_trace, config.upload_vdex)
    if any(v is not None for v in paths) and mode is not True:
        return _failure("explicit_review_required")
    if mode is False:
        return None
    if mode is not None and mode is not True:
        return _failure("invalid_review_mode")
    if any(v is not None and (not isinstance(v, str) or not v) for v in paths):
        return _failure("invalid_review_path")
    source = getattr(ctx, "apk_path", "")
    main = getattr(ctx, "main_dex_report", None)
    if (
        platform not in ("android", "ios")
        or not isinstance(source, (str, Path))
        or not source
        or not isinstance(expected, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected)
        or isinstance(main, dict)
        and any(k in main for k in ("split_bundle", "directory_bundle"))
    ):
        return _failure("unsupported_or_unbound_sample") if mode else None
    path = Path(source)
    if mode is None:
        # Do not infer a wallet from a package name. Auto runs for relevant file types
        # only. The isolated worker always re-reads the original and checks its SHA.
        if path.suffix.lower() not in (".apk", ".ipa"):
            return None
        try:
            names = ctx.list_files()
            if not any(
                n.endswith((".so", ".dylib"))
                or (
                    n not in ("AndroidManifest.xml", "classes.dex")
                    and n.rsplit("/", 1)[-1] != "Info.plist"
                    and interesting(n)
                )
                for n in names
                if isinstance(n, str)
            ):
                return None
        except (AttributeError, TypeError, OSError, ValueError):
            return _failure("snapshot_inventory_unavailable")
    try:
        kind = detect_sample_kind(path)
    except (ValueError, OSError):
        return _failure("package_identity_unavailable")
    if kind != {"android": "android_apk", "ios": "ios_ipa"}[platform]:
        return _failure("unsupported_package") if mode else None
    return inspect(
        path,
        expected,
        platform,
        ctx.package_name or "",
        peer=Path(config.upload_peer) if config.upload_peer else None,
        trace=Path(config.upload_trace) if config.upload_trace else None,
        vdex=Path(config.upload_vdex) if config.upload_vdex else None,
    )


def finding(data: Row) -> Finding | None:
    """Keep candidate-only observations out of endpoint, attribution and provider queues."""
    selected = [
        (i, q)
        for i, q in enumerate(data["targets"])
        if q["role"] in ("mnemonic", "private_key", "wallet_candidate")
    ]
    if not selected:
        return None
    refs = []
    for i, row in selected[:12]:
        refs.append(
            Evidence(
                source="resource" if row["source"] == "config" else "derived-native",
                location=f"meta.upload_config.targets[{i}]",
                snippet=f"{row['role']} / {row['source']}",
                reachability="unknown",
            )
        )
    return Finding(
        id=FINDING_ID,
        title="钱包相关上传地址候选",
        category="upload_config",
        severity=Severity.INFO,
        confidence=Confidence.LOW,
        analyzer="upload_config",
        description=f"在 {len(selected)} 处发现与钱包字段相关的地址线索。原件位置和证据范围见上传地址配置核查。",
        recommendation="核对请求引用和独立采集的日志。配置与连接尝试均不能证明上传正文或送达。",
        evidences=refs,
    )
