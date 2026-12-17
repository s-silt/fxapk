# -*- coding: utf-8 -*-
"""从已验签的 Phase1 包生成线索五元组。不读、不写案件台账。

五元组是 ``origin=phase1`` 线索必须带的出处：

``manifest_relpath`` / ``package_id`` / ``manifest_sha256`` /
``report_relpath`` / ``evidence_id``

``manifest_relpath`` 相对 ``FXAPK_HANDOFF_ROOT``。未配置即拒绝，不回退到仓库
或目录名。本模块不打开那个根下的台账、公司表或画像。
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from fxapk.core.case_package import (
    ArtifactPathVerdict,
    resolve_package_artifact_path,
    verify_case_package,
)
from fxapk.core.integrity import sha256_canonical_json, sha256_hex
from fxapk.core.json_contract import parse_finite_json_float, reject_nonfinite_json_constant
from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, SMALL_JSON_MAX_BYTES, read_bytes_bounded
from fxapk.core.phase2.chain import is_sha256

_EVIDENCE_ID = re.compile(r"[0-9a-f]{16}\Z")
_CANDIDATE_ID = re.compile(r"p1:[0-9a-f]{64}\Z")
HANDOFF_ROOT_ENV = "FXAPK_HANDOFF_ROOT"


class ProvenanceError(ValueError):
    """包未验过、路径越界，或五元组对不上已验包。"""


def handoff_root() -> Path:
    """案件材料根。未配置即拒绝，不回退到仓库或目录名。"""
    raw = os.environ.get(HANDOFF_ROOT_ENV, "").strip()
    if not raw:
        raise ProvenanceError(
            f"未配置 {HANDOFF_ROOT_ENV}：案件材料根必须在 git 工作树外"
        )
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        raise ProvenanceError(f"{HANDOFF_ROOT_ENV} 不是可读目录")
    return root


def _is_portable_relative(value: str) -> bool:
    """拒绝 Windows 上 ``Path.is_absolute()`` 认不出的伪相对路径。

    ``/foo``、``\\\\foo``、``C:foo``、反斜杠和 ``..`` 都不能当包内或材料根相对路径。
    单段文件名是合法包内路径。生成器和 ``from_dict`` 共用这一条。
    """
    if not value or "\\" in value:
        return False
    windows = PureWindowsPath(value)
    if windows.is_absolute() or windows.drive or windows.root:
        return False
    if PurePosixPath(value).is_absolute():
        return False
    return all(part not in {"", ".", ".."} for part in value.split("/"))


def _relative_to_root(path: Path, root: Path, *, field_name: str) -> str:
    resolved = path.resolve()
    root_resolved = root.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise ProvenanceError(f"{field_name} 超出案件材料根")
    text = resolved.relative_to(root_resolved).as_posix()
    if not _is_portable_relative(text):
        raise ProvenanceError(f"{field_name} 必须是相对路径")
    return text


@dataclass(frozen=True)
class Phase1Provenance:
    """线索库出处记录（五元组 + 可选 candidate_id）。未知字段与缺失必填字段均拒绝。"""

    manifest_relpath: str
    package_id: str
    manifest_sha256: str
    report_relpath: str
    evidence_id: str
    candidate_id: str | None = None

    def to_dict(self) -> dict[str, str]:
        out = {
            "manifest_relpath": self.manifest_relpath,
            "package_id": self.package_id,
            "manifest_sha256": self.manifest_sha256,
            "report_relpath": self.report_relpath,
            "evidence_id": self.evidence_id,
        }
        if self.candidate_id is not None:
            out["candidate_id"] = self.candidate_id
        return out

    @classmethod
    def from_dict(cls, payload: object) -> Phase1Provenance:
        if not isinstance(payload, dict):
            raise ProvenanceError("phase1_provenance 必须是对象")
        required = {
            "manifest_relpath",
            "package_id",
            "manifest_sha256",
            "report_relpath",
            "evidence_id",
        }
        optional = {"candidate_id"}
        unknown = set(payload) - required - optional
        if unknown:
            raise ProvenanceError(f"phase1_provenance 含未知字段：{sorted(unknown)}")
        missing = required - set(payload)
        if missing:
            raise ProvenanceError(f"phase1_provenance 缺字段：{sorted(missing)}")
        for field_name in required:
            if not isinstance(payload[field_name], str):
                raise ProvenanceError(f"{field_name} 必须是字符串")
        candidate_id: str | None = None
        if "candidate_id" in payload:
            raw_cid = payload["candidate_id"]
            if not isinstance(raw_cid, str) or not raw_cid:
                raise ProvenanceError("candidate_id 必须是非空字符串")
            candidate_id = raw_cid
        item = cls(
            manifest_relpath=payload["manifest_relpath"],
            package_id=payload["package_id"],
            manifest_sha256=payload["manifest_sha256"],
            report_relpath=payload["report_relpath"],
            evidence_id=payload["evidence_id"],
            candidate_id=candidate_id,
        )
        item.validate_shape()
        return item

    def validate_shape(self) -> None:
        if not is_sha256(self.package_id) or not is_sha256(self.manifest_sha256):
            raise ProvenanceError("package_id 与 manifest_sha256 必须是 64 位小写十六进制")
        if _EVIDENCE_ID.fullmatch(self.evidence_id) is None:
            raise ProvenanceError("evidence_id 必须是 16 位小写十六进制")
        if self.candidate_id is not None:
            if (
                not isinstance(self.candidate_id, str)
                or _CANDIDATE_ID.fullmatch(self.candidate_id) is None
            ):
                raise ProvenanceError("candidate_id 必须是 p1:<64 位小写十六进制>")
        for field_name, value in (
            ("manifest_relpath", self.manifest_relpath),
            ("report_relpath", self.report_relpath),
        ):
            if not _is_portable_relative(value):
                raise ProvenanceError(f"{field_name} 必须是包内相对路径")
        if Path(self.manifest_relpath).name != "case-package.json":
            raise ProvenanceError("manifest_relpath 必须指向 case-package.json")


def _registered_report_descriptor(
    package_dir: Path, manifest_bytes: bytes
) -> tuple[str, str, int, str]:
    """从已验清单字节解析唯一 kind=report 登记项的 (relpath, sha256, size, package_id)。"""
    try:
        payload = json.loads(
            manifest_bytes.decode("utf-8"),
            parse_constant=reject_nonfinite_json_constant,
            parse_float=parse_finite_json_float,
        )
    except (UnicodeError, ValueError) as exc:
        raise ProvenanceError("已验包的 manifest 不可读") from exc
    if not isinstance(payload, dict):
        raise ProvenanceError("已验包的 manifest 不是对象")
    declared_package_id = payload.get("package_id")
    if not is_sha256(declared_package_id):
        raise ProvenanceError("已验包的 manifest 缺少合法 package_id")
    body = {key: value for key, value in payload.items() if key != "package_id"}
    try:
        recomputed_package_id = sha256_canonical_json(body)
    except (UnicodeError, ValueError) as exc:
        raise ProvenanceError("已验包的 manifest 无法规范化哈希") from exc
    if recomputed_package_id != declared_package_id:
        raise ProvenanceError("已验包的 manifest package_id 与内容不一致")
    artifacts = payload.get("artifacts")
    if not isinstance(artifacts, list):
        raise ProvenanceError("已验包没有报告登记")
    registered = [
        item
        for item in artifacts
        if isinstance(item, dict) and item.get("kind") == "report"
    ]
    if len(registered) != 1:
        raise ProvenanceError("已验包没有唯一的报告登记")
    entry = registered[0]
    relpath = entry.get("path")
    expected_sha = entry.get("sha256")
    expected_size = entry.get("size")
    if not isinstance(relpath, str) or not _is_portable_relative(relpath):
        raise ProvenanceError("report_relpath 必须是包内相对路径")
    if not is_sha256(expected_sha):
        raise ProvenanceError("已验包报告登记缺少合法 sha256")
    if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0:
        raise ProvenanceError("已验包报告登记缺少合法 size")
    verdict, _resolved = resolve_package_artifact_path(package_dir, relpath)
    if verdict is not ArtifactPathVerdict.INSIDE:
        raise ProvenanceError("report_relpath 越出包目录或文件不存在")
    return relpath, str(expected_sha), expected_size, recomputed_package_id


def _registered_report_relpath(manifest: Path) -> str:
    """已验包里 kind=report 的登记路径。不接受调用方另指一份报告。"""
    try:
        raw = read_bytes_bounded(manifest, SMALL_JSON_MAX_BYTES)
    except (OSError, ValueError) as exc:
        raise ProvenanceError("已验包的 manifest 不可读") from exc
    relpath, _sha, _size, _pkg_id = _registered_report_descriptor(manifest.parent, raw)
    return relpath


def _parse_report_bytes(raw: bytes) -> dict[str, object]:
    try:
        payload = json.loads(
            raw.decode("utf-8"),
            parse_constant=reject_nonfinite_json_constant,
            parse_float=parse_finite_json_float,
        )
    except (UnicodeError, ValueError) as exc:
        raise ProvenanceError("已验报告不可读") from exc
    if not isinstance(payload, dict):
        raise ProvenanceError("已验报告不是对象")
    return payload


def _load_verified_report(
    report: Path,
    *,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
) -> dict[str, object]:
    try:
        raw = read_bytes_bounded(report, REPORT_JSON_MAX_BYTES)
    except (OSError, ValueError) as exc:
        raise ProvenanceError("已验报告不可读") from exc
    if expected_size is not None and len(raw) != expected_size:
        raise ProvenanceError("已验报告字节长度与清单登记不一致")
    if expected_sha256 is not None and sha256_hex(raw) != expected_sha256:
        raise ProvenanceError("已验报告字节哈希与清单登记不一致")
    return _parse_report_bytes(raw)


def _evidence_belongs_to_report_payload(payload: dict[str, object], evidence_id: str) -> bool:
    for collection in ("leads", "endpoints", "findings"):
        parents = payload.get(collection)
        if not isinstance(parents, list):
            continue
        for parent in parents:
            if not isinstance(parent, dict):
                continue
            refs = parent.get("source_refs")
            evidences = parent.get("evidences")
            for bucket in (refs, evidences):
                if not isinstance(bucket, list):
                    continue
                if any(
                    isinstance(item, dict) and item.get("evidence_id") == evidence_id
                    for item in bucket
                ):
                    return True
    return False


def _evidence_belongs_to_report(report: Path, evidence_id: str) -> bool:
    """evidence_id 必须出现在已验报告的 leads / endpoints / findings 里。"""
    return _evidence_belongs_to_report_payload(_load_verified_report(report), evidence_id)


def _candidate_belongs_to_report(
    *,
    package_id: str,
    manifest_sha256: str,
    report_payload: dict[str, object],
    report_relpath: str,
    location: str,
    candidate_id: str,
    evidence_id: str,
) -> bool:
    from fxapk.core.phase2.inventory import (
        InventoryLimits,
        Phase1EvidenceInventory,
        _collect_report_candidates,
    )

    inv = Phase1EvidenceInventory(case_id="")
    _collect_report_candidates(
        inv,
        package_id,
        manifest_sha256,
        report_payload,
        report_relpath,
        location,
        InventoryLimits(),
    )
    if inv.issues:
        raise ProvenanceError("已验报告无法安全枚举候选记录")
    return any(
        c.candidate_id == candidate_id and c.evidence_id == evidence_id
        for c in inv.candidates
    )


def provenance_for_evidence(
    manifest_path: str | Path,
    evidence_id: str,
    *,
    candidate_id: str | None = None,
) -> Phase1Provenance:
    """对一个已验包里的 evidence_id 生成出处记录（可选绑定 candidate_id）。

    根只来自 ``FXAPK_HANDOFF_ROOT``。``evidence_id`` 必须出现在 manifest 登记的
    那份报告里；若传入 ``candidate_id``，则同时核验该候选确属已验报告且对应同一
    ``evidence_id``。调用方不能另指报告或另给根。
    """
    if not isinstance(evidence_id, str) or _EVIDENCE_ID.fullmatch(evidence_id) is None:
        raise ProvenanceError("evidence_id 必须是 16 位小写十六进制")
    if candidate_id is not None:
        if not isinstance(candidate_id, str) or _CANDIDATE_ID.fullmatch(candidate_id) is None:
            raise ProvenanceError("candidate_id 必须是 p1:<64 位小写十六进制>")
    root = handoff_root()
    manifest = Path(manifest_path)
    try:
        manifest_before = read_bytes_bounded(manifest, SMALL_JSON_MAX_BYTES)
    except (OSError, ValueError) as exc:
        raise ProvenanceError("case-package 不可读，不能生成 provenance") from exc
    checked = verify_case_package(manifest)
    if checked.get("status") != "verified":
        raise ProvenanceError("case-package 未通过完整性校验，不能生成 provenance")
    try:
        manifest_after = read_bytes_bounded(manifest, SMALL_JSON_MAX_BYTES)
    except (OSError, ValueError) as exc:
        raise ProvenanceError("case-package 重读失败，不能生成 provenance") from exc
    if manifest_before != manifest_after:
        raise ProvenanceError("case-package 在完整性校验过程中发生变更")
    package_id = checked.get("package_id")
    if not is_sha256(package_id):
        raise ProvenanceError("验包结果没有合法 package_id")
    manifest_sha256 = sha256_hex(manifest_after)
    (
        report_relpath,
        expected_report_sha,
        expected_report_size,
        recomputed_package_id,
    ) = _registered_report_descriptor(manifest.parent, manifest_after)
    if recomputed_package_id != str(package_id):
        raise ProvenanceError("验包回执 package_id 与当前已验清单不一致")
    verdict, report = resolve_package_artifact_path(manifest.parent, report_relpath)
    if verdict is not ArtifactPathVerdict.INSIDE or report is None or not report.is_file():
        raise ProvenanceError("report_relpath 越出包目录或文件不存在")
    report_payload = _load_verified_report(
        report,
        expected_sha256=expected_report_sha,
        expected_size=expected_report_size,
    )
    if not _evidence_belongs_to_report_payload(report_payload, evidence_id):
        raise ProvenanceError("evidence_id 不在已验报告中")
    if candidate_id is not None and not _candidate_belongs_to_report(
        package_id=str(package_id),
        manifest_sha256=manifest_sha256,
        report_payload=report_payload,
        report_relpath=report_relpath,
        location=manifest.parent.name,
        candidate_id=candidate_id,
        evidence_id=evidence_id,
    ):
        raise ProvenanceError("candidate_id 与已验报告中的 evidence_id 不匹配")
    item = Phase1Provenance(
        manifest_relpath=_relative_to_root(manifest, root, field_name="manifest_relpath"),
        package_id=str(package_id),
        manifest_sha256=manifest_sha256,
        report_relpath=report_relpath,
        evidence_id=evidence_id,
        candidate_id=candidate_id,
    )
    item.validate_shape()
    return item


__all__ = [
    "HANDOFF_ROOT_ENV",
    "Phase1Provenance",
    "ProvenanceError",
    "handoff_root",
    "provenance_for_evidence",
]
