"""样本库跨视图桥接：JA4 / JA4S / JA4X 共享指纹聚合与跨视图预览（自 ``fxapk.core.corpus`` 拆出）。"""

from __future__ import annotations

import importlib
import hashlib
import os
import re
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Mapping
from fxapk.core._corpus_verify import (
    VERIFY_MISMATCH as VERIFY_MISMATCH,
    VERIFY_MISSING as VERIFY_MISSING,
    VERIFY_OK as VERIFY_OK,
    VERIFY_ORPHAN as VERIFY_ORPHAN,
    VERIFY_UNVERIFIABLE as VERIFY_UNVERIFIABLE,
    _stored_report_conflict as _stored_report_conflict,
    load_stored_report_checked as load_stored_report_checked,
    verify_reports as verify_reports,
)
from fxapk.core import corpus_catalog
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.core.corpus as _facade_module


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.core.corpus``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.core.corpus``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.core.corpus")


_JA4_DEFAULT_STACKS = frozenset({"okhttp", "cronet", "system"})


_JA4_SERVER_DEFAULT_STACKS = frozenset({
    "nginx", "cloudflare", "cloudfront", "akamai", "fastly", "caddy", "envoy",
    "apache", "cdn", "default", "letsencrypt", "digicert", "globalsign", "sectigo", "zerossl",
})


JA4_COMMON_SAMPLE_THRESHOLD = 5


def _ja4_id(value: object) -> str | None:
    if not isinstance(value, str) or not _facade()._JA4_ID_RE.fullmatch(value):
        return None
    return value


def _ja4_case_id(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        normalized = corpus_catalog.normalize_case_id(value)
    except ValueError:
        return None
    if "/" in normalized or "\\" in normalized or (
        len(normalized) >= 2 and normalized[0].isascii() and normalized[0].isalpha() and normalized[1] == ":"
    ):
        return None
    return normalized


def _shared_fingerprint_sightings(
    observations: list[Mapping[str, object]],
    *,
    field: str,
    pattern: re.Pattern[str],
    default_stacks: frozenset[str],
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    if len(observations) > _facade()._JA4_MAX_OBSERVATIONS:
        return []
    by_fp: dict[str, set[tuple[str, str]]] = {}
    default_fp: set[str] = set()
    for obs in observations:
        if not isinstance(obs, Mapping) or obs.get("complete") is not True:
            continue
        fp = obs.get(field)
        case = _ja4_case_id(obs.get("case"))
        sample = _ja4_id(obs.get("sample"))
        if not isinstance(fp, str) or not pattern.fullmatch(fp) or case is None or sample is None:
            continue
        label = obs.get("stack_label")
        if isinstance(label, str) and label.strip().lower() in default_stacks:
            default_fp.add(fp)
        by_fp.setdefault(fp, set()).add((case, sample))
    out: list[dict] = []
    for fp, sightings in by_fp.items():
        if fp in default_fp:
            continue
        samples = {s for _c, s in sightings}
        cases = {c for c, _s in sightings}
        if len(samples) > common_threshold or len(cases) < 2 or len(samples) < 2:
            continue
        out.append(
            {
                field: fp,
                "cases": sorted(cases),
                "samples": sorted(samples),
                "strength": "weak",
                "meaning": "descriptive_compatibility_only",
            }
        )
    out.sort(key=lambda c: (-len(c["cases"]), c[field]))
    return out


def _shared_fingerprint_from_entries(
    entries: list[Mapping[str, object]],
    *,
    manifest_key: str,
    field: str,
    pattern: re.Pattern[str],
    default_stacks: frozenset[str],
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    if not isinstance(entries, list) or len(entries) > _facade()._JA4_MAX_OBSERVATIONS:
        return []
    observations: list[Mapping[str, object]] = []
    dict_entries: list[dict] = [e for e in entries if isinstance(e, dict)]
    for entry in _facade().visible_entries(dict_entries):
        if entry.get("sample_sha256_synthetic") is True:
            continue
        sample = entry.get("sample_sha256")
        if not isinstance(sample, str) or not _facade()._CANONICAL_SHA256_RE.fullmatch(sample):
            continue
        raw_fps = entry.get(manifest_key)
        if not isinstance(raw_fps, list) or len(raw_fps) > _facade()._PASSIVE_JA4_MAX:
            continue
        if "case_ids" in entry:
            raw_cases = entry.get("case_ids")
            if not isinstance(raw_cases, list) or len(raw_cases) > _facade()._JA4_MAX_CASE_IDS:
                continue
            cases = [cid for c in raw_cases if (cid := _ja4_case_id(c)) is not None]
        else:
            legacy_case = _ja4_case_id(entry.get("case_id"))
            cases = [legacy_case] if legacy_case is not None else []
        if not cases:
            continue
        for fp in raw_fps:
            if not isinstance(fp, str) or not pattern.fullmatch(fp):
                continue
            for case in cases:
                observations.append(
                    {
                        "case": case,
                        "sample": sample,
                        field: fp,
                        "complete": True,
                    }
                )
                if len(observations) > _facade()._JA4_MAX_OBSERVATIONS:
                    return []
    return _shared_fingerprint_sightings(
        observations,
        field=field,
        pattern=pattern,
        default_stacks=default_stacks,
        common_threshold=common_threshold,
    )


def shared_ja4_sightings(
    observations: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """跨案件 JA4 重叠：同一指纹出现在 ≥2 个不同案件的不同样本中。

    observation 须为 {"case", "sample", "ja4", "complete": True[, "stack_label"]}；
    非规范 JA4、未完整观测项被丢弃；同一样本内重复目击只计一次；
    出现在 > common_threshold 个样本的常见指纹、或任一目击显式标注默认栈（OkHttp/Cronet/system）的指纹被抑制。
    """
    return _shared_fingerprint_sightings(
        observations,
        field="ja4",
        pattern=_facade()._JA4_CANONICAL_RE,
        default_stacks=_JA4_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4_from_entries(
    entries: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """Map verified, non-quarantined manifest rows to :func:`shared_ja4_sightings`."""
    return _shared_fingerprint_from_entries(
        entries,
        manifest_key="passive_ja4",
        field="ja4",
        pattern=_facade()._JA4_CANONICAL_RE,
        default_stacks=_JA4_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4s_sightings(
    observations: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """跨案件 JA4S 服务端指纹重叠（仅描述性弱共享，抑制常见服务器/CDN 栈与高频样本）。"""
    return _shared_fingerprint_sightings(
        observations,
        field="ja4s",
        pattern=_facade()._JA4S_CANONICAL_RE,
        default_stacks=_JA4_SERVER_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4s_from_entries(
    entries: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """Map verified, non-quarantined manifest rows to :func:`shared_ja4s_sightings`."""
    return _shared_fingerprint_from_entries(
        entries,
        manifest_key="passive_ja4s",
        field="ja4s",
        pattern=_facade()._JA4S_CANONICAL_RE,
        default_stacks=_JA4_SERVER_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4x_sightings(
    observations: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """跨案件 JA4X 证书结构指纹重叠（仅描述性弱共享，抑制常见 CA/默认模板与高频样本）。"""
    return _shared_fingerprint_sightings(
        observations,
        field="ja4x",
        pattern=_facade()._JA4X_CANONICAL_RE,
        default_stacks=_JA4_SERVER_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4x_from_entries(
    entries: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """Map verified, non-quarantined manifest rows to :func:`shared_ja4x_sightings`."""
    return _shared_fingerprint_from_entries(
        entries,
        manifest_key="passive_ja4x",
        field="ja4x",
        pattern=_facade()._JA4X_CANONICAL_RE,
        default_stacks=_JA4_SERVER_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def bridge_cross_view_preview(
    root: Path,
    runtime_report: Path,
    *,
    limit: int = 10,
    use_stored_reports: bool = False,
) -> dict[str, object]:
    """Rank only local candidate rows; never verify APK identity or mutate corpus."""
    from fxapk.core import _rd13_bridge as bridge

    if type(limit) is not int or not 1 <= limit <= bridge.MAX_RESULTS:
        raise ValueError("invalid bridge result limit")
    query_raw, _ = _bridge_read_file(runtime_report, 8 * 1024 * 1024)
    query = bridge.dynamic_from_report(_bridge_json(query_raw))
    result: dict[str, object] = {
        "schema": "fxapk.corpus.cross_view_preview.v1",
        "kind": "cross_view_preview",
        "review_only": True,
        "sample_binding_verified": False,
        "identity_established": False,
        "runtime_variant": query.runtime_variant,
        "candidates": [],
        "adapter_validation": "post_training_codebook",
        "model_validation": "synthetic_only_no_real_report_efficacy_claim",
        "static_source": "pinned_stored_report" if use_stored_reports else "manifest_findings_only",
    }
    if not query.features:
        return {**result, "status": "not_evaluated", "reason": "no_admitted_dynamic_features"}

    rows = _bridge_materialized_rows(root, bridge.MAX_GALLERY)
    galleries: dict[str, bridge.Sparse] = {}
    conflicts: set[str] = set()
    required_presence: dict[str, int] = {}
    remaining = 32 * 1024 * 1024
    for row in rows:
        ident = row.get("sample_sha256")
        if (
            row.get("record_state") != corpus_catalog.RECORD_ACTIVE
            or row.get("sample_sha256_synthetic") is not False
            or not isinstance(ident, str)
            or not re.fullmatch(r"[0-9a-f]{64}", ident)
        ):
            continue
        if use_stored_reports:
            expected = row.get("report_bytes_sha256")
            value = row.get("report_path")
            if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                continue
            if not isinstance(value, str):
                raise ValueError("bridge invalid corpus report path")
            # A registered report name is only an input location, never identity evidence.
            rel = PurePosixPath(value)
            if (
                len(rel.parts) != 3 or rel.parts[0] != _facade().REPORTS_DIR or rel.parts[1] != ident
                or not rel.name.endswith(".report.json") or "\\" in value
                or ":" in value or ".." in rel.parts or value != rel.as_posix()
            ):
                raise ValueError("bridge corpus report path is outside admitted layout")
            raw, _ = _bridge_read_file(root / rel, min(8 * 1024 * 1024, remaining))
            remaining -= len(raw)
            if hashlib.sha256(raw).hexdigest() != expected:
                raise ValueError("bridge registered report digest differs")
            report = _bridge_json(raw)
            report_meta = report.get("meta")
            if (
                not isinstance(report_meta, dict)
                or report_meta.get("sample_sha256") != ident
                or report_meta.get("tool_version") != row.get("tool_version")
                or report_meta.get("ruleset_digest") != row.get("ruleset_digest")
                or _facade().evidence_surface(report) != row.get("evidence_surface", "static")
                or _facade().report_relpath(report) != rel.as_posix()
            ):
                raise ValueError("bridge registered report revision differs")
            features = bridge.static_from_report(report)
            if not features or ident in conflicts:
                continue
            strict, presence = bridge.split_static_revision(features)
            previous = galleries.get(ident)
            if previous is not None:
                previous_strict, previous_presence = bridge.split_static_revision(previous)
                if strict != previous_strict:
                    conflicts.add(ident)
                    continue
                if presence.bit_count() > previous_presence.bit_count():
                    galleries[ident] = features
            else:
                galleries[ident] = features
            # If a dominating revision exists, it has the most M1 lanes.
            # The union is only a coverage requirement, never a scoring input.
            required_presence[ident] = required_presence.get(ident, 0) | presence
            continue
        else:
            features = bridge.static_from_manifest(row)
        if not features:
            continue
        if ident in galleries and galleries[ident] != features:
            conflicts.add(ident)
        galleries[ident] = features
    records = [(ident, features) for ident, features in galleries.items() if ident not in conflicts]
    if use_stored_reports:
        records = [
            (ident, features) for ident, features in records
            if features and bridge.split_static_revision(features)[1] == required_presence[ident]
        ]
    if not records:
        return {**result, "status": "not_evaluated", "reason": "no_admitted_static_features"}
    candidates = bridge.retrieve(bridge.load_policy(), records, query.features, limit=limit)
    return {
        **result,
        "status": "evaluated" if candidates else "not_evaluated",
        **({} if candidates else {"reason": "no_nonzero_projection"}),
        "candidates": candidates,
    }


def _bridge_json(raw: bytes) -> dict:
    from fxapk.core._rd13_bridge import _bad_number, _one_key
    from fxapk.core.json_contract import parse_finite_json_float
    from fxapk.core.json_io import loads_bounded

    parsed = loads_bounded(
        raw.decode("utf-8"), depth_limit=32, object_pairs_hook=_one_key,
        parse_constant=_bad_number, parse_float=parse_finite_json_float,
    )
    if not isinstance(parsed, dict):
        raise TypeError("bridge input must be an object")
    return parsed


def _bridge_read_file(path: Path, limit: int) -> tuple[bytes, tuple[int, ...]]:
    """Use a verified read-only regular-file handle and a limited read on it."""
    import stat

    from fxapk.core.atomic import open_windows_leaf_read, pin_windows_directory
    from fxapk.core.bounded_io import read_limited

    if limit <= 0:
        raise OverflowError("bridge input budget exhausted")
    absolute = path.absolute()
    if ".." in absolute.parts or len(absolute.parts) > 128:
        raise ValueError("bridge input path is not admitted")

    def stamp(info: os.stat_result) -> tuple[int, ...]:
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def read(stream: BinaryIO) -> tuple[bytes, tuple[int, ...]]:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("bridge input is not a single-link regular file")
        if not 0 < before.st_size <= limit:
            raise ValueError("bridge input exceeds byte budget or is empty")
        raw = read_limited(stream, limit)
        after = stamp(os.fstat(stream.fileno()))
        if stamp(before) != after or len(raw) != before.st_size:
            raise ValueError("bridge input changed during read")
        return raw, after

    if os.name == "nt":
        with (
            pin_windows_directory(absolute.parent, leaf_budget=absolute.name) as parent,
            open_windows_leaf_read(parent, absolute.name) as stream,
        ):
            return read(stream)
    dir_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    dir_fd = os.open(absolute.anchor, dir_flags)
    try:
        for component in absolute.parent.parts[1:]:
            child = os.open(component, dir_flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = child
        fd = os.open(absolute.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                return read(stream)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def _bridge_materialized_rows(root: Path, row_limit: int) -> list[dict]:
    """Read strict snapshots with matched catalog authority, without SQLite/WAL."""
    max_bytes = 8 * 1024 * 1024

    def inputs(path: Path, *, missing_ok: bool = False) -> bytes:
        try:
            return _bridge_read_file(path, max_bytes)[0]
        except FileNotFoundError:
            if missing_ok:
                return b""
            raise

    def rows(raw: bytes) -> list[dict]:
        out = []
        for line in raw.split(b"\n"):
            if line.strip():
                if len(out) == row_limit or len(line) > 1024 * 1024:
                    raise OverflowError("bridge corpus row budget exceeded")
                out.append(_bridge_json(line))
        return out

    manifest_file, catalog_file = _facade().manifest_path(root), corpus_catalog.catalog_path(root)
    manifest_raw, catalog_raw = inputs(manifest_file, missing_ok=True), inputs(catalog_file, missing_ok=True)
    manifest_entries, catalog_rows = rows(manifest_raw), rows(catalog_raw)
    if any(_facade()._manifest_row_reason(row) is not None for row in manifest_entries):
        raise ValueError("invalid bridge corpus manifest")
    if any(corpus_catalog._validate_row(row) is not None for row in catalog_rows):
        raise ValueError("invalid bridge corpus catalog")
    if len({_facade().manifest_key(row) for row in manifest_entries}) != len(manifest_entries):
        raise ValueError("duplicate bridge corpus manifest row")
    by_key = {corpus_catalog.key_of(row): row for row in catalog_rows}
    if len(by_key) != len(catalog_rows):
        raise ValueError("duplicate bridge corpus catalog row")
    corpus_catalog.assert_manifest_catalog_coverage(manifest_entries, catalog_rows, root)
    if manifest_raw != inputs(manifest_file, missing_ok=True) or catalog_raw != inputs(catalog_file, missing_ok=True):
        raise ValueError("bridge corpus changed during query")
    materialized = []
    for row in manifest_entries:
        # Preserve the catalog lifecycle authority; never admit quarantined rows.
        entry = dict(row)
        annotation = by_key.get(corpus_catalog.key_of(row))
        entry["record_state"] = (annotation or {}).get("record_state", corpus_catalog.RECORD_ACTIVE)
        materialized.append(entry)
    return materialized
