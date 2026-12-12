"""Consume fxfetch's verified CLI handoff, then analyze each original APK offline.

No fxfetch Python imports, live service calls, target downloads or implicit retries.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import html
import io
import os
import re
import stat
import struct
import sys
import sysconfig
import time
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from fxapk.config.chain import build_control_chains
from fxapk.config.decode import decode_config_blob
from fxapk.config.models import (
    DecodeBudget,
    HARD_MAX_BLOB_BYTES,
    HARD_MAX_OUTPUT_BYTES,
    HARD_MAX_RAW_RECIPES,
    HARD_MAX_RECIPES,
    HARD_MAX_WORK_BYTES,
)
from fxapk.core import evidence_archive, tools
from fxapk.core.bounded_io import (
    has_unsafe_link_in_chain,
    is_symlink_or_reparse_stat,
    read_limited,
)
from fxapk.core.appcrypto import (
    CryptoRecipe,
    ParsedRecipeList,
    _eligible_recipe_exceeds_limits,
    _metadata_decode_allowed,
    _normalize_algo,
    _normalize_encoding,
    _normalize_iv_derive,
    _normalize_mode_and_segment,
    _normalize_padding,
    _recipe_dedup_key,
    _recipe_fields_within_bounds,
    _typed_recipe_decode_allowed,
)
from fxapk.core.config_probe_run import artifact_gaps
from fxapk.core.offline_review.common import json_value, read_bytes
from fxapk.core.offline_review.runner import write_json
from fxapk.core.proctree import run_owned
from fxapk.core.redact import redact_url

MAX_ARCHIVE = 2 * 1024**3
MAX_APK = 512 * 1024**2
MAX_PACKAGES = 8
MAX_CONFIG_BLOB_BYTES = HARD_MAX_BLOB_BYTES
MAX_CONFIG_BLOBS = 16
MAX_CONFIG_TOTAL_BYTES = 16 * 1024**2
MAX_HAR_MEMBER_BYTES = 8 * 1024**2
MAX_HAR_ENTRIES = 1000
MAX_HAR_HEADERS = 256
MAX_ATTEMPTED_MEMBERS = 32
MAX_ATTEMPTED_READ_BYTES = 16 * 1024**2
MAX_MANIFEST_SCAN = 2048
MAX_ARCHIVE_MEMBERS = 65536
MAX_CONFIG_SNAPSHOT_BYTES = 64 * 1024**2
MAX_CONFIG_SNAPSHOT_MEMBERS = 4096
MAX_CONFIG_DIRECTORY_BYTES = 4 * 1024**2
MAX_APK_REPORTS = 32
MAX_LEADS_PER_REPORT = 4096
MAX_ENDPOINTS_PER_REPORT = 4096

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RECIPE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_INPUT_RECIPE_INDEX_RE = re.compile(r"^input\.recipes\[(\d+)\]$")
_CONTENT_LENGTH_RE = re.compile(r"^[0-9]{1,18}$")
_CONFIG_ATTACHMENT_KINDS: frozenset[str] = frozenset(
    {"config", "remote_config", "config_blob", "response_body", "web_body", "artifact"}
)
_HAR_SUFFIXES: tuple[str, ...] = (".har", ".har.json")


@dataclass(frozen=True)
class _ExplicitRecipeEntry:
    recipe_id: str
    explicit_recipe_id: str | None
    recipe: CryptoRecipe
    summary: dict[str, Any]
    dedup_key: tuple[Any, ...]
    provenance_key: tuple[Any, ...]
    sample_sha256: str | None = None
    match_url_keys: frozenset[str] = frozenset()
    row_url_keys: frozenset[str] = frozenset()
    match_members: frozenset[str] = frozenset()
    default_timestamp: int | str | None = None
    default_raw_deflate: bool = False


@dataclass
class _ArchiveReadBudget:
    """Cumulative archive member and read-byte caps, including failed/mismatched reads."""

    max_members: int
    max_bytes: int
    attempted_members: int = 0
    attempted_bytes: int = 0
    member_budget_hit: bool = False
    byte_budget_hit: bool = False

    def remaining_bytes(self) -> int:
        return max(0, self.max_bytes - self.attempted_bytes)

    def try_consume_member(self) -> bool:
        if self.attempted_members >= self.max_members:
            self.member_budget_hit = True
            return False
        self.attempted_members += 1
        return True

    def charge_bytes(self, nbytes: int) -> bool:
        if nbytes > 0:
            self.attempted_bytes += nbytes
        if self.attempted_bytes > self.max_bytes:
            self.byte_budget_hit = True
            return False
        return True


def _valid_sha256(value: object) -> str | None:
    if isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None:
        return value
    return None


def _normalize_archive_member_path(path: object) -> str | None:
    if not isinstance(path, str) or not path or len(path) > 1024:
        return None
    if "\\" in path or "::" in path or ":" in path or "#" in path:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path) or path.startswith("/"):
        return None
    if any(not part or part in {".", ".."} for part in path.split("/")):
        return None
    return path


def _validate_archive_member_path(path: object) -> str:
    normalized = _normalize_archive_member_path(path)
    if normalized is None:
        raise ValueError("archive_member_path_invalid")
    return normalized


def _load_verified_archive_snapshot(
    source_archive: Path,
    expected_sha256: str,
    *,
    deadline: float | None = None,
) -> tuple[bytes | None, str | None]:
    """Read one size-capped immutable archive snapshot, verify its SHA-256, and preflight its ZIP directory.

    The exact verified ``bytes`` buffer is returned for in-memory ZIP parsing so
    subsequent reads cannot observe path-reopen TOCTOU mutations. Larger archives
    are skipped cleanly for this optional config stage without affecting baseline
    archive/package flows.
    """
    if deadline is not None and time.monotonic() >= deadline:
        return None, "intake_time_budget"
    try:
        before = evidence_archive._regular(source_archive)
    except FileNotFoundError:
        return None, "archive_input_not_regular"
    except evidence_archive.ArchiveError as error:
        return None, error.code
    if before.st_size > MAX_CONFIG_SNAPSHOT_BYTES:
        return None, "config_archive_snapshot_budget"

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    digest = hashlib.sha256()
    chunks: list[bytes] = []
    total = 0
    try:
        fd = os.open(source_archive, flags)
    except OSError:
        return None, "archive_read_failed"
    try:
        with os.fdopen(fd, "rb") as stream:
            after_open = os.fstat(stream.fileno())
            if not stat.S_ISREG(after_open.st_mode):
                return None, "archive_input_not_regular"
            if evidence_archive._identity(after_open) != evidence_archive._identity(before):
                return None, "archive_changed"
            if after_open.st_size > MAX_CONFIG_SNAPSHOT_BYTES:
                return None, "config_archive_snapshot_budget"
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    return None, "intake_time_budget"
                block = stream.read(1024 * 1024)
                if not block:
                    break
                total += len(block)
                if total > MAX_CONFIG_SNAPSHOT_BYTES:
                    return None, "config_archive_snapshot_budget"
                digest.update(block)
                chunks.append(block)
    except OSError:
        return None, "archive_read_failed"

    snapshot = b"".join(chunks)
    if digest.hexdigest() != expected_sha256:
        raise ValueError("source_archive_mismatch")

    member_limit = max(0, min(MAX_ARCHIVE_MEMBERS, MAX_CONFIG_SNAPSHOT_MEMBERS) - 1)
    limits = evidence_archive.Limits(
        archive_bytes=MAX_CONFIG_SNAPSHOT_BYTES,
        total_bytes=MAX_CONFIG_SNAPSHOT_BYTES,
        member_bytes=MAX_CONFIG_SNAPSHOT_BYTES,
        members=member_limit,
        metadata_bytes=MAX_CONFIG_DIRECTORY_BYTES,
    )
    try:
        evidence_archive._directory_budget(io.BytesIO(snapshot), len(snapshot), limits)
    except evidence_archive.ArchiveError as error:
        return None, error.code
    except (struct.error, OSError, ValueError):
        return None, "archive_directory_invalid"
    return snapshot, None


def _scan_archive_duplicate_members(
    bundle: zipfile.ZipFile,
    *,
    deadline: float | None = None,
) -> tuple[frozenset[str], str | None]:
    """Single bounded pass over archive central directory to detect duplicate member names."""
    if len(bundle.filelist) > min(MAX_ARCHIVE_MEMBERS, MAX_CONFIG_SNAPSHOT_MEMBERS):
        return frozenset(), "archive_member_budget"
    seen: set[str] = set()
    duplicates: set[str] = set()
    for idx, info in enumerate(bundle.filelist):
        if (idx & 255) == 0 and deadline is not None and time.monotonic() >= deadline:
            return frozenset(), "intake_time_budget"
        name = info.filename
        if name in seen:
            duplicates.add(name)
        else:
            seen.add(name)
    return frozenset(duplicates), None


def _read_verified_archive_member(
    bundle: zipfile.ZipFile,
    member_path: object,
    *,
    expected_size: object,
    expected_sha256: object,
    max_bytes: int,
    read_budget: _ArchiveReadBudget,
    deadline: float | None = None,
    duplicate_members: frozenset[str] = frozenset(),
) -> bytes:
    """Read bounded, hash- and size-verified bytes strictly from the verified archive.

    Every attempted read (including missing, invalid, mismatched or over-budget reads)
    is charged against ``read_budget`` and checked against ``deadline``.
    """
    if deadline is not None and time.monotonic() >= deadline:
        raise ValueError("intake_time_budget")
    if not read_budget.try_consume_member():
        raise ValueError("archive_member_budget")
    safe_path = _validate_archive_member_path(member_path)
    if safe_path in duplicate_members:
        raise ValueError("archive_member_duplicate")
    sha_hex = _valid_sha256(expected_sha256)
    if sha_hex is None:
        raise ValueError("config_blob_hash_invalid")
    if type(expected_size) is not int or expected_size <= 0:
        raise ValueError("config_blob_size_invalid")
    if expected_size > max_bytes:
        raise ValueError("config_blob_byte_budget")
    if expected_size > read_budget.remaining_bytes():
        read_budget.byte_budget_hit = True
        raise ValueError("config_blob_total_byte_budget")
    try:
        info = bundle.getinfo(safe_path)
    except KeyError as error:
        raise ValueError("archive_member_missing") from error
    if info.orig_filename != info.filename:
        raise ValueError("archive_member_path_invalid")
    mode = info.external_attr >> 16
    if info.is_dir() or (info.flag_bits & 1) or stat.S_IFMT(mode) not in {0, stat.S_IFREG}:
        raise ValueError("archive_member_unsupported")
    if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
        raise ValueError("archive_member_unsupported")
    if info.file_size > max_bytes:
        raise ValueError("config_blob_byte_budget")
    if info.file_size > read_budget.remaining_bytes():
        read_budget.byte_budget_hit = True
        raise ValueError("config_blob_total_byte_budget")
    if info.file_size != expected_size:
        raise ValueError("config_blob_size_mismatch")
    if not read_budget.charge_bytes(info.file_size):
        raise ValueError("config_blob_total_byte_budget")
    digest = hashlib.sha256()
    chunks: list[bytes] = []
    total = 0
    with bundle.open(info, "r") as incoming:
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise ValueError("intake_time_budget")
            block = incoming.read(65536)
            if not block:
                break
            total += len(block)
            if total > max_bytes:
                raise ValueError("config_blob_byte_budget")
            if total > expected_size:
                raise ValueError("config_blob_size_mismatch")
            digest.update(block)
            chunks.append(block)
    if total != expected_size:
        raise ValueError("config_blob_size_mismatch")
    if digest.hexdigest() != sha_hex:
        raise ValueError("config_blob_hash_mismatch")
    return b"".join(chunks)


def _url_match_keys(url: object) -> tuple[str, str] | None:
    if not isinstance(url, str) or not url or len(url) > 8192:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return None
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        hostname = (parts.hostname or "").lower()
        if scheme not in {"http", "https"} or not hostname:
            return None
        port = parts.port
    except ValueError:
        return None
    host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host}:{port}" if port is not None else host
    exact_key = urlunsplit((scheme, netloc, parts.path, parts.query, ""))
    path_key = urlunsplit((scheme, netloc, parts.path, "", ""))
    return exact_key, path_key


def _redact_optional_url(url: object) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    return redact_url(url, include_fingerprint=False)


def _is_jvm_origin(origin: object) -> bool:
    return isinstance(origin, str) and origin.strip().lower() == "javax.crypto.cipher"


def _recipe_secret_strings(raw: object, recipe: CryptoRecipe | None = None) -> tuple[str, ...]:
    found: list[str] = []
    if recipe is not None:
        for value in (recipe.key, recipe.iv_value, recipe.aad):
            if isinstance(value, str) and len(value) >= 4 and value not in found:
                found.append(value)
    if isinstance(raw, Mapping):
        for field in ("key", "iv_value", "iv", "aad"):
            value = raw.get(field)
            if isinstance(value, str) and len(value) >= 4 and value not in found:
                found.append(value)
    return tuple(found)


def _contains_secret(text: str, secrets: Sequence[str]) -> bool:
    lowered = text.lower()
    return any(secret.lower() in lowered for secret in secrets)


def _fallback_recipe_id(
    *,
    provenance_scope: str,
    ordinal: int,
    sample_sha256: str | None,
    origin: str,
    source: str,
    match_members: frozenset[str],
    secrets: Sequence[str],
) -> str:
    """Derive a stable fallback recipe ID solely from nonsecret source provenance."""
    safe_origin = origin.strip() if isinstance(origin, str) and origin.strip() and not _contains_secret(origin, secrets) else ""
    safe_source = source.strip() if isinstance(source, str) and source.strip() and not _contains_secret(source, secrets) else ""
    parts = (
        "fxapk-recipe-provenance-v1",
        provenance_scope,
        sample_sha256 or "",
        str(ordinal),
        safe_origin,
        safe_source,
        ",".join(sorted(match_members)),
    )
    digest = hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()[:16]
    return f"recipe:{digest}"


def _safe_explicit_recipe_id(
    raw: object,
    recipe: CryptoRecipe,
    *,
    provenance_scope: str,
    ordinal: int,
    sample_sha256: str | None,
    match_members: frozenset[str],
) -> tuple[str, str | None]:
    secrets = _recipe_secret_strings(raw, recipe)
    if isinstance(raw, Mapping) and isinstance(raw.get("recipe_id"), str):
        candidate = raw["recipe_id"].strip()
        if (
            _RECIPE_ID_RE.fullmatch(candidate) is not None
            and not _contains_secret(candidate, secrets)
        ):
            return candidate, candidate
    fallback = _fallback_recipe_id(
        provenance_scope=provenance_scope,
        ordinal=ordinal,
        sample_sha256=sample_sha256,
        origin=recipe.origin,
        source=recipe.source,
        match_members=match_members,
        secrets=secrets,
    )
    return fallback, None


def _safe_raw_recipe_id(raw: object) -> str | None:
    if not isinstance(raw, Mapping) or not isinstance(raw.get("recipe_id"), str):
        return None
    candidate = raw["recipe_id"].strip()
    if _RECIPE_ID_RE.fullmatch(candidate) is None:
        return None
    secrets = _recipe_secret_strings(raw)
    if _contains_secret(candidate, secrets):
        return None
    return candidate


def _recipe_summary(recipe: CryptoRecipe, recipe_id: str) -> dict[str, Any]:
    mode, _ = _normalize_mode_and_segment(recipe)
    algo = _normalize_algo(recipe.algo)
    padding = _normalize_padding(recipe.padding)
    key_encoding = _normalize_encoding(recipe.key_encoding)
    iv_derive = _normalize_iv_derive(recipe.iv_derive)
    summary: dict[str, Any] = {
        "algo": algo if algo in {"AES", "DES", "3DES"} else "unknown",
        "mode": mode if mode in {"CFB", "CBC", "ECB", "GCM"} else "unknown",
        "padding": padding if padding in {"pkcs7", "nopadding"} else "unknown",
        "key_encoding": key_encoding if key_encoding in {"utf8", "hex", "base64"} else "unknown",
        "iv_derive": (
            iv_derive
            if iv_derive in {"none", "fixed", "same_as_key", "md5(key+ts)[:16]"}
            else "unknown"
        ),
        "recipe_id": recipe_id,
    }
    if summary["mode"] == "GCM":
        summary["gcm_tag_bits"] = recipe.gcm_tag_bits
    return summary


def _extract_binding_urls(raw: Mapping[str, Any]) -> tuple[set[str], bool, bool]:
    out: set[str] = set()
    invalid = False
    truncated = False
    for field in ("source_url", "url", "match_url"):
        if field in raw and raw.get(field) is not None:
            keys = _url_match_keys(raw.get(field))
            if keys is None:
                invalid = True
            else:
                out.update(keys)
    if "match_urls" in raw and raw.get("match_urls") is not None:
        multi = raw.get("match_urls")
        if not isinstance(multi, Sequence) or isinstance(multi, (str, bytes, bytearray)):
            invalid = True
        else:
            if len(multi) > 32:
                truncated = True
            for item in multi[:32]:
                keys = _url_match_keys(item)
                if keys is None:
                    invalid = True
                else:
                    out.update(keys)
    return out, invalid, truncated


def _extract_binding_members(raw: Mapping[str, Any]) -> tuple[set[str], bool, bool]:
    out: set[str] = set()
    invalid = False
    truncated = False
    for field in ("source_member", "match_member"):
        if field in raw and raw.get(field) is not None:
            normalized = _normalize_archive_member_path(raw.get(field))
            if normalized is None:
                invalid = True
            else:
                out.add(normalized)
    if "match_members" in raw and raw.get("match_members") is not None:
        multi = raw.get("match_members")
        if not isinstance(multi, Sequence) or isinstance(multi, (str, bytes, bytearray)):
            invalid = True
        else:
            if len(multi) > 32:
                truncated = True
            for item in multi[:32]:
                normalized = _normalize_archive_member_path(item)
                if normalized is None:
                    invalid = True
                else:
                    out.add(normalized)
    return out, invalid, truncated


def _bounded_timestamp(value: object) -> int | str | None:
    if type(value) is int and value.bit_length() <= 64:
        return value
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,30}", value):
        return value
    return None


def _extract_explicit_recipes(
    source: Any,
    *,
    pinned_sample_sha256: str | None = None,
    inherited_url_keys: frozenset[str] = frozenset(),
    provenance_scope: str = "config-recipes",
) -> tuple[list[_ExplicitRecipeEntry], set[str], list[str]]:
    """Collect bounded explicit eligible recipes without weakening NX-1 eligibility gates.

    When ``pinned_sample_sha256`` is provided (verified report context), rows cannot
    override it. Deduplication merges only entries with identical provenance, bindings,
    and decode parameters.
    """
    if source is None:
        return [], set(), []
    reasons: list[str] = []
    ineligible_ids: set[str] = set()
    top_level_incomplete = False
    raw_iter: Sequence[Any]

    if isinstance(source, CryptoRecipe):
        raw_iter = (source,)
    elif isinstance(source, Mapping):
        if source.get("recipes_truncated") is True:
            reasons.append("recipes_truncated")
        if source.get("source_attribution_incomplete") is True:
            top_level_incomplete = True
        if not _metadata_decode_allowed(source) or _is_jvm_origin(source.get("origin")):
            if (rid := _safe_raw_recipe_id(source)) is not None:
                ineligible_ids.add(rid)
            nested_denied = source.get("recipes")
            if isinstance(nested_denied, Sequence) and not isinstance(nested_denied, (str, bytes, bytearray)):
                for denied_idx, item in enumerate(nested_denied):
                    if denied_idx >= HARD_MAX_RAW_RECIPES:
                        reasons.append("recipes_truncated")
                        break
                    if (nested_rid := _safe_raw_recipe_id(item)) is not None:
                        ineligible_ids.add(nested_rid)
            reasons.append("recipe_not_decode_eligible")
            return [], ineligible_ids, sorted(set(reasons))
        nested = source.get("recipes")
        if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes, bytearray)):
            if len(nested) > 0:
                raw_iter = nested
            elif "key" not in source:
                raw_iter = ()
            else:
                raw_iter = (source,)
        else:
            raw_iter = (source,)
    elif isinstance(source, Sequence) and not isinstance(source, (str, bytes, bytearray)):
        if isinstance(source, ParsedRecipeList) and source.truncated is True:
            reasons.append("recipes_truncated")
        raw_iter = source
    else:
        return [], set(), ["recipe_input_invalid"]

    entries: list[_ExplicitRecipeEntry] = []
    seen_identities: set[tuple[Any, ...]] = set()
    inspected = 0
    for ordinal, item in enumerate(raw_iter):
        if inspected >= HARD_MAX_RAW_RECIPES:
            reasons.append("recipes_truncated")
            break
        inspected += 1
        item_sample = pinned_sample_sha256
        row_urls: set[str] = set()
        item_members: set[str] = set()
        default_ts: int | str | None = None
        default_raw_deflate = False
        if isinstance(item, Mapping):
            if not _metadata_decode_allowed(item) or _is_jvm_origin(item.get("origin")):
                if (rid := _safe_raw_recipe_id(item)) is not None:
                    ineligible_ids.add(rid)
                reasons.append("recipe_not_decode_eligible")
                continue
            if _eligible_recipe_exceeds_limits(item):
                reasons.append("recipes_truncated")
                continue
            if item.get("sample_sha256") is not None:
                declared_sample = _valid_sha256(item.get("sample_sha256"))
                if declared_sample is None or (
                    pinned_sample_sha256 is not None and declared_sample != pinned_sample_sha256
                ):
                    reasons.append("recipe_input_invalid")
                    continue
                item_sample = declared_sample
            raw_ts = item.get("timestamp")
            default_ts = _bounded_timestamp(raw_ts)
            if raw_ts is not None and default_ts is None:
                reasons.append("recipe_input_invalid")
                continue
            raw_deflate_val = item.get("raw_deflate", False)
            if type(raw_deflate_val) is not bool:
                reasons.append("recipe_input_invalid")
                continue
            default_raw_deflate = raw_deflate_val
            extracted_urls, url_invalid, url_truncated = _extract_binding_urls(item)
            extracted_members, member_invalid, member_truncated = _extract_binding_members(item)
            if url_truncated or member_truncated:
                reasons.append("recipes_truncated")
                continue
            if url_invalid or member_invalid:
                reasons.append("recipe_input_invalid")
                continue
            rec = CryptoRecipe.from_meta(item)
            row_urls.update(extracted_urls)
            item_members.update(extracted_members)
        elif isinstance(item, CryptoRecipe):
            if not _typed_recipe_decode_allowed(item) or _is_jvm_origin(item.origin):
                reasons.append("recipe_not_decode_eligible")
                continue
            if _eligible_recipe_exceeds_limits(item):
                reasons.append("recipes_truncated")
                continue
            rec = item
        else:
            reasons.append("recipe_input_invalid")
            continue
        if (
            rec is None
            or not _typed_recipe_decode_allowed(rec)
            or _is_jvm_origin(rec.origin)
            or not _recipe_fields_within_bounds(rec)
        ):
            if (rid := _safe_raw_recipe_id(item)) is not None:
                ineligible_ids.add(rid)
            reasons.append("recipe_not_decode_eligible")
            continue
        if top_level_incomplete and not rec.source_attribution_incomplete:
            rec = replace(rec, source_attribution_incomplete=True)
        if rec.recipes_truncated is True:
            reasons.append("recipes_truncated")
        frozen_members = frozenset(item_members)
        frozen_row_urls = frozenset(row_urls)
        effective_urls = frozenset(inherited_url_keys | frozen_row_urls)
        recipe_id, explicit_id = _safe_explicit_recipe_id(
            item,
            rec,
            provenance_scope=provenance_scope,
            ordinal=ordinal,
            sample_sha256=item_sample,
            match_members=frozen_members,
        )
        dedup = _recipe_dedup_key(rec)
        provenance_key = (
            provenance_scope,
            item_sample,
            explicit_id,
            rec.origin,
            rec.source,
            rec.source_attribution_incomplete,
            rec.recipes_truncated,
        )
        entry_identity = (
            provenance_key,
            tuple(sorted(frozen_row_urls)),
            tuple(sorted(frozen_members)),
            dedup,
            default_ts,
            default_raw_deflate,
        )
        if entry_identity in seen_identities:
            continue
        if len(entries) >= HARD_MAX_RECIPES:
            reasons.append("recipes_truncated")
            break
        seen_identities.add(entry_identity)
        entries.append(
            _ExplicitRecipeEntry(
                recipe_id=recipe_id,
                explicit_recipe_id=explicit_id,
                recipe=rec,
                summary=_recipe_summary(rec, recipe_id),
                dedup_key=dedup,
                provenance_key=provenance_key,
                sample_sha256=item_sample,
                match_url_keys=effective_urls,
                row_url_keys=frozen_row_urls,
                match_members=frozen_members,
                default_timestamp=default_ts,
                default_raw_deflate=default_raw_deflate,
            )
        )
    return entries, ineligible_ids, sorted(set(reasons))


def _sanitize_offline_endpoint(ep: Any) -> Any:
    """Copy an offline report endpoint without runtime-binding enrichments."""
    if isinstance(ep, Mapping):
        copied = dict(ep)
        enrichment = copied.get("enrichment")
        if isinstance(enrichment, Mapping) and "config_runtime_bindings" in enrichment:
            cleaned = dict(enrichment)
            cleaned.pop("config_runtime_bindings", None)
            copied["enrichment"] = cleaned
        return copied
    return ep


def _collect_apk_config_context(
    analyzed_reports: Mapping[str, Mapping[str, Any]],
    *,
    deadline: float | None = None,
) -> tuple[
    list[_ExplicitRecipeEntry],
    dict[str, set[str]],
    dict[str, set[str]],
    dict[str, set[str]],
    dict[str, list[str]],
    set[str],
    dict[str, list[Any]],
    set[str],
    list[str],
]:
    """Gather REMOTE_CONFIG URLs, explicit eligible recipes and per-sample endpoints."""
    recipes: list[_ExplicitRecipeEntry] = []
    exact_url_to_samples: dict[str, set[str]] = {}
    path_url_to_samples: dict[str, set[str]] = {}
    sample_url_keys: dict[str, set[str]] = {}
    sample_reasons: dict[str, list[str]] = {}
    ineligible_ids: set[str] = set()
    endpoints_by_sample: dict[str, list[Any]] = {}
    verified_samples: set[str] = set()
    context_reasons: list[str] = []

    for report_idx, (sample_sha, report) in enumerate(sorted(analyzed_reports.items())):
        if deadline is not None and time.monotonic() >= deadline:
            context_reasons.append("intake_time_budget")
            break
        if report_idx >= MAX_APK_REPORTS:
            context_reasons.append("config_enumeration_budget")
            break
        valid_sha = _valid_sha256(sample_sha)
        if valid_sha is None or not isinstance(report, Mapping):
            context_reasons.append("sample_context_incomplete")
            continue
        meta = report.get("meta")
        meta = meta if isinstance(meta, Mapping) else {}
        meta_sample = meta.get("sample_sha256")
        if meta_sample is not None and meta_sample != valid_sha:
            context_reasons.append("sample_context_incomplete")
            continue
        verified_samples.add(valid_sha)
        apk_url_keys: set[str] = set()

        leads = report.get("leads")
        if isinstance(leads, list):
            for lead_idx, lead in enumerate(leads):
                if lead_idx >= MAX_LEADS_PER_REPORT:
                    context_reasons.append("config_enumeration_budget")
                    break
                if (lead_idx & 255) == 0 and deadline is not None and time.monotonic() >= deadline:
                    context_reasons.append("intake_time_budget")
                    break
                if not isinstance(lead, Mapping) or lead.get("category") != "REMOTE_CONFIG":
                    continue
                keys = _url_match_keys(lead.get("value"))
                if keys is not None:
                    exact_key, path_key = keys
                    apk_url_keys.update(keys)
                    exact_url_to_samples.setdefault(exact_key, set()).add(valid_sha)
                    path_url_to_samples.setdefault(path_key, set()).add(valid_sha)

        probe_plan = meta.get("config_probe_plan")
        if isinstance(probe_plan, Mapping) and isinstance(probe_plan.get("candidates"), list):
            candidates = probe_plan["candidates"]
            if len(candidates) > 40:
                context_reasons.append("config_enumeration_budget")
            for candidate in candidates[:40]:
                if not isinstance(candidate, Mapping):
                    continue
                keys = _url_match_keys(candidate.get("url"))
                if keys is not None:
                    exact_key, path_key = keys
                    apk_url_keys.update(keys)
                    exact_url_to_samples.setdefault(exact_key, set()).add(valid_sha)
                    path_url_to_samples.setdefault(path_key, set()).add(valid_sha)

        sample_url_keys[valid_sha] = apk_url_keys

        raw_endpoints = report.get("endpoints")
        sample_endpoints: list[Any] = []
        if isinstance(raw_endpoints, list):
            for ep_idx, ep in enumerate(raw_endpoints):
                if ep_idx >= MAX_ENDPOINTS_PER_REPORT:
                    context_reasons.append("config_enumeration_budget")
                    break
                sample_endpoints.append(_sanitize_offline_endpoint(ep))
        endpoints_by_sample[valid_sha] = sample_endpoints

        extracted, rejected_ids, reasons = _extract_explicit_recipes(
            meta.get("crypto_recipe"),
            pinned_sample_sha256=valid_sha,
            inherited_url_keys=frozenset(apk_url_keys),
            provenance_scope="apk-report",
        )
        recipes.extend(extracted)
        ineligible_ids.update(rejected_ids)
        if reasons:
            sample_reasons[valid_sha] = reasons
    return (
        recipes,
        exact_url_to_samples,
        path_url_to_samples,
        sample_url_keys,
        sample_reasons,
        ineligible_ids,
        endpoints_by_sample,
        verified_samples,
        sorted(set(context_reasons)),
    )


def _entry_source_url(entry: Mapping[str, Any]) -> str | None:
    for field in ("source_url", "url", "request_url"):
        value = entry.get(field)
        if isinstance(value, str) and value:
            return value
    source = entry.get("source")
    if isinstance(source, Mapping):
        for field in ("source_url", "url", "request_url"):
            value = source.get(field)
            if isinstance(value, str) and value:
                return value
    return None


def _entry_declared_archive_shas(entry: Mapping[str, Any]) -> tuple[object, ...]:
    source = entry.get("source")
    declarations = (entry, source) if isinstance(source, Mapping) else (entry,)
    return tuple(
        descriptor[field]
        for descriptor in declarations
        for field in ("source_archive_sha256", "archive_sha256")
        if field in descriptor
    )


def _canonical_descriptor_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return (
            "map",
            tuple(sorted((str(k), _canonical_descriptor_value(v)) for k, v in value.items())),
        )
    if isinstance(value, (list, tuple)):
        return ("seq", tuple(_canonical_descriptor_value(item) for item in value))
    if type(value) is bool:
        return ("bool", value)
    if type(value) is int:
        return ("int", value)
    if type(value) is float:
        return ("float", repr(value))
    if isinstance(value, str):
        return ("str", value)
    if value is None:
        return ("none", None)
    return ("other", type(value).__name__)


def _entry_declared_urls(entry: Mapping[str, Any]) -> tuple[object, ...]:
    source = entry.get("source")
    declarations = (entry, source) if isinstance(source, Mapping) else (entry,)
    return tuple(
        descriptor[field]
        for descriptor in declarations
        for field in ("source_url", "url", "request_url")
        if field in descriptor
    )


def _member_descriptor_signature(item: Mapping[str, Any], role: str) -> tuple[Any, ...]:
    return (
        role,
        _canonical_descriptor_value(_entry_declared_archive_shas(item)),
        "authorized" in item,
        _canonical_descriptor_value(item.get("authorized")),
        "complete" in item,
        _canonical_descriptor_value(item.get("complete")),
        "capture" in item,
        _canonical_descriptor_value(item.get("capture")),
        "validation" in item,
        _canonical_descriptor_value(item.get("validation")),
        _canonical_descriptor_value(item.get("sha256")),
        _canonical_descriptor_value(item.get("size")),
        "declared_length" in item,
        _canonical_descriptor_value(item.get("declared_length")),
        _canonical_descriptor_value(_entry_declared_urls(item)),
        _canonical_descriptor_value(item.get("sample_sha256")),
        _canonical_descriptor_value(item.get("recipe_id")),
        _canonical_descriptor_value(item.get("timestamp")),
        _canonical_descriptor_value(item.get("raw_deflate", False)),
        "entries" in item,
        _canonical_descriptor_value(item.get("entries")),
    )


def _har_entry_descriptor_signature(item: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        _canonical_descriptor_value(_entry_declared_archive_shas(item)),
        "declared_length" in item,
        _canonical_descriptor_value(item.get("declared_length")),
        "capture" in item,
        _canonical_descriptor_value(item.get("capture")),
        "complete" in item,
        _canonical_descriptor_value(item.get("complete")),
        "authorized" in item,
        _canonical_descriptor_value(item.get("authorized")),
        "validation" in item,
        _canonical_descriptor_value(item.get("validation")),
        _canonical_descriptor_value(_entry_declared_urls(item)),
        _canonical_descriptor_value(item.get("sample_sha256")),
        _canonical_descriptor_value(item.get("recipe_id")),
    )


def _collect_archive_config_candidates(
    manifest: Mapping[str, Any],
    known_url_keys: set[str],
    known_members: set[str],
    explicit_recipe_ids: set[str],
    *,
    deadline: float | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Identify preexisting same-archive config blob descriptors and HAR sources (bounded).

    Order-independent duplicate detection: conflicting descriptors for the same
    archive member cannot become permitted in either order and are flagged for
    fail-closed rejection.
    """
    direct_by_path: dict[str, dict[str, Any]] = {}
    hars_by_path: dict[str, dict[str, Any]] = {}
    invalid_direct: list[dict[str, Any]] = []
    invalid_hars: list[dict[str, Any]] = []
    signatures_by_path: dict[str, set[tuple[Any, ...]]] = {}
    enum_reasons: list[str] = []
    scanned = 0
    stop = False

    def _tick() -> bool:
        nonlocal scanned, stop
        if deadline is not None and time.monotonic() >= deadline:
            enum_reasons.append("intake_time_budget")
            stop = True
            return False
        if scanned >= MAX_MANIFEST_SCAN:
            enum_reasons.append("config_enumeration_budget")
            stop = True
            return False
        scanned += 1
        return True

    def _observe(item: Mapping[str, Any], role: str) -> str | None:
        norm = _normalize_archive_member_path(item.get("path"))
        if norm is not None:
            signatures_by_path.setdefault(norm, set()).add(
                _member_descriptor_signature(item, role)
            )
        return norm

    def _add(
        by_path: dict[str, dict[str, Any]],
        invalid_list: list[dict[str, Any]],
        item: Mapping[str, Any],
        *,
        role: str,
        require_validation: bool,
        require_complete: bool,
    ) -> None:
        norm = _observe(item, role)
        if norm is None:
            invalid_list.append({
                "entry": item,
                "member_path": None,
                "require_validation": require_validation,
                "require_complete": require_complete,
                "conflict": False,
            })
            return
        if norm not in by_path:
            by_path[norm] = {
                "entry": item,
                "member_path": norm,
                "require_validation": require_validation,
                "require_complete": require_complete,
                "conflict": False,
            }

    attachments = manifest.get("attachments")
    if isinstance(attachments, list):
        for item in attachments:
            if not _tick():
                break
            if not isinstance(item, Mapping):
                continue
            kind = str(item.get("kind") or "").strip().lower()
            if kind in {"package", "certificate"}:
                _observe(item, f"other:{kind}")
                continue
            if kind == "har":
                _add(
                    hars_by_path,
                    invalid_hars,
                    item,
                    role="har",
                    require_validation=True,
                    require_complete=True,
                )
            elif kind in _CONFIG_ATTACHMENT_KINDS:
                _add(
                    direct_by_path,
                    invalid_direct,
                    item,
                    role="direct",
                    require_validation=True,
                    require_complete=True,
                )
            else:
                _observe(item, f"other:{kind or 'attachment'}")

    if not stop:
        for bucket_name in ("config_artifacts", "config_blobs"):
            if stop:
                break
            bucket = manifest.get(bucket_name)
            if isinstance(bucket, list):
                for item in bucket:
                    if not _tick():
                        break
                    if isinstance(item, Mapping):
                        _add(
                            direct_by_path,
                            invalid_direct,
                            item,
                            role="direct",
                            require_validation="validation" in item,
                            require_complete=True,
                        )

    if not stop:
        files = manifest.get("files")
        if isinstance(files, list):
            for item in files:
                if not _tick():
                    break
                if not isinstance(item, Mapping):
                    continue
                path = item.get("path")
                if isinstance(path, str) and path.lower().endswith(_HAR_SUFFIXES):
                    recipe_id = item.get("recipe_id")
                    if (
                        known_url_keys
                        or (explicit_recipe_ids and isinstance(item.get("entries"), list))
                        or (isinstance(recipe_id, str) and recipe_id in explicit_recipe_ids)
                        or path in known_members
                    ):
                        _add(
                            hars_by_path,
                            invalid_hars,
                            item,
                            role="har",
                            require_validation="validation" in item,
                            require_complete=False,
                        )
                    else:
                        _observe(item, "har")
                    continue
                kind = str(item.get("kind") or "").strip().lower()
                url_keys = _url_match_keys(_entry_source_url(item))
                matched_url = url_keys is not None and bool(known_url_keys.intersection(url_keys))
                matched_member = isinstance(path, str) and path in known_members
                has_explicit_binding = (
                    kind in _CONFIG_ATTACHMENT_KINDS
                    or (isinstance(item.get("recipe_id"), str) and bool(item["recipe_id"].strip()))
                    or _valid_sha256(item.get("sample_sha256")) is not None
                    or (isinstance(item.get("recipe_id"), str) and item["recipe_id"].strip() in explicit_recipe_ids)
                )
                if matched_url or matched_member or has_explicit_binding:
                    _add(
                        direct_by_path,
                        invalid_direct,
                        item,
                        role="direct",
                        require_validation="validation" in item,
                        require_complete=False,
                    )
                else:
                    _observe(item, "file")

    conflicting_paths = {
        path for path, sigs in signatures_by_path.items() if len(sigs) > 1
    } | (set(direct_by_path) & set(hars_by_path))

    direct: list[dict[str, Any]] = []
    for path, row in direct_by_path.items():
        if path in conflicting_paths:
            row["conflict"] = True
        direct.append(row)
    direct.extend(invalid_direct)

    hars: list[dict[str, Any]] = []
    for path, row in hars_by_path.items():
        if path in direct_by_path:
            # Already emitted once as a conflicting direct item.
            continue
        if path in conflicting_paths:
            row["conflict"] = True
        hars.append(row)
    hars.extend(invalid_hars)

    return direct, hars, sorted(set(enum_reasons))


def _entry_member_compatible(entry: _ExplicitRecipeEntry, member_ref: str | None) -> bool:
    if not entry.match_members:
        return True
    return member_ref is not None and member_ref in entry.match_members


def _match_explicit_recipes(
    *,
    member_ref: str | None,
    raw_url: str | None,
    explicit_sample_sha: str | None,
    explicit_recipe_id: str | None,
    recipes: list[_ExplicitRecipeEntry],
    verified_samples: set[str],
    exact_url_to_samples: dict[str, set[str]],
    path_url_to_samples: dict[str, set[str]],
    sample_url_keys: dict[str, set[str]],
    sample_reasons: dict[str, list[str]],
    ineligible_ids: set[str],
    global_recipe_reasons: list[str],
    context_reasons: list[str],
    max_recipes: int = HARD_MAX_RECIPES,
) -> tuple[list[_ExplicitRecipeEntry], str | None, bool, list[str]]:
    """Match a verified archive blob to explicit eligible recipe(s) without guessing.

    Every supplied recipe ID, sample, explicit member, and URL binding must agree
    with every available binding in verified sample context. Fails closed on
    incomplete/capped context, distinct provenances, or binding disagreement.
    """
    recipe_cap = max(0, min(max_recipes, HARD_MAX_RECIPES))
    if context_reasons:
        reasons_out = set(context_reasons)
        if "config_enumeration_budget" in reasons_out:
            reasons_out.add("budget_exhausted")
        return [], None, False, sorted(reasons_out)

    global_truncated = "recipes_truncated" in global_recipe_reasons
    any_sample_truncated = any("recipes_truncated" in reasons for reasons in sample_reasons.values())

    url_keys: tuple[str, str] | None = None
    url_context_samples: set[str] = set()
    if raw_url is not None:
        url_keys = _url_match_keys(raw_url)
        if url_keys is None:
            return [], None, False, ["explicit_recipe_binding_mismatch"]
        exact_key, path_key = url_keys
        url_context_samples = (
            exact_url_to_samples.get(exact_key, set())
            | path_url_to_samples.get(path_key, set())
        )

    if explicit_sample_sha is not None and explicit_sample_sha not in verified_samples:
        return [], None, False, ["explicit_recipe_binding_mismatch"]

    def _entry_url_compatible(entry: _ExplicitRecipeEntry) -> bool:
        if entry.row_url_keys:
            if url_keys is None or not entry.row_url_keys.intersection(url_keys):
                return False
        if url_keys is not None and entry.match_url_keys:
            if not entry.match_url_keys.intersection(url_keys):
                return False
        return True

    def _sample_url_compatible(sample: str | None) -> bool:
        if sample is not None and url_keys is not None:
            known = sample_url_keys.get(sample)
            if known and not known.intersection(url_keys):
                return False
        return True

    def _has_unverified_sample(entries: Sequence[_ExplicitRecipeEntry]) -> bool:
        return any(
            entry.sample_sha256 is not None and entry.sample_sha256 not in verified_samples
            for entry in entries
        )

    def _has_provenance_conflict(entries: Sequence[_ExplicitRecipeEntry]) -> bool:
        if any(entry.recipe.source_attribution_incomplete for entry in entries):
            return True
        if len({entry.sample_sha256 for entry in entries}) > 1:
            return True
        if len({entry.provenance_key[0] for entry in entries}) > 1:
            return True
        by_dedup: dict[tuple[Any, ...], set[tuple[Any, ...]]] = {}
        for entry in entries:
            by_dedup.setdefault(entry.dedup_key, set()).add(entry.provenance_key)
        return any(len(pkeys) > 1 for pkeys in by_dedup.values())

    member_bound = (
        [entry for entry in recipes if member_ref in entry.match_members]
        if member_ref is not None
        else []
    )

    if explicit_recipe_id is not None:
        if global_truncated or any_sample_truncated:
            return [], explicit_sample_sha, False, ["budget_exhausted", "recipes_truncated"]

        by_id = [entry for entry in recipes if entry.recipe_id == explicit_recipe_id]
        if explicit_recipe_id in ineligible_ids:
            if not by_id:
                return [], explicit_sample_sha, False, ["recipe_not_decode_eligible"]
            return [], explicit_sample_sha, False, ["ambiguous_recipe_id"]
        if not by_id:
            return [], explicit_sample_sha, False, ["explicit_recipe_not_found"]
        if len(by_id) > 1 or by_id[0].recipe.source_attribution_incomplete:
            return [], explicit_sample_sha, False, ["ambiguous_recipe_id"]

        chosen = by_id[0]
        if chosen.sample_sha256 is not None and chosen.sample_sha256 not in verified_samples:
            return [], None, False, ["explicit_recipe_binding_mismatch"]

        bound_samples: set[str] = set(url_context_samples)
        if explicit_sample_sha is not None:
            bound_samples.add(explicit_sample_sha)
        if chosen.sample_sha256 is not None:
            bound_samples.add(chosen.sample_sha256)
        if len(bound_samples) > 1:
            return [], None, False, ["explicit_recipe_binding_mismatch"]
        sample = next(iter(bound_samples), None)

        if not _entry_member_compatible(chosen, member_ref):
            return [], sample, False, ["explicit_recipe_binding_mismatch"]
        if any(entry != chosen for entry in member_bound):
            return [], sample, False, ["explicit_recipe_binding_mismatch"]
        if not _entry_url_compatible(chosen) or not _sample_url_compatible(sample):
            return [], sample, False, ["explicit_recipe_binding_mismatch"]
        if url_keys is not None:
            url_recipe_samples = {
                entry.sample_sha256
                for entry in recipes
                if entry.sample_sha256 is not None and entry.match_url_keys.intersection(url_keys)
            }
            if url_recipe_samples and (sample is None or url_recipe_samples != {sample}):
                return [], None, False, ["explicit_recipe_binding_mismatch"]
        if recipe_cap < 1:
            return [], sample, False, ["budget_exhausted", "recipes_truncated"]
        return [chosen], sample, False, []

    if explicit_sample_sha is not None:
        if global_truncated or any_sample_truncated:
            return [], explicit_sample_sha, False, ["budget_exhausted", "recipes_truncated"]
        if url_context_samples and url_context_samples != {explicit_sample_sha}:
            return [], None, False, ["explicit_recipe_binding_mismatch"]
        if not _sample_url_compatible(explicit_sample_sha):
            return [], explicit_sample_sha, False, ["explicit_recipe_binding_mismatch"]
        if url_keys is not None:
            url_recipe_samples = {
                entry.sample_sha256
                for entry in recipes
                if entry.sample_sha256 is not None and entry.match_url_keys.intersection(url_keys)
            }
            if url_recipe_samples and url_recipe_samples != {explicit_sample_sha}:
                return [], None, False, ["explicit_recipe_binding_mismatch"]
        if member_bound:
            if any(entry.sample_sha256 != explicit_sample_sha for entry in member_bound):
                return [], None, False, ["explicit_recipe_binding_mismatch"]
            if any(not _entry_url_compatible(entry) for entry in member_bound):
                return [], explicit_sample_sha, False, ["explicit_recipe_binding_mismatch"]

        by_sample = [entry for entry in recipes if entry.sample_sha256 == explicit_sample_sha]
        if any(entry.recipe.source_attribution_incomplete for entry in by_sample):
            return [], explicit_sample_sha, False, ["ambiguous_recipe_match"]
        selected = [
            entry
            for entry in by_sample
            if _entry_member_compatible(entry, member_ref) and _entry_url_compatible(entry)
        ]
        if not selected:
            reasons = sample_reasons.get(explicit_sample_sha, [])
            if "recipe_not_decode_eligible" in reasons:
                return [], explicit_sample_sha, False, ["recipe_not_decode_eligible"]
            if by_sample:
                return [], explicit_sample_sha, False, ["explicit_recipe_binding_mismatch"]
            return [], explicit_sample_sha, False, ["no_matched_explicit_recipe"]
        if _has_provenance_conflict(selected):
            return [], explicit_sample_sha, False, ["ambiguous_recipe_match"]
        if len(selected) > recipe_cap:
            return [], explicit_sample_sha, False, ["budget_exhausted", "recipes_truncated"]
        return selected, explicit_sample_sha, False, []

    if member_bound:
        if global_truncated or any_sample_truncated:
            return [], None, False, ["budget_exhausted", "recipes_truncated"]
        if _has_unverified_sample(member_bound):
            return [], None, False, ["explicit_recipe_binding_mismatch"]
        if _has_provenance_conflict(member_bound):
            return [], None, False, ["ambiguous_recipe_match"]
        sample = member_bound[0].sample_sha256
        if any(not _entry_url_compatible(entry) for entry in member_bound):
            return [], sample, False, ["explicit_recipe_binding_mismatch"]
        if url_keys is not None:
            url_other_recipes = [
                entry
                for entry in recipes
                if entry not in member_bound and entry.match_url_keys.intersection(url_keys)
            ]
            combined = set(url_context_samples) | ({sample} if sample is not None else set())
            combined.update(
                entry.sample_sha256 for entry in url_other_recipes if entry.sample_sha256 is not None
            )
            if len(combined) > 1 or url_other_recipes:
                return [], None, False, ["ambiguous_recipe_match"]
            if sample is None and len(url_context_samples) == 1:
                sample = next(iter(url_context_samples))
            if not _sample_url_compatible(sample):
                return [], sample, False, ["explicit_recipe_binding_mismatch"]
        if len(member_bound) > recipe_cap:
            return [], sample, False, ["budget_exhausted", "recipes_truncated"]
        return member_bound, sample, False, []

    if url_keys is None:
        return [], None, False, ["no_matched_explicit_recipe"]
    if global_truncated or any_sample_truncated:
        return [], None, False, ["budget_exhausted", "recipes_truncated"]

    matched_recipes = [
        entry for entry in recipes if entry.match_url_keys.intersection(url_keys)
    ]
    if any(not _entry_member_compatible(entry, member_ref) for entry in matched_recipes):
        return [], None, False, ["explicit_recipe_binding_mismatch"]
    if _has_unverified_sample(matched_recipes):
        return [], None, False, ["explicit_recipe_binding_mismatch"]
    if matched_recipes and _has_provenance_conflict(matched_recipes):
        return [], None, False, ["ambiguous_recipe_match"]

    recipe_samples = {
        entry.sample_sha256 for entry in matched_recipes if entry.sample_sha256 is not None
    }
    combined_samples = set(url_context_samples) | recipe_samples
    if len(combined_samples) > 1:
        return [], None, False, ["ambiguous_recipe_match"]
    sample = next(iter(combined_samples), None)
    if not _sample_url_compatible(sample):
        return [], sample, False, ["explicit_recipe_binding_mismatch"]

    if matched_recipes:
        if len(matched_recipes) > recipe_cap:
            return [], sample, False, ["budget_exhausted", "recipes_truncated"]
        return matched_recipes, sample, False, []

    if sample is not None:
        if "recipe_not_decode_eligible" in sample_reasons.get(sample, []):
            return [], sample, False, ["recipe_not_decode_eligible"]
        # Uniquely matched APK REMOTE_CONFIG URL with no crypto recipe on that APK:
        # permit pure offline non-crypto decode (gzip/zlib/base64/json), never guessing keys.
        return [], sample, True, []

    return [], None, False, ["no_matched_explicit_recipe"]


def _parse_har_headers(
    headers: object,
) -> tuple[int | None, bool, bool, bool]:
    """Parse HTTP Content-Length / Content-Encoding from bounded HAR response headers.

    Returns ``(declared_length, length_invalid, non_identity_encoding, headers_over_cap)``.
    Never synthesizes a Content-Length.
    """
    if headers is None:
        return None, False, False, False
    if not isinstance(headers, Sequence) or isinstance(headers, (str, bytes, bytearray)):
        return None, True, False, False
    lengths: set[int] = set()
    length_invalid = False
    non_identity = False
    for idx, header in enumerate(headers):
        if idx >= MAX_HAR_HEADERS:
            return None, True, non_identity, True
        if not isinstance(header, Mapping):
            continue
        name = header.get("name")
        value = header.get("value")
        if not isinstance(name, str):
            continue
        low_name = name.strip().lower()
        if not isinstance(value, str):
            length_invalid |= low_name == "content-length"
            non_identity |= low_name == "content-encoding"
            continue
        if low_name == "content-length":
            stripped = value.strip()
            if _CONTENT_LENGTH_RE.fullmatch(stripped) is not None:
                lengths.add(int(stripped))
            else:
                length_invalid = True
        elif low_name == "content-encoding":
            for token in value.split(","):
                norm = token.strip().lower()
                if norm and norm != "identity":
                    non_identity = True
    if len(lengths) > 1 or length_invalid:
        return None, True, non_identity, False
    return (next(iter(lengths)) if lengths else None), False, non_identity, False


def _resolve_decode_recipe_attribution(
    transforms: list[dict[str, Any]],
    matched: list[_ExplicitRecipeEntry],
    *,
    single_mode: bool,
) -> tuple[str | None, dict[str, Any] | None, list[dict[str, Any]], list[str]]:
    """Bind matched explicit recipe_id onto AES transforms without exposing secrets."""
    out_transforms: list[dict[str, Any]] = []
    matched_entries: list[_ExplicitRecipeEntry] = []
    extra_gaps: list[str] = []
    ambiguous = False

    for step in transforms:
        copied = dict(step)
        if copied.get("step") == "aes":
            if copied.get("recipe_attribution") == "non_unique":
                ambiguous = True
            else:
                ref = copied.get("recipe_ref")
                entry: _ExplicitRecipeEntry | None = None
                if single_mode and ref == "input.recipe" and len(matched) == 1:
                    entry = matched[0]
                elif isinstance(ref, str) and (match := _INPUT_RECIPE_INDEX_RE.fullmatch(ref)):
                    idx = int(match.group(1))
                    if 0 <= idx < len(matched):
                        entry = matched[idx]
                if entry is not None:
                    copied["recipe_id"] = entry.recipe_id
                    matched_entries.append(entry)
                else:
                    ambiguous = True
        out_transforms.append(copied)

    if ambiguous:
        extra_gaps.append("recipe_attribution_non_unique")
        return None, None, out_transforms, extra_gaps
    unique_ids = list(dict.fromkeys(entry.recipe_id for entry in matched_entries))
    if len(unique_ids) == 1:
        if (
            len({entry.provenance_key for entry in matched_entries}) > 1
            or len({entry.dedup_key for entry in matched_entries}) > 1
        ):
            extra_gaps.append("recipe_attribution_non_unique")
            return None, None, out_transforms, extra_gaps
        chosen = matched_entries[0]
        return chosen.recipe_id, dict(chosen.summary), out_transforms, extra_gaps
    if len(unique_ids) > 1:
        extra_gaps.append("multiple_recipes_applied")
        return None, None, out_transforms, extra_gaps
    return None, None, out_transforms, extra_gaps


def decode_same_archive_configs(
    source_archive: Path,
    source_archive_sha256: str,
    manifest: Mapping[str, Any],
    analyzed_reports: Mapping[str, Mapping[str, Any]],
    *,
    config_recipes: Sequence[Mapping[str, Any] | CryptoRecipe] | Mapping[str, Any] | None = None,
    deadline: float | None = None,
    budget: DecodeBudget | None = None,
) -> dict[str, Any]:
    """Decode preexisting authorized bounded config bytes strictly from one verified archive.

    Pure offline: never fetches URLs, never reads paths outside ``source_archive``,
    never weakens NX-1 recipe eligibility, and always records ``runtime_observed=False``.
    """
    verified_archive_sha = _valid_sha256(source_archive_sha256)
    if verified_archive_sha is None:
        raise ValueError("source_archive_mismatch")

    def _empty_result(state: str, reason_codes: list[str]) -> dict[str, Any]:
        return {
            "schema_version": "fxapk.fetch-intake-config-decode.v1",
            "online": False,
            "runtime_observed": False,
            "source_archive_sha256": verified_archive_sha,
            "state": state,
            "reason_codes": sorted(set(reason_codes)),
            "artifacts": [],
            "control_chains": [],
            "items": [],
        }

    if deadline is not None and time.monotonic() >= deadline:
        return _empty_result("failed", ["intake_time_budget"])

    (
        apk_recipes,
        exact_url_to_samples,
        path_url_to_samples,
        sample_url_keys,
        sample_reasons,
        ineligible_ids,
        endpoints_by_sample,
        verified_samples,
        context_reasons,
    ) = _collect_apk_config_context(analyzed_reports, deadline=deadline)
    if "intake_time_budget" in context_reasons:
        return _empty_result("failed", context_reasons)

    extra_recipes, extra_ineligible, extra_recipe_reasons = _extract_explicit_recipes(
        config_recipes,
        pinned_sample_sha256=None,
        provenance_scope="config-recipes",
    )
    ineligible_ids.update(extra_ineligible)

    all_recipes = [*apk_recipes, *extra_recipes]
    known_url_keys: set[str] = set(exact_url_to_samples) | set(path_url_to_samples)
    known_members: set[str] = set()
    explicit_recipe_ids: set[str] = set()
    for entry in all_recipes:
        known_url_keys.update(entry.match_url_keys)
        known_members.update(entry.match_members)
        explicit_recipe_ids.add(entry.recipe_id)

    direct_candidates, har_sources, enum_reasons = _collect_archive_config_candidates(
        manifest,
        known_url_keys,
        known_members,
        explicit_recipe_ids,
        deadline=deadline,
    )
    match_context_reasons = sorted(set(context_reasons) | set(enum_reasons))
    global_reasons: set[str] = set(match_context_reasons)
    if "intake_time_budget" in global_reasons:
        return _empty_result("failed", sorted(global_reasons))
    if not direct_candidates and not har_sources:
        if global_reasons:
            return _empty_result("failed", sorted(global_reasons))
        return _empty_result("not_run", ["no_config_candidates"])

    snapshot, snapshot_error = _load_verified_archive_snapshot(
        source_archive,
        verified_archive_sha,
        deadline=deadline,
    )
    if snapshot is None:
        err_code = snapshot_error or "archive_read_failed"
        if err_code == "config_archive_snapshot_budget" and not global_reasons:
            return _empty_result("not_run", [err_code])
        return _empty_result("failed", [*global_reasons, err_code])

    effective_budget = (budget or DecodeBudget()).normalized()
    items: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    read_budget = _ArchiveReadBudget(
        max_members=MAX_ATTEMPTED_MEMBERS,
        max_bytes=MAX_ATTEMPTED_READ_BYTES,
    )
    remaining_decode_bytes = MAX_CONFIG_TOTAL_BYTES
    remaining_decode_work = effective_budget.max_work_bytes
    remaining_decode_output = effective_budget.max_output_bytes
    processed = 0
    har_entries_scanned = 0

    def _record_item(
        *,
        source_member: str | None,
        raw_url: str | None,
        state: str,
        reason_codes: list[str],
        sha256: str | None = None,
        source_member_sha256: str | None = None,
        source_entry_pointer: str | None = None,
        derived_body_sha256: str | None = None,
        size: int | None = None,
        decoded: bool = False,
        recipe_id: str | None = None,
        decode_chain: list[str] | None = None,
        sample_sha256: str | None = None,
        material: dict[str, Any] | None = None,
        exception_type: str | None = None,
    ) -> None:
        row: dict[str, Any] = {
            "source_archive_sha256": verified_archive_sha,
            "source_member": source_member,
            "source_url": _redact_optional_url(raw_url),
            "state": state,
            "reason_codes": sorted(set(reason_codes)),
            "sha256": sha256,
            "size": size,
            "decoded": decoded,
            "recipe_id": recipe_id,
            "decode_chain": list(decode_chain or []),
            "runtime_observed": False,
        }
        if source_member_sha256 is not None:
            row["source_member_sha256"] = source_member_sha256
        if source_entry_pointer is not None:
            row["source_entry_pointer"] = source_entry_pointer
        if derived_body_sha256 is not None:
            row["derived_body_sha256"] = derived_body_sha256
        if sample_sha256 is not None:
            row["sample_sha256"] = sample_sha256
        if material is not None:
            row["material"] = dict(material)
        if exception_type is not None:
            row["exception_type"] = exception_type
        items.append(row)

    def _decode_one_verified_blob(
        *,
        source_member: str,
        match_member_ref: str | None,
        blob: bytes,
        blob_sha256: str,
        source_member_sha256: str,
        source_entry_pointer: str | None,
        derived_body_sha256: str | None,
        material: dict[str, Any],
        raw_url: str | None,
        explicit_sample_sha: str | None,
        explicit_recipe_id: str | None,
        timestamp: int | str | None,
        raw_deflate: bool,
    ) -> None:
        nonlocal remaining_decode_work, remaining_decode_output
        if deadline is not None and time.monotonic() >= deadline:
            global_reasons.add("intake_time_budget")
            _record_item(
                source_member=source_member,
                source_member_sha256=source_member_sha256,
                source_entry_pointer=source_entry_pointer,
                derived_body_sha256=derived_body_sha256,
                raw_url=raw_url,
                state="failed",
                reason_codes=["intake_time_budget"],
                sha256=blob_sha256,
                size=len(blob),
                material=material,
            )
            return

        matched, matched_sample, allow_unencrypted, match_reasons = _match_explicit_recipes(
            member_ref=match_member_ref,
            raw_url=raw_url,
            explicit_sample_sha=explicit_sample_sha,
            explicit_recipe_id=explicit_recipe_id,
            recipes=all_recipes,
            verified_samples=verified_samples,
            exact_url_to_samples=exact_url_to_samples,
            path_url_to_samples=path_url_to_samples,
            sample_url_keys=sample_url_keys,
            sample_reasons=sample_reasons,
            ineligible_ids=ineligible_ids,
            global_recipe_reasons=extra_recipe_reasons,
            context_reasons=match_context_reasons,
            max_recipes=effective_budget.max_recipes,
        )
        verified_sample = (
            matched_sample
            if matched_sample is not None and matched_sample in verified_samples
            else None
        )
        if match_reasons:
            failed_match = any(
                code in {
                    "ambiguous_recipe_match",
                    "ambiguous_recipe_id",
                    "budget_exhausted",
                    "config_enumeration_budget",
                    "explicit_recipe_binding_mismatch",
                    "sample_context_incomplete",
                }
                for code in match_reasons
            )
            _record_item(
                source_member=source_member,
                source_member_sha256=source_member_sha256,
                source_entry_pointer=source_entry_pointer,
                derived_body_sha256=derived_body_sha256,
                raw_url=raw_url,
                state="failed" if failed_match else "not_run",
                reason_codes=match_reasons,
                sha256=blob_sha256,
                size=len(blob),
                sample_sha256=verified_sample,
                material=material,
            )
            return

        effective_ts = timestamp
        effective_raw_deflate = raw_deflate
        if len(matched) == 1:
            if effective_ts is None:
                effective_ts = matched[0].default_timestamp
            if not effective_raw_deflate:
                effective_raw_deflate = matched[0].default_raw_deflate
        elif len(matched) > 1:
            raw_deflate_values = {entry.default_raw_deflate for entry in matched}
            if not effective_raw_deflate:
                if len(raw_deflate_values) == 1:
                    effective_raw_deflate = next(iter(raw_deflate_values))
                else:
                    _record_item(
                        source_member=source_member,
                        source_member_sha256=source_member_sha256,
                        source_entry_pointer=source_entry_pointer,
                        derived_body_sha256=derived_body_sha256,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=["ambiguous_recipe_match"],
                        sha256=blob_sha256,
                        size=len(blob),
                        sample_sha256=verified_sample,
                        material=material,
                    )
                    return
            if effective_ts is None:
                all_ts = {entry.default_timestamp for entry in matched}
                if len(all_ts) == 1:
                    effective_ts = next(iter(all_ts))
                elif any(_normalize_iv_derive(entry.recipe.iv_derive) == "md5(key+ts)[:16]" for entry in matched):
                    _record_item(
                        source_member=source_member,
                        source_member_sha256=source_member_sha256,
                        source_entry_pointer=source_entry_pointer,
                        derived_body_sha256=derived_body_sha256,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=["ambiguous_recipe_match"],
                        sha256=blob_sha256,
                        size=len(blob),
                        sample_sha256=verified_sample,
                        material=material,
                    )
                    return

        if not matched and not allow_unencrypted:
            _record_item(
                source_member=source_member,
                source_member_sha256=source_member_sha256,
                source_entry_pointer=source_entry_pointer,
                derived_body_sha256=derived_body_sha256,
                raw_url=raw_url,
                state="not_run",
                reason_codes=["no_matched_explicit_recipe"],
                sha256=blob_sha256,
                size=len(blob),
                sample_sha256=verified_sample,
                material=material,
            )
            return

        if remaining_decode_work < max(1, len(blob)) or remaining_decode_output <= 0:
            global_reasons.add("config_decode_budget")
            _record_item(
                source_member=source_member,
                source_member_sha256=source_member_sha256,
                source_entry_pointer=source_entry_pointer,
                derived_body_sha256=derived_body_sha256,
                raw_url=raw_url,
                state="failed",
                reason_codes=["budget_exhausted"],
                sha256=blob_sha256,
                size=len(blob),
                sample_sha256=verified_sample,
                material=material,
            )
            return

        # Decoder does not return actual work/output consumed; reserve the full
        # strict per-call upper bound up front (counting failure paths too) and
        # pass that exact bound to DecodeBudget.
        per_call_work_cap = min(
            effective_budget.max_work_bytes,
            max(16 * 1024, min(HARD_MAX_WORK_BYTES // 4, len(blob) * 32 + 16 * 1024)),
        )
        per_call_output_cap = min(
            effective_budget.max_output_bytes,
            effective_budget.max_blob_bytes,
            max(64 * 1024, min(HARD_MAX_OUTPUT_BYTES // 4, len(blob) * 16 + 64 * 1024)),
        )
        reserved_work = min(remaining_decode_work, per_call_work_cap)
        reserved_output = min(remaining_decode_output, per_call_output_cap)
        remaining_decode_work -= reserved_work
        remaining_decode_output -= reserved_output

        item_budget = DecodeBudget(
            max_blob_bytes=effective_budget.max_blob_bytes,
            max_depth=effective_budget.max_depth,
            max_frontier=effective_budget.max_frontier,
            max_branches_per_node=effective_budget.max_branches_per_node,
            max_total_branches=effective_budget.max_total_branches,
            max_nodes_visited=effective_budget.max_nodes_visited,
            max_work_bytes=reserved_work,
            max_output_bytes=reserved_output,
            max_recipes=effective_budget.max_recipes,
        ).normalized()

        if len(matched) == 1:
            result = decode_config_blob(
                blob,
                recipe=matched[0].recipe,
                timestamp=effective_ts,
                budget=item_budget,
                raw_deflate=effective_raw_deflate,
            )
            single_mode = True
        elif len(matched) > 1:
            result = decode_config_blob(
                blob,
                recipes=[entry.recipe for entry in matched],
                timestamp=effective_ts,
                budget=item_budget,
                raw_deflate=effective_raw_deflate,
            )
            single_mode = False
        else:
            result = decode_config_blob(
                blob,
                timestamp=effective_ts,
                budget=item_budget,
                raw_deflate=effective_raw_deflate,
            )
            single_mode = False

        if deadline is not None and time.monotonic() >= deadline:
            global_reasons.add("intake_time_budget")

        recipe_id, recipe_summary, transforms, extra_gaps = _resolve_decode_recipe_attribution(
            result.transforms, matched, single_mode=single_mode
        )
        if explicit_recipe_id is not None and result.decoded and recipe_id != explicit_recipe_id:
            extra_gaps.append("explicit_recipe_not_applied")
            recipe_id = None
            recipe_summary = None

        gaps = set(artifact_gaps(result.decoded, "same-archive", result.fields, transforms, material))
        gaps.update(extra_gaps)
        if result.rejection_reason:
            gaps.add(result.rejection_reason)
        if verified_sample is None:
            gaps.add("sample_attribution_unresolved")

        redacted_url = _redact_optional_url(raw_url)
        decode_chain = list(result.decode_chain)
        artifact: dict[str, Any] = {
            "source_url": redacted_url,
            "source_archive_sha256": verified_archive_sha,
            "source_member": source_member,
            "source_member_sha256": source_member_sha256,
            "sha256": blob_sha256,
            "size": len(blob),
            "decoded": result.decoded,
            "decode_chain": decode_chain,
            "recipe_id": recipe_id,
            "crypto_recipe": recipe_summary,
            "runtime_observed": False,
            "domains": list(result.domains),
            "ips": list(result.ips),
            "stored_path": None,
            "fields": result.fields,
            "transforms": transforms,
            "material": dict(material),
            "gaps": sorted(gaps),
        }
        if source_entry_pointer is not None:
            artifact["source_entry_pointer"] = source_entry_pointer
        if derived_body_sha256 is not None:
            artifact["derived_body_sha256"] = derived_body_sha256
        if verified_sample is not None:
            artifact["sample_sha256"] = verified_sample
        artifacts.append(artifact)

        if result.decoded:
            item_state = "partial" if extra_gaps else "ok"
            item_reasons = sorted(set(extra_gaps))
        else:
            item_state = "failed"
            item_reasons = [result.rejection_reason or "config_undecoded"]
        _record_item(
            source_member=source_member,
            source_member_sha256=source_member_sha256,
            source_entry_pointer=source_entry_pointer,
            derived_body_sha256=derived_body_sha256,
            raw_url=raw_url,
            state=item_state,
            reason_codes=item_reasons,
            sha256=blob_sha256,
            size=len(blob),
            decoded=result.decoded,
            recipe_id=recipe_id,
            decode_chain=decode_chain,
            sample_sha256=verified_sample,
            material=material,
        )

    try:
        zip_bundle = zipfile.ZipFile(io.BytesIO(snapshot), "r")
    except (zipfile.BadZipFile, OSError, EOFError, struct.error):
        return _empty_result("failed", [*global_reasons, "archive_directory_invalid"])

    with zip_bundle as bundle:
        duplicate_members, scan_error = _scan_archive_duplicate_members(bundle, deadline=deadline)
        if scan_error is not None:
            global_reasons.add(scan_error)
        else:
            for candidate in direct_candidates:
                if processed >= MAX_CONFIG_BLOBS:
                    global_reasons.add("config_decode_budget")
                    break
                if read_budget.member_budget_hit:
                    global_reasons.add("archive_member_budget")
                    break
                if read_budget.byte_budget_hit and read_budget.remaining_bytes() <= 0:
                    global_reasons.add("config_blob_total_byte_budget")
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    global_reasons.add("intake_time_budget")
                    break
                processed += 1
                if candidate.get("conflict"):
                    _record_item(
                        source_member=candidate.get("member_path"),
                        raw_url=None,
                        state="failed",
                        reason_codes=["conflicting_duplicate_descriptor"],
                    )
                    continue
                entry = candidate["entry"]
                raw_url = _entry_source_url(entry)
                raw_path = entry.get("path")
                if any(value != raw_url or raw_url is None for value in _entry_declared_urls(entry)):
                    if not read_budget.try_consume_member():
                        global_reasons.add("archive_member_budget")
                        break
                    _record_item(
                        source_member=raw_path,
                        raw_url=None,
                        state="failed",
                        reason_codes=["explicit_recipe_binding_mismatch"],
                    )
                    continue
                try:
                    member_path = _validate_archive_member_path(raw_path)
                except ValueError as error:
                    _record_item(
                        source_member=None,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=[str(error)],
                    )
                    continue

                if any(value != verified_archive_sha for value in _entry_declared_archive_shas(entry)):
                    _record_item(
                        source_member=member_path,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=["source_archive_mismatch"],
                    )
                    continue
                if "authorized" in entry and entry.get("authorized") is not True:
                    _record_item(
                        source_member=member_path,
                        raw_url=raw_url,
                        state="not_run",
                        reason_codes=["config_blob_not_authorized"],
                    )
                    continue
                capture = entry.get("capture") if isinstance(entry.get("capture"), Mapping) else {}
                if entry.get("complete") is False or capture.get("complete") is False:
                    _record_item(
                        source_member=member_path,
                        raw_url=raw_url,
                        state="not_run",
                        reason_codes=["config_blob_incomplete"],
                    )
                    continue
                if entry.get("complete") is not True and capture.get("complete") is not True:
                    _record_item(
                        source_member=member_path,
                        raw_url=raw_url,
                        state="not_run",
                        reason_codes=[
                            "config_blob_incomplete"
                            if candidate["require_complete"]
                            else "config_blob_completeness_unknown"
                        ],
                    )
                    continue
                validation = entry.get("validation")
                if candidate["require_validation"] or validation is not None:
                    if not isinstance(validation, Mapping) or validation.get("status") != "passed":
                        _record_item(
                            source_member=member_path,
                            raw_url=raw_url,
                            state="not_run",
                            reason_codes=["config_blob_validation_failed"],
                        )
                        continue
                try:
                    blob = _read_verified_archive_member(
                        bundle,
                        member_path,
                        expected_size=entry.get("size"),
                        expected_sha256=entry.get("sha256"),
                        max_bytes=min(MAX_CONFIG_BLOB_BYTES, effective_budget.max_blob_bytes),
                        read_budget=read_budget,
                        deadline=deadline,
                        duplicate_members=duplicate_members,
                    )
                except Exception as error:
                    code = (
                        str(error)
                        if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error))
                        else "config_blob_read_failed"
                    )
                    _record_item(
                        source_member=member_path,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=[code],
                        exception_type=type(error).__name__,
                    )
                    if code in {"intake_time_budget", "archive_member_budget"}:
                        global_reasons.add(code)
                        break
                    if code == "config_blob_total_byte_budget":
                        global_reasons.add(code)
                        if read_budget.remaining_bytes() <= 0:
                            break
                    continue

                member_sha = str(entry["sha256"])
                if len(blob) > remaining_decode_bytes:
                    global_reasons.add("config_blob_total_byte_budget")
                    _record_item(
                        source_member=member_path,
                        source_member_sha256=member_sha,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=["config_blob_total_byte_budget"],
                        sha256=member_sha,
                        size=len(blob),
                    )
                    break
                remaining_decode_bytes -= len(blob)

                if "declared_length" in entry and "declared_length" in capture:
                    top_length = entry["declared_length"]
                    capture_length = capture["declared_length"]
                    if (
                        type(top_length) is not int
                        or type(capture_length) is not int
                        or top_length != capture_length
                    ):
                        _record_item(
                            source_member=member_path,
                            source_member_sha256=member_sha,
                            raw_url=raw_url,
                            state="not_run",
                            reason_codes=["config_blob_completeness_conflict"],
                            sha256=member_sha,
                            size=len(blob),
                        )
                        continue

                raw_declared_len = (
                    entry.get("declared_length")
                    if "declared_length" in entry
                    else capture.get("declared_length")
                )
                direct_declared_len: int | None = None
                if raw_declared_len is not None:
                    if type(raw_declared_len) is not int or raw_declared_len < 0:
                        _record_item(
                            source_member=member_path,
                            source_member_sha256=member_sha,
                            raw_url=raw_url,
                            state="not_run",
                            reason_codes=["config_blob_completeness_unknown"],
                            sha256=member_sha,
                            size=len(blob),
                        )
                        continue
                    if raw_declared_len != len(blob):
                        _record_item(
                            source_member=member_path,
                            source_member_sha256=member_sha,
                            raw_url=raw_url,
                            state="not_run",
                            reason_codes=["config_blob_incomplete"],
                            sha256=member_sha,
                            size=len(blob),
                        )
                        continue
                    direct_declared_len = raw_declared_len

                raw_explicit_sample = entry.get("sample_sha256")
                explicit_sample = _valid_sha256(raw_explicit_sample)
                if raw_explicit_sample is not None and explicit_sample is None:
                    _record_item(
                        source_member=member_path,
                        source_member_sha256=member_sha,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=["sample_sha256_invalid"],
                        sha256=member_sha,
                        size=len(blob),
                    )
                    continue
                raw_explicit_rid = entry.get("recipe_id")
                explicit_rid = (
                    raw_explicit_rid.strip()
                    if isinstance(raw_explicit_rid, str)
                    and _RECIPE_ID_RE.fullmatch(raw_explicit_rid.strip()) is not None
                    else None
                )
                if raw_explicit_rid is not None and explicit_rid is None:
                    _record_item(
                        source_member=member_path,
                        source_member_sha256=member_sha,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=["recipe_id_invalid"],
                        sha256=member_sha,
                        size=len(blob),
                    )
                    continue
                raw_ts = entry.get("timestamp")
                parsed_ts = _bounded_timestamp(raw_ts)
                if raw_ts is not None and parsed_ts is None:
                    _record_item(
                        source_member=member_path,
                        source_member_sha256=member_sha,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=["timestamp_invalid"],
                        sha256=member_sha,
                        size=len(blob),
                    )
                    continue
                raw_deflate_flag = entry.get("raw_deflate", False)
                if type(raw_deflate_flag) is not bool:
                    _record_item(
                        source_member=member_path,
                        source_member_sha256=member_sha,
                        raw_url=raw_url,
                        state="failed",
                        reason_codes=["raw_deflate_invalid"],
                        sha256=member_sha,
                        size=len(blob),
                    )
                    continue
                direct_material: dict[str, Any] = {
                    "complete": True,
                    "received_bytes": len(blob),
                    "declared_length": direct_declared_len,
                    "source_archive_sha256": verified_archive_sha,
                    "source_member": member_path,
                    "source_member_sha256": member_sha,
                }
                _decode_one_verified_blob(
                    source_member=member_path,
                    match_member_ref=member_path,
                    blob=blob,
                    blob_sha256=member_sha,
                    source_member_sha256=member_sha,
                    source_entry_pointer=None,
                    derived_body_sha256=None,
                    material=direct_material,
                    raw_url=raw_url,
                    explicit_sample_sha=explicit_sample,
                    explicit_recipe_id=explicit_rid,
                    timestamp=parsed_ts,
                    raw_deflate=raw_deflate_flag,
                )

            for har_source in har_sources:
                if processed >= MAX_CONFIG_BLOBS:
                    global_reasons.add("config_decode_budget")
                    break
                if read_budget.member_budget_hit:
                    global_reasons.add("archive_member_budget")
                    break
                if read_budget.byte_budget_hit and read_budget.remaining_bytes() <= 0:
                    global_reasons.add("config_blob_total_byte_budget")
                    break
                if har_entries_scanned >= MAX_HAR_ENTRIES:
                    global_reasons.add("har_entry_budget")
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    global_reasons.add("intake_time_budget")
                    break
                if har_source.get("conflict"):
                    if not read_budget.try_consume_member():
                        global_reasons.add("archive_member_budget")
                        break
                    _record_item(
                        source_member=har_source.get("member_path"),
                        raw_url=None,
                        state="failed",
                        reason_codes=["conflicting_duplicate_descriptor"],
                    )
                    continue
                entry = har_source["entry"]
                try:
                    har_path = _validate_archive_member_path(entry.get("path"))
                except ValueError as error:
                    if not read_budget.try_consume_member():
                        global_reasons.add("archive_member_budget")
                        break
                    _record_item(
                        source_member=None,
                        raw_url=None,
                        state="failed",
                        reason_codes=[str(error)],
                    )
                    continue
                if any(value != verified_archive_sha for value in _entry_declared_archive_shas(entry)):
                    if not read_budget.try_consume_member():
                        global_reasons.add("archive_member_budget")
                        break
                    _record_item(
                        source_member=har_path,
                        raw_url=None,
                        state="failed",
                        reason_codes=["source_archive_mismatch"],
                    )
                    continue
                if "authorized" in entry and entry.get("authorized") is not True:
                    if not read_budget.try_consume_member():
                        global_reasons.add("archive_member_budget")
                        break
                    _record_item(
                        source_member=har_path,
                        raw_url=None,
                        state="not_run",
                        reason_codes=["config_blob_not_authorized"],
                    )
                    continue
                capture = entry.get("capture") if isinstance(entry.get("capture"), Mapping) else {}
                if any(
                    type(descriptor["declared_length"]) is not int
                    or type(entry.get("size")) is not int
                    or descriptor["declared_length"] != entry["size"]
                    for descriptor in (entry, capture)
                    if "declared_length" in descriptor
                ):
                    if not read_budget.try_consume_member():
                        global_reasons.add("archive_member_budget")
                        break
                    _record_item(
                        source_member=har_path,
                        raw_url=None,
                        state="not_run",
                        reason_codes=["config_blob_completeness_conflict"],
                    )
                    continue
                if (
                    (har_source["require_complete"] and entry.get("complete") is not True)
                    or entry.get("complete") is False
                    or capture.get("complete") is False
                ):
                    if not read_budget.try_consume_member():
                        global_reasons.add("archive_member_budget")
                        break
                    _record_item(
                        source_member=har_path,
                        raw_url=None,
                        state="not_run",
                        reason_codes=["config_blob_incomplete"],
                    )
                    continue
                validation = entry.get("validation")
                if har_source["require_validation"] or validation is not None:
                    if not isinstance(validation, Mapping) or validation.get("status") != "passed":
                        if not read_budget.try_consume_member():
                            global_reasons.add("archive_member_budget")
                            break
                        _record_item(
                            source_member=har_path,
                            raw_url=None,
                            state="not_run",
                            reason_codes=["config_blob_validation_failed"],
                        )
                        continue
                try:
                    har_bytes = _read_verified_archive_member(
                        bundle,
                        har_path,
                        expected_size=entry.get("size"),
                        expected_sha256=entry.get("sha256"),
                        max_bytes=MAX_HAR_MEMBER_BYTES,
                        read_budget=read_budget,
                        deadline=deadline,
                        duplicate_members=duplicate_members,
                    )
                    if deadline is not None and time.monotonic() >= deadline:
                        raise ValueError("intake_time_budget")
                    payload = json_value(har_bytes)
                except Exception as error:
                    code = (
                        str(error)
                        if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error))
                        else "har_read_failed"
                    )
                    _record_item(
                        source_member=har_path,
                        raw_url=None,
                        state="failed",
                        reason_codes=[code],
                        exception_type=type(error).__name__,
                    )
                    if code in {"intake_time_budget", "archive_member_budget"}:
                        global_reasons.add(code)
                        break
                    if code == "config_blob_total_byte_budget":
                        global_reasons.add(code)
                        if read_budget.remaining_bytes() <= 0:
                            break
                    continue

                har_sha256 = str(entry["sha256"])
                manifest_har_entries: dict[str, Mapping[str, Any]] = {}
                manifest_har_sigs: dict[str, tuple[Any, ...]] = {}
                conflicting_har_pointers: set[str] = set()
                raw_manifest_entries = entry.get("entries")
                if raw_manifest_entries is not None and not isinstance(raw_manifest_entries, list):
                    _record_item(
                        source_member=har_path,
                        source_member_sha256=har_sha256,
                        raw_url=None,
                        state="failed",
                        reason_codes=["har_entry_descriptor_invalid"],
                    )
                    continue
                if isinstance(raw_manifest_entries, list):
                    if len(raw_manifest_entries) > MAX_HAR_ENTRIES:
                        global_reasons.add("har_entry_budget")
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            raw_url=None,
                            state="failed",
                            reason_codes=["har_entry_budget"],
                        )
                        continue
                    for m_entry in raw_manifest_entries:
                        if (
                            isinstance(m_entry, Mapping)
                            and isinstance(m_entry.get("pointer"), str)
                            and m_entry["pointer"]
                        ):
                            ptr = m_entry["pointer"]
                            sig = _har_entry_descriptor_signature(m_entry)
                            if ptr in manifest_har_sigs and manifest_har_sigs[ptr] != sig:
                                conflicting_har_pointers.add(ptr)
                            else:
                                manifest_har_sigs[ptr] = sig
                                manifest_har_entries[ptr] = m_entry

                log = payload.get("log") if isinstance(payload, Mapping) else None
                har_entries = log.get("entries") if isinstance(log, Mapping) else None
                if not isinstance(har_entries, list):
                    continue
                for idx, har_entry in enumerate(har_entries):
                    if har_entries_scanned >= MAX_HAR_ENTRIES:
                        global_reasons.add("har_entry_budget")
                        break
                    har_entries_scanned += 1
                    if processed >= MAX_CONFIG_BLOBS:
                        global_reasons.add("config_decode_budget")
                        break
                    if deadline is not None and time.monotonic() >= deadline:
                        global_reasons.add("intake_time_budget")
                        break
                    if not isinstance(har_entry, Mapping):
                        continue
                    req = har_entry.get("request")
                    resp = har_entry.get("response")
                    if not isinstance(req, Mapping) or not isinstance(resp, Mapping):
                        continue
                    req_url = req.get("url")
                    url_keys = _url_match_keys(req_url)
                    entry_pointer = f"/log/entries/{idx}"
                    manifest_entry_desc = manifest_har_entries.get(entry_pointer)
                    if url_keys is None or (
                        not known_url_keys.intersection(url_keys)
                        and manifest_entry_desc is None
                        and "recipe_id" not in entry
                        and har_path not in known_members
                    ):
                        continue
                    assert isinstance(req_url, str)
                    processed += 1
                    manifest_entry_capture = (
                        manifest_entry_desc.get("capture")
                        if isinstance(manifest_entry_desc, Mapping)
                        and isinstance(manifest_entry_desc.get("capture"), Mapping)
                        else None
                    )
                    content = resp.get("content")
                    body_text = content.get("text") if isinstance(content, Mapping) else None
                    encoding = content.get("encoding") if isinstance(content, Mapping) else None
                    status = resp.get("status")
                    declared_length, length_invalid, non_identity_hdr, headers_over_cap = _parse_har_headers(
                        resp.get("headers")
                    )
                    entry_content_encoding = har_entry.get("_body_content_encoding")
                    non_identity_entry = (
                        entry_content_encoding is not None
                        and (
                            not isinstance(entry_content_encoding, str)
                            or entry_content_encoding.strip().lower() not in {"", "identity"}
                        )
                    )
                    compression = content.get("compression") if isinstance(content, Mapping) else None
                    compressed_content = compression is not None and not (
                        type(compression) is int and compression == 0
                    )

                    def _har_material(
                        complete_val: bool | str,
                        received: int | None = None,
                        body_sha: str | None = None,
                    ) -> dict[str, Any]:
                        mat: dict[str, Any] = {
                            "complete": complete_val,
                            "received_bytes": received,
                            "declared_length": declared_length,
                            "source_archive_sha256": verified_archive_sha,
                            "source_member": har_path,
                            "source_member_sha256": har_sha256,
                            "source_entry_pointer": entry_pointer,
                        }
                        if body_sha is not None:
                            mat["derived_body_sha256"] = body_sha
                        return mat

                    if entry_pointer in conflicting_har_pointers:
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="failed",
                            reason_codes=["conflicting_duplicate_descriptor"],
                            material=_har_material("unknown"),
                        )
                        continue
                    if manifest_entry_desc is not None:
                        declarations = (
                            (manifest_entry_desc, manifest_entry_capture)
                            if isinstance(manifest_entry_capture, Mapping)
                            else (manifest_entry_desc,)
                        )
                        if any(
                            value != verified_archive_sha
                            for value in _entry_declared_archive_shas(manifest_entry_desc)
                        ) or any(
                            type(descriptor["declared_length"]) is not int
                            or descriptor["declared_length"] != declared_length
                            for descriptor in declarations
                            if "declared_length" in descriptor
                        ):
                            _record_item(
                                source_member=har_path,
                                source_member_sha256=har_sha256,
                                source_entry_pointer=entry_pointer,
                                raw_url=req_url,
                                state="not_run",
                                reason_codes=["config_blob_completeness_conflict"],
                                material=_har_material("unknown"),
                            )
                            continue

                    if (
                        isinstance(manifest_entry_desc, Mapping)
                        and "authorized" in manifest_entry_desc
                        and manifest_entry_desc.get("authorized") is not True
                    ):
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="not_run",
                            reason_codes=["config_blob_not_authorized"],
                            material=_har_material("unknown"),
                        )
                        continue
                    if (
                        isinstance(manifest_entry_desc, Mapping)
                        and "validation" in manifest_entry_desc
                    ):
                        entry_val = manifest_entry_desc.get("validation")
                        if not isinstance(entry_val, Mapping) or entry_val.get("status") != "passed":
                            _record_item(
                                source_member=har_path,
                                source_member_sha256=har_sha256,
                                source_entry_pointer=entry_pointer,
                                raw_url=req_url,
                                state="not_run",
                                reason_codes=["config_blob_validation_failed"],
                                material=_har_material("unknown"),
                            )
                            continue
                    if (
                        har_entry.get("_body_truncated") is True
                        or (
                            isinstance(manifest_entry_desc, Mapping)
                            and manifest_entry_desc.get("complete") is False
                        )
                        or (manifest_entry_capture is not None and manifest_entry_capture.get("complete") is False)
                        or status == 206
                    ):
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="not_run",
                            reason_codes=["config_blob_incomplete"],
                            material=_har_material(False),
                        )
                        continue
                    if non_identity_entry or non_identity_hdr or compressed_content:
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="not_run",
                            reason_codes=["config_blob_content_encoding_unsupported"],
                            material=_har_material("unknown"),
                        )
                        continue
                    if not isinstance(body_text, str) or not body_text:
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="not_run",
                            reason_codes=["config_blob_empty"],
                            material=_har_material("unknown", received=0),
                        )
                        continue
                    if encoding in (None, ""):
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="not_run",
                            reason_codes=["config_blob_byte_fidelity_unproven"],
                            material=_har_material("unknown"),
                        )
                        continue
                    if encoding != "base64":
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="failed",
                            reason_codes=["config_blob_encoding_unsupported"],
                            material=_har_material("unknown"),
                        )
                        continue
                    blob_cap = min(MAX_CONFIG_BLOB_BYTES, effective_budget.max_blob_bytes)
                    max_b64_chars = ((min(blob_cap, remaining_decode_bytes) + 2) // 3) * 4
                    if len(body_text) > max_b64_chars or len(body_text) > blob_cap * 2:
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="failed",
                            reason_codes=["config_blob_byte_budget"],
                            material=_har_material("unknown"),
                        )
                        continue
                    if deadline is not None and time.monotonic() >= deadline:
                        global_reasons.add("intake_time_budget")
                        break
                    try:
                        raw_blob = base64.b64decode(body_text, validate=True)
                    except (ValueError, UnicodeError, binascii.Error) as error:
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="failed",
                            reason_codes=["config_blob_decode_error"],
                            material=_har_material("unknown"),
                            exception_type=type(error).__name__,
                        )
                        continue
                    if not raw_blob:
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="not_run",
                            reason_codes=["config_blob_empty"],
                            material=_har_material("unknown", received=0),
                        )
                        continue
                    if len(raw_blob) > blob_cap or len(raw_blob) > remaining_decode_bytes:
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="failed",
                            reason_codes=["config_blob_byte_budget"],
                            material=_har_material("unknown", received=len(raw_blob)),
                        )
                        continue
                    remaining_decode_bytes -= len(raw_blob)
                    body_sha256 = hashlib.sha256(raw_blob).hexdigest()

                    content_size = content.get("size") if isinstance(content, Mapping) else None
                    body_size = resp.get("bodySize")
                    if content_size is not None:
                        if type(content_size) is not int or content_size < 0:
                            _record_item(
                                source_member=har_path,
                                source_member_sha256=har_sha256,
                                source_entry_pointer=entry_pointer,
                                derived_body_sha256=body_sha256,
                                raw_url=req_url,
                                state="not_run",
                                reason_codes=["config_blob_completeness_unknown"],
                                sha256=body_sha256,
                                size=len(raw_blob),
                                material=_har_material("unknown", received=len(raw_blob), body_sha=body_sha256),
                            )
                            continue
                        if content_size != len(raw_blob):
                            _record_item(
                                source_member=har_path,
                                source_member_sha256=har_sha256,
                                source_entry_pointer=entry_pointer,
                                derived_body_sha256=body_sha256,
                                raw_url=req_url,
                                state="not_run",
                                reason_codes=["config_blob_incomplete"],
                                sha256=body_sha256,
                                size=len(raw_blob),
                                material=_har_material(False, received=len(raw_blob), body_sha=body_sha256),
                            )
                            continue
                    if body_size is not None:
                        if type(body_size) is not int or body_size < -1:
                            _record_item(
                                source_member=har_path,
                                source_member_sha256=har_sha256,
                                source_entry_pointer=entry_pointer,
                                derived_body_sha256=body_sha256,
                                raw_url=req_url,
                                state="not_run",
                                reason_codes=["config_blob_completeness_unknown"],
                                sha256=body_sha256,
                                size=len(raw_blob),
                                material=_har_material("unknown", received=len(raw_blob), body_sha=body_sha256),
                            )
                            continue
                        if body_size != -1 and body_size != len(raw_blob):
                            _record_item(
                                source_member=har_path,
                                source_member_sha256=har_sha256,
                                source_entry_pointer=entry_pointer,
                                derived_body_sha256=body_sha256,
                                raw_url=req_url,
                                state="not_run",
                                reason_codes=["config_blob_incomplete"],
                                sha256=body_sha256,
                                size=len(raw_blob),
                                material=_har_material(False, received=len(raw_blob), body_sha=body_sha256),
                            )
                            continue
                    if declared_length is not None and declared_length != len(raw_blob):
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            derived_body_sha256=body_sha256,
                            raw_url=req_url,
                            state="not_run",
                            reason_codes=["config_blob_incomplete"],
                            sha256=body_sha256,
                            size=len(raw_blob),
                            material=_har_material(False, received=len(raw_blob), body_sha=body_sha256),
                        )
                        continue
                    if (
                        length_invalid
                        or headers_over_cap
                        or declared_length is None
                        or type(status) is not int
                        or not (200 <= status < 300)
                        or ("_body_truncated" in har_entry and har_entry.get("_body_truncated") is not False)
                    ):
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            derived_body_sha256=body_sha256,
                            raw_url=req_url,
                            state="not_run",
                            reason_codes=["config_blob_completeness_unknown"],
                            sha256=body_sha256,
                            size=len(raw_blob),
                            material=_har_material("unknown", received=len(raw_blob), body_sha=body_sha256),
                        )
                        continue

                    explicit_sample_sha = None
                    explicit_recipe_id = None
                    binding_descriptors = (entry, manifest_entry_desc or {})
                    binding_conflict = False
                    for descriptor in binding_descriptors:
                        source_desc = descriptor.get("source")
                        url_sources = (
                            (descriptor, source_desc) if isinstance(source_desc, Mapping) else (descriptor,)
                        )
                        binding_conflict |= any(
                            source[field] != req_url
                            for source in url_sources
                            for field in ("source_url", "url", "request_url")
                            if field in source
                        )
                        if "sample_sha256" in descriptor:
                            described_sha = _valid_sha256(descriptor["sample_sha256"])
                            if described_sha is None or explicit_sample_sha not in (None, described_sha):
                                binding_conflict = True
                            explicit_sample_sha = described_sha
                        if "recipe_id" in descriptor:
                            described_recipe = descriptor["recipe_id"]
                            if (
                                not isinstance(described_recipe, str)
                                or not described_recipe.strip()
                                or explicit_recipe_id not in (None, described_recipe)
                            ):
                                binding_conflict = True
                            else:
                                explicit_recipe_id = described_recipe
                    if binding_conflict:
                        _record_item(
                            source_member=har_path,
                            source_member_sha256=har_sha256,
                            source_entry_pointer=entry_pointer,
                            raw_url=req_url,
                            state="failed",
                            reason_codes=["explicit_recipe_binding_mismatch"],
                            material=_har_material("unknown"),
                        )
                        continue

                    _decode_one_verified_blob(
                        source_member=har_path,
                        match_member_ref=har_path,
                        blob=raw_blob,
                        blob_sha256=body_sha256,
                        source_member_sha256=har_sha256,
                        source_entry_pointer=entry_pointer,
                        derived_body_sha256=body_sha256,
                        material=_har_material(True, received=len(raw_blob), body_sha=body_sha256),
                        raw_url=req_url,
                        explicit_sample_sha=explicit_sample_sha,
                        explicit_recipe_id=explicit_recipe_id,
                        timestamp=_bounded_timestamp(har_entry.get("_timestamp")),
                        raw_deflate=False,
                    )

    control_chains: list[dict[str, Any]] = []
    for art in artifacts:
        if deadline is not None and time.monotonic() >= deadline:
            global_reasons.add("intake_time_budget")
            break
        art_sample = _valid_sha256(art.get("sample_sha256"))
        art_gaps = set(art.get("gaps") or ())
        if (
            not art.get("decoded")
            or art_sample is None
            or art_sample not in verified_samples
            or "recipe_attribution_non_unique" in art_gaps
            or "explicit_recipe_not_applied" in art_gaps
        ):
            continue
        control_chains.extend(
            build_control_chains([art], None, endpoints_by_sample.get(art_sample, []))
        )

    all_reasons = set(global_reasons)
    for item in items:
        all_reasons.update(item["reason_codes"])

    if not items:
        state = "failed" if global_reasons else "not_run"
        if not all_reasons:
            all_reasons.add("no_config_candidates")
    elif all(item["state"] == "ok" for item in items) and not global_reasons:
        state = "ok"
    elif any(item["state"] in {"ok", "partial"} for item in items):
        state = "partial"
    elif any(item["state"] == "failed" for item in items) or global_reasons:
        state = "failed"
    else:
        state = "not_run"

    return {
        "schema_version": "fxapk.fetch-intake-config-decode.v1",
        "online": False,
        "runtime_observed": False,
        "source_archive_sha256": verified_archive_sha,
        "state": state,
        "reason_codes": sorted(all_reasons),
        "artifacts": artifacts,
        "control_chains": control_chains,
        "items": items,
    }


def _sanitize_surrogate_str(value: str) -> str:
    if value.isascii():
        return value
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        return "".join(ch for ch in value if not (0xD800 <= ord(ch) <= 0xDFFF))


def _sanitize_json_tree(value: Any) -> Any:
    if isinstance(value, str):
        return _sanitize_surrogate_str(value)
    if isinstance(value, list):
        return [_sanitize_json_tree(item) for item in value]
    if isinstance(value, Mapping):
        return {
            (_sanitize_surrogate_str(k) if isinstance(k, str) else k): _sanitize_json_tree(v)
            for k, v in value.items()
        }
    return value


_PROXY_ENV_VARS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


def file_hash(path: Path, limit: int, *, deadline: float | None = None) -> str:
    if deadline is not None and time.monotonic() >= deadline:
        raise ValueError("intake_time_budget")
    if has_unsafe_link_in_chain(path, allow_missing=True) or path.is_symlink():
        raise ValueError("input_unsafe_link")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags)
    try:
        stream = os.fdopen(fd, "rb")
    except OSError:
        try:
            os.close(fd)
        except OSError:
            fd = -1
        raise
    digest = hashlib.sha256()
    total = 0
    with stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or is_symlink_or_reparse_stat(st):
            raise ValueError("input_unsafe_link")
        if st.st_size > limit:
            raise ValueError("input_byte_budget")
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise ValueError("intake_time_budget")
            block = stream.read(1024 * 1024)
            if not block:
                break
            total += len(block)
            if total > limit:
                raise ValueError("input_byte_budget")
            digest.update(block)
    return digest.hexdigest()


def _resolve_executable(executable: str) -> str:
    found = tools.safe_which(executable)
    if not found:
        raise ValueError("executable_unavailable")
    return str(Path(found).resolve())


def _default_fxapk() -> str:
    sibling = Path(sysconfig.get_path("scripts")) / ("fxapk.exe" if sys.platform == "win32" else "fxapk")
    if not sibling.is_file():
        raise ValueError("same_interpreter_fxapk_entrypoint_unavailable")
    return str(sibling)


def _process(command: list[str], prefix: Path, deadline: float, *, allow_device: bool = False) -> dict:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return {"state": "not_run", "reason_codes": ["intake_time_budget"]}
    child_env = dict(os.environ)
    for var in _PROXY_ENV_VARS:
        child_env.pop(var, None)
    if not allow_device:
        child_env["FXAPK_NO_DEVICE_PROBE"] = "1"
    child_env["PYTHONUTF8"] = "1"
    run = run_owned(command, timeout=remaining, env=child_env, memory_bytes=2 * 1024**3,
                    max_stdout_bytes=1024**2, max_stderr_bytes=1024**2)
    # Local logs may contain evidence; console and index expose metadata only.
    prefix.with_suffix(".stdout.log").write_text(run.stdout, encoding="utf-8")
    prefix.with_suffix(".stderr.log").write_text(run.stderr, encoding="utf-8")
    reasons = list(run.reason_codes)
    if "memory_limit_unavailable" in reasons:
        return {"state": "unsupported", "reason_codes": ["platform_memory_limit_unavailable"],
                "returncode": None, "timed_out": False, "process_tree_complete": False}
    if run.timed_out:
        reasons.append("subprocess_timeout")
    if not run.ownership_complete or not run.termination_complete or run.forced_tree_kill:
        reasons.append("process_tree_incomplete")
    if run.returncode != 0:
        reasons.append("subprocess_nonzero_exit")
    return {"state": "failed" if reasons else "ok", "reason_codes": sorted(set(reasons)),
            "returncode": run.returncode, "timed_out": run.timed_out,
            "process_tree_complete": run.ownership_complete and run.termination_complete and not run.forced_tree_kill}


def _index(output: Path, receipt: dict) -> None:
    rows = []
    for stage in receipt["stages"]:
        label = html.escape(str(stage.get("id", "")))
        destination = stage.get("report_path")
        if isinstance(destination, str) and destination:
            label = f'<a href="{html.escape(destination, quote=True)}">{label}</a>'
        raw_reasons = stage.get("reason_codes", [])
        reasons_str = ", ".join(str(r) for r in raw_reasons) if isinstance(raw_reasons, Sequence) and not isinstance(raw_reasons, (str, bytes)) else ""
        rows.append(f'<tr><td>{label}</td><td>{html.escape(str(stage.get("state", "")))}</td>'
                    f'<td>{html.escape(reasons_str)}</td></tr>')
    sa_block = ""
    sa = receipt.get("sideload_assessment")
    if isinstance(sa, Mapping):
        sa_summary = sa.get("summary")
        summary_map = sa_summary if isinstance(sa_summary, Mapping) else {}
        sa_reasons = sa.get("reason_codes")
        sa_reasons_text = (
            ", ".join(str(r) for r in sa_reasons)
            if isinstance(sa_reasons, Sequence) and not isinstance(sa_reasons, (str, bytes))
            else ""
        )
        sa_block = (
            "<h2>侧载双平面评估（sideload_assessment）</h2>"
            "<table><tr><th>状态</th><th>已评估</th><th>豁免</th><th>Primary 命中</th><th>仅 Review 命中</th><th>原因</th></tr>"
            f"<tr><td>{html.escape(str(sa.get('state', '')))}</td>"
            f"<td>{html.escape(str(summary_map.get('evaluated_packages', 0)))}</td>"
            f"<td>{html.escape(str(summary_map.get('exempted_packages', 0)))}</td>"
            f"<td>{html.escape(str(summary_map.get('primary_candidates', 0)))}</td>"
            f"<td>{html.escape(str(summary_map.get('review_only_candidates', 0)))}</td>"
            f"<td>{html.escape(sa_reasons_text)}</td></tr></table>"
        )
    output.joinpath("index.html").write_text(
        '<!doctype html><meta charset="utf-8"><title>采集材料衔接</title>'
        '<style>body{font:16px system-ui;max-width:1100px;margin:32px auto;padding:16px}'
        'td,th{border:1px solid #bbb;padding:10px;text-align:left}table{border-collapse:collapse;width:100%}</style>'
        f'<h1>采集材料衔接：{html.escape(str(receipt.get("state", "")))}</h1>'
        '<p>仅处理已保存材料，未访问目标或启动设备。采集覆盖仍为 partial；分析成功不表示案件闭环。</p>'
        '<table><tr><th>分路 / 报告</th><th>状态</th><th>原因或缺口</th></tr>'
        + "".join(rows) + f'</table>{sa_block}<p>原始材料、失败状态和各阶段回执保留在本目录。</p>', encoding="utf-8")


def _read_regular_baseline_bytes(path: Path, max_bytes: int) -> bytes:
    """Read a regular non-symlink signer baseline via one non-blocking FD."""
    if has_unsafe_link_in_chain(path, allow_missing=True) or path.is_symlink():
        raise ValueError("signer_baseline_unsafe_symlink")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("signer_baseline_unreadable") from exc
    try:
        stream = os.fdopen(fd, "rb")
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            fd = -1
        raise ValueError("signer_baseline_unreadable") from exc
    with stream:
        st = os.fstat(stream.fileno())
        if is_symlink_or_reparse_stat(st):
            raise ValueError("signer_baseline_unsafe_symlink")
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > max_bytes:
            raise ValueError("signer_baseline_unreadable")
        raw = read_limited(stream, max_bytes)
    if len(raw) == 0 or len(raw) > max_bytes:
        raise ValueError("signer_baseline_unreadable")
    return raw


def _project_sideload_assessment(
    *,
    output: Path,
    handoff: Mapping[str, Any],
    web_report: Mapping[str, Any] | None,
    stage_apk_reports: Mapping[str, dict[str, Any]],
    stages: Sequence[Mapping[str, Any]],
    source_sha256: str,
    deadline: float,
    web_stage_state: str = "ok",
    unembedded_packages: int = 0,
    signer_baseline: Path | None = None,
) -> dict[str, Any]:
    """Run offline dual-plane sideload assessment across analyzed APK packages."""
    base: dict[str, Any] = {
        "schema_version": "fxapk.sideload-assessment.v1",
        "state": "degraded",
        "online": False,
        "runtime_observed": False,
        "binding_mode": "auto",
        "source_archive_sha256": source_sha256,
        "reason_codes": [],
        "summary": {
            "evaluated_packages": 0,
            "exempted_packages": 0,
            "primary_candidates": 0,
            "review_only_candidates": 0,
        },
        "items": [],
    }
    if time.monotonic() >= deadline:
        base["reason_codes"] = ["intake_time_budget"]
        return base

    apk_stages = [
        row
        for row in stages
        if isinstance(row.get("id"), str)
        and row["id"].startswith("package-")
        and row.get("package_kind") == "apk"
    ]
    candidates = [
        row
        for row in stages
        if isinstance(row.get("id"), str)
        and row["id"].startswith("package-")
        and row.get("json_report_path")
        and row.get("analysis_status") in {"complete", "partial"}
        and isinstance(row.get("sha256"), str)
        and row["id"] in stage_apk_reports
    ][:MAX_PACKAGES]
    unevaluated_apk_stages = len(apk_stages) > len(candidates)

    missing_reasons: list[str] = []
    if web_report is None:
        missing_reasons.append("web_report_unavailable")
    if not candidates:
        missing_reasons.append("no_analyzed_apk_packages")
    if unevaluated_apk_stages and missing_reasons:
        missing_reasons.append("apk_package_unevaluated")
    if unembedded_packages > 0 and missing_reasons:
        missing_reasons.append("external_package_bytes_missing")
    if missing_reasons:
        base["reason_codes"] = sorted(missing_reasons)
        return base

    import hmac

    from fxapk.core.apk_sig_verify import MAX_APK_VERIFY_BYTES, verify_apk_v2_v3_signature
    from fxapk.core.sideload_correlator import assess_sideload

    loaded_baseline = None
    if signer_baseline is not None:
        from fxapk.core.sideload_trust import MAX_BASELINE_BYTES, load_trusted_signer_baseline

        loaded_baseline = load_trusted_signer_baseline(
            _read_regular_baseline_bytes(signer_baseline, MAX_BASELINE_BYTES)
        )

    assert web_report is not None
    items: list[dict[str, Any]] = []
    reasons: set[str] = set()
    if web_stage_state == "partial" or web_report.get("analysis_status") != "complete":
        reasons.add("web_analysis_incomplete")
    if unevaluated_apk_stages:
        reasons.add("apk_package_unevaluated")
    if unembedded_packages > 0:
        reasons.add("external_package_bytes_missing")

    seen_package_shas: set[str] = set()
    timed_out = False
    had_package_error = False
    for row in candidates:
        if time.monotonic() >= deadline:
            reasons.add("intake_time_budget")
            timed_out = True
            break
        stage_id = str(row["id"])
        pkg_sha = str(row["sha256"])
        if pkg_sha in seen_package_shas:
            reasons.add("duplicate_package_sha256_deduplicated")
            continue
        seen_package_shas.add(pkg_sha)

        try:
            apk_file = output / stage_id / "original.apk"
            if has_unsafe_link_in_chain(apk_file, allow_missing=True) or apk_file.is_symlink():
                raise ValueError("apk_stage_unsafe_link")
            if not apk_file.is_file():
                raise ValueError("apk_stage_missing")
            sig = verify_apk_v2_v3_signature(apk_file, max_bytes=MAX_APK_VERIFY_BYTES)
            if sig.sample_sha256 is None or not hmac.compare_digest(sig.sample_sha256, pkg_sha):
                raise ValueError("apk_stage_hash_mismatch")

            assessed = assess_sideload(
                web_report=web_report,
                apk_report=stage_apk_reports[stage_id],
                apk_path=None,
                sig_verification=sig,
                handoff=handoff,
                declared_pair=False,
                trusted_stage_binding=True,
                baseline=loaded_baseline,
                install_source_receipt=None,
                allow_install_source_exemption=False,
            )
            if row.get("analysis_status") != "complete":
                reasons.add("apk_analysis_incomplete")
            assessed_item = dict(assessed)
            assessed_item["stage_id"] = stage_id
            items.append(assessed_item)
        except Exception as error:
            had_package_error = True
            err_code = (
                str(error)
                if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error))
                else "apk_sideload_assessment_failed"
            )
            reasons.add(err_code)

    exempted = sum(1 for it in items if it["exemption"]["exempt"] is True)
    primary_count = sum(1 for it in items if it["primary"]["triggered"] is True)
    review_only = sum(
        1
        for it in items
        if it["review"]["triggered"] is True and it["primary"]["triggered"] is False
    )
    base["state"] = "degraded" if (timed_out or had_package_error) else "evaluated"
    base["reason_codes"] = sorted(reasons)
    base["summary"] = {
        "evaluated_packages": len(items),
        "exempted_packages": exempted,
        "primary_candidates": primary_count,
        "review_only_candidates": review_only,
    }
    base["items"] = items
    return _sanitize_json_tree(base)


def run(archive: Path, output: Path, *, fxfetch: str = "fxfetch", fxapk: str | None = None,
        timeout: int = 600, review_manifest: Path | None = None,
        progress: Callable[[dict], None] | None = None, retain_review_inputs: bool = False,
        config_recipes: Sequence[Mapping[str, Any] | CryptoRecipe] | Mapping[str, Any] | None = None,
        reference_apk: Path | None = None,
        sideload_signer_baseline: Path | None = None) -> dict:
    if not 1 <= timeout <= 3600:
        raise ValueError("intake_timeout_invalid")
    if has_unsafe_link_in_chain(output, allow_missing=True) or output.is_symlink():
        raise ValueError("intake_output_unsafe_link")
    if output.exists():
        raise ValueError("intake_output_exists")
    output.mkdir(parents=True, exist_ok=False)
    deadline = time.monotonic() + timeout
    receipt = {"schema_version": "fxapk.fetch-intake.v1", "state": "running", "online": False,
               "source_coverage": "partial", "authenticity_verified": False,
               "stages": [{"id": "web", "state": "not_run", "reason_codes": ["awaiting_verification"]},
                          {"id": "packages", "state": "not_run", "reason_codes": ["awaiting_verification"]},
                          {"id": "targeted_reviews", "state": "not_run", "reason_codes": ["explicit_review_manifest_required"]}]}

    def publish() -> None:
        safe_receipt = _sanitize_json_tree(receipt)
        write_json(output / "intake.json", safe_receipt)
        _index(output, safe_receipt)
        if progress:
            progress({"state": safe_receipt["state"], "stages": [
                {"id": row["id"], "state": row["state"], "reason_codes": row.get("reason_codes", [])}
                for row in safe_receipt["stages"]]})

    publish()
    try:
        source_hash = file_hash(archive, MAX_ARCHIVE, deadline=deadline)
        receipt["source_sha256"] = source_hash
        fetch_exe = _resolve_executable(fxfetch)
        apk_exe = _resolve_executable(fxapk or _default_fxapk())
        web_stage = receipt["stages"][0]
        web_stage.update(state="running", reason_codes=[])
        publish()
        command = [fetch_exe, "analyze-data", str(archive.resolve()), "--out", str((output / "web").resolve()),
                   "--fxapk", apk_exe, "--timeout", str(max(1, min(300, timeout)))]
        process = _process(command, output / "fetch-process", deadline)
        web_stage["process"] = process
        if process["state"] == "unsupported":
            web_stage.update(state="unsupported", reason_codes=process["reason_codes"])
            raise ValueError("platform_memory_limit_unavailable")
        if not process.get("process_tree_complete") or process.get("timed_out"):
            raise ValueError("fetch_process_incomplete")
        handoff = json_value(read_bytes(output / "web" / "analysis.json"))
        if isinstance(handoff, dict):
            upstream_reason = handoff.get("reason_code")
            if isinstance(upstream_reason, str) and re.fullmatch(r"[a-z_]{1,100}", upstream_reason):
                web_stage["upstream_reason_code"] = upstream_reason
        handoff_state = handoff.get("state") if isinstance(handoff, Mapping) else None
        src_archive = handoff.get("source_archive") if isinstance(handoff, Mapping) else None
        if (not isinstance(handoff, dict) or handoff.get("schema_version") != "fxfetch.analysis-handoff.v1"
                or handoff_state not in (None, "completed")
                or not isinstance(src_archive, Mapping)
                or src_archive.get("sha256") != source_hash
                or src_archive.get("integrity_verified") is not True):
            raise ValueError("fetch_handoff_not_verified")
        source_copy = output / "web" / "source.zip"
        if file_hash(source_copy, MAX_ARCHIVE, deadline=deadline) != source_hash:
            raise ValueError("fetch_source_copy_mismatch")
        analysis = handoff.get("analysis")
        if not isinstance(analysis, Mapping):
            raise ValueError("fetch_handoff_not_verified")
        state = analysis.get("state")
        reason = analysis.get("reason_code")
        if reason is not None and (not isinstance(reason, str) or not re.fullmatch(r"[a-z_]{1,100}", reason)):
            raise ValueError("web_reason_code_invalid")
        web_report: dict[str, Any] | None = None
        if state == "completed" and process["state"] == "ok":
            report_info = analysis.get("report")
            if not isinstance(report_info, Mapping):
                web_stage.update(state="failed", reason_codes=["web_report_contract_mismatch"])
                raise ValueError("web_report_contract_mismatch")
            web_report_path = output / "web" / "report" / "input.json"
            if file_hash(web_report_path, 32 * 1024**2, deadline=deadline) != report_info.get("sha256"):
                web_stage.update(state="failed", reason_codes=["web_report_hash_mismatch"])
                raise ValueError("web_report_hash_mismatch")
            loaded_web = json_value(read_bytes(web_report_path))
            errors = report_info.get("load_errors")
            loaded_web_meta = loaded_web.get("meta") if isinstance(loaded_web, Mapping) else None
            if (
                not isinstance(loaded_web, dict)
                or not isinstance(errors, list)
                or not isinstance(loaded_web_meta, Mapping)
                or loaded_web_meta.get("online") is not False
            ):
                web_stage.update(state="failed", reason_codes=["web_report_contract_mismatch"])
                raise ValueError("web_report_contract_mismatch")
            web_report = loaded_web
            incomplete = bool(errors) or web_report.get("analysis_status") != "complete"
            web_stage.update(state="partial" if incomplete else "ok",
                             reason_codes=["web_analysis_incomplete"] if incomplete else [],
                             report_path="web/report/input.json", load_error_count=len(errors))
        elif state == "not_run":
            web_stage.update(state="not_run", reason_codes=[reason or "web_not_run"])
        else:
            web_stage.update(state="failed", reason_codes=[reason or "web_analysis_failed"])
        # A web failure does not erase an independently verified original APK attachment.
        manifest = handoff.get("source_manifest")
        if not isinstance(manifest, Mapping):
            raise ValueError("fetch_handoff_not_verified")
        raw_attachments = manifest.get("attachments")
        if raw_attachments is not None and not isinstance(raw_attachments, list):
            raise ValueError("fetch_handoff_not_verified")
        attachments = raw_attachments[:MAX_MANIFEST_SCAN] if isinstance(raw_attachments, list) else []
        raw_external = manifest.get("external_packages")
        if raw_external is not None and not isinstance(raw_external, list):
            raise ValueError("fetch_handoff_not_verified")
        external_packages = raw_external[:MAX_MANIFEST_SCAN] if isinstance(raw_external, list) else []
        packages = [item for item in attachments if isinstance(item, Mapping) and item.get("kind") == "package"]
        package_stage = receipt["stages"][1]
        package_stage.update(state="ok" if packages else "not_run", reason_codes=[] if packages else ["no_embedded_original_package"])
        receipt["unembedded_packages"] = len([
            item for item in external_packages
            if isinstance(item, Mapping) and not item.get("embedded_path")
        ])
        if receipt["unembedded_packages"]:
            package_stage.update(state="partial", reason_codes=["external_package_bytes_missing"])
        receipt["certificate_attachments"] = sum(
            isinstance(item, Mapping) and item.get("kind") == "certificate"
            for item in attachments
        )
        analyzed_reports: dict[str, dict[str, Any]] = {}
        stage_apk_reports: dict[str, dict[str, Any]] = {}
        eligible_apk_total = min(
            MAX_PACKAGES,
            sum(
                1
                for item in packages
                if isinstance(item, Mapping)
                and isinstance(item.get("sha256"), str)
                and isinstance(item.get("package_kind"), str)
                and isinstance(item.get("path"), str)
                and item.get("complete") is True
                and isinstance(item.get("validation"), Mapping)
                and item["validation"].get("status") == "passed"
                and item.get("package_kind") == "apk"
                and _valid_sha256(item.get("sha256")) is not None
                and _normalize_archive_member_path(item.get("path")) is not None
                and type(item.get("size")) is int
                and 0 < item["size"] <= MAX_APK
            ),
        )
        eligible_apk_count = 0
        pending_publish = False
        for index, package in enumerate(packages, 1):
            if not isinstance(package, Mapping):
                raise ValueError("fetch_intake_failed")
            raw_sha = package.get("sha256")
            raw_kind = package.get("package_kind")
            raw_path = package.get("path")
            if not isinstance(raw_sha, str) or not isinstance(raw_kind, str) or not isinstance(raw_path, str):
                raise ValueError("fetch_intake_failed")
            stage = {
                "id": f"package-{index:03d}",
                "state": "not_run",
                "reason_codes": [],
                "sha256": _sanitize_surrogate_str(raw_sha),
                "package_kind": _sanitize_surrogate_str(raw_kind),
                "source_member": _sanitize_surrogate_str(raw_path),
            }
            receipt["stages"].append(stage)
            executed = False
            try:
                validation = package.get("validation")
                pkg_size = package.get("size")
                if package.get("complete") is not True or not isinstance(validation, Mapping) or validation.get("status") != "passed":
                    stage.update(state="not_run", reason_codes=["original_package_validation_failed"])
                elif raw_kind != "apk":
                    stage.update(state="unsupported", reason_codes=["ipa_analysis_not_supported"])
                elif _valid_sha256(raw_sha) is None or _normalize_archive_member_path(raw_path) is None or type(pkg_size) is not int or pkg_size <= 0:
                    raise ValueError("package_manifest_invalid")
                elif pkg_size > MAX_APK:
                    stage.update(state="not_run", reason_codes=["package_analysis_budget"])
                else:
                    eligible_apk_count += 1
                    if eligible_apk_count > MAX_PACKAGES:
                        stage.update(state="not_run", reason_codes=["package_analysis_budget"])
                    else:
                        executed = True
                        if time.monotonic() >= deadline:
                            raise ValueError("intake_time_budget")
                        directory = output / stage["id"]
                        directory.mkdir()
                        sample = directory / "original.apk"
                        digest = hashlib.sha256()
                        total = 0
                        # Extract only the explicitly verified member to our fixed filename.
                        with zipfile.ZipFile(source_copy) as bundle, bundle.open(raw_path) as incoming, sample.open("xb") as outgoing:
                            while block := incoming.read(65536):
                                if time.monotonic() >= deadline:
                                    raise ValueError("intake_time_budget")
                                total += len(block)
                                if total > MAX_APK or total > pkg_size:
                                    raise ValueError("attachment_byte_budget")
                                outgoing.write(block)
                                digest.update(block)
                        if total != pkg_size or digest.hexdigest() != raw_sha:
                            raise ValueError("attachment_hash_mismatch")
                        stage.update(state="running", reason_codes=[])
                        publish()
                        analyzer = [apk_exe] if fxapk is not None else [sys.executable, "-m", "fxapk.cli"]
                        remaining_apks = max(1, eligible_apk_total - eligible_apk_count + 1)
                        now = time.monotonic()
                        post_reserve = min(15.0, max(2.0, timeout * 0.1))
                        if deadline - post_reserve > now:
                            apk_deadline = min(
                                deadline - post_reserve,
                                now + max(1.0, (deadline - post_reserve - now) / remaining_apks),
                            )
                        else:
                            apk_deadline = deadline
                        process = _process([*analyzer, "analyze", str(sample.resolve()), "--offline", "--no-companion",
                                            "--fmt", "html,json", "--out", str((directory / "report").resolve())],
                                           directory / "analyze-process", apk_deadline)
                        stage.update(state=process["state"], reason_codes=process["reason_codes"], process=process)
                        if process["state"] == "ok":
                            report_raw = read_bytes(directory / "report" / "original.json")
                            report = json_value(report_raw)
                            if not isinstance(report, dict):
                                raise ValueError("apk_report_contract_mismatch")
                            stage["json_report_sha256"] = hashlib.sha256(report_raw).hexdigest()
                            meta = report.get("meta")
                            if not isinstance(meta, Mapping) or meta.get("sample_sha256") != raw_sha or meta.get("online") is not False:
                                raise ValueError("apk_report_contract_mismatch")
                            stage["report_path"] = f"{stage['id']}/report/original.html"
                            stage["json_report_path"] = f"{stage['id']}/report/original.json"
                            raw_status = report.get("analysis_status")
                            stage["analysis_status"] = (
                                _sanitize_surrogate_str(raw_status)
                                if isinstance(raw_status, str) and raw_status
                                else "unknown"
                            )
                            raw_tv = meta.get("tool_version")
                            stage["tool_version"] = (
                                _sanitize_surrogate_str(raw_tv)
                                if isinstance(raw_tv, str) and raw_tv
                                else "unknown"
                            )
                            if stage["analysis_status"] != "complete":
                                stage.update(state="partial" if stage["analysis_status"] == "partial" else "failed",
                                             reason_codes=["apk_analysis_incomplete"])
                            if stage["analysis_status"] in {"complete", "partial"}:
                                analyzed_reports[raw_sha] = report
                                stage_apk_reports[stage["id"]] = report
            except Exception as error:
                code = str(error) if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error)) else "package_stage_failed"
                stage.update(state="failed", reason_codes=[code], exception_type=type(error).__name__)
            if executed:
                publish()
                pending_publish = False
            else:
                pending_publish = True
        if pending_publish:
            publish()
        config_result: dict[str, Any] = {}
        try:
            config_result = decode_same_archive_configs(
                source_copy,
                source_hash,
                manifest,
                analyzed_reports,
                config_recipes=config_recipes,
                deadline=deadline,
            )
            has_config_activity = (
                bool(config_result["items"])
                or config_recipes is not None
                or config_result["reason_codes"] != ["no_config_candidates"]
            )
            if has_config_activity:
                config_dir = output / "config-decode"
                config_dir.mkdir(exist_ok=True)
                write_json(config_dir / "results.json", config_result, allow_nan=False)
                receipt["stages"].append({
                    "id": "config_decode",
                    "state": config_result["state"],
                    "reason_codes": config_result["reason_codes"],
                    "report_path": "config-decode/results.json",
                    "source_archive_sha256": source_hash,
                    "runtime_observed": False,
                    "candidate_count": len(config_result["items"]),
                    "decoded_count": sum(1 for item in config_result["items"] if item["state"] == "ok"),
                    "control_chain_count": len(config_result["control_chains"]),
                })
                publish()
        except Exception as error:
            code = str(error) if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error)) else "config_decode_failed"
            receipt["stages"].append({
                "id": "config_decode",
                "state": "failed",
                "reason_codes": [code],
                "source_archive_sha256": source_hash,
                "runtime_observed": False,
                "exception_type": type(error).__name__,
            })
            publish()
        from fxapk.core.fetch_correlation import project as project_cross_stage

        try:
            receipt["cross_stage_infrastructure"] = project_cross_stage(
                output, handoff, receipt["stages"], config_result, source_hash, reference_apk, deadline,
            )
        except (OSError, ValueError, TypeError, KeyError, AttributeError, struct.error, zipfile.BadZipFile, NotImplementedError, RuntimeError):
            receipt["cross_stage_infrastructure"] = {
                "schema_version": "fxapk.cross-stage-infrastructure.v1", "state": "unavailable",
                "source_archive_sha256": source_hash, "runtime_observed": False, "leads": [],
                "reason_codes": ["offline_evidence_or_policy_unavailable"],
            }
        try:
            receipt["sideload_assessment"] = _project_sideload_assessment(
                output=output,
                handoff=handoff,
                web_report=web_report,
                stage_apk_reports=stage_apk_reports,
                stages=receipt["stages"],
                source_sha256=source_hash,
                deadline=deadline,
                web_stage_state=str(web_stage.get("state", "")),
                unembedded_packages=int(receipt.get("unembedded_packages", 0)),
                signer_baseline=sideload_signer_baseline,
            )
        except Exception as error:
            code = (
                str(error)
                if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error))
                else "sideload_assessment_failed"
            )
            receipt["sideload_assessment"] = {
                "schema_version": "fxapk.sideload-assessment.v1",
                "state": "failed",
                "online": False,
                "runtime_observed": False,
                "binding_mode": "auto",
                "source_archive_sha256": source_hash,
                "reason_codes": [code],
                "exception_type": type(error).__name__,
                "summary": {
                    "evaluated_packages": 0,
                    "exempted_packages": 0,
                    "primary_candidates": 0,
                    "review_only_candidates": 0,
                },
                "items": [],
            }
        receipt["sideload_assessment"] = _sanitize_json_tree(receipt["sideload_assessment"])
        if review_manifest is not None:
            from fxapk.core.offline_review.runner import run as review_evidence

            review_stage = receipt["stages"][2]
            try:
                plan = json_value(read_bytes(review_manifest, 1024**2))
                if not isinstance(plan, Mapping):
                    raise ValueError("review_manifest_schema_invalid")
                matches = [row for row in receipt["stages"] if row.get("sha256") == plan.get("sample_sha256")
                           and row.get("json_report_path")]
                if len(matches) != 1:
                    raise ValueError("review_requires_unique_analyzed_sample")
                if time.monotonic() >= deadline:
                    raise ValueError("intake_time_budget")
                review_stage.update(state="running", reason_codes=[])
                publish()
                reviewed = review_evidence(review_manifest, output / "targeted-review",
                                           output / matches[0]["json_report_path"], progress, deadline=deadline,
                                           retain_inputs=retain_review_inputs)
                review_stage.update(state=reviewed["state"], reason_codes=sorted({
                    reason for row in reviewed["tasks"] for reason in row["reason_codes"]}),
                    report_path="targeted-review/report.html")
            except Exception as error:
                code = str(error) if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error)) else "targeted_review_failed"
                review_stage.update(state="failed", reason_codes=[code], exception_type=type(error).__name__)
        active = [row for row in receipt["stages"] if row["id"] != "targeted_reviews"]
        if review_manifest is not None:
            active.append(receipt["stages"][2])
        useful = [row for row in active if row["id"] != "packages"]
        receipt["state"] = ("ok" if all(row["state"] == "ok" for row in active) else
                            "partial" if any(row["state"] in {"ok", "partial"} for row in useful) else "failed")
        if (
            receipt["state"] == "ok"
            and sideload_signer_baseline is not None
            and isinstance(receipt.get("sideload_assessment"), Mapping)
            and receipt["sideload_assessment"].get("state") == "failed"
        ):
            receipt["state"] = "partial"
    except Exception as error:
        code = str(error) if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error)) else "fetch_intake_failed"
        receipt.update(state="failed", reason_code=code, exception_type=type(error).__name__)
        for stage in receipt["stages"]:
            if stage["state"] == "running":
                reasons = [code, *stage.get("process", {}).get("reason_codes", [])]
                if stage.get("upstream_reason_code"):
                    reasons.append(stage["upstream_reason_code"])
                stage.update(state="failed", reason_codes=sorted(set(reasons)))
            elif stage["state"] == "not_run" and stage["id"] != "targeted_reviews":
                prior = [r for r in stage.get("reason_codes", []) if r != "awaiting_verification"]
                stage["reason_codes"] = sorted(set([*prior, code]))
    publish()
    return receipt
