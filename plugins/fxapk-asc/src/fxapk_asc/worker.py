"""隔离进程里的 ASC 查询。宿主 fxapk 不导入本模块。

只调用 FindRefManager 已经使用的定位器和指令扫描器，不走 ApkHandler，
也不解析 findrefs 的人类文本。描述符或偏移对不上时标 partial，不挑选歧义方法。
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

PINNED_VERSION = "0.1.2.post2"
PINNED_REVISION = "b93cbd0798131312b6dc083198e6decbca28a12e"
PINNED_FINDREFS_SHA256 = "19bab436bf154df6ca1da9cbede95e004de8260a6b22a5d2231862f94efde503"
SUPPORTED_IDENTITIES = {
    PINNED_VERSION: (PINNED_REVISION, PINNED_FINDREFS_SHA256),
    "0.1.1.post5": (
        "d3d75ab7a3c092345102d2ec66ab614ad4a6cc75",
        "99f170737a2a9fb67e4a7a681b98fbc0f56d9e53601cb33f3125b37fd6487b7c",
    ),
}
_SUPPORTED_MAGIC = {b"035", b"037", b"038", b"039", b"040"}
_MAX_REQUEST_BYTES = 16 * 1024 * 1024
_MAX_DEX_BYTES = 128 * 1024 * 1024
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_READ_CHUNK_BYTES = 64 * 1024


def _is_reparse_or_link(st: os.stat_result) -> bool:
    return (
        stat.S_ISLNK(st.st_mode)
        or (getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT) != 0
        or getattr(st, "st_reparse_tag", 0) != 0
    )


def _read_regular_file(path: Path, limit: int) -> bytes:
    """校验常规文件与非链接/重解析点后，按块有界读取至多 limit 字节。"""
    try:
        lst = os.lstat(path)
    except OSError as exc:
        raise ValueError("input_rejected") from exc
    if _is_reparse_or_link(lst) or not stat.S_ISREG(lst.st_mode) or lst.st_size > limit:
        raise ValueError("input_rejected")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("input_rejected") from exc
    try:
        handle = os.fdopen(fd, "rb", buffering=0)
    except OSError as exc:
        os.close(fd)
        raise ValueError("input_rejected") from exc
    try:
        with handle:
            before = os.fstat(handle.fileno())
            if _is_reparse_or_link(before) or not stat.S_ISREG(before.st_mode) or before.st_size > limit:
                raise ValueError("input_rejected")
            chunks: list[bytes] = []
            remaining = limit + 1
            while remaining > 0:
                part = handle.read(min(_READ_CHUNK_BYTES, remaining))
                if not part:
                    break
                chunks.append(part)
                remaining -= len(part)
            after = os.fstat(handle.fileno())
    except OSError as exc:
        raise ValueError("input_rejected") from exc
    data = b"".join(chunks)
    if (
        _is_reparse_or_link(after)
        or not stat.S_ISREG(after.st_mode)
        or after.st_size != before.st_size
        or after.st_dev != before.st_dev
        or after.st_ino != before.st_ino
        or len(data) != before.st_size
        or len(data) > limit
    ):
        raise ValueError("input_rejected")
    return data


def _findrefs_sha256() -> str:
    module = importlib.import_module("droidasc.asc_core.findrefs.findrefs_manager")
    source = getattr(module, "__file__", None)
    if not isinstance(source, str):
        return ""
    return hashlib.sha256(Path(source).read_bytes()).hexdigest()


def _runtime_encoding() -> str:
    """只有 mutf8 1.1.0 且 U+1F600 为 CESU-8 eda0bdedb880 才算可用。不靠宿主偶然装到的旧包。"""
    try:
        version = importlib.metadata.version("mutf8")
        module = importlib.import_module("mutf8")
        encoded = module.encode_modified_utf8("\U0001F600")
    except Exception:
        return "rejected"
    if version != "1.1.0" or encoded != bytes.fromhex("eda0bdedb880"):
        return "rejected"
    return "mutf8-1.1.0"


def _identity() -> dict[str, str]:
    try:
        version = importlib.metadata.version("droidasc")
    except importlib.metadata.PackageNotFoundError:
        version = ""
    digest = _findrefs_sha256()
    expected = SUPPORTED_IDENTITIES.get(version)
    revision = expected[0] if expected is not None and digest == expected[1] else "unknown"
    return {
        "provider_version": version,
        "provider_revision": revision,
        "findrefs_sha256": digest,
    }


def _emit(op: str, **extra: object) -> None:
    payload: dict[str, object] = {
        "schema_version": "asc-worker-result/1",
        "provider": "asc",
        "op": op,
    }
    payload.update(_identity())
    payload["runtime_encoding"] = _runtime_encoding()
    payload.update(extra)
    sys.stdout.write(json.dumps(payload, ensure_ascii=False))


def _descriptor(dex: Any, mid: int) -> str | None:
    try:
        method = dex.methods[mid]
        proto = method.prototype
        params = "".join(item.descriptor for item in proto.parameters_type)
        returned = dex.get_type(proto.return_type_idx).descriptor
        return f"{method.cls.fullname}->{method.name}({params}){returned}"
    except Exception:
        return None


def _one_hit(
    dex: Any,
    scanner: Any,
    file_offset: int,
    mid: object,
    value_sha256: str,
) -> dict[str, object]:
    hit: dict[str, object] = {
        "value_sha256": value_sha256,
        "descriptor": None,
        "offset": None,
        "offset_unit": None,
        "file_offset": file_offset,
        "precision": "partial",
    }
    if not isinstance(mid, int) or isinstance(mid, bool):
        return hit
    descriptor = _descriptor(dex, mid)
    start = scanner.insn_locator.method_bounds.get(mid)
    if descriptor is None or not isinstance(start, int):
        return hit
    if file_offset < start or (file_offset - start) % 2:
        return hit
    hit["descriptor"] = descriptor
    hit["offset"] = (file_offset - start) // 2
    hit["offset_unit"] = "code_units"
    hit["precision"] = "exact"
    return hit


def _query_member(data: bytes, queries: list[str], max_hits: int) -> dict[str, object]:
    if not data.startswith(b"dex\n") or len(data) < 8:
        return {
            "status": "failed",
            "reason": "input_rejected",
            "precision": "unsupported",
            "truncated": False,
            "hits": [],
        }
    magic = data[4:7]
    if magic == b"041" or magic not in _SUPPORTED_MAGIC:
        return {
            "status": "unsupported",
            "reason": "dex_unsupported",
            "precision": "unsupported",
            "truncated": False,
            "hits": [],
        }
    dex_type = importlib.import_module("droidasc.asc_core.utils.tinydex").DEX
    manager_type = importlib.import_module(
        "droidasc.asc_core.findrefs.findrefs_manager"
    ).FindRefManager
    try:
        dex = dex_type(data)
        manager = manager_type(dex)
        scanner = manager._get_code_scanner()
        # DEX strings are MUTF-8. ASC's regex locator encodes queries as UTF-8,
        # which misses supplementary characters and embedded NUL literals.
        # Decode each string once and retain only requested exact values.
        query_indexes: dict[str, list[int]] = {query: [] for query in queries}
        strings_partial = False
        for index in range(dex.header.strings[1]):
            try:
                value = dex.get_string(index)
            except Exception:
                strings_partial = True
                continue
            if value in query_indexes:
                query_indexes[value].append(index)
    except Exception:
        return {
            "status": "failed",
            "reason": "input_rejected",
            "precision": "unsupported",
            "truncated": False,
            "hits": [],
        }
    hits: list[dict[str, object]] = []
    truncated = False
    partial = strings_partial
    for query in queries:
        if truncated:
            break
        try:
            indexes = query_indexes[query]
        except Exception:
            partial = True
            continue
        confirmed: list[int] = []
        for index in indexes or ():
            if isinstance(index, bool) or not isinstance(index, int):
                partial = True
                continue
            try:
                text = dex.get_string(index)
            except Exception:
                partial = True
                continue
            if text != query:
                continue
            confirmed.append(index)
        if not confirmed:
            continue
        offsets = scanner._scan_code_item("string", set(confirmed), True)
        located = scanner.insn_locator.locate(offsets)
        if not isinstance(located, list) or len(located) != len(offsets):
            partial = True
            continue
        value_sha = hashlib.sha256(query.encode("utf-8")).hexdigest()
        for file_offset, mid in zip(offsets, located, strict=True):
            if len(hits) >= max_hits:
                truncated = True
                break
            if isinstance(file_offset, bool) or not isinstance(file_offset, int):
                partial = True
                continue
            method_ids = _method_ids(mid)
            if not method_ids:
                partial = True
                hits.append(_one_hit(dex, scanner, file_offset, mid, value_sha))
                continue
            for method_id in method_ids:
                if len(hits) >= max_hits:
                    truncated = True
                    break
                hit = _one_hit(dex, scanner, file_offset, method_id, value_sha)
                if hit["precision"] != "exact":
                    partial = True
                hits.append(hit)
    if truncated or partial:
        status = "partial" if hits else "failed"
        precision = "partial"
    elif hits:
        status = "hit"
        precision = "exact"
    else:
        status = "no_match"
        precision = "exact"
    return {
        "status": status,
        "reason": None if hits else ("hit_limit" if truncated else "no_match"),
        "precision": precision,
        "truncated": truncated,
        "hits": hits,
    }


def _method_ids(mid: object) -> list[int]:
    """共享 code_item 时 locate 给出方法号列表。每个真实引用方法都要单独留下。"""
    if isinstance(mid, bool):
        return []
    if isinstance(mid, int):
        return [mid]
    if isinstance(mid, list) and mid and all(isinstance(item, int) and not isinstance(item, bool) for item in mid):
        return list(mid)
    return []


def _query(request: dict[str, Any]) -> None:
    if _runtime_encoding() != "mutf8-1.1.0":
        _emit(
            "query",
            engine_executed=False,
            reason="runtime_encoding_rejected",
            runtime_encoding="rejected",
            members=[],
        )
        return
    queries = request.get("queries")
    members = request.get("members")
    max_hits = request.get("max_hits")
    if not isinstance(queries, list) or not isinstance(members, list):
        sys.exit(2)
    if isinstance(max_hits, bool) or not isinstance(max_hits, int) or max_hits < 0:
        max_hits = 0
    rows = []
    for member in members:
        if not isinstance(member, dict):
            sys.exit(2)
        path = member.get("path")
        if not isinstance(path, str):
            sys.exit(2)
        try:
            data = _read_regular_file(Path(path), _MAX_DEX_BYTES)
        except ValueError:
            rows.append({
                "name": member.get("name"),
                "ordinal": member.get("ordinal"),
                "sha256": None,
                "status": "failed",
                "reason": "input_rejected",
                "precision": "unsupported",
                "truncated": False,
                "hits": [],
            })
            continue
        actual = hashlib.sha256(data).hexdigest()
        row: dict[str, object] = {
            "name": member.get("name"),
            "ordinal": member.get("ordinal"),
            "sha256": actual,
        }
        if actual != member.get("sha256"):
            row.update(
                status="failed",
                reason="identity_mismatch",
                precision="unsupported",
                truncated=False,
                hits=[],
            )
        else:
            row.update(_query_member(data, [item for item in queries if isinstance(item, str)], max_hits))
        rows.append(row)
    _emit("query", engine_executed=True, members=rows)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(2)
    try:
        raw_request = _read_regular_file(Path(sys.argv[1]), _MAX_REQUEST_BYTES)
        request = json.loads(raw_request.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        sys.exit(2)
    if not isinstance(request, dict) or request.get("schema_version") != "asc-worker-request/1":
        sys.exit(2)
    op = request.get("op")
    if op == "capabilities":
        _emit("capabilities", engine_executed=False)
        return
    if op == "query":
        _query(request)
        return
    sys.exit(2)


if __name__ == "__main__":
    main()
