"""样本库清单：清单行投影（IOC、构建环境、native、可见性、被动指纹）、清单文件读写与快照恢复（自 ``fxapk.core.corpus`` 拆出）。"""

from __future__ import annotations

import importlib
import hashlib
import json
import logging
import posixpath
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Mapping, TypeGuard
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
from fxapk.core.redact import safe_exception_text
from fxapk.core.atomic import atomic_write_bytes, atomic_write_text
from fxapk.core import corpus_catalog
from fxapk.core.evidence_scope import (
    project_serialized_leads,
    serialized_has_case_evidence,
)
from fxapk.core.json_contract import (
    parse_finite_json_float as _parse_finite_float,
    reject_nonfinite_json_constant as _reject_json_constant,
)
from fxapk.core.source_status import provider_payload_if_hit
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.core.corpus as _facade_module

logger = logging.getLogger("fxapk.core.corpus")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.core.corpus``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.core.corpus``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.core.corpus")


def _key_iocs(report: dict) -> list[str]:
    """从 leads 摘取高价值线索值（is_c2 或 advice=建议调证）供快速 grep，去重、限量。

    ★``shape_uncertain`` 的值不收：它们的地址性尚未确证（形态与版本号无法区分）。串案时
    两个毫不相干的样本恰好含同一个版本号字面，会被呈现成「共享基础设施」——那是凭空造出
    一条串案信号，方向上正是本项目最重的那类错误。要串案，先把它确证成地址。
    """
    out: list[str] = []
    seen: set[str] = set()
    from fxapk.core.admission import admitted_refs
    for lead in project_serialized_leads(report):
        if not admitted_refs(lead.get("source_refs") or [], "corpus_relation"):
            continue
        if not (lead.get("is_c2") or lead.get("advice") == _facade()._ADVICE_INVESTIGATE):
            continue
        if lead.get("shape_uncertain"):
            continue
        value = _facade()._s(lead.get("value")).strip()
        if value and value not in seen:
            seen.add(value)
            out.append(value)
        if len(out) >= _facade()._MAX_KEY_IOCS:
            break
    return out


def _remote_config_objects(report: dict) -> list[dict]:
    """报告引用的远程配置对象，供跨样本串联「同一 OSS 对象 / 同一份配置」。

    取下载解码产物的 ``(source_url, sha256)``（producer 写入的
    meta["remote_config_artifacts"]）并上**显式 case_evidence** 的 ``REMOTE_CONFIG`` 线索 URL。
    artifact 是报告生产阶段的逐案事实，暂不套用 Lead scope；Lead 缺/坏 scope 一律不索引。
    """
    from fxapk.core.admission import admitted_refs

    objects: dict[str, dict] = {}
    for art in _facade()._meta(report).get("remote_config_artifacts") or []:
        if not isinstance(art, dict):
            continue
        url = _facade()._s(art.get("source_url")).strip()
        if url:
            objects.setdefault(url, {"url": url, "sha256": _facade()._s(art.get("sha256")).strip().lower() or None})
    for lead in project_serialized_leads(report):
        if (
            lead.get("category") == "REMOTE_CONFIG"
            and serialized_has_case_evidence(lead, "source_refs")
            and admitted_refs(lead.get("source_refs") or [], "corpus_relation")
        ):
            url = _facade()._s(lead.get("value")).strip()
            if url:
                objects.setdefault(url, {"url": url, "sha256": None})
    return [objects[url] for url in sorted(objects)]


def _normalize_domain(value: object) -> str:
    """用于串案索引的域名规范化（大小写不敏感、DNS 末点等价）。"""
    return _facade()._s(value).strip().lower().rstrip(".")


def _has_case_runtime_dns_evidence(endpoint: Mapping[str, object]) -> bool:
    from fxapk.core.admission import admitted_refs

    evidences = endpoint.get("evidences")
    if not isinstance(evidences, list):
        return False
    eligible_refs = admitted_refs(evidences, "corpus_relation")
    return any(
        isinstance(evidence, Mapping)
        and _facade()._s(evidence.get("scope")) == "case_evidence"
        and _facade()._s(evidence.get("source")) == "runtime-pcap"
        and _facade()._s(evidence.get("location")) == "pcap-dns"
        for evidence in eligible_refs
    )


def _domain_control_iocs(report: dict) -> tuple[list[str], list[dict[str, str]]]:
    """提取逐案报告内的域名及**明确观测** CNAME 边。

    只收报告自身的 endpoints/leads，不读取同目录批次附件，避免批次汇总被误算成每案命中。
    ``dns`` 仅在 provider 状态为 hit（或报告完全没有 source_status 的真正旧格式）时可用；失败/
    无记录/跳过后的残留 payload 不得进索引。``dns_runtime`` 是逐案运行时观测，不受被动 DNS
    provider 状态抑制。旧版 ``dns.cname`` 没有 RR owner，只能补域名集合，不能臆造边；带 from/to
    的 ``cname_edges`` 才进入边索引。
    """
    domains: set[str] = set()
    edges: set[tuple[str, str]] = set()
    from fxapk.core.admission import admitted_refs
    for lead in project_serialized_leads(report):
        if (
            serialized_has_case_evidence(lead, "source_refs")
            and admitted_refs(lead.get("source_refs") or [], "corpus_relation")
            and _facade()._s(lead.get("category")).upper() == "DOMAIN"
        ):
            value = _normalize_domain(lead.get("value"))
            if value:
                domains.add(value)
    for endpoint in report.get("endpoints") or []:
        if (
            not isinstance(endpoint, dict)
            or not serialized_has_case_evidence(endpoint, "evidences")
            or not admitted_refs(endpoint.get("evidences") or [], "corpus_relation")
            or _facade()._s(endpoint.get("kind")).lower() != "domain"
        ):
            continue
        value = _normalize_domain(endpoint.get("value"))
        if value:
            domains.add(value)
        enrichment = endpoint.get("enrichment")
        if not isinstance(enrichment, dict):
            continue
        dns_runtime = enrichment.get("dns_runtime")
        runtime_block = (
            dns_runtime
            if isinstance(dns_runtime, dict) and _has_case_runtime_dns_evidence(endpoint)
            else {}
        )
        for block in (provider_payload_if_hit(enrichment, "dns"), runtime_block):
            for cname in block.get("cname") or []:
                target = _normalize_domain(cname)
                if target:
                    domains.add(target)
            for edge in block.get("cname_edges") or []:
                if not isinstance(edge, dict):
                    continue
                src = _normalize_domain(edge.get("from"))
                dst = _normalize_domain(edge.get("to"))
                if src and dst:
                    domains.update((src, dst))
                    edges.add((src, dst))
    return sorted(domains), [
        {"from": src, "to": dst} for src, dst in sorted(edges)
    ]


_BUILD_ID_BAD = frozenset("/\\\n\r\t")


def _build_environments(report: dict) -> list[dict]:
    """报告登记的**自建构建环境标识**（meta["build_provenance"]，由 build_provenance 分析器产）。

    ★为什么这比 .so 哈希更耐用：同源库的文件名与 sha256 可以逐份不同，文件名锚与
    :func:`_native_lib_hashes` 反查因此双双失效；而构建路径是编译器写进 ``__FILE__`` 的，
    对**已编译产物**做改名、重打包、重签名都动不了它。

    ★但它不是终审，别当成并案依据：重新编译（换机器、换 CI 工作区、换项目根目录）就会改写它；
    相同标识只说明构建环境相同，是否同一主体须另有独立证据。反向的"标识不同"同理——
    足以排除"同一次构建环境"，不足以单独排除同一主体。

    ★只收 ``self_hosted`` 那层：第三方 SDK 的构建路径会随源码继承进来（如某开源客户端作者的
    开发机目录出现在 多个样本里），拿它串案会把互不相干的样本串成一团，还会把无关的开源作者
    卷进来。分层由分析器负责，这里只信它的 self_hosted 分类。
    """
    out: dict[str, dict] = {}
    prov = _facade()._meta(report).get("build_provenance")
    if not isinstance(prov, dict):
        return []
    for item in prov.get("self_hosted") or []:
        if isinstance(item, dict):
            ident = _facade()._s(item.get("identifier") or item.get("root")).strip()
            root = _facade()._s(item.get("root")).strip() or None
            count = item.get("count")
        else:
            ident, root, count = _facade()._s(item).strip(), None, None
        if not ident or len(ident) > _facade()._MAX_BUILD_ID or any(c in _BUILD_ID_BAD for c in ident):
            continue
        # 残留路径太少 → 不够格进串案维度（见 _MIN_BUILD_PATHS）。
        # count 缺失（旧报告没这个字段）时**放行**：不因少个字段就丢掉已有数据。
        if isinstance(count, int) and count < _facade()._MIN_BUILD_PATHS:
            continue
        out.setdefault(ident, {"identifier": ident, "root": root})
    return [out[k] for k in sorted(out)]


def find_by_build_env(entries: list[dict], value: str) -> list[dict]:
    """反查用同一构建环境打出来的样本（列表维度，故不走 :func:`find_by`）。

    大小写敏感：构建标识是开发方自己写的字面量，``Env0000-Aaaa`` 与 ``env0000-aaaa`` 不应等同。
    空值 → 空列表。绝不抛。
    """
    target = _facade()._s(value).strip()
    if not target:
        return []
    return [
        e for e in entries
        if any(_facade()._s(b.get("identifier")).strip() == target
               for b in (e.get("build_environments") or []) if isinstance(b, dict))
    ]


def shared_build_environments(entries: list[dict]) -> list[dict]:
    """跨样本共享的构建环境簇：同一标识被 **≥2 个不同样本** 使用。

    返回按样本数降序的 ``[{identifier, root, samples: [...]}]``。绝不抛。
    """
    groups: dict[str, set[str]] = {}
    roots: dict[str, str | None] = {}
    for entry in entries:
        sample = _facade()._s(entry.get("sample_sha256")).strip().lower()
        if not sample:
            continue
        for b in entry.get("build_environments") or []:
            if not isinstance(b, dict):
                continue
            ident = _facade()._s(b.get("identifier")).strip()
            if ident:
                groups.setdefault(ident, set()).add(sample)
                roots.setdefault(ident, b.get("root"))
    out = [
        {"identifier": k, "root": roots.get(k), "samples": sorted(v)}
        for k, v in groups.items() if len(v) >= 2
    ]
    out.sort(key=lambda c: (-len(c["samples"]), c["identifier"]))
    return out


_RECOGNIZED_NATIVE_STRUCT_SCHEMAS: frozenset[str] = frozenset({"elf-struct-v1"})


_RECOGNIZED_NATIVE_STRUCT_FAILURE_STATUSES: frozenset[str] = frozenset(
    {"malformed", "generic_only", "conflict"}
)


def native_struct_shape_invalid(item: Mapping[str, Any]) -> bool:
    if item.get("struct_invalid_shape") is True:
        return True

    raw_schema = item.get("struct_schema")
    schema = raw_schema.strip() if isinstance(raw_schema, str) and len(raw_schema) <= 64 else ""
    if raw_schema is not None and (
        not schema or len(schema) > 64 or any(ord(c) < 32 for c in schema)
    ):
        return True

    raw_status = item.get("struct_status")
    status = raw_status.strip() if isinstance(raw_status, str) and len(raw_status) <= 64 else ""
    if raw_status is not None and status not in {
        "ok", "malformed", "generic_only", "unavailable", "conflict"
    }:
        return True

    raw_struct = item.get("struct_sha256")
    if raw_struct is not None and (not isinstance(raw_struct, str) or len(raw_struct) > 64):
        return True
    if "struct_exclusion_sha256" in item:
        raw_exclusion = item.get("struct_exclusion_sha256")
        if (
            item.get("alias_coverage") != "incomplete"
            or status not in {"ok", "unavailable"}
            or not isinstance(raw_exclusion, str)
            or len(raw_exclusion) != 64
            or any(c not in "0123456789abcdefABCDEF" for c in raw_exclusion)
            or (isinstance(raw_struct, str) and raw_struct.strip().lower() != raw_exclusion.lower())
        ):
            return True
    if raw_struct is None:
        return status == "ok"
    digest = raw_struct.strip().lower() if isinstance(raw_struct, str) else ""
    return (
        status != "ok"
        or not schema
        or len(digest) != 64
        or any(c not in "0123456789abcdef" for c in digest)
    )


def native_aliases_require_review(item: Mapping[str, Any], field: str) -> bool:
    """Absent legacy coverage is allowed; present non-complete coverage is not."""
    return field in item and item[field] != "complete"


def native_measured_aliases(item: Mapping[str, Any]) -> tuple[set[str], bool]:
    """Read bounded basename-only aliases; invalid or truncated aliases imply incomplete coverage."""
    aliases: set[str] = set()
    raw = item.get("native_aliases")
    incomplete = native_aliases_require_review(item, "alias_coverage") or item.get("native_aliases_overflow") is True
    if "native_aliases" in item:
        if not isinstance(raw, list):
            incomplete = True
        else:
            incomplete = incomplete or len(raw) > _facade().NATIVE_ALIAS_LIMIT
            for name in raw[:_facade().NATIVE_ALIAS_LIMIT]:
                if (
                    not isinstance(name, str) or not name or len(name) > 512
                    or "/" in name or chr(92) in name or any(ord(c) < 32 for c in name)
                ):
                    incomplete = True
                    continue
                aliases.add(name.lower())
    name = item.get("name")
    if isinstance(name, str) and len(name) <= 512:
        base = posixpath.basename(name.replace(chr(92), "/")).strip().lower()
        if base and len(base) <= 512 and not any(ord(c) < 32 for c in base):
            aliases.add(base)
    elif name is not None:
        incomplete = True
    return aliases, incomplete or not aliases


def native_struct_conflict_exclusions(item: Mapping[str, Any]) -> tuple[set[str], bool]:
    """Parse bounded conflict-only measurements without admitting structural support."""
    schema = item.get("struct_schema")
    if not isinstance(schema, str) or len(schema) > 64 or schema.strip() not in _RECOGNIZED_NATIVE_STRUCT_SCHEMAS:
        return set(), False
    if "struct_conflict_exclusions" not in item:
        return set(), item.get("struct_conflict_exclusions_truncated") is True
    raw = item.get("struct_conflict_exclusions")
    if item.get("struct_status") != "conflict" or not isinstance(raw, list):
        return set(), True
    digests = {
        value.lower()
        for value in raw[:_facade()._MAX_NATIVE_CONFLICT_DIGESTS]
        if isinstance(value, str) and len(value) == 64
        and all(c in "0123456789abcdefABCDEF" for c in value)
    }
    unreadable = any(
        not isinstance(value, str) or len(value) != 64
        or any(c not in "0123456789abcdefABCDEF" for c in value)
        for value in raw[:_facade()._MAX_NATIVE_CONFLICT_DIGESTS]
    )
    return digests, unreadable or len(raw) > _facade()._MAX_NATIVE_CONFLICT_DIGESTS or (
        item.get("struct_conflict_exclusions_truncated") is True
    )


def _native_lib_projection(report: dict) -> tuple[list[dict], bool, bool]:
    """报告登记的 App .so 指纹（meta["native_lib_hashes"]，由 native_fingerprint 分析器产）。

    每项 ``{name, sha256, size}``：
    - 同一字节 SHA 的任一行含 ``alias_coverage="incomplete"`` 时保留该标记；
    - 同一字节 SHA 的任一行含形状无效的可选结构字段或已有 ``struct_invalid_shape=True`` 时，保留该标记；
    - 仅当同一字节 SHA 无上述标记，且在已识别 ``struct_schema`` 下存在唯一有效 ``ok`` 声明时，透传
      ``struct_sha256`` / ``struct_status="ok"`` / ``struct_schema``；
    - 同一字节 SHA 在已识别 ``struct_schema`` 下存在失败（``malformed`` / ``generic_only``）
      或矛盾/畸形声明时，保留不含 ``struct_sha256`` 的受控标记（``struct_status`` +
      ``struct_schema``），防止 linkage 把失败或矛盾行误当成未评估（``unavailable``/legacy）；
    - 真正未评估的 ``unavailable``（``struct_sha256=None``）、旧报告或未识别版本保持裸精确字节项。

    供 ``corpus seen --by so_sha256`` 召回字节相同或名称相同的候选。
    SHA-256 相同只证明所取字节相同；名称或结构哈希相同甚至不证明字节相同。
    均不能单独认定家族或主体。按 sha256 去重排序确定；空/坏 → 空列表。绝不抛。
    """
    objects: dict[str, dict[str, Any]] = {}
    recognized_claims: dict[str, set[tuple[str, str, str | None]]] = {}
    exclusion_claims: dict[str, set[tuple[str, str]]] = {}
    aliases_by_sha: dict[str, set[str]] = {}
    conflict_digests: dict[str, set[str]] = {}

    def remember_claim(sha: str, claim: tuple[str, str, str | None]) -> None:
        claims = recognized_claims.setdefault(sha, set())
        if claim in claims:
            return
        if len(claims) < _facade()._MAX_NATIVE_CONFLICT_DIGESTS:
            claims.add(claim)
            return
        objects[sha]["struct_conflict_exclusions_truncated"] = True
        def key(row: tuple[str, str, str | None]) -> tuple[str, str, str]:
            return row[0], row[1], row[2] or ""
        highest = max(claims, key=key)
        if key(claim) < key(highest):
            claims.remove(highest)
            claims.add(claim)

    def remember_exclusion(sha: str, claim: tuple[str, str]) -> None:
        claims = exclusion_claims.setdefault(sha, set())
        if claim in claims:
            return
        if len(claims) < _facade()._MAX_NATIVE_CONFLICT_DIGESTS:
            claims.add(claim)
            return
        objects[sha]["struct_conflict_exclusions_truncated"] = True
        last = max(claims)
        if claim < last:
            claims.remove(last)
            claims.add(claim)

    raw_rows = _facade()._meta(report).get("native_lib_hashes")
    if not isinstance(raw_rows, list):
        return [], False, raw_rows is not None
    projection_truncated = len(raw_rows) > _facade()._MAX_NATIVE_PROJECTION_ROWS
    alias_coverage_incomplete = False
    # Bound the total row and per-digest state before allocating any entries.
    for h in raw_rows[:_facade()._MAX_NATIVE_PROJECTION_ROWS]:
        if not isinstance(h, dict):
            alias_coverage_incomplete = True
            continue
        raw_sha = h.get("sha256")
        if not isinstance(raw_sha, str) or len(raw_sha) > 64:
            alias_coverage_incomplete = True
            continue
        sha = raw_sha.strip().lower()
        # ★形状校验：sha256 须 64 位十六进制——否则坏/导入的旧报告能凭任意串（截断哈希 / 占位符 / 路径）
        #   造出虚假的共享哈希候选簇。size 须非负 int，否则记 None。不合形状即丢，绝不索引。
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            alias_coverage_incomplete = True
            continue
        size = h.get("size")
        raw_name = h.get("name")
        name = raw_name.strip() if isinstance(raw_name, str) and len(raw_name) <= 512 else ""
        if sha not in objects:
            objects[sha] = {
                "name": name or None,
                "sha256": sha,
                "size": size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else None,
            }
        elif name and _facade().native_anchor_weakness(name) is not None:
            current_name = objects[sha]["name"]
            if current_name is None or _facade().native_anchor_weakness(current_name) is None or name < current_name:
                objects[sha]["name"] = name
        observed, dropped = native_measured_aliases(h)
        aliases = aliases_by_sha.get(sha, set()) | observed
        raw_aliases = h.get("native_aliases")
        if (
            h.get("native_aliases_overflow") is True
            or (isinstance(raw_aliases, list) and len(raw_aliases) > _facade().NATIVE_ALIAS_LIMIT)
            or len(aliases) > _facade().NATIVE_ALIAS_LIMIT
        ):
            objects[sha]["native_aliases_overflow"] = True
        if dropped or len(aliases) > _facade().NATIVE_ALIAS_LIMIT or h.get("alias_coverage") == "incomplete":
            objects[sha]["alias_coverage"] = "incomplete"
        retained = sorted(aliases)[:_facade().NATIVE_ALIAS_LIMIT]
        # Keep one deterministically chosen observed SDK/packer alias even when
        # it falls outside the lexical prefix. It is negative evidence only.
        weak_aliases = [(reason, alias) for alias in aliases if (reason := _facade().native_anchor_weakness(alias))]
        if retained and weak_aliases:
            _, weakest_alias = min(weak_aliases)
            if weakest_alias not in retained:
                retained[-1] = weakest_alias
        aliases_by_sha[sha] = set(retained)
        inherited, truncated = native_struct_conflict_exclusions(h)
        negative = conflict_digests.get(sha, set()) | inherited
        raw_schema = h.get("struct_schema")
        schema = raw_schema.strip() if isinstance(raw_schema, str) and len(raw_schema) <= 64 else ""
        if truncated or len(negative) > _facade()._MAX_NATIVE_CONFLICT_DIGESTS:
            objects[sha]["struct_conflict_exclusions_truncated"] = True
            if schema in _RECOGNIZED_NATIVE_STRUCT_SCHEMAS:
                objects[sha]["struct_schema"] = schema
        if negative:
            conflict_digests[sha] = set(sorted(negative)[:_facade()._MAX_NATIVE_CONFLICT_DIGESTS])
        raw_status = h.get("struct_status")
        raw_struct = h.get("struct_sha256")
        status = raw_status.strip() if isinstance(raw_status, str) and len(raw_status) <= 64 else ""
        struct_sha: str | None = None
        if isinstance(raw_struct, str) and len(raw_struct) <= 64:
            candidate = raw_struct.strip().lower()
            if len(candidate) == 64 and all(c in "0123456789abcdef" for c in candidate):
                struct_sha = candidate
        shape_invalid = native_struct_shape_invalid(h)
        if shape_invalid:
            objects[sha]["struct_invalid_shape"] = True
        if schema not in _RECOGNIZED_NATIVE_STRUCT_SCHEMAS:
            continue
        if shape_invalid and status == "ok":
            remember_claim(sha, ("conflict", schema, None))
            continue
        raw_exclusion = h.get("struct_exclusion_sha256")
        if (
            not shape_invalid
            and h.get("alias_coverage") == "incomplete"
            and isinstance(raw_exclusion, str)
            and len(raw_exclusion) == 64
            and all(c in "0123456789abcdefABCDEF" for c in raw_exclusion)
        ):
            remember_exclusion(sha, (schema, raw_exclusion.lower()))
        if status == "unavailable" and raw_struct is None:
            continue
        if status == "ok" and struct_sha is not None:
            if h.get("alias_coverage") == "incomplete":
                remember_exclusion(sha, (schema, struct_sha))
            remember_claim(sha, ("ok", schema, struct_sha))
        elif status in _RECOGNIZED_NATIVE_STRUCT_FAILURE_STATUSES and raw_struct is None:
            remember_claim(sha, (status, schema, None))
        else:
            remember_claim(sha, ("conflict", schema, None))
    for sha, item in objects.items():
        aliases = aliases_by_sha[sha]
        primary_aliases, _ = native_measured_aliases(item)
        if aliases - primary_aliases:
            item["native_aliases"] = sorted(aliases)
        claims = recognized_claims.get(sha)
        if not claims:
            continue
        if len(claims) == 1:
            claim_status, claim_schema, claim_struct_sha = next(iter(claims))
            if claim_status == "ok" and claim_struct_sha is not None:
                if item.get("struct_invalid_shape") is True:
                    continue
                if item.get("alias_coverage") == "incomplete":
                    remember_exclusion(sha, (claim_schema, claim_struct_sha))
                    continue
                item["struct_sha256"] = claim_struct_sha
                item["struct_status"] = "ok"
                item["struct_schema"] = claim_schema
            else:
                item["struct_status"] = claim_status
                item["struct_schema"] = claim_schema
        else:
            schemas = sorted({claim_schema for _st, claim_schema, _ssha in claims})
            item["struct_status"] = "conflict"
            item["struct_schema"] = schemas[0]
    for sha, exclusions in exclusion_claims.items():
        item = objects[sha]
        claims = recognized_claims.get(sha, ())
        if len(exclusions) > 1 or any(
            claim_status == "ok" and claim_digest != exclusion_digest
            for claim_status, _claim_schema, claim_digest in claims
            for _exclusion_schema, exclusion_digest in exclusions
        ):
            schemas = {schema for schema, _digest in exclusions}
            schemas.update(claim_schema for _status, claim_schema, _digest in claims)
            item.pop("struct_sha256", None)
            item["struct_status"] = "conflict"
            item["struct_schema"] = min(schemas)
            continue
        schema, digest = next(iter(exclusions))
        if any(claim_status != "ok" for claim_status, _schema, _digest in claims):
            item["struct_status"] = "conflict"
            item["struct_schema"] = schema
            continue
        if item.get("struct_schema", schema) == schema:
            item["struct_exclusion_sha256"] = digest
            item.setdefault("struct_schema", schema)
            item.setdefault("struct_status", "unavailable")
    for sha, item in objects.items():
        if item.get("struct_status") != "conflict" and item.get("struct_invalid_shape") is not True:
            continue
        negative = conflict_digests.get(sha, set()) | {
            digest for status, _schema, digest in recognized_claims.get(sha, ())
            if status == "ok" and digest is not None
        } | {digest for _schema, digest in exclusion_claims.get(sha, ())}
        if len(negative) > _facade()._MAX_NATIVE_CONFLICT_DIGESTS:
            item["struct_conflict_exclusions_truncated"] = True
        if negative:
            item["struct_status"] = "conflict"
            item["struct_schema"] = min(
                schema for _, schema, _ in recognized_claims.get(sha, ())
            ) if recognized_claims.get(sha) else item.get("struct_schema", "elf-struct-v1")
            item.pop("struct_sha256", None)
            item.pop("struct_exclusion_sha256", None)
            item["struct_conflict_exclusions"] = sorted(negative)[:_facade()._MAX_NATIVE_CONFLICT_DIGESTS]
    return [objects[sha] for sha in sorted(objects)], projection_truncated, alias_coverage_incomplete


def _native_lib_hashes(report: dict) -> list[dict]:
    return _native_lib_projection(report)[0]


_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}\Z")
_PDB_GUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_APPLE_TEAM_RE = re.compile(r"[A-Z0-9]{10}\Z")
_UDID_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{8}-[0-9a-f]{16})\Z")
_MERCHANT_LEAD_RE = re.compile(r"(?:mch_id|sub_mch_id|alipay_pid)=[0-9]{8,16}\Z")
_MAX_PLATFORM_ANCHORS = 64


def _authenticode_template_label(cert: Mapping[str, Any]) -> str | None:
    from fxapk.core._rd11_cert_template import CertTemplatePolicyError, classify_certificate

    shape = {k: cert[k][:2048] for k in ("subject", "issuer", "not_before", "not_after") if isinstance(cert.get(k), str)}
    try:
        return str(classify_certificate(shape)["predicted_label"])
    except (CertTemplatePolicyError, OSError):
        return None


def _android_sign_public_scaffold(report: dict) -> bool:
    """首张签名证书被 RD11 判为公共脚手架模板（HBuilder 云打包默认证书、全 Unknown keystore 等）。"""
    certs = _facade()._meta(report).get("certificates")
    first = certs[0] if isinstance(certs, list) and certs and isinstance(certs[0], dict) else {}
    hint = first.get("template_review_hint")
    return isinstance(hint, dict) and hint.get("predicted_label") == "public_scaffold_default"


def _windows_sign_unverified(report: dict) -> bool:
    """Windows 报告的通用 ``sign_sha256``（首张签名证书）不是本地验签通过的签名者。

    MSI 外层签名、旧报告（无验签字段）与验签失败一律算未验签：证书本身可被嫁接。
    """
    meta = _facade()._meta(report)
    win = meta.get("windows_pe")
    if not isinstance(win, dict) and _facade()._s(meta.get("platform")).strip().lower() != "windows":
        return False
    win = win if isinstance(win, dict) else {}
    sign = _facade()._s(meta.get("sign_sha256")).strip().lower()
    return bool(sign) and not (
        win.get("authenticode_verification") == "verified"
        and _facade()._s(win.get("authenticode_verified_signer_sha256")).strip().lower() == sign
    )


def platform_anchors(report: dict) -> list[dict[str, str]]:
    """跨平台主体锚：Authenticode 验签签名者、PDB GUID、Go 构建身份、Apple Team、UDID 集合、商户号。

    ``weak_reason`` 有值的只作排除证据：未验签（可被嫁接）、RD11 公共脚手架证书、白加黑宿主
    （被侧载的正版程序，其签名 / PDB 属于原厂而非样本作者）。
    """
    meta = _facade()._meta(report)
    out: dict[tuple[str, str], str] = {}

    sources: dict[tuple[str, str], str] = {}

    def add(kind: str, value: str, weak_reason: str = "", source_sha256: str = "") -> None:
        key = (kind, value)
        if key in out:
            out[key] = out[key] or weak_reason
        elif len(out) < _MAX_PLATFORM_ANCHORS:
            out[key] = weak_reason
        if key in out and source_sha256:
            sources.setdefault(key, source_sha256)

    win = meta.get("windows_pe")
    if isinstance(win, dict):
        host = "sideload_host" if "WIN-DLL-SIDELOADING-PAIR" in _finding_ids(report) else ""
        verified = _facade()._s(win.get("authenticode_verified_signer_sha256")).strip().lower()
        if win.get("authenticode_verification") == "verified" and _SHA256_HEX_RE.fullmatch(verified):
            cert = next(
                (c for c in win.get("cert_details") or [] if isinstance(c, dict) and c.get("sha256") == verified), {}
            )
            scaffold = _authenticode_template_label(cert) == "public_scaffold_default"
            add("authenticode_signer", verified, "rd11_public_scaffold" if scaffold else host)
        elif win.get("authenticode_verification"):
            for sha in win.get("signer_sha256s") or []:
                if isinstance(sha, str) and _SHA256_HEX_RE.fullmatch(sha.strip().lower()):
                    add("authenticode_signer", sha.strip().lower(), "authenticode_unverified")
        for guid in win.get("pdb_guids") or []:
            if isinstance(guid, str) and _PDB_GUID_RE.fullmatch(g := guid.strip().lower()) and g.strip("0-"):
                add("pdb_guid", g, host)
        go = _facade()._s(win.get("go_build_sha256")).strip().lower()
        if _SHA256_HEX_RE.fullmatch(go):
            add("go_build", go, host)
    prov = meta.get("build_provenance")
    if isinstance(prov, dict):
        for item in prov.get("go_builds") or []:
            if not isinstance(item, dict):
                continue
            sha = _facade()._s(item.get("sha256")).strip().lower()
            lib_sha = _facade()._s(item.get("lib_sha256")).strip().lower()
            if _SHA256_HEX_RE.fullmatch(sha):
                add("go_build", sha, source_sha256=lib_sha if _SHA256_HEX_RE.fullmatch(lib_sha) else "")
    ios = meta.get("ios_bundle")
    if isinstance(ios, dict):
        team = _facade()._s(ios.get("team_id")).strip()
        if _APPLE_TEAM_RE.fullmatch(team):
            enterprise = _facade()._s(ios.get("provision_type")).strip().lower() == "enterprise"
            add("apple_enterprise_team_id" if enterprise else "apple_team_id", team)
        profile = ios.get("mobileprovision")
        profile = profile if isinstance(profile, dict) else {}
        devices = profile.get("ProvisionedDevices")
        if isinstance(devices, list) and devices and not profile.get("provisioned_devices_truncated"):
            raw = [d.strip().lower() if isinstance(d, str) else "" for d in devices]
            udids = sorted(set(raw))
            if all(_UDID_RE.fullmatch(u) for u in raw):
                add("ios_udid_set", hashlib.sha256("\n".join(udids).encode("utf-8")).hexdigest())
    from fxapk.core.admission import admitted_refs

    for lead in project_serialized_leads(report):
        if (
            isinstance(lead, dict) and lead.get("category") == "PAYMENT" and lead.get("advice") == "建议调证"
            and admitted_refs(lead.get("source_refs") or [], "corpus_relation")
        ):
            value = _facade()._s(lead.get("value")).strip()
            if _MERCHANT_LEAD_RE.fullmatch(value):
                add("merchant_id", value)
    return [
        {
            "kind": kind, "value": value,
            **({"weak_reason": reason} if reason else {}),
            **({"source_sha256": sources[(kind, value)]} if (kind, value) in sources else {}),
        }
        for (kind, value), reason in sorted(out.items())
    ]


def _finding_ids(report: dict) -> list[str]:
    """报告命中的规则 id 去重排序（供规则库命中反查，Finding 的 id 即规则 id）。"""
    findings = report.get("findings")
    if not isinstance(findings, list):
        return []
    ids = {
        _facade()._s(f.get("id")).strip()
        for f in findings
        if isinstance(f, dict) and _facade()._s(f.get("id")).strip()
    }
    return sorted(ids)


def _count(report: dict, key: str) -> int:
    """report 顶层某列表字段的长度（非 list → 0）。"""
    v = report.get(key)
    return len(v) if isinstance(v, list) else 0


def _visibility_text_list(value: object) -> TypeGuard[list[str]]:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def visibility_summary(report: Any) -> dict | None:
    """``meta.visibility`` 的可比结构化指纹；**无求值（旧版报告）→ None**，与「求过值但全空」严格区分。

    给 ``corpus regress`` 用：换版后「受限主张凭空消失」是漏报放大器——使用者会把一句「未发现远程
    配置」当成已穷尽，而真相可能只是求值退化把警示弄丢了。这类退化此前完全在回归护网之外。

    ★只收**方向可判的结构化字段**。``notes``/``why``/``next_actions`` 的文案不入指纹：措辞一改
    全库样本都会被标「有变化」，人很快就不看 regress 输出了，真退化反被淹没。``next_actions``
    只记条数，因为「仍有受限主张、补法建议却归零」是有过先例的缺陷形态（见 pipeline 里可见性
    求值排序那段注释），值得单独看得见。

    ★字段缺失 / None 不得被读成「无受限主张」——那正是本函数要防的误读（同 :func:`advice_counts`
    的 None-vs-{} 教训）。畸形值一律折到 None，表现同「求值丢失」、会被标出而非静默吞掉。
    """
    return inspect_visibility(report)[0]


def inspect_visibility(report: Any, *, reconcile_java: bool = False) -> tuple[dict | None, bool]:
    """Return the fingerprint and whether a present assessment was malformed.

    Regression comparisons reconcile proven Java receipt conflicts; the manifest
    keeps the original saved assessment's fingerprint for reproducible indexing.
    """
    if not isinstance(report, dict):
        return None, False
    meta = _facade()._meta(report)
    visibility = meta.get("visibility")
    if visibility is None:  # Older reports used both omission and explicit null for "not assessed".
        return None, False
    summary = _project_visibility_fingerprint(visibility)
    if summary is None:
        return None, True
    if reconcile_java:
        from fxapk.core.visibility import project_saved_java_visibility

        corrected = project_saved_java_visibility(meta)
        if corrected is not visibility:
            summary = _project_visibility_fingerprint(corrected)
    return summary, summary is None


def _project_visibility_fingerprint(vis: object) -> dict | None:
    if not isinstance(vis, dict):
        return None
    raw_sources = vis.get("sources", {})
    raw_claims = vis.get("claims", {})
    blocked = vis.get("blocked_claims")  # An explicit empty list is evidence; absence is not.
    actions = vis.get("next_actions", [])
    degraded = vis.get("degraded", False)
    remediation = vis.get("remediation")
    if (
        not isinstance(raw_sources, dict)
        or not isinstance(raw_claims, dict)
        or not _visibility_text_list(blocked)
        or not _visibility_text_list(actions)
        or not isinstance(degraded, bool)
        or (remediation is not None and not isinstance(remediation, str))
    ):
        return None

    sources: dict[str, str] = {}
    for name, entry in raw_sources.items():
        if not isinstance(name, str):
            return None
        if isinstance(entry, str):
            continue  # Keep the existing corpus fingerprint for older scalar source entries.
        if not isinstance(entry, dict) or not isinstance(level := entry.get("visibility"), str):
            return None
        sources[name] = level

    claims: dict[str, dict[str, list[str]]] = {}
    for claim, entry in raw_claims.items():
        if not isinstance(claim, str) or not isinstance(entry, dict):
            return None
        missing = entry.get("missing_sources", [])
        unassessed = entry.get("unassessed_sources", [])
        if not _visibility_text_list(missing) or not _visibility_text_list(unassessed):
            return None
        # Confirmed missing and merely unassessed inputs have different effects on closure.
        claims[claim] = {"missing_sources": sorted(missing), "unassessed_sources": sorted(unassessed)}

    return {
        "blocked_claims": sorted(blocked),
        "sources": sources,
        "claims": claims,
        "degraded": degraded,
        "remediation": (remediation or None),
        "next_actions": len(actions),
    }


_REPACK_IDENTITY_VERDICTS = frozenset({"self_built", "repack_suspected", "unknown"})


def _repack_identity_verdict(report: dict) -> str | None:
    """Project only the bounded ownership verdict, never analyzer detail.

    ``meta.repack_identity`` also contains certificate and content-profile
    material.  Linkage needs only the ownership uncertainty gate; copying the
    full object would widen the corpus index and could turn unrelated report
    detail into an accidental feature.
    """
    raw = _facade()._meta(report).get("repack_identity")
    if not isinstance(raw, dict):
        return None
    verdict = raw.get("verdict")
    return verdict if isinstance(verdict, str) and verdict in _REPACK_IDENTITY_VERDICTS else None


_CANONICAL_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


_JA4_CANONICAL_RE = re.compile(r"[tq](?:1[0-3]|s3|00)[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}", re.ASCII)


_JA4S_CANONICAL_RE = re.compile(r"[tqd](?:1[0-3]|s[23]|d[1-3]|00)[0-9]{2}[0-9A-Za-z]{2}_[0-9a-f]{4}_[0-9a-f]{12}", re.ASCII)


_JA4X_CANONICAL_RE = re.compile(r"[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}", re.ASCII)


def _passive_pcap_fingerprints(
    report: dict, provenance_key: str, pattern: re.Pattern[str]
) -> list[str]:
    """Project bounded canonical passive TLS/QUIC fingerprints from case-scoped PCAP evidence."""
    if not isinstance(report, Mapping):
        return []
    raw_endpoints = report.get("endpoints")
    if raw_endpoints is None:
        endpoints: list[object] = []
    elif not isinstance(raw_endpoints, list) or len(raw_endpoints) > _facade()._PASSIVE_JA4_MAX_ROWS:
        return []
    else:
        endpoints = raw_endpoints
    raw_leads = report.get("leads")
    if raw_leads is not None and (not isinstance(raw_leads, list) or len(raw_leads) > _facade()._PASSIVE_JA4_MAX_ROWS):
        return []
    leads = project_serialized_leads(report)
    if len(endpoints) + len(leads) > _facade()._PASSIVE_JA4_MAX_ROWS:
        return []
    fps: set[str] = set()
    evidence_lists: list[object] = []
    for endpoint in endpoints:
        if isinstance(endpoint, Mapping):
            evidence_lists.append(endpoint.get("evidences"))
    for lead in leads:
        evidence_lists.append(lead.get("source_refs"))
        if "evidences" in lead:
            evidence_lists.append(lead.get("evidences"))
    reviewed_evidence = 0
    for evidences in evidence_lists:
        if evidences is None:
            continue
        if not isinstance(evidences, list):
            return []
        reviewed_evidence += len(evidences)
        if reviewed_evidence > _facade()._PASSIVE_JA4_MAX_EVIDENCE:
            return []
        for evidence in evidences:
            if (
                not isinstance(evidence, Mapping)
                or evidence.get("location") != "pcap"
                or evidence.get("scope") != "case_evidence"
            ):
                continue
            provenance = evidence.get("provenance")
            if not isinstance(provenance, Mapping):
                continue
            raw_vals = provenance.get(provenance_key)
            if raw_vals is None:
                continue
            if not isinstance(raw_vals, list) or len(raw_vals) > _facade()._PASSIVE_JA4_MAX:
                return []
            for item in raw_vals:
                if isinstance(item, str) and pattern.fullmatch(item):
                    fps.add(item)
    if not fps:
        return []
    return sorted(fps)[:_facade()._PASSIVE_JA4_MAX]


def _passive_ja4_fingerprints(report: dict) -> list[str]:
    """Project bounded canonical passive JA4 fingerprints from case-scoped PCAP evidence."""
    return _passive_pcap_fingerprints(report, "passive_ja4", _JA4_CANONICAL_RE)


def _passive_ja4s_fingerprints(report: dict) -> list[str]:
    """Project bounded canonical passive JA4S server fingerprints from case-scoped PCAP evidence."""
    return _passive_pcap_fingerprints(report, "passive_ja4s", _JA4S_CANONICAL_RE)


def _passive_ja4x_fingerprints(report: dict) -> list[str]:
    """Project bounded canonical passive JA4X cert fingerprints from case-scoped PCAP evidence."""
    return _passive_pcap_fingerprints(report, "passive_ja4x", _JA4X_CANONICAL_RE)


def manifest_entry(report: dict, case_id: str | None = None) -> dict:
    """把一份 report dict 提炼成一条 manifest 记录（纯函数，坏输入容错，绝不抛）。

    只提取索引/研判/可复现所需字段；报告全文另存于 :func:`report_relpath`。``case_id`` 仅供
    旧 manifest 调用方兼容；新写入以独立 catalog 的 ``case_ids`` 多对多关联为准。另有一对
    非派生的**机器**字段不在本函数里产：
    ``report_bytes_sha256`` / ``report_bytes_sha256_origin`` 由 :func:`add_report`（入库时）或
    :func:`backfill_report_hashes`（事后补录）追加在条目上、:func:`reindex` 按主键照抄继承——
    它们记录的是「哈希是什么时候钉下的」这一历史事实，从报告内容重算不出来（重算得到的是
    "此刻的哈希"，不是"当时的哈希"）。其余字段全部由报告内容决定 → reindex 可全量重建。
    """
    if not isinstance(report, dict):
        report = {}
    meta = _facade()._meta(report)
    sha, synthetic = _facade().sample_identity(report)
    classification = meta.get("app_classification")
    classification = classification if isinstance(classification, dict) else {}
    derived_only_classification = classification.get("derived_only") is True
    raw_direct_score = classification.get("direct_score")
    use_direct_score = derived_only_classification or (
        isinstance(raw_direct_score, (int, float))
        and not isinstance(raw_direct_score, bool)
    )
    domains, cname_edges = _domain_control_iocs(report)
    key_iocs = _key_iocs(report)
    remote_config_objects = _remote_config_objects(report)
    native_lib_hashes, native_input_truncated, native_alias_incomplete = _native_lib_projection(report)
    entry = {
        "relation_index_version": _facade().RELATION_INDEX_VERSION,
        "relation_status": (
            "qualified_candidates"
            if domains or cname_edges or key_iocs or remote_config_objects
            else "unknown"
        ),
        # ---- 库内主键 ----
        "sample_sha256": sha,
        "sample_sha256_synthetic": synthetic,
        "tool_version": _facade()._s(meta.get("tool_version")) or None,
        "ruleset_digest": _facade()._s(meta.get("ruleset_digest")) or None,
        # 证据面（static / unpacked）：脱壳前后看到的不是同一批内容，不入主键会丢掉更完整的那份。
        "evidence_surface": _facade().evidence_surface(report),
        # ---- 身份 / 版本 ----
        "package_name": _facade()._s(report.get("package_name") or meta.get("package_name")) or None,
        "version_name": meta.get("version_name"),
        "version_code": meta.get("version_code"),
        # 依赖版本（androguard 等）复现锚点：不入主键（避免改 corpus 路径 schema 冲击既有证据库），
        # 但登记于此，供 upsert 检出「同主键不同依赖版本」时告警（codex P1，不静默丢 dep 变体报告）。
        "dependency_versions": meta.get("dependency_versions")
        if isinstance(meta.get("dependency_versions"), dict) else None,
        # App .so 指纹（列表维度）：仅供 corpus seen --by so_sha256 召回待复核候选。
        "native_lib_hashes": native_lib_hashes,
        # 自建构建环境标识（列表维度）：.so 名与 sha256 都随机化时仍能串案的锚，见 _build_environments。
        "build_environments": _build_environments(report),
        # 签名证书摘要用于候选召回；共享证书不能单独证明家族、开发者或运营主体相同。
        "sign_sha256": meta.get("sign_sha256"),
        # ---- 加固 / 分类 ----
        "packer": meta.get("packer"),
        "is_hardened": bool(meta.get("is_hardened", False)),
        "app_type": "未定" if derived_only_classification else classification.get("type"),
        "app_score": (
            raw_direct_score if use_direct_score and isinstance(raw_direct_score, (int, float)) and not isinstance(raw_direct_score, bool)
            else (0.0 if derived_only_classification else classification.get("score"))
        ),
        # ---- 可信度 / 可复现 ----
        "mode": meta.get("mode"),
        "analysis_status": report.get("analysis_status"),
        "completeness": report.get("completeness"),
        "schema_version": report.get("schema_version"),
        # 证据可见性指纹（None = 该报告没做可见性求值，★不等于「没有受限主张」）。纯追加字段：
        # upsert 按主键幂等跳过，存量行须经 corpus reindex 全量重建才补齐，消费方须把缺字段当未知。
        "visibility": visibility_summary(report),
        # Scope-aware case-level IOC projection marker.  Query paths clear
        # these fields on legacy/unmarked rows until an explicit reindex.
        "case_ioc_scope_indexed": True,
        # ---- 旧单案兼容别名 + 定位 ----
        "case_id": case_id or None,
        "report_path": _facade().report_relpath(report),
        # ---- 计数 / 反查料 ----
        "counts": {
            "leads": _count(report, "leads"),
            "endpoints": _count(report, "endpoints"),
            "findings": _count(report, "findings"),
        },
        "finding_ids": _finding_ids(report),
        "key_iocs": key_iocs,
        # 域名控制面反查：完整域名与明确观测的 CNAME 边。共享 NS 不在此处自动升级为同控锚点。
        "domains": domains,
        "cname_edges": cname_edges,
        # ---- config-chain 跨样本串联维度（同 OSS 对象 / 同配置内容）----
        "remote_config_objects": remote_config_objects,
    }
    if native_alias_incomplete or native_aliases_require_review(meta, "native_alias_coverage"):
        entry["native_alias_coverage"] = "incomplete"
    # Omit the field when the analyzer did not produce a bounded verdict.
    # ``unknown`` is an explicit assessed verdict; missing means unassessed and
    # must keep linkage generation partial until the report is re-analysed.
    repack_verdict = _repack_identity_verdict(report)
    if repack_verdict is not None:
        entry["repack_identity_verdict"] = repack_verdict
    if native_input_truncated:
        entry["native_input_truncated"] = True
    if meta.get("native_struct_budget_exhausted") is True:
        entry["native_struct_budget_exhausted"] = True
    if meta.get("native_structure_unavailable") is True:
        entry["native_structure_unavailable"] = True
    if _android_sign_public_scaffold(report):
        entry["sign_public_scaffold"] = True
    if _windows_sign_unverified(report):
        entry["sign_authenticode_unverified"] = True
    anchors = platform_anchors(report)
    if anchors:
        entry["platform_anchors"] = anchors
    passive_ja4 = _passive_ja4_fingerprints(report)
    if passive_ja4:
        entry["passive_ja4"] = passive_ja4
    passive_ja4s = _passive_ja4s_fingerprints(report)
    if passive_ja4s:
        entry["passive_ja4s"] = passive_ja4s
    passive_ja4x = _passive_ja4x_fingerprints(report)
    if passive_ja4x:
        entry["passive_ja4x"] = passive_ja4x
    return entry


def manifest_path(corpus_dir: str | Path) -> Path:
    """语料库 manifest.jsonl 的完整路径。"""
    return Path(corpus_dir) / _facade().MANIFEST_NAME


class ManifestCorruptError(RuntimeError):
    """Raised when a mutation/query would discard malformed manifest facts."""

    def __init__(self, path: Path, diagnostics: list[dict[str, object]]) -> None:
        self.path = path
        self.diagnostics = diagnostics
        details = "; ".join(
            f"line {item.get('line', 0)}: {item.get('reason', 'invalid')}"
            for item in diagnostics
        )
        super().__init__(f"corpus manifest 损坏，拒绝继续 {path}: {details}")


class ManifestStaleError(RuntimeError):
    """Raised when a public manifest CAS would overwrite newer bytes."""


class ManifestIntegrityMutationError(RuntimeError):
    """Raised when generic manifest replacement would rewrite evidence anchors."""


class ManifestAuthorityMutationError(RuntimeError):
    """Raised when generic manifest replacement contradicts catalog authority."""


def _manifest_row_reason(entry: Mapping[str, object]) -> str | None:
    for field in ("sample_sha256", "tool_version", "ruleset_digest"):
        value = entry.get(field)
        if not isinstance(value, str) or not value.strip():
            return f"manifest {field} 必须是非空字符串"
    raw_path = entry.get("report_path")
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        return "manifest report_path 必须是非空相对路径"
    posix_path = PurePosixPath(raw_path)
    windows_path = PureWindowsPath(raw_path)
    if (
        posix_path.is_absolute()
        or windows_path.is_absolute()
        or bool(windows_path.drive)
        or ".." in posix_path.parts
        or ".." in windows_path.parts
    ):
        return "manifest report_path 必须留在 corpus 根内"
    path_parts = (
        posix_path.parts
        if posix_path.parts and posix_path.parts[0] == _facade().REPORTS_DIR
        else windows_path.parts
    )
    if (
        not path_parts
        or path_parts[0] != _facade().REPORTS_DIR
        or not path_parts[-1].endswith(".report.json")
    ):
        return "manifest report_path 必须位于 reports/ 且以 .report.json 结尾"
    if "evidence_surface" in entry and entry.get("evidence_surface") not in {
        _facade()._SURFACE_STATIC,
        _facade()._SURFACE_UNPACKED,
    }:
        return "manifest evidence_surface 非法"
    legacy_case = entry.get("case_id")
    if legacy_case is not None:
        if not isinstance(legacy_case, str):
            return "manifest case_id 必须是字符串或 null"
        try:
            normalized = corpus_catalog.normalize_case_id(legacy_case)
        except ValueError as exc:
            return f"manifest case_id 非法：{exc}"
        if normalized != legacy_case:
            return "manifest case_id 必须已按 NFC/首尾空白规则规范化"
    if "case_ids" in entry:
        case_ids = entry.get("case_ids")
        if not isinstance(case_ids, list):
            return "manifest case_ids 必须是数组"
        for case_id in case_ids:
            if not isinstance(case_id, str):
                return "manifest case_ids 只能包含字符串"
            try:
                normalized = corpus_catalog.normalize_case_id(case_id)
            except ValueError as exc:
                return f"manifest case_ids 非法：{exc}"
            if normalized != case_id:
                return "manifest case_ids 必须已规范化"
    return None


def _read_manifest_file(path: Path) -> tuple[list[dict], list[dict[str, object]]]:
    if not path.exists():
        return [], []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [], [{"line": 0, "reason": f"{type(exc).__name__}: {exc}"}]
    entries: list[dict] = []
    diagnostics: list[dict[str, object]] = []
    seen_keys: set[tuple[str, ...]] = set()
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(
                line,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
            )
        except (ValueError, RecursionError) as exc:
            diagnostics.append({"line": lineno, "reason": f"不是合法 JSON: {exc}"})
            continue
        if not isinstance(obj, dict):
            diagnostics.append({"line": lineno, "reason": "manifest 行必须是 JSON 对象"})
            continue
        reason = _manifest_row_reason(obj)
        if reason is not None:
            diagnostics.append({"line": lineno, "reason": reason})
            continue
        key = _facade()._key_of(obj)
        if key in seen_keys:
            diagnostics.append({"line": lineno, "reason": "manifest 主键重复"})
            continue
        seen_keys.add(key)
        entries.append(obj)
    return entries, diagnostics


def _log_manifest_diagnostics(path: Path, diagnostics: list[dict[str, object]]) -> None:
    for item in diagnostics:
        logger.warning(
            "manifest 第 %s 行损坏：%s：%s",
            item.get("line", 0),
            item.get("reason", "invalid"),
            path,
        )


def load_manifest(corpus_dir: str | Path) -> list[dict]:
    """读 manifest.jsonl → 记录列表。文件不存在 → 空列表；坏行记 warning 跳过、绝不抛。"""
    return load_manifest_file(manifest_path(corpus_dir))


def load_manifest_strict(corpus_dir: str | Path) -> list[dict]:
    """Read the whole derived index or fail; mutations must never skip rows."""
    path = manifest_path(corpus_dir)
    entries, diagnostics = _read_manifest_file(path)
    if diagnostics:
        _log_manifest_diagnostics(path, diagnostics)
        raise ManifestCorruptError(path, diagnostics)
    return entries


def load_manifest_file(path: str | Path) -> list[dict]:
    """按文件路径读一份 JSONL manifest（当前 manifest 或某份快照）→ 记录列表。

    容错语义同 :func:`load_manifest`：不存在 → 空列表；坏行记 warning 跳过、绝不抛。
    独立成函数是为了让快照（.snapshots/ 下的历史 manifest）能用同一套解析口径计数/预览——
    缩减护栏与 restore 的条数比对必须与 load_manifest 同基准，否则「磁盘上有坏行」会被误判成缩减。
    """
    path = Path(path)
    entries, diagnostics = _read_manifest_file(path)
    _log_manifest_diagnostics(path, diagnostics)
    return entries


def manifest_revision(corpus_dir: str | Path) -> str:
    """Hash current manifest bytes, or return ``missing`` without writing."""
    path = manifest_path(corpus_dir)
    if not path.exists():
        return "missing"
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_facade()._MANIFEST_HASH_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest_snapshot(corpus_dir: str | Path) -> tuple[list[dict], str]:
    """Return a strict manifest plus the revision required by public save."""
    root = Path(corpus_dir)
    with corpus_catalog.catalog_write_lock(root):
        return _facade().load_manifest_strict(root), _facade().manifest_revision(root)


#: 写前快照目录名（位于语料库根下）。reindex 只扫 reports/、load_manifest 只读 manifest.jsonl，
#: 都不受本目录影响。
SNAPSHOT_DIR = ".snapshots"


class ManifestShrinkError(RuntimeError):
    """save_manifest 缩减护栏：新列表比磁盘现有条数少、且调用方未显式声明 ``allow_shrink``。

    抛出时磁盘分毫未动。错误信息自带现有几条/本次几条/怎么显式缩减。
    """


def snapshot_dir(corpus_dir: str | Path) -> Path:
    """语料库快照目录的完整路径。"""
    return Path(corpus_dir) / SNAPSHOT_DIR


def list_snapshots(corpus_dir: str | Path) -> list[Path]:
    """现有快照文件，新 → 旧。目录不存在/读失败 → 空列表，绝不抛。

    排序按文件名：时间戳定宽 + pid + 进程内序号定宽，字典序即时间序（见 ``_SNAPSHOT_SEQ`` 注释）。
    """
    d = snapshot_dir(corpus_dir)
    try:
        if not d.is_dir():
            return []
        return sorted(
            (p for p in d.glob("manifest-*.jsonl") if p.is_file()),
            key=lambda p: p.name,
            reverse=True,
        )
    except OSError:
        logger.warning("列举快照失败：%s", d, exc_info=True)
        return []


def resolve_snapshot(corpus_dir: str | Path, name: str) -> Path | None:
    """按文件名定位一份快照；不存在或名字越出快照目录（路径穿越）→ None。

    ``name`` 来自 CLI 用户输入——与 commands/corpus.py events 对 report_path 的防线同一思路：
    绝不据外部输入读快照目录之外的文件。
    """
    raw = _facade()._s(name).strip()
    if not raw:
        return None
    d = snapshot_dir(corpus_dir)
    candidate = d / raw
    try:
        if not candidate.resolve().is_relative_to(d.resolve()):
            return None
    except OSError:
        return None
    return candidate if candidate.is_file() else None


def restore_manifest(corpus_dir: str | Path, snapshot_name: str) -> dict:
    """Restore a manifest snapshot without rolling back catalog annotations."""
    root = Path(corpus_dir)
    try:
        with corpus_catalog.catalog_write_lock(root):
            catalog_rows = corpus_catalog.load_catalog_strict(root)
            return _restore_manifest_locked(root, snapshot_name, catalog_rows)
    except (
        OSError,
        TimeoutError,
        corpus_catalog.CatalogCorruptError,
        ManifestCorruptError,
    ) as exc:
        return {
            "applied": False,
            "error": safe_exception_text(exc),
            "restored_entries": None,
            "current_entries": len(load_manifest(root)),
            "pre_restore_snapshot": None,
        }


def _restore_manifest_locked(
    corpus_dir: str | Path,
    snapshot_name: str,
    catalog_rows: list[dict],
) -> dict:
    """把指定快照恢复为当前 manifest.jsonl，并重新合入 catalog 权威注解。

    dry-run 与 ``--apply`` 确认在 commands 层做；本函数的不变式是**真写之前必给当前状态打快照**——
    否则「恢复」本身就是又一次不可逆的全量覆盖，正是本模块要消灭的那类操作。与
    :func:`snapshot_manifest` 在 save_manifest 里的角色（保险，失败不阻断）不同，这里快照失败
    必须**中止恢复**：恢复是显式的破坏性写入，保险装不上就不该动手。

    Returns:
        ``{"applied": bool, "error": str | None, "restored_entries": int | None,
        "current_entries": int, "pre_restore_snapshot": str | None}``。失败不抛（错误进 error）。
    """
    root = Path(corpus_dir)
    current_rows = _facade().load_manifest_strict(root)
    corpus_catalog.assert_manifest_catalog_coverage(
        current_rows, catalog_rows, root
    )
    base: dict = {
        "applied": False,
        "error": None,
        "restored_entries": None,
        "current_entries": len(current_rows),
        "pre_restore_snapshot": None,
    }
    target = resolve_snapshot(root, snapshot_name)
    if target is None:
        return {**base, "error": f"快照不存在或名字越出快照目录：{snapshot_name!r}"}
    try:
        data = target.read_bytes()
    except OSError:
        # 既不回显快照路径（可能带账户名/工作区），也不回显 OS 异常消息。
        logger.exception("读取快照失败：%s", target)
        return {**base, "error": "读取快照失败（详见日志）"}
    try:
        raw_restored_rows: list[dict] = []
        for number, line in enumerate(data.decode("utf-8").splitlines(), 1):
            if not line.strip():
                continue
            row = json.loads(
                line,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
            )
            if not isinstance(row, dict):
                raise ValueError(f"第 {number} 行不是对象")
            raw_restored_rows.append(row)
        _validate_manifest_entries(raw_restored_rows)
        corpus_catalog.assert_manifest_catalog_coverage(
            raw_restored_rows, catalog_rows, root
        )
        restored_rows = [
            corpus_catalog.materialize(row, catalog_rows)
            for row in raw_restored_rows
        ]
    except (UnicodeError, ValueError, RecursionError, ManifestCorruptError) as exc:
        return {**base, "error": f"快照 manifest 无法解析：{exc}"}
    payload = "\n".join(
        json.dumps(row, ensure_ascii=False, sort_keys=True, allow_nan=False)
        for row in restored_rows
    )
    data = (payload + "\n").encode("utf-8") if payload else b""
    pre: Path | None = None
    if manifest_path(root).exists():
        pre = _facade().snapshot_manifest(root)
        if pre is None:
            return {**base, "error": "恢复前给当前状态打快照失败，中止恢复（保险装不上就不动手）"}
    try:
        atomic_write_bytes(manifest_path(root), data)
    except OSError as exc:
        return {
            **base,
            "error": f"写入 manifest 失败：{exc}",
            "pre_restore_snapshot": str(pre) if pre else None,
        }
    return {
        **base,
        "applied": True,
        "restored_entries": len(restored_rows),
        "pre_restore_snapshot": str(pre) if pre else None,
    }


def _validate_manifest_entries(entries: list[dict]) -> None:
    diagnostics: list[dict[str, object]] = []
    seen: set[tuple[str, ...]] = set()
    for number, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            diagnostics.append({"line": number, "reason": "manifest 行必须是 JSON 对象"})
            continue
        reason = _manifest_row_reason(entry)
        if reason is not None:
            diagnostics.append({"line": number, "reason": reason})
            continue
        key = _facade()._key_of(entry)
        if key in seen:
            diagnostics.append({"line": number, "reason": "manifest 主键重复"})
        seen.add(key)
    if diagnostics:
        raise ManifestCorruptError(Path(_facade().MANIFEST_NAME), diagnostics)


def _save_manifest_unlocked(
    corpus_dir: str | Path,
    entries: list[dict],
    *,
    catalog_rows: list[dict],
    allow_shrink: bool = False,
) -> None:
    """Lock-internal atomic rewrite; callers already own ``.catalog.lock``."""
    root = Path(corpus_dir)
    current = _facade().load_manifest_strict(root)
    corpus_catalog.assert_manifest_catalog_coverage(current, catalog_rows, root)
    catalog_keys = {corpus_catalog.key_of(row) for row in catalog_rows}
    canonical_entries: list[dict] = []
    for entry in entries:
        if _facade()._key_of(entry) in catalog_keys:
            canonical_entries.append(corpus_catalog.materialize(entry, catalog_rows))
            continue
        # A genuinely unannotated legacy/orphan row stays legacy.  Writing
        # catalog-era projection fields without a catalog row would make a
        # later catalog loss indistinguishable from intentional absence.
        legacy = dict(entry)
        for field in (
            "case_ids",
            "record_state",
            "record_state_reason",
            corpus_catalog.INGEST_SEQUENCE_FIELD,
            "catalog_authority_materialized",
        ):
            legacy.pop(field, None)
        canonical_entries.append(legacy)
    entries = canonical_entries
    _validate_manifest_entries(entries)
    existing = len(current)
    missing_keys = {_facade()._key_of(entry) for entry in current} - {
        _facade()._key_of(entry) for entry in entries
    }
    if missing_keys and not allow_shrink:
        raise ManifestShrinkError(
            f"manifest 缩减被拒：本次写入 {len(entries)} 条，磁盘现有 {existing} 条，"
            f"但将丢失 {len(missing_keys)} 个既有主键。正常入库/重建只能保留全部既有主键；"
            f"即使总条数相同，以新记录替换坏/缺旧记录也属于缩减。确认要缩减"
            f"（如删除报告文件后重建索引）：save_manifest(..., allow_shrink=True)，"
            f"CLI 用 fxapk corpus reindex --allow-shrink。"
        )
    payload = "\n".join(
        json.dumps(e, ensure_ascii=False, sort_keys=True, allow_nan=False)
        for e in entries
    )
    if payload:
        payload += "\n"
    # Serialize before making a snapshot: a non-JSON value must be a pure
    # rejection, not a failed mutation that still writes an operational file.
    _facade().snapshot_manifest(root)
    atomic_write_text(manifest_path(root), payload)


def save_manifest(
    corpus_dir: str | Path,
    entries: list[dict],
    *,
    allow_shrink: bool = False,
    expected_revision: str | None = None,
) -> None:
    """CAS-rewrite derived fields of the exact current manifest key set.

    Callers first obtain ``(rows, revision)`` from
    :func:`load_manifest_snapshot`.  Generic replacement cannot add/delete
    keys, rewrite report path/digest/origin, alter a legacy ``case_id``, or
    contradict catalog-projected case/state/sequence facts.  Named locked
    workflows own those mutations: :func:`add_report`, :func:`reindex`,
    :func:`backfill_report_hashes`, and catalog state/bind APIs.

    Serialization is validated before the recovery snapshot, then the whole
    JSONL is atomically replaced.  ``allow_shrink`` is retained for internal
    compatibility but does not weaken the public exact-key-set guard.
    """
    if expected_revision is None:
        raise ManifestStaleError(
            "save_manifest requires expected_revision from load_manifest_snapshot"
        )
    root = Path(corpus_dir)
    with corpus_catalog.catalog_write_lock(root):
        current = _facade().load_manifest_strict(root)
        current_revision = _facade().manifest_revision(root)
        if current_revision != expected_revision:
            raise ManifestStaleError(
                "manifest changed since snapshot: "
                f"expected {expected_revision}, got {current_revision}"
            )
        catalog_rows = corpus_catalog.load_catalog_strict(root)
        corpus_catalog.assert_manifest_catalog_coverage(current, catalog_rows, root)
        _validate_manifest_entries(entries)
        current_by_key = {_facade()._key_of(entry): entry for entry in current}
        proposed_by_key = {_facade()._key_of(entry): entry for entry in entries}
        if set(current_by_key) != set(proposed_by_key):
            raise ManifestShrinkError(
                "save_manifest 只能替换现有派生字段，不能新增/删除主键；"
                "新增走 add_report，重建/删除走 reindex 的显式路径"
            )
        for key, before in current_by_key.items():
            after = proposed_by_key[key]
            for field in (
                "report_path",
                "report_bytes_sha256",
                "report_bytes_sha256_origin",
            ):
                if before.get(field) != after.get(field):
                    raise ManifestIntegrityMutationError(
                        f"save_manifest 不得改写 {field}；请走命名完整性流程：{key}"
                    )
            for field in _facade()._REPORT_DERIVED_MANIFEST_FIELDS:
                if (field in before) != (field in after) or before.get(
                    field
                ) != after.get(field):
                    raise ManifestAuthorityMutationError(
                        "save_manifest 不得改写报告派生索引字段 "
                        f"{field}；请从已核哈希报告走 reindex：{key}"
                    )
            annotation = next(
                (
                    row
                    for row in catalog_rows
                    if corpus_catalog.key_of(row) == key
                ),
                None,
            )
            if annotation is not None:
                expected = corpus_catalog.materialize(after, catalog_rows)
                for field in (
                    "case_ids",
                    "case_id",
                    "record_state",
                    "record_state_reason",
                    corpus_catalog.INGEST_SEQUENCE_FIELD,
                    "catalog_authority_materialized",
                ):
                    if after.get(field) != expected.get(field):
                        raise ManifestAuthorityMutationError(
                            f"save_manifest 的 {field} 与 catalog 权威事实不一致：{key}"
                        )
            elif before.get("case_id") != after.get("case_id"):
                raise ManifestAuthorityMutationError(
                    f"save_manifest 不得改写 legacy case_id；请先走显式迁移/绑定：{key}"
                )
        _save_manifest_unlocked(
            root,
            entries,
            catalog_rows=catalog_rows,
            allow_shrink=allow_shrink,
        )


def upsert(entries: list[dict], entry: dict) -> tuple[list[dict], bool]:
    """按库内主键把 entry 并入 entries（纯函数，不落盘）。

    主键已存在 → **幂等跳过**（保留原记录），返回 added=False；不存在 → 追加，
    返回 added=True。返回新列表（不原地改入参）。
    """
    key = _facade()._key_of(entry)
    for e in entries:
        if _facade()._key_of(e) == key:
            # ★同主键不同依赖版本（codex P1）：主键 (样本,版本,规则) 不含依赖版本，androguard 小版本变更
            #   可能产出不同报告，幂等跳过会静默丢这份 dep 变体。主键不变（不冲击 corpus 路径 schema），
            #   但此处告警让操作者知悉——需保留变体则手工换 tool_version/另库入库。
            old_dep = e.get("dependency_versions")
            new_dep = entry.get("dependency_versions")
            if old_dep != new_dep:
                logger.warning(
                    "corpus 幂等跳过：同主键 %s 但依赖版本不同（库内 %s / 本次 %s）——"
                    "该依赖变体报告未入库", key, old_dep, new_dep,
                )
            return list(entries), False
    return [*entries, entry], True
