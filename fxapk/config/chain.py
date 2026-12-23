"""把 config-chain 各段拼成**单一控制链对象**：远程配置对象 → 加密配方 → 解码 → 后端域名/IP + 五层归因。

价值：报告输出的不再是孤立 IOC（CRYPTO_RECIPE / REMOTE_CONFIG / DOMAIN / IP 各一条），而是一条可读的
**控制链**——"App 从这个 OSS 对象拉配置、用这套 AES 配方解开、得到这些后端域名、落在这些 IDC"。

这是**附加视图**（纯从报告已有数据组装）：不改 leads / closure / service_operator。链锚定在每个已下载解码的
远程配置对象（``report.meta["remote_config_artifacts"]``），后端归因取自解出域名/IP 端点的 ``enrichment
["attribution"]``（五层，_stage_attribution 已写）。纯函数、绝不抛。
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from fxapk.core.admission import admitted_refs
from fxapk.core.models import OBSERVED_CONTACT_SOURCES, EvidenceScope
from fxapk.core.redact import redact_url

logger = logging.getLogger(__name__)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RECIPE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_RECIPE_REF_INDEX_RE = re.compile(r"^(?:meta\.crypto_recipe|input)\.recipes\[(\d+)\]$")
_HAR_FRAGMENT_RE = re.compile(r"^/log/entries/(?:0|[1-9][0-9]{0,5})$")
_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "key",
        "iv",
        "iv_value",
        "aad",
        "key_hex",
        "iv_hex",
        "aad_hex",
        "key_bytes",
        "iv_bytes",
        "plaintext",
        "plaintext_hex",
        "secret",
        "password",
        "token",
    }
)


def _valid_sha256(value: object) -> str | None:
    if isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None:
        return value
    return None


def _safe_entry_pointer(value: object) -> str | None:
    if isinstance(value, str) and _HAR_FRAGMENT_RE.fullmatch(value) is not None:
        return value
    return None


def _split_member_ref(value: object) -> tuple[str | None, str | None]:
    """Validate a relative same-archive member path and optional HAR entry pointer."""
    if not isinstance(value, str) or not value or len(value) > 1024:
        return None, None
    if "\\" in value or "::" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None, None
    member, sep, fragment = value.partition("#")
    if not member or member.startswith("/") or ":" in member:
        return None, None
    parts = member.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        return None, None
    if sep:
        pointer = _safe_entry_pointer(fragment)
        if pointer is None:
            return None, None
        return member, pointer
    return member, None


def _safe_member_ref(value: object) -> str | None:
    """Validate a relative same-archive member path (without fragment)."""
    member, _ = _split_member_ref(value)
    return member


def _collect_secret_strings(recipe: Any) -> tuple[str, ...]:
    """Collect raw secret strings from recipe inputs so recipe_id never echoes them."""
    found: list[str] = []

    def _visit(item: Any) -> None:
        if not isinstance(item, Mapping):
            return
        for key in ("key", "iv_value", "iv", "aad"):
            val = item.get(key)
            if isinstance(val, str) and len(val) >= 4 and val not in found:
                found.append(val)

    if isinstance(recipe, Mapping):
        _visit(recipe)
        nested = recipe.get("recipes")
        if isinstance(nested, list):
            for entry in nested[:64]:
                _visit(entry)
    return tuple(found)


def _safe_recipe_id(value: object, secrets: tuple[str, ...] = ()) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if _RECIPE_ID_RE.fullmatch(cleaned) is None:
        return None
    lowered = cleaned.lower()
    if any(secret.lower() in lowered for secret in secrets):
        return None
    return cleaned


def _strip_secrets(value: Any) -> Any:
    """Deep-copy JSON-like metadata while removing any secret-bearing keys."""
    if isinstance(value, Mapping):
        return {
            str(k): _strip_secrets(v)
            for k, v in value.items()
            if str(k).strip().lower() not in _SECRET_KEYS
        }
    if isinstance(value, list):
        return [_strip_secrets(item) for item in value]
    if isinstance(value, tuple):
        return [_strip_secrets(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return None


def _redact_source_url(url: object) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    return redact_url(url, include_fingerprint=False)


def _endpoint_value(endpoint: Any) -> Any:
    if isinstance(endpoint, Mapping):
        return endpoint.get("value")
    return getattr(endpoint, "value", None)


def _endpoint_enrichment(endpoint: Any) -> dict[str, Any]:
    if isinstance(endpoint, Mapping):
        raw = endpoint.get("enrichment")
    else:
        raw = getattr(endpoint, "enrichment", None)
    return dict(raw) if isinstance(raw, Mapping) else {}


def _norm_chain_ep_key(value: object) -> str:
    if not isinstance(value, str):
        return ""
    s = value.strip()
    if not s:
        return ""
    if "://" in s:
        return s
    cand = s[1:-1] if (s.startswith("[") and s.endswith("]") and ":" in s) else s
    try:
        return str(ipaddress.ip_address(cand))
    except ValueError:
        return s.lower().rstrip(".")


def _endpoint_has_runtime_contact(endpoint: Any) -> bool:
    """判断后端端点是否具备已归属目标的 CASE_EVIDENCE 级直接运行时实连证据。"""
    if endpoint is None:
        return False
    enrichment = _endpoint_enrichment(endpoint)
    runtime = enrichment.get("runtime")
    if isinstance(runtime, Mapping):
        if runtime.get("sequence_identity_unconfirmed") is True:
            return False
        if "target_attributed" in runtime and runtime.get("target_attributed") is not True:
            return False
    raw_evs = (
        endpoint.get("evidences")
        if isinstance(endpoint, Mapping)
        else getattr(endpoint, "evidences", None)
    )
    if not isinstance(raw_evs, Sequence) or isinstance(raw_evs, (str, bytes)):
        return False
    for ev in admitted_refs(raw_evs, "passive_enrichment"):
        if isinstance(ev, Mapping):
            scope = ev.get("scope")
            src = str(ev.get("source") or "")
            if scope == EvidenceScope.CASE_EVIDENCE.value and src in OBSERVED_CONTACT_SOURCES:
                return True
        else:
            if (
                getattr(ev, "scope", None) is EvidenceScope.CASE_EVIDENCE
                and str(getattr(ev, "source", "")) in OBSERVED_CONTACT_SOURCES
            ):
                return True
    return False


def _indexed_recipe(recipe: Any, ref: object) -> Mapping[str, Any] | None:
    if not isinstance(recipe, Mapping) or not isinstance(ref, str):
        return None
    match = _RECIPE_REF_INDEX_RE.fullmatch(ref)
    if match is None:
        return None
    nested = recipe.get("recipes")
    if not isinstance(nested, list):
        return None
    idx = int(match.group(1))
    if 0 <= idx < len(nested) and isinstance(nested[idx], Mapping):
        return nested[idx]
    return None


def _normalized_summary_key(summary: Mapping[str, Any]) -> str:
    fields = {
        k: summary.get(k)
        for k in ("algo", "mode", "padding", "key_encoding", "iv_derive", "gcm_tag_bits")
    }
    return json.dumps(fields, sort_keys=True, default=str)


def _matched_recipe_for_artifact(
    art: Mapping[str, Any],
    recipe: Any,
    decode_chain: list[str],
    transforms: list[dict[str, Any]],
    secrets: tuple[str, ...],
) -> tuple[str | None, dict[str, Any] | None]:
    """Resolve the matched explicit recipe_id and secret-free summary for one artifact.

    All available provenance bindings (artifact, transforms, indexed recipe ref, and
    unambiguous top-level recipe) must agree; never pick first among distinct provenances
    or make claims on incomplete/capped context.
    """
    art_recipe = art.get("crypto_recipe")
    art_secrets = secrets + _collect_secret_strings(art_recipe)
    aes_steps = [step for step in transforms if step.get("step") == "aes"]
    art_gaps = {g for g in (art.get("gaps") or []) if isinstance(g, str)}
    non_unique = (
        any(
            step.get("recipe_attribution") == "non_unique"
            or step.get("source_attribution") == "incomplete"
            for step in aes_steps
        )
        or bool(
            art_gaps
            & {
                "recipe_attribution_non_unique",
                "explicit_recipe_not_applied",
                "multiple_recipes_applied",
                "recipes_truncated",
                "config_enumeration_budget",
                "sample_context_incomplete",
            }
        )
    )
    nested_recipes = recipe.get("recipes") if isinstance(recipe, Mapping) else None
    recipe_ambiguous = isinstance(recipe, Mapping) and (
        recipe.get("recipes_truncated") is True
        or recipe.get("source_attribution_incomplete") is True
        or (
            isinstance(nested_recipes, list)
            and (
                len(nested_recipes) > 1
                or any(
                    isinstance(item, Mapping)
                    and (
                        item.get("source_attribution_incomplete") is True
                        or item.get("recipes_truncated") is True
                    )
                    for item in nested_recipes
                )
            )
        )
    )

    observed_ids: set[str] = set()
    if (art_id := _safe_recipe_id(art.get("recipe_id"), art_secrets)) is not None:
        observed_ids.add(art_id)
    if isinstance(art_recipe, Mapping):
        if (art_rec_id := _safe_recipe_id(art_recipe.get("recipe_id"), art_secrets)) is not None:
            observed_ids.add(art_rec_id)
    for step in aes_steps:
        if (step_id := _safe_recipe_id(step.get("recipe_id"), art_secrets)) is not None:
            observed_ids.add(step_id)

    refs = {
        step["recipe_ref"]
        for step in aes_steps
        if isinstance(step.get("recipe_ref"), str) and step.get("recipe_ref")
    }
    indexed: Mapping[str, Any] | None = None
    if len(refs) > 1:
        non_unique = True
    elif len(refs) == 1:
        indexed = _indexed_recipe(recipe, next(iter(refs)))
        if indexed is not None:
            if (
                indexed.get("source_attribution_incomplete") is True
                or indexed.get("recipes_truncated") is True
            ):
                non_unique = True
            elif (idx_id := _safe_recipe_id(indexed.get("recipe_id"), art_secrets)) is not None:
                observed_ids.add(idx_id)

    if "aes" in decode_chain and isinstance(recipe, Mapping) and not recipe_ambiguous:
        if (top_id := _safe_recipe_id(recipe.get("recipe_id"), art_secrets)) is not None:
            observed_ids.add(top_id)

    if len(observed_ids) > 1:
        non_unique = True

    if non_unique:
        return None, None

    matched_recipe_id = next(iter(observed_ids)) if len(observed_ids) == 1 else None

    explicit_summaries: list[dict[str, Any]] = []
    if isinstance(art_recipe, Mapping) and art_recipe:
        art_summary = _recipe_summary(art_recipe, recipe_id=matched_recipe_id)
        if art_summary is not None:
            explicit_summaries.append(art_summary)
    for step in aes_steps:
        shape = step.get("recipe_shape")
        if isinstance(shape, Mapping) and shape:
            shape_summary = _recipe_summary(shape, recipe_id=matched_recipe_id)
            if shape_summary is not None:
                explicit_summaries.append(shape_summary)
    if indexed is not None:
        indexed_summary = _recipe_summary(indexed, recipe_id=matched_recipe_id)
        if indexed_summary is not None:
            explicit_summaries.append(indexed_summary)

    if explicit_summaries:
        keys = {_normalized_summary_key(item) for item in explicit_summaries}
        if len(keys) > 1:
            return None, None
        return matched_recipe_id, explicit_summaries[0]

    if not recipe_ambiguous:
        return matched_recipe_id, _recipe_summary(recipe, recipe_id=matched_recipe_id)
    return matched_recipe_id, None


def control_chain_extra_gaps(meta: Mapping[str, Any]) -> tuple[str, ...]:
    """报告级缺口：远程配置抓取达条数上限时，每条控制链都记 ``budget_exhausted``。"""
    capped = meta.get("remote_config_fetch_capped")
    if isinstance(capped, int) and not isinstance(capped, bool) and capped > 0:
        return ("budget_exhausted",)
    return ()


def build_control_chains(
    artifacts: Any,
    recipe: Any,
    endpoints: list[Any],
    *,
    extra_gaps: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """据下载或离线归档解码产出的 ConfigArtifact 列表拼控制链。绝不抛：坏条目跳过。

    Args:
        artifacts: ``report.meta["remote_config_artifacts"]``（dict 列表）。
        recipe: ``report.meta["crypto_recipe"]``（dict）或 None——链上的解密配方段。
        endpoints: pipeline 端点集（Endpoint 对象或序列化 dict，用于查五层归因）。
    """
    if not isinstance(artifacts, list) or not artifacts:
        return []
    ep_by_value: dict[str, Any] = {}
    ep_by_norm: dict[str, Any] = {}
    ep_contact: dict[str, bool] = {}
    for ep in (endpoints or []):
        value = _endpoint_value(ep)
        if not isinstance(value, str) or not value:
            continue
        ep_by_value[value] = ep
        nkey = _norm_chain_ep_key(value)
        if nkey:
            if nkey not in ep_by_norm or _endpoint_enrichment(ep):
                ep_by_norm[nkey] = ep
            ep_contact[nkey] = ep_contact.get(nkey, False) or _endpoint_has_runtime_contact(ep)
    recipe_secrets = _collect_secret_strings(recipe)
    chains: list[dict[str, Any]] = []
    for art in artifacts:
        if not isinstance(art, dict):
            continue
        raw_url = art.get("source_url")
        raw_archive_sha = art.get("source_archive_sha256")
        source_archive_sha256 = _valid_sha256(raw_archive_sha)
        if raw_archive_sha is not None and source_archive_sha256 is None:
            continue
        raw_member = art.get("source_member")
        source_member, split_pointer = _split_member_ref(raw_member)
        if raw_member is not None and source_member is None:
            continue
        raw_pointer = art.get("source_entry_pointer")
        explicit_pointer = _safe_entry_pointer(raw_pointer)
        if raw_pointer is not None and explicit_pointer is None:
            continue
        if (
            split_pointer is not None
            and explicit_pointer is not None
            and split_pointer != explicit_pointer
        ):
            continue
        source_entry_pointer = explicit_pointer if explicit_pointer is not None else split_pointer
        raw_member_sha = art.get("source_member_sha256")
        source_member_sha256 = _valid_sha256(raw_member_sha)
        if raw_member_sha is not None and source_member_sha256 is None:
            continue
        raw_derived_sha = art.get("derived_body_sha256")
        derived_body_sha256 = _valid_sha256(raw_derived_sha)
        if raw_derived_sha is not None and derived_body_sha256 is None:
            continue
        raw_sample_sha = art.get("sample_sha256")
        sample_sha256 = _valid_sha256(raw_sample_sha)
        if raw_sample_sha is not None and sample_sha256 is None:
            continue
        art_sha = art.get("sha256")
        has_art_sha = isinstance(art_sha, str) and bool(art_sha)
        # Existing report chains retain provenance for the digest's explicit raw view.
        # The new archive-derived projection is always redacted before serialization.
        is_archive_derived = any(
            value is not None
            for value in (raw_archive_sha, raw_member, raw_pointer, raw_member_sha, raw_derived_sha)
        )
        if is_archive_derived:
            source_url = _redact_source_url(raw_url)
        else:
            source_url = raw_url if isinstance(raw_url, str) and raw_url else None
        if source_url is None and not (source_archive_sha256 and source_member):
            continue
        backends: list[dict[str, Any]] = []
        for domain in art.get("domains") or []:
            if isinstance(domain, str) and domain:
                backends.append(
                    _backend("domain", domain, ep_by_value.get(domain) or ep_by_norm.get(_norm_chain_ep_key(domain)))
                )
        for ip in art.get("ips") or []:
            if isinstance(ip, str) and ip:
                backends.append(
                    _backend("ip", ip, ep_by_value.get(ip) or ep_by_norm.get(_norm_chain_ep_key(ip)))
                )
        fields = art.get("fields")
        fields = fields if isinstance(fields, list) else []
        gaps = {g for g in (art.get("gaps") or []) if isinstance(g, str)}
        gaps.update(g for g in extra_gaps if isinstance(g, str) and g)
        if "fields" not in art and art.get("decoded"):
            gaps.add("field_path_unavailable")
        for backend in backends:
            backend["field_paths"] = sorted({
                f["path"] for f in fields if isinstance(f, dict)
                and f.get("value") == backend["value"] and isinstance(f.get("path"), str)
            })
            endpoint = ep_by_value.get(backend["value"]) or ep_by_norm.get(_norm_chain_ep_key(backend["value"]))
            enrichment = _endpoint_enrichment(endpoint)
            bindings = enrichment.get("config_consumer_bindings", [])
            matching = [
                b for b in (bindings if isinstance(bindings, list) else [])
                if has_art_sha and isinstance(b, dict) and b.get("artifact_sha256") == art_sha
            ]
            backend["consumer_candidates"] = sorted(
                [dict(c, field_path=b["field_path"]) for b in matching for c in b.get("candidates", [])],
                key=lambda c: (c["field_path"], c["source_path"], c["method_offset"], c["key"]),
            )
            backend["consumer_gaps"] = sorted({g for b in matching for g in b.get("gaps", [])}) if matching else ["consumer_unbound_no_jadx"]
            # Offline archive-derived artifacts must never be promoted to observed runtime.
            if is_archive_derived:
                runtime: list[dict[str, Any]] = []
            else:
                raw_runtime = enrichment.get("config_runtime_bindings", [])
                runtime = [
                    b for b in (raw_runtime if isinstance(raw_runtime, list) else [])
                    if has_art_sha and isinstance(b, dict) and b.get("artifact_sha256") == art_sha
                ]
            for source, target in (("correlations", "runtime_correlations"), ("suspicions", "suspicions"), ("material_comparisons", "material_comparisons")):
                backend[target] = sorted([dict(c, field_path=b["field_path"]) for b in runtime for c in b.get(source, [])],
                                         key=lambda c: json.dumps(c, sort_keys=True))
            backend["runtime_gaps"] = [] if runtime else ["runtime_binding_unavailable"]
        raw_chain = art.get("decode_chain")
        decode_chain = (
            [step for step in raw_chain if isinstance(step, str) and step]
            if isinstance(raw_chain, (list, tuple))
            else []
        )
        raw_transforms = art.get("transforms")
        transforms = (
            [_strip_secrets(step) for step in raw_transforms if isinstance(step, Mapping)]
            if isinstance(raw_transforms, list)
            else []
        )
        matched_recipe_id, recipe_summary = _matched_recipe_for_artifact(
            art, recipe, decode_chain, transforms, recipe_secrets
        )
        raw_material = art.get("material")
        material = (
            _strip_secrets(raw_material)
            if isinstance(raw_material, Mapping)
            else {"complete": "unknown"}
        )
        try:
            source_host = urlsplit(source_url).hostname if isinstance(source_url, str) and source_url else None
        except ValueError:
            # 畸形 URL（如未闭合的 IPv6 字面量）取不到主机：记为缺失，本条其余字段照常产出。
            source_host = None
        url_nkey = _norm_chain_ep_key(source_url)
        host_nkey = _norm_chain_ep_key(source_host)
        if url_nkey and url_nkey in ep_contact:
            src_contact_ok = ep_contact[url_nkey]
        elif host_nkey and host_nkey in ep_contact:
            src_contact_ok = ep_contact[host_nkey]
        else:
            src_contact_ok = True
        is_runtime_observed = (
            not is_archive_derived
            and any(
                any(
                    isinstance(corr, Mapping) and corr.get("consumption") == "verified"
                    for corr in corrs
                )
                if (corrs := (b.get("runtime_correlations") or []))
                else (src_contact_ok and ep_contact.get(_norm_chain_ep_key(b["value"]), False))
                for b in backends
            )
        )
        chain_entry: dict[str, Any] = {
            "source_url": source_url,
            "artifact_sha256": art.get("sha256"),
            "source_archive_sha256": source_archive_sha256,
            "recipe_id": matched_recipe_id,
            "runtime_observed": is_runtime_observed,
            "transforms": transforms,
            "material": material,
            "gaps": sorted(gaps),
            "stored_path": art.get("stored_path"),  # 落盘的原始配置对象（相对 out_dir）；未落盘 → None
            "crypto_recipe": recipe_summary,
            "decoded": bool(art.get("decoded")),
            "decode_chain": decode_chain,
            "backends": backends,
        }
        if source_member is not None:
            chain_entry["source_member"] = source_member
        if source_member_sha256 is not None:
            chain_entry["source_member_sha256"] = source_member_sha256
        if source_entry_pointer is not None:
            chain_entry["source_entry_pointer"] = source_entry_pointer
        if derived_body_sha256 is not None:
            chain_entry["derived_body_sha256"] = derived_body_sha256
        if sample_sha256 is not None:
            chain_entry["sample_sha256"] = sample_sha256
        chains.append(chain_entry)
    return chains


def _backend(kind: str, value: str, endpoint: Any) -> dict[str, Any]:
    """一个后端节点（域名/IP）+ 其五层归因摘要（→ 承载方 / IDC / 边缘）。"""
    return {"kind": kind, "value": value, "attribution": _attribution_summary(endpoint)}


def _recipe_summary(recipe: Any, *, recipe_id: str | None = None) -> dict[str, Any] | None:
    """加密配方段的紧凑摘要（算法/模式/key 编码/iv 推导）；非 Mapping → None。不含 key/IV/AAD 明文。"""
    if not isinstance(recipe, Mapping) or not recipe:
        return None
    summary: dict[str, Any] = {
        "algo": recipe.get("algo"),
        "mode": recipe.get("mode"),
        "padding": recipe.get("padding"),
        "key_encoding": recipe.get("key_encoding"),
        "iv_derive": recipe.get("iv_derive"),
    }
    if str(recipe.get("mode") or "").strip().upper() == "GCM":
        tag_bits = recipe.get("gcm_tag_bits")
        if type(tag_bits) is int and tag_bits in (96, 104, 112, 120, 128):
            summary["gcm_tag_bits"] = tag_bits
    if recipe_id is not None:
        summary["recipe_id"] = recipe_id
    return summary


def _attribution_summary(endpoint: Any) -> list[dict[str, Any]]:
    """从端点 ``enrichment["attribution"]`` 抽每个落地 IP 的五层归因紧凑摘要（承载方/机房/边缘/国家）。

    无端点 / 无归因 → 空列表。绝不抛：坏结构逐条跳过。取名优先、回落类别/tier/asn，供报告直接呈现"→ IDC"。
    """
    if endpoint is None:
        return []
    enrichment = _endpoint_enrichment(endpoint)
    attribution = enrichment.get("attribution")
    if not isinstance(attribution, Mapping):
        return []
    out: list[dict[str, Any]] = []
    for record in attribution.get("ips") or []:
        if not isinstance(record, Mapping):
            continue
        out.append({
            "ip": record.get("ip"),
            "country": record.get("country"),
            "origin_network": _layer_label(record.get("origin_network"), "asn"),
            "hosting_provider": _layer_label(record.get("hosting_provider"), "category"),
            "edge_provider": _layer_label(record.get("edge_provider"), "tier"),
        })
    return out


def _layer_label(layer: Any, fallback_key: str) -> Any:
    """一层归因的可读标签：优先 name，回落指定字段（asn/category/tier）；非 Mapping → None。"""
    if not isinstance(layer, Mapping):
        return None
    return layer.get("name") or layer.get(fallback_key)


__all__ = ["build_control_chains", "control_chain_extra_gaps"]
