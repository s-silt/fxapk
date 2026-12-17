"""Connect origin checks to the existing Endpoint/Lead/Finding/report interfaces."""
from __future__ import annotations

import base64
from collections.abc import Mapping
import copy
from dataclasses import replace
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from fxapk.core.models import (
    VALID_ADVICE,
    Confidence,
    Endpoint,
    Evidence,
    EvidenceScope,
    Finding,
    Lead,
    LeadCategory,
    Severity,
    advice_is_consistent,
    lift_downgrade,
    recompute_advice,
)
from fxapk.core.report_schema import ensure_writable_report_version
from fxapk.core.restore import normalize_downgrades
from fxapk.core.source_status import provider_payload_if_hit
from fxapk.report.json import _to_jsonable

META_WRITE_OWNER = "core.origin_projection"
META_WRITE_CATEGORIES = {"origin_checks": "record", "closure": "signal"}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)

_PRODUCTS = {"aliyun_oss": "阿里云 OSS", "tencent_cos": "腾讯云 COS", "huawei_obs": "华为云 OBS",
             "volcengine_tos": "火山引擎 TOS", "baidu_bos": "百度智能云 BOS", "kingsoft_ks3": "金山云 KS3"}
_STATUS = {
    "resource_match": "资源内容匹配",
    "content_differs": "资源内容不同",
    "inconclusive": "核验未充分",
    "origin_confirmed": "源站多信号确认",
    "tls_match": "证书绑定匹配",
}
_ORIGIN_STATUS_CN = {
    "confirmed": "源站已确认",
    "candidate_matched": "源站候选匹配",
    "mismatch": "源站内容不匹配",
    "not_confirmed": "源站未确认",
}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")


def upsert_evidence_ref(refs: list[Any], evidence_dict: Mapping[str, Any]) -> None:
    """Replace existing serialized evidence matching ``(source, location)`` in-place, else append."""
    src = evidence_dict.get("source")
    loc = evidence_dict.get("location")
    cloned = copy.deepcopy(dict(evidence_dict))
    replaced = False
    deduped: list[Any] = []
    for item in refs:
        if (
            isinstance(item, Mapping)
            and item.get("source") == src
            and item.get("location") == loc
        ):
            if not replaced:
                deduped.append(cloned)
                replaced = True
            continue
        deduped.append(item)
    if not replaced:
        deduped.append(cloned)
    refs[:] = deduped


def _valid_advice_anchor(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() in VALID_ADVICE else None


def is_verified_downstream_evidence(evidence_dict: Mapping[str, Any]) -> bool:
    """Return True iff ``evidence_dict`` is a verified 64-hex anchored downstream CASE_EVIDENCE ref."""
    if evidence_dict.get("scope") != EvidenceScope.CASE_EVIDENCE.value:
        return False
    prov = evidence_dict.get("provenance")
    if not isinstance(prov, Mapping) or prov.get("verified") is not True:
        return False
    src = evidence_dict.get("source")
    if src == "origin-check":
        check_id = prov.get("check_id")
        return isinstance(check_id, str) and bool(_SHA256_RE.fullmatch(check_id))
    if src == "subpoena-return":
        claims_sha = prov.get("claims_sha256")
        return isinstance(claims_sha, str) and bool(_SHA256_RE.fullmatch(claims_sha))
    return False


def promote_verified_downstream_lead(
    lead: dict[str, Any],
    evidence_dict: Mapping[str, Any],
) -> None:
    """Inject a verified CASE_EVIDENCE ref by ``(source, location)`` and atomically lift all downgrades."""
    if not is_verified_downstream_evidence(evidence_dict):
        raise ValueError("Refusing to promote lead without verified downstream CASE_EVIDENCE anchor")
    refs = lead.get("source_refs")
    new_refs = list(refs) if isinstance(refs, list) else []
    upsert_evidence_ref(new_refs, evidence_dict)

    raw_cat = str(lead.get("category") or "").strip().upper()
    try:
        cat = LeadCategory(raw_cat)
    except ValueError:
        cat = LeadCategory.UNKNOWN
    current_dg = normalize_downgrades(lead.get("downgrades"))
    shim = Lead(
        category=cat,
        value=str(lead.get("value") or ""),
        confidence=Confidence.HIGH,
        advice=str(lead.get("advice") or ""),
        base_advice="建议调证",
        downgrades=dict(current_dg),
        legacy_effective_advice=_valid_advice_anchor(lead.get("legacy_effective_advice")),
    )
    for reason_id in list(shim.downgrades.keys()):
        lift_downgrade(shim, reason_id)
    recompute_advice(shim)
    if not advice_is_consistent(shim):
        raise AssertionError("lead advice inconsistent after lifting downgrades")

    lead["source_refs"] = new_refs
    lead["confidence"] = Confidence.HIGH.value
    lead["base_advice"] = shim.base_advice
    lead["advice"] = shim.advice
    lead["downgrades"] = dict(shim.downgrades)
    if "is_c2" in lead or cat in (LeadCategory.DOMAIN, LeadCategory.IP):
        lead["is_c2"] = cat in (LeadCategory.DOMAIN, LeadCategory.IP) and shim.advice == "建议调证"


def _apply_provider_results(result: dict[str, Any], check: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    from fxapk.core.attribution import build_endpoint_attribution, score_edge_provider

    enrichment = check.get("provider_enrichment", {})
    coverage = enrichment.get("coverage") or {}
    records = {row["target"]: row for row in enrichment.get("records", [])}
    roles: list[str] = []
    for row in coverage.get("targets", []):
        target, kind = row["target"], row["kind"]
        endpoints = result.setdefault("endpoints", [])
        ep = next((r for r in endpoints if r.get("kind") == kind and r.get("value") == target), None)
        if ep is None:
            ep = _to_jsonable(Endpoint(target, kind))
            endpoints.append(ep)
        data = ep.setdefault("enrichment", {})
        statuses = row["source_status"]
        record_data = records.get(target, {}).get("enrichment", {})
        for source, state in statuses.items():
            data.pop(source, None)  # latest failed/skipped result cannot resurrect an earlier hit
            if state["status"] == "hit" and source in record_data:
                data[source] = record_data[source]
        data.setdefault("source_status", {}).update(statuses)
        attribution = build_endpoint_attribution(kind, target, data)
        if attribution:
            data["attribution"] = attribution
            layers = list(attribution.get("ips", []))
            domain_edge = attribution.get("domain_edge_provider")
            if domain_edge:
                layers.append({"edge_provider": domain_edge})
            for layer in layers:
                for key, label in (("resource_holder", "资源登记"), ("origin_network", "网络机构"),
                                   ("hosting_provider", "托管候选"), ("edge_provider", "边缘产品")):
                    item = layer.get(key) or {}
                    for candidate in [item, *item.get("other_candidates", [])]:
                        name = candidate.get("name") or candidate.get("organization")
                        if name:
                            value = f"{target} {label}={name}"
                            if value not in roles:
                                roles.append(value)
        else:
            data.pop("attribution", None)
    # Captured headers are scoped to this Host/SNI and connected IP. Do not copy
    # them to every IP returned by a later DNS query or to other co-hosted sites.
    for label, observation in check.get("observations", {}).items():
        headers = observation.get("response_headers")
        if not headers or not observation.get("http_status"):
            continue
        edge = score_edge_provider({"response_headers": dict(headers)})
        if not edge:
            continue
        request = check[label]
        host = request["host"]
        ep = next((r for r in result.setdefault("endpoints", []) if r.get("value") == host), None)
        if ep is None:
            ep = _to_jsonable(Endpoint(host, "domain"))
            result["endpoints"].append(ep)
        ep.setdefault("enrichment", {}).setdefault("origin_check_edges", []).append({
            "host": host, "sni": request["sni"], "connected_ip": observation.get("connected_ip"),
            "observed_at": observation.get("observed_at"), "edge_provider": edge})
        for candidate in [edge, *edge.get("other_candidates", [])]:
            roles.append(f"{host}@{observation.get('connected_ip', '未知')} 响应边缘产品={candidate['name']}（{candidate['tier']}）")
    return enrichment, roles


def validate_report_binding(payload: dict[str, Any], plan: dict[str, Any]) -> None:
    ensure_writable_report_version(payload.get("schema_version"))
    meta = payload.get("meta")
    if not isinstance(meta, dict):
        raise ValueError("Report meta must be an object")
    if meta.get("case_id") and meta["case_id"] != plan["case_id"]:
        raise ValueError("Report case identity mismatch")
    values = [str(row.get("value", "")) for key in ("endpoints", "leads")
              for row in payload.get(key, []) if isinstance(row, dict)]
    reference_host = plan["reference"]["host"]
    if not any((urlsplit(v).hostname or "" if "://" in v else v).lower().rstrip(".") == reference_host
               for v in values if v):
        raise ValueError("Reference host is absent from the selected report")


def _provider_from_enrichment(enr: Any) -> str | None:
    if not isinstance(enr, Mapping):
        return None
    att = enr.get("attribution")
    if isinstance(att, Mapping):
        for layer in att.get("ips", []) if isinstance(att.get("ips"), list) else ():
            if not isinstance(layer, Mapping):
                continue
            for key, field in (
                ("hosting_provider", "name"),
                ("origin_network", "organization"),
                ("resource_holder", "name"),
            ):
                sub = layer.get(key)
                if isinstance(sub, Mapping):
                    val = sub.get(field)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
    asn = provider_payload_if_hit(enr, "asn")
    if isinstance(asn, Mapping):
        for field in ("org", "isp"):
            val = asn.get(field)
            if isinstance(val, str) and val.strip():
                return val.strip()
    ip_rdap = provider_payload_if_hit(enr, "ip_rdap")
    if isinstance(ip_rdap, Mapping):
        for field in ("org", "netname"):
            val = ip_rdap.get(field)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def _resolve_candidate_provider(
    result: Mapping[str, Any],
    candidate_ep: Mapping[str, Any],
    candidate_ip: str,
    product: str,
    enrichment: Mapping[str, Any],
) -> str | None:
    direct = _provider_from_enrichment(candidate_ep.get("enrichment"))
    if direct:
        return direct
    endpoints = result.get("endpoints")
    if candidate_ip and isinstance(endpoints, list):
        for row in endpoints:
            if isinstance(row, Mapping) and row.get("kind") == "ip" and row.get("value") == candidate_ip:
                found = _provider_from_enrichment(row.get("enrichment"))
                if found:
                    return found
    records = enrichment.get("records")
    if isinstance(records, list):
        wanted = {candidate_ep.get("value"), candidate_ip}
        for rec in records:
            if isinstance(rec, Mapping) and rec.get("target") in wanted:
                found = _provider_from_enrichment(rec.get("enrichment"))
                if found:
                    return found
    return product if product != "服务商待核" else None


def _is_origin_gap_for_host(text: str, ref_host: str) -> bool:
    low = text.lower()
    host_low = ref_host.lower()
    if host_low and host_low in low and ("origin" in low or "源站" in low):
        return True
    return "origin_check_reassessment" in low


def _clear_resolved_origin_gaps(closure: dict[str, Any], ref_host: str) -> None:
    closure.pop("origin_check_reassessment_required", None)
    for field in ("gaps", "next_actions"):
        raw = closure.get(field)
        if isinstance(raw, list):
            closure[field] = [
                item for item in raw
                if not (isinstance(item, str) and _is_origin_gap_for_host(item, ref_host))
            ]


def _recompute_closure_after_origin_confirmation(
    result: dict[str, Any],
    meta: dict[str, Any],
    ref_host: str,
    origin_block: dict[str, Any],
    provider_name: str | None,
) -> None:
    from fxapk.core.closure import ClosureConfig, close_report
    from fxapk.core.report_io import report_from_dict

    existing_closure = meta.get("closure")
    if not isinstance(existing_closure, dict):
        return
    _clear_resolved_origin_gaps(existing_closure, ref_host)
    typed = report_from_dict(result)
    recomputed = close_report(typed, ClosureConfig(online=False), enrichers=())
    recomputed_targets = recomputed.get("targets")
    if isinstance(recomputed_targets, list) and recomputed_targets:
        updated = dict(recomputed)
        _clear_resolved_origin_gaps(updated, ref_host)
        meta["closure"] = updated
        if "subpoena_return_chain" in meta:
            from fxapk.core.subpoena_return import apply_subpoena_reassessment_gate

            apply_subpoena_reassessment_gate(meta, meta["closure"], report=result)
        return
    # Hand-crafted minimal closure fixture without selectable leads: update matching target in place.
    updated_targets: list[Any] = []
    all_complete = True
    raw_targets = existing_closure.get("targets")
    for row in raw_targets if isinstance(raw_targets, list) else ():
        if not isinstance(row, dict):
            updated_targets.append(row)
            all_complete = False
            continue
        item = copy.deepcopy(row)
        val = str(item.get("value") or "").lower().rstrip(".")
        if val == ref_host:
            item["origin"] = {"required": True, "status": "complete", "evidence": dict(origin_block)}
            if isinstance(item.get("gaps"), list):
                item["gaps"] = [g for g in item["gaps"] if g != "origin"]
            layers = item.get("layers")
            if isinstance(layers, dict) and isinstance(layers.get("request_target"), dict):
                rt_ev = layers["request_target"].setdefault("evidence", {})
                if isinstance(rt_ev, dict):
                    if provider_name:
                        rt_ev["provider"] = provider_name
                    if origin_block.get("ip"):
                        rt_ev["origin_ip"] = origin_block["ip"]
                if provider_name:
                    layers["request_target"]["status"] = "complete"
                    layers["request_target"].pop("reason", None)
                if isinstance(item.get("gaps"), list):
                    item["gaps"] = [g for g in item["gaps"] if g != "request_target"]
            if (
                not item.get("gaps")
                and (
                    not isinstance(layers, dict)
                    or all(
                        isinstance(layer, dict) and layer.get("status") == "complete"
                        for layer in layers.values()
                    )
                )
            ):
                item["status"] = "complete"
        if item.get("status") not in (None, "complete"):
            all_complete = False
        updated_targets.append(item)
    existing_closure["targets"] = updated_targets
    if updated_targets and all_complete and not existing_closure.get("gaps"):
        existing_closure["status"] = "complete"
    meta["closure"] = existing_closure
    if "subpoena_return_chain" in meta:
        from fxapk.core.subpoena_return import apply_subpoena_reassessment_gate

        apply_subpoena_reassessment_gate(meta, meta["closure"], report=result)


def _verified_tls_enrichment(obs: Mapping[str, Any], sni: object) -> dict[str, Any] | None:
    """Derive TLS enrichment strictly from DER bytes matching ``certificate_sha256``."""
    from fxapk.core.origin_check import parse_leaf_certificate_der
    from fxapk.network.fingerprints import JA4S_CANONICAL_RE, JA4X_CANONICAL_RE

    if obs.get("tls_verified") is not True:
        return None
    raw_b64 = obs.get("certificate_der_base64")
    declared_sha = str(obs.get("certificate_sha256") or "").lower()
    if not (isinstance(raw_b64, str) and raw_b64.strip() and _SHA256_RE.fullmatch(declared_sha)):
        return None
    try:
        der = base64.b64decode(raw_b64, validate=True)
    except (ValueError, TypeError):
        return None
    actual_sha = hashlib.sha256(der).hexdigest()
    if not hmac.compare_digest(actual_sha, declared_sha):
        return None
    parsed = parse_leaf_certificate_der(der)
    if "certificate_subject" not in parsed:
        return None
    tls_enr: dict[str, Any] = {
        "tls_verified": True,
        "sni": sni,
        "certificate_sha256": actual_sha,
        "certificate_der_base64": parsed["certificate_der_base64"],
        "certificate_san": parsed.get("certificate_san") or [],
        "certificate_subject": parsed.get("certificate_subject") or {},
        "certificate_issuer": parsed.get("certificate_issuer") or {},
        "certificate_policy_oids": parsed.get("certificate_policy_oids") or [],
    }
    if isinstance(parsed.get("ja4x"), str) and JA4X_CANONICAL_RE.fullmatch(parsed["ja4x"]):
        tls_enr["ja4x"] = parsed["ja4x"]
    raw_ja4s = obs.get("ja4s")
    if isinstance(raw_ja4s, str) and JA4S_CANONICAL_RE.fullmatch(raw_ja4s):
        tls_enr["ja4s"] = raw_ja4s
    raw_alpn = obs.get("alpn")
    if isinstance(raw_alpn, str) and raw_alpn:
        tls_enr["alpn"] = raw_alpn
    raw_ver = obs.get("tls_version")
    if isinstance(raw_ver, str) and raw_ver:
        tls_enr["tls_version"] = raw_ver
    return tls_enr


def _mark_tls_source_hit(enrichment: dict[str, Any]) -> None:
    source_status = enrichment.get("source_status")
    if isinstance(source_status, dict):
        source_status["tls"] = {"status": "hit"}


def _merge_verified_tls_enrichment(enrichment: dict[str, Any], verified_tls: dict[str, Any]) -> None:
    """Merge verified active TLS into enrichment['tls'] unless already tls_verified, keeping passive lists."""
    existing = enrichment.get("tls")
    if isinstance(existing, Mapping):
        hit_tls = provider_payload_if_hit(enrichment, "tls")
        if existing.get("tls_verified") is True and hit_tls.get("tls_verified") is True:
            return
        merged = dict(existing)
        merged.update(verified_tls)
        for single_k, list_k in (("ja4s", "ja4s_values"), ("ja4x", "ja4x_values")):
            vals: list[str] = []
            raw_list = existing.get(list_k)
            if isinstance(raw_list, list):
                vals.extend(v for v in raw_list if isinstance(v, str) and v)
            existing_single = existing.get(single_k)
            if isinstance(existing_single, str) and existing_single:
                vals.append(existing_single)
            active_single = verified_tls.get(single_k)
            if isinstance(active_single, str) and active_single:
                vals.append(active_single)
            if vals and (isinstance(raw_list, list) or len(set(vals)) > 1):
                merged[list_k] = sorted(set(vals))[:16]
        enrichment["tls"] = merged
        _mark_tls_source_hit(enrichment)
        return
    enrichment["tls"] = dict(verified_tls)
    _mark_tls_source_hit(enrichment)


_ORIGIN_STATUS_RANK = {"not_confirmed": 0, "mismatch": 1, "candidate_matched": 2, "confirmed": 3}


def integrate_check(payload: dict[str, Any], check: dict[str, Any], receipt: Path) -> dict[str, Any]:
    """Return a new report; verify recomputed assessment and promote confirmed origin findings."""
    from fxapk.core.origin_check import compare_resources

    validate_report_binding(payload, check)
    raw = receipt.read_bytes()
    if json.loads(raw) != json.loads(json.dumps(check, allow_nan=False)):
        raise ValueError("Receipt content mismatch")
    observations = check.get("observations")
    if not isinstance(observations, Mapping):
        raise ValueError("Receipt missing observations")
    ref_raw = observations.get("reference")
    cand_raw = observations.get("candidate")
    if not isinstance(ref_raw, Mapping) or not isinstance(cand_raw, Mapping):
        raise ValueError("Receipt missing reference or candidate observation")
    assessment = check.get("assessment")
    if not isinstance(assessment, Mapping):
        raise ValueError("Receipt missing assessment")

    expected = compare_resources(dict(ref_raw), dict(cand_raw))
    declared_origin_status = str(assessment.get("origin_status") or "not_confirmed")
    expected_origin_status = str(expected.get("origin_status") or "not_confirmed")
    if declared_origin_status not in _ORIGIN_STATUS_RANK:
        raise ValueError("Invalid assessment origin_status")
    if declared_origin_status != expected_origin_status:
        raise ValueError("Assessment origin_status contradicts recomputed observations")
    declared_signals = [
        str(sig) for sig in (assessment.get("matched_signals") or []) if isinstance(sig, str) and sig
    ]
    expected_signals = [
        str(sig) for sig in (expected.get("matched_signals") or []) if isinstance(sig, str) and sig
    ]
    if set(declared_signals) - set(expected_signals):
        raise ValueError("Assessment matched_signals contradicts recomputed observations")

    digest = hashlib.sha256(raw).hexdigest()
    result = copy.deepcopy(payload)
    meta = result["meta"]
    checks = meta.setdefault("origin_checks", [])
    if not isinstance(checks, list):
        raise ValueError("Invalid origin_checks collection")
    existing_check = next(
        (row for row in checks if isinstance(row, Mapping) and row.get("check_id") == digest),
        None,
    )
    if existing_check is not None:
        if expected_origin_status != "confirmed":
            return result
        request = check["candidate"]
        target = request.get("connect_ip") or request["host"]
        try:
            ipaddress.ip_address(target)
            kind, category = "ip", LeadCategory.IP
        except ValueError:
            kind, category = "domain", LeadCategory.DOMAIN
        loc = f"origin-check.json#sha256={digest}"
        endpoints = result.get("endpoints")
        ep = (
            next(
                (r for r in endpoints if isinstance(r, dict) and r.get("kind") == kind and r.get("value") == target),
                None,
            )
            if isinstance(endpoints, list)
            else None
        )
        leads = result.get("leads")
        lead = (
            next(
                (
                    r
                    for r in leads
                    if isinstance(r, dict) and r.get("category") == category.value and r.get("value") == target
                ),
                None,
            )
            if isinstance(leads, list)
            else None
        )

        def _needs_ref_upgrade(items: object) -> bool:
            if not isinstance(items, list):
                return True
            matching = [
                item
                for item in items
                if isinstance(item, Mapping)
                and item.get("source") == "origin-check"
                and item.get("location") == loc
            ]
            if len(matching) != 1 or not is_verified_downstream_evidence(matching[0]):
                return True
            prov = matching[0].get("provenance")
            return not (isinstance(prov, Mapping) and prov.get("check_id") == digest)

        ep_needs = ep is not None and _needs_ref_upgrade(ep.get("evidences"))
        lead_needs = lead is not None and (
            _needs_ref_upgrade(lead.get("source_refs"))
            or bool(normalize_downgrades(lead.get("downgrades")))
            or lead.get("advice") != "建议调证"
            or lead.get("base_advice") != "建议调证"
            or lead.get("confidence") != Confidence.HIGH.value
            or lead.get("is_c2") is not True
        )
        if not ep_needs and not lead_needs:
            return result
        snippet = ""
        for container, field in ((ep, "evidences"), (lead, "source_refs")):
            if isinstance(container, dict) and isinstance(container.get(field), list):
                for item in container[field]:
                    if (
                        isinstance(item, Mapping)
                        and item.get("source") == "origin-check"
                        and item.get("location") == loc
                        and isinstance(item.get("snippet"), str)
                    ):
                        snippet = item["snippet"]
                        break
            if snippet:
                break
        if not snippet:
            status_key = str(expected.get("status") or "inconclusive")
            snippet = (
                f"源站候选核验：{_STATUS.get(status_key, status_key)}；"
                f"{_ORIGIN_STATUS_CN.get('confirmed', 'confirmed')}。"
                "完整详情见源站候选核验章节及核验回执。"
            )
        upgraded_ev = _to_jsonable(
            Evidence(
                source="origin-check",
                location=loc,
                snippet=snippet,
                scope=EvidenceScope.CASE_EVIDENCE,
                provenance={"verified": True, "check_id": digest},
            )
        )
        if ep is not None and ep_needs:
            ep_evs = ep.get("evidences")
            if not isinstance(ep_evs, list):
                ep_evs = []
                ep["evidences"] = ep_evs
            upsert_evidence_ref(ep_evs, upgraded_ev)
        if lead is not None and lead_needs:
            promote_verified_downstream_lead(lead, upgraded_ev)
        ref_host = str(check["reference"]["host"]).lower().rstrip(".")
        ref_ep = (
            next(
                (
                    r
                    for r in endpoints
                    if isinstance(r, dict) and str(r.get("value") or "").lower().rstrip(".") == ref_host
                ),
                None,
            )
            if isinstance(endpoints, list)
            else None
        )
        existing_origin = (
            ref_ep.get("enrichment", {}).get("origin")
            if isinstance(ref_ep, dict) and isinstance(ref_ep.get("enrichment"), Mapping)
            else None
        )
        if isinstance(existing_origin, Mapping):
            origin_block_replay = dict(existing_origin)
        else:
            origin_block_replay = {
                "ip": str(cand_raw.get("connected_ip") or cand_raw.get("peer_ip") or target),
                "ips": [str(cand_raw.get("connected_ip") or cand_raw.get("peer_ip") or target)],
                "status": "confirmed",
                "confirmed": True,
                "check_id": digest,
                "matched_signals": expected_signals,
            }
        provider_name_replay = (
            str(origin_block_replay.get("hosting_provider"))
            if isinstance(origin_block_replay.get("hosting_provider"), str)
            else None
        )
        _recompute_closure_after_origin_confirmation(
            result, meta, ref_host, origin_block_replay, provider_name_replay,
        )
        from fxapk.core.closure import refresh_visibility_snapshot

        refresh_visibility_snapshot(meta)
        return result
    enrichment, roles = _apply_provider_results(result, check)
    request = check["candidate"]
    target = request.get("connect_ip") or request["host"]
    try:
        ipaddress.ip_address(target)
        kind, category = "ip", LeadCategory.IP
    except ValueError:
        kind, category = "domain", LeadCategory.DOMAIN
    storage = request.get("storage") or {}
    product = _PRODUCTS.get(str(storage.get("product", "")), "服务商待核")
    status = str(expected.get("status") or "inconclusive")
    origin_status = expected_origin_status
    matched_signals = expected_signals
    status_cn = _STATUS.get(status, status)
    origin_cn = _ORIGIN_STATUS_CN.get(origin_status, origin_status)
    ref, cand = ref_raw, cand_raw
    ref_host = str(check["reference"]["host"]).lower().rstrip(".")
    candidate_ip = str(
        cand.get("connected_ip")
        or cand.get("peer_ip")
        or request.get("connect_ip")
        or (target if kind == "ip" else "")
    )

    if origin_status == "confirmed":
        verdict_note = (
            f"独立端点多信号印证（{', '.join(matched_signals) or 'multi_signal'}），源站已确认。"
        )
        prefix_tag = "【已确认】"
    elif origin_status == "candidate_matched":
        verdict_note = (
            f"独立端点单一正向信号匹配（{', '.join(matched_signals) or 'single_signal'}），"
            "属源站候选匹配，仍待进一步多信号或回源日志核实。"
        )
        prefix_tag = "【候选匹配】"
    elif origin_status == "mismatch":
        verdict_note = "独立端点完整响应内容不同且无证书/特征头印证，当前候选未匹配。"
        prefix_tag = "【待核】"
    else:
        verdict_note = (
            "仅针对指定资源，源站未确认，不代表目标 APK 实连或业务后台。"
            "内容相同仍可能是共享页面、镜像或代理；内容不同或访问失败不排除源站。"
        )
        prefix_tag = "【待核】"

    # Full URLs and response headers remain in the controlled receipt; public projections do not copy tokens.
    detail = (f"{prefix_tag}源站候选核验：{target}；{status_cn}；{origin_cn}；产品地址线索：{product}。"
              f"参考域名 {ref_host}；候选 Host {request['host_header']}；"
              f"SNI {request['sni'] or '无'}；参考/候选 HTTP 状态 {ref.get('http_status', '失败')}/{cand.get('http_status', '失败')}；"
              f"观测时间 {cand.get('observed_at', '未知')}。{verdict_note}"
              f"完整路径、候选来源、请求响应和哈希见核验回执，SHA-256={digest}。")
    coverage = enrichment.get("coverage") or {}
    outcomes = coverage.get("source_outcomes", {})
    detail += f"多源富化状态：{enrichment.get('status', 'not_requested')}；逐源结果统计：{json.dumps(outcomes, ensure_ascii=False)}。"
    if roles:
        detail += "服务商分层线索：" + "；".join(roles) + "。不等于客户或运营主体。"
    summary = (f"源站候选核验：{status_cn}；{origin_cn}；"
               f"多源富化：{enrichment.get('status', 'not_requested')}。"
               "完整详情见源站候选核验章节及核验回执。")
    if origin_status == "confirmed":
        evidence = Evidence(
            source="origin-check",
            location=f"origin-check.json#sha256={digest}",
            snippet=summary,
            scope=EvidenceScope.CASE_EVIDENCE,
            provenance={"verified": True, "check_id": digest},
        )
    else:
        evidence = Evidence(
            source="origin-check",
            location=f"origin-check.json#sha256={digest}",
            snippet=summary,
        )
    ev = _to_jsonable(evidence)
    evidence_status = (
        "confirmed" if origin_status == "confirmed"
        else "candidate_matched" if origin_status == "candidate_matched"
        else "pending"
    )
    projection = {"check_id": digest, "case_id": check["case_id"], "target": target,
                  "reference_host": ref_host, "product": product,
                  "status": status, "origin_status": origin_status, "detail": detail,
                  "evidence_id": ev["evidence_id"], "receipt": "origin-check.json",
                  "storage_scope": storage.get("scope"), "evidence_status": evidence_status,
                  "matched_signals": matched_signals}
    projection.update(enrichment_status=enrichment.get("status", "not_requested"),
                      source_outcomes=outcomes, provider_roles=roles,
                      coverage_relpath=enrichment.get("coverage_relpath"))
    checks.append(projection)
    endpoints = result.setdefault("endpoints", [])
    ep = next((r for r in endpoints if r.get("kind") == kind and r.get("value") == target), None)
    if ep is None:
        ep = _to_jsonable(Endpoint(target, kind))
        endpoints.append(ep)
    ep_evidences = ep.get("evidences")
    if not isinstance(ep_evidences, list):
        ep_evidences = []
        ep["evidences"] = ep_evidences
    upsert_evidence_ref(ep_evidences, ev)
    ep.setdefault("enrichment", {}).setdefault("origin_checks", []).append(projection)
    cand_tls = _verified_tls_enrichment(cand, request.get("sni"))
    if cand_tls is not None:
        _merge_verified_tls_enrichment(ep["enrichment"], cand_tls)

    ref_ep = next(
        (
            r for r in endpoints
            if isinstance(r, dict)
            and str(r.get("value") or "").lower().rstrip(".") == ref_host
        ),
        None,
    )
    if ref_ep is not None and ref_ep is not ep:
        ref_checks = ref_ep.setdefault("enrichment", {}).setdefault("origin_checks", [])
        if not any(isinstance(row, Mapping) and row.get("check_id") == digest for row in ref_checks):
            ref_checks.append(projection)
    if ref_ep is not None:
        ref_tls = _verified_tls_enrichment(ref, check["reference"].get("sni"))
        if ref_tls is not None:
            _merge_verified_tls_enrichment(ref_ep.setdefault("enrichment", {}), ref_tls)

    provider_name = _resolve_candidate_provider(result, ep, candidate_ip, product, enrichment)
    leads = result.setdefault("leads", [])
    lead = next((r for r in leads if r.get("category") == category.value and r.get("value") == target), None)
    if origin_status == "confirmed":
        origin_ip_value = candidate_ip or target
        origin_block: dict[str, Any] = {
            "ip": origin_ip_value,
            "ips": [origin_ip_value],
            "status": "confirmed",
            "confirmed": True,
            "hosting_provider": provider_name,
            "request_target": provider_name,
            "check_id": digest,
            "matched_signals": matched_signals,
        }
        if ref_ep is not None:
            ref_ep.setdefault("enrichment", {})["origin"] = origin_block
        where_req = provider_name or f"{product}（签约主体待核）"
        if lead is None:
            lead = _to_jsonable(Lead(
                category, target, where_to_request=where_req,
                confidence=Confidence.HIGH, advice="建议调证", base_advice="建议调证",
            ))
            leads.append(lead)
        elif provider_name and (not lead.get("where_to_request") or "待核" in str(lead.get("where_to_request"))):
            lead["where_to_request"] = provider_name
        promote_verified_downstream_lead(lead, ev)
        finding_title = "CDN 源站核验已确认"
        finding_desc = f"{target}：{status_cn}，{origin_cn}（{', '.join(matched_signals)}）。完整结果见源站候选核验章节。"
        finding_rec = "结合已确认源站地址向对应托管/云服务商调取租户与访问日志。"
    elif origin_status == "candidate_matched":
        origin_ip_value = candidate_ip or target
        if ref_ep is not None:
            existing_origin = ref_ep.setdefault("enrichment", {}).get("origin")
            if not (isinstance(existing_origin, Mapping) and existing_origin.get("confirmed") is True):
                ref_ep["enrichment"]["origin"] = {
                    "ip": origin_ip_value,
                    "ips": [origin_ip_value],
                    "status": "candidate_matched",
                    "confirmed": False,
                    "hosting_provider": provider_name,
                    "request_target": provider_name,
                    "check_id": digest,
                    "matched_signals": matched_signals,
                }
        if lead is None:
            lead = _to_jsonable(Lead(
                category, target, where_to_request=provider_name or f"{product}（签约主体待核）",
                confidence=Confidence.MEDIUM, advice="待核", base_advice="待核",
            ))
            leads.append(lead)
        elif lead.get("confidence") == Confidence.LOW.value and lead.get("advice") == "待核":
            lead["confidence"] = Confidence.MEDIUM.value
        finding_title = "CDN 源站候选核验"
        finding_desc = f"{target}：{status_cn}，{origin_cn}。完整结果见源站候选核验章节。"
        finding_rec = "已有单一正向匹配信号，建议补充 TLS/特征头或回源配置进一步确认。"
    else:
        if lead is None:
            lead = _to_jsonable(Lead(
                category, target, where_to_request=f"{product}（签约主体待核）",
                confidence=Confidence.LOW, advice="待核", base_advice="待核",
            ))
            leads.append(lead)
        finding_title = "CDN 源站候选核验"
        finding_desc = f"{target}：{status_cn}，{origin_cn}。完整结果见源站候选核验章节。"
        finding_rec = "以回源配置或日志进一步核实；保留待核状态。"

    if origin_status != "confirmed":
        lead_refs = lead.get("source_refs")
        if not isinstance(lead_refs, list):
            lead_refs = []
            lead["source_refs"] = lead_refs
        upsert_evidence_ref(lead_refs, ev)
    lead["notes"] = (lead.get("notes", "") + "\n" + summary).strip()
    requests = lead.setdefault("evidence_to_obtain", [])
    for item in ("指定时段的加速配置及回源日志", "相关域名、主机或存储桶的账号关系；签约主体待核"):
        if item not in requests:
            requests.append(item)
    finding = Finding(
        id="origin-check." + digest[:16], title=finding_title, severity=Severity.INFO,
        category="origin-check", description=finding_desc,
        recommendation=finding_rec,
        evidences=[replace(evidence, snippet=f"{target}；{origin_cn}")])
    result.setdefault("findings", []).append(_to_jsonable(finding))

    if origin_status == "confirmed":
        _recompute_closure_after_origin_confirmation(
            result, meta, ref_host, origin_block, provider_name,
        )
    from fxapk.core.closure import refresh_visibility_snapshot
    refresh_visibility_snapshot(meta)
    return result


def publish_projection(payload: dict[str, Any], receipt: Path) -> dict[str, Any]:
    """Existing report renderers and IOC exporter consume the integrated report."""
    from fxapk.core.report_io import report_from_dict
    from fxapk.report import html, ioc, pdf

    check = json.loads(receipt.read_bytes())
    merged = integrate_check(payload, check, receipt)
    directory = receipt.parent
    report_path = directory / "report.json"
    report_path.write_text(json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8")
    typed = report_from_dict(merged)
    html.render(typed, str(directory / "report.html"))
    ioc.write_csv(ioc.leads_to_ioc_rows(merged), str(directory / "ioc.csv"))
    pdf_ok = pdf.render(typed, str(directory / "report.pdf"), html_source=str(directory / "report.html"))
    status = {"report_json": "written", "html": "written", "ioc_csv": "written",
              "pdf": "written" if pdf_ok else "failed", "canonical_workbook": "requires_verified_package_projection"}
    (directory / "projection-status.json").write_text(json.dumps(status, indent=2), encoding="utf-8")
    hashes = {p.relative_to(directory).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in directory.rglob("*")
              if p.is_file() and p.name != "SHA256.json"}
    (directory / "SHA256.json").write_text(json.dumps(hashes, indent=2), encoding="utf-8")
    return status


# Human review metadata for origin candidates.  Unverified self-declared
# references (basis, ordinals, provenance enums) never prove authorization or
# origin identity and stay ``status="no_verifiable_source"`` /
# ``source_binding="unverified"`` / ``authorization="unverified"``.  Only
# references matching endpoint-scoped verifiable evidence in the report
# (``check_id`` bound to this endpoint's ``origin_checks`` or
# ``observation_sha256`` matching ``active_observation``) project
# ``source_binding="report_bound"`` (with ``authorization`` still ``unverified``
# unless an authenticated authorization record is verified).  Raw candidate
# IPs/hosts and notes are never echoed.
ORIGIN_REVIEW_KEY = "origin_candidate_review"
_REVIEW_BASIS = frozenset({"manual", "authorized"})
_REVIEW_PROVENANCE = frozenset({"passive_dns", "certificate_history", "hosting_record", "analyst_review"})
_REVIEW_MAX_ORDINAL = 999
_REVIEW_MAX_REFS = 8
_REVIEW_SCAN_CAP = 128


_CHECK_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _bound_check_status(row: Mapping[str, Any]) -> str | None:
    st = row.get("origin_status")
    if st in {"confirmed", "candidate_matched"}:
        return str(st)
    return None


def _bound_observation_status(row: Mapping[str, Any]) -> str | None:
    st = row.get("origin_status")
    if st in {"confirmed", "candidate_matched"}:
        return str(st)
    outcome = row.get("outcome")
    if outcome in {"resource_bytes_match", "content_difference_observed"}:
        return "candidate_matched"
    if outcome == "tls_binding_observed" and row.get("tls_verified") is True:
        return "candidate_matched"
    return None


def _norm_host_token(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        return ""
    raw = value.strip()
    if "://" in raw:
        raw = urlsplit(raw).hostname or ""
    return raw.strip().lower().rstrip(".")


def project_origin_candidate_review(
    enrichment: Any,
    *,
    meta: Mapping[str, Any] | None = None,
    endpoint_value: str | None = None,
) -> dict[str, Any] | None:
    """Return a sanitized, bounded review summary or ``None``.

    ``None``: block absent/malformed or not declared manual/authorized.
    When candidate entries carry endpoint-scoped report-bound verifiable
    evidence (``check_id`` matching this endpoint's ``origin_checks`` or
    ``observation_sha256`` matching ``active_observation``), projects ``status``
    as ``candidate_matched`` / ``confirmed`` with ``source_binding == "report_bound"``
    (``authorization`` remains ``"unverified"``). Otherwise stays
    ``status == "no_verifiable_source"`` with ``source_binding == "unverified"``.
    """
    if not isinstance(enrichment, dict):
        return None
    block = enrichment.get(ORIGIN_REVIEW_KEY)
    if not isinstance(block, dict):
        return None
    basis = block.get("review_basis")
    if not isinstance(basis, str) or basis not in _REVIEW_BASIS:
        return None
    raw_refs = block.get("references")
    if not isinstance(raw_refs, list):
        raw_refs = []

    att_ep = (
        enrichment.get("attribution", {}).get("endpoint")
        if isinstance(enrichment.get("attribution"), Mapping)
        else None
    )
    scoped_endpoint = _norm_host_token(endpoint_value) or _norm_host_token(att_ep)

    bound_checks: dict[str, str] = {}
    ep_checks = enrichment.get("origin_checks")
    if isinstance(ep_checks, list):
        for row in ep_checks:
            if not isinstance(row, Mapping):
                continue
            cid = row.get("check_id")
            st = _bound_check_status(row)
            if isinstance(cid, str) and _CHECK_ID_RE.fullmatch(cid) and st is not None:
                if bound_checks.get(cid) != "confirmed":
                    bound_checks[cid] = st
    meta_checks = meta.get("origin_checks") if isinstance(meta, Mapping) else None
    if isinstance(meta_checks, list) and scoped_endpoint:
        for row in meta_checks:
            if not isinstance(row, Mapping):
                continue
            ref_host = _norm_host_token(row.get("reference_host"))
            target_host = _norm_host_token(row.get("target"))
            if scoped_endpoint not in {ref_host, target_host}:
                continue
            cid = row.get("check_id")
            st = _bound_check_status(row)
            if isinstance(cid, str) and _CHECK_ID_RE.fullmatch(cid) and st is not None:
                if bound_checks.get(cid) != "confirmed":
                    bound_checks[cid] = st

    bound_observations: dict[str, str] = {}
    raw_obs = enrichment.get("active_observation")
    if isinstance(raw_obs, list):
        for row in raw_obs:
            if not isinstance(row, Mapping):
                continue
            st = _bound_observation_status(row)
            if st is None:
                continue
            for sha_key in ("observation_sha256", "certificate_sha256", "artifact_sha256"):
                sha = row.get(sha_key)
                if isinstance(sha, str) and _SHA256_RE.fullmatch(sha):
                    if bound_observations.get(sha) != "confirmed":
                        bound_observations[sha] = st

    seen: set[tuple[int, str]] = set()
    bound_check_ids: set[str] = set()
    bound_obs_shas: set[str] = set()
    bound_statuses: set[str] = set()
    # Bounded scan: entries past the cap are never inspected; report truthfully.
    truncated = len(raw_refs) > _REVIEW_SCAN_CAP
    for item in raw_refs[:_REVIEW_SCAN_CAP]:
        if not isinstance(item, dict):
            continue
        matched_bound = False
        cid = item.get("check_id")
        if isinstance(cid, str) and cid in bound_checks:
            if len(bound_check_ids) + len(bound_obs_shas) < _REVIEW_MAX_REFS:
                bound_check_ids.add(cid)
                bound_statuses.add(bound_checks[cid])
                matched_bound = True
            else:
                truncated = True
        obs_sha = item.get("observation_sha256")
        if isinstance(obs_sha, str) and obs_sha in bound_observations:
            if len(bound_check_ids) + len(bound_obs_shas) < _REVIEW_MAX_REFS:
                bound_obs_shas.add(obs_sha)
                bound_statuses.add(bound_observations[obs_sha])
                matched_bound = True
            else:
                truncated = True
        if matched_bound:
            continue
        ordinal = item.get("ordinal")
        provenance = item.get("provenance")
        if type(ordinal) is not int or not 1 <= ordinal <= _REVIEW_MAX_ORDINAL:
            continue
        if not isinstance(provenance, str) or provenance not in _REVIEW_PROVENANCE:
            continue
        key = (ordinal, provenance)
        if key in seen:
            continue
        if len(seen) >= _REVIEW_MAX_REFS:
            truncated = True
            break
        seen.add(key)

    if bound_statuses:
        resolved_status = "confirmed" if "confirmed" in bound_statuses else "candidate_matched"
        return {
            "status": resolved_status,
            "review_basis": basis,
            "source_binding": "report_bound",
            "authorization": "unverified",
            "bound_reference_count": len(bound_check_ids) + len(bound_obs_shas),
            "bound_check_ids": sorted(bound_check_ids),
            "bound_observation_sha256s": sorted(bound_obs_shas),
            "unbound_reference_count": len(seen),
            "truncated": truncated,
            "confirmation_required": resolved_status != "confirmed",
        }
    return {
        "status": "no_verifiable_source",
        "review_basis": basis,
        "source_binding": "unverified",
        "authorization": "unverified",
        "unbound_reference_count": len(seen),
        "truncated": truncated,
        "confirmation_required": True,
    }
