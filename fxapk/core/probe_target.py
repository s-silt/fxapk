"""Explicit bounded active observations. Never App contact or origin proof."""
from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime, timezone
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import ssl
import time
from typing import Any
from uuid import uuid4
from urllib.parse import urlsplit

from fxapk.core.atomic import atomic_create_bytes
from fxapk.core.certificate_ownership import verify_certificate_ownership
from fxapk.core.models import ANALYSIS_MODE_AUTHORIZED_ACTIVE, Evidence, EvidenceScope
from fxapk.core.pinned_transport import connect_first, resolve_public
from fxapk.core.report_schema import ensure_writable_report_version
from fxapk.report.json import _to_jsonable

__all__ = [
    "build_plan",
    "evaluate_sni_differential",
    "probe_quic",
    "probe_tls",
    "run_plan",
    "verify_certificate_ownership",
]

META_WRITE_OWNER = "core.probe_target"
META_WRITE_CATEGORIES = {"network_attribution": "signal", "closure": "signal", "mode": "signal"}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)


def _host(value: str, *, domain: bool = False) -> str:
    value = value.encode("idna").decode("ascii").lower().rstrip(".")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        if len(value) > 253 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value) or "." not in value:
            raise ValueError("invalid_host") from None
        if any(not part or len(part) > 63 or part.startswith("-") or part.endswith("-") for part in value.split(".")):
            raise ValueError("invalid_host")
        return value
    if domain:
        raise ValueError("business_host_must_be_domain")
    return str(address)


def build_plan(report: dict, *, target: str, business_host: str, allow: list[str], checks: list[str] | None = None,
               max_requests: int = 6, max_bytes: int = 2 * 1024 * 1024, window: int = 600,
               url: str = "", resource_url: str = "", object_url: str = "",
               follow_edges: list[dict] | None = None, max_objects: int = 0) -> dict[str, Any]:
    from fxapk.core.probe_checks import CHECKS, follow_order, safe_url

    ensure_writable_report_version(report.get("schema_version"))
    target, host = _host(target), _host(business_host, domain=True)
    checks = sorted(set(checks if checks is not None else ["tls"]))
    if not checks or set(checks) - CHECKS:
        raise ValueError("unsupported_check")
    if (type(max_requests) is not int or not 1 <= max_requests <= 6 or type(max_bytes) is not int
            or not 1 <= max_bytes <= 2 * 1024 * 1024 or type(window) is not int or not 1 <= window <= 600):
        raise ValueError("invalid_budget")
    if not any(isinstance(e, dict) and e.get("value") == target for e in report.get("endpoints", [])):
        raise ValueError("target_not_in_report")
    urls = {"url": url, "resource_url": resource_url, "object_url": object_url}
    required = {"url": {"host-compare", "business"}, "resource_url": {"resource"}, "object_url": {"objstore-head", "objstore-get"}}
    for name, consumers in required.items():
        if set(checks) & consumers:
            urls[name] = safe_url(urls[name])
            if urlsplit(urls[name]).hostname != host:
                raise ValueError("url_out_of_business_scope")
        elif urls[name]:
            raise ValueError("unused_check_url")
    edges = sorted(deepcopy(follow_edges or []), key=lambda e: json.dumps(e, sort_keys=True))
    count = sum(2 if check in {"resource", "host-compare"} else 1 for check in checks if check != "follow")
    if "follow" in checks:
        count += len(follow_order(edges, max_objects, host))
    elif edges or max_objects:
        raise ValueError("follow_not_explicit")
    if count > max_requests:
        raise ValueError("request_budget_exceeded")
    return {"schema": "fxapk-probe-target-1", "status": "planned", "target": target, "business_host": host,
            "base_report_canonical_sha256": hashlib.sha256(json.dumps(report, sort_keys=True, ensure_ascii=True).encode()).hexdigest(),
            "allow": sorted({_host(a) for a in allow}), "checks": checks, "port": 443,
            "max_requests": max_requests, "planned_requests": count, "max_bytes": max_bytes, "window": window,
            **urls, "follow_edges": edges, "max_objects": max_objects,
            "byte_budget_scope": "http_response_and_retained_certificate_der_excluding_tls_overhead", "follow_redirects": False,
            "origin_status": "not_confirmed"}


def probe_tls(plan: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    check = plan.get("tls_check", "tls")
    sni = None if check == "tls-no-sni" else ("probe-" + plan["base_report_canonical_sha256"][:16] + ".example.test"
                                              if check == "tls-random-sni" else plan["business_host"])
    row: dict[str, Any] = {"check": check, "outcome": "failed", "peer_ip": None, "host_header": None,
                           "sni": sni, "port": 443, "method": "TLS",
                           "observed_at": datetime.now(timezone.utc).isoformat(), "tls_verified": False}
    raw, secured, der = None, None, b""
    timeout = min(plan["window"], 15)
    deadline = time.monotonic() + timeout
    # A rounded absolute deadline can subtract to slightly more than the budget.
    try:
        addresses = resolve_public(plan["target"], 443, timeout=min(timeout, deadline - time.monotonic()))
        remaining = min(timeout, deadline - time.monotonic())
        if remaining <= 0:
            raise TimeoutError("resolution_budget_exceeded")
        raw = connect_first(addresses, 443, timeout=remaining, deadline=deadline)
        row["peer_ip"] = str(raw.getpeername()[0])
        remaining = min(timeout, deadline - time.monotonic())
        if remaining <= 0:
            raise TimeoutError("connection_budget_exceeded")
        raw.settimeout(remaining)
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if check != "tls":
            # Chain validation remains mandatory; no host identity claim for comparison SNI.
            context.check_hostname = False
        if (
            callable(getattr(context, "wrap_bio", None))
            and callable(getattr(raw, "sendall", None))
            and callable(getattr(raw, "recv", None))
        ):
            from fxapk.network.active_tls_quic import probe_tls_server_fingerprint

            fp_info, der = probe_tls_server_fingerprint(
                raw,
                sni=sni,
                deadline=deadline,
                max_bytes=plan["max_bytes"],
                check_hostname=check == "tls",
                verify_cert=True,
                alpn_protocols=("h2", "http/1.1"),
                ssl_context=context,
            )
            for fp_key in ("ja4s", "ja4x", "alpn", "tls_version", "cipher_suite", "refusal_shape"):
                if fp_info.get(fp_key) is not None:
                    row[fp_key] = fp_info[fp_key]
            row["consumed_bytes"] = int(fp_info.get("consumed_bytes") or 0)
            if fp_info.get("handshake_ok") is not True:
                row["error_type"] = str(fp_info.get("error_type") or "SSLError")
                return row, b""
            certificate: Any = fp_info.get("peer_cert") or {}
        else:
            secured = context.wrap_socket(raw, server_hostname=sni)
            der = secured.getpeercert(binary_form=True) or b""
            if not der or len(der) > plan["max_bytes"]:
                raise ValueError("certificate_missing_or_budget_exceeded")
            certificate = secured.getpeercert() or {}
            sel_alpn = getattr(secured, "selected_alpn_protocol", None)
            if callable(sel_alpn) and isinstance(alpn := sel_alpn(), str) and alpn:
                row["alpn"] = alpn
            ver_fn = getattr(secured, "version", None)
            if callable(ver_fn) and isinstance(tls_ver := ver_fn(), str) and tls_ver:
                row["tls_version"] = tls_ver
        sans = sorted({value.lower().rstrip(".") for kind, value in certificate.get("subjectAltName", []) if kind == "DNS" and isinstance(value, str)})
        from fxapk.core.origin_check import is_shared_cdn_or_platform_cert, parse_leaf_certificate_der

        cert_info = parse_leaf_certificate_der(der)
        if not sans and isinstance(cert_info.get("certificate_san"), list):
            sans = list(cert_info["certificate_san"])
        host = plan["business_host"]
        matches = any(host == san or (san.startswith("*.") and host.endswith(san[1:]) and host.count(".") == san.count(".")) for san in sans)
        cert_subj = cert_info.get("certificate_subject")
        cert_org = cert_subj.get("organization") if isinstance(cert_subj, dict) else None
        shared_cert = is_shared_cdn_or_platform_cert(subject_org=cert_org, sans=sans)
        tls_origin_status = (
            "candidate_matched"
            if (check == "tls" and matches and not shared_cert)
            else "not_confirmed"
        )
        for extra_key in ("certificate_subject", "certificate_issuer", "certificate_policy_oids", "ja4x"):
            if extra_key in cert_info and extra_key not in row:
                row[extra_key] = cert_info[extra_key]
        row.update(tls_verified=check == "tls", chain_verified=True, hostname_verified=check == "tls",
                   certificate_sha256=hashlib.sha256(der).hexdigest(), san=sans,
                   origin_status=tls_origin_status,
                   outcome=("tls_binding_observed" if matches else "san_binding_unverified") if check == "tls" else "certificate_selection_observed")
    except (OSError, ValueError) as exc:
        row["error_type"] = type(exc).__name__
        der = b""
    finally:
        if secured is not None:
            secured.close()
        elif raw is not None:
            raw.close()
    return row, der


def probe_quic(plan: dict[str, Any]) -> dict[str, Any]:
    """Run one bounded single-packet QUIC v1 Initial probe (authorized-active only)."""
    from fxapk.network.active_tls_quic import probe_quic_server_fingerprint

    timeout = min(plan["window"], 15)
    return probe_quic_server_fingerprint(
        target=plan["target"],
        sni=plan["business_host"],
        port=int(plan.get("port") or 443),
        deadline=time.monotonic() + timeout,
        max_bytes=int(plan["max_bytes"]),
    )


_PEER_SNI_REFUSAL_KINDS = frozenset({
    "tls_alert", "tcp_rst", "eof", "cert_verification_failed", "ssl_error",
})


def evaluate_sni_differential(
    target_row: Mapping[str, Any], random_row: Mapping[str, Any]
) -> dict[str, Any]:
    """Deterministically compare target SNI vs pseudo-random SNI on the same peer IP (tls family)."""
    refusal = random_row.get("refusal_shape")
    out: dict[str, Any] = {
        "differential_observed": False,
        "basis": "none",
        "random_sni_outcome": random_row.get("outcome"),
        "random_sni_refusal_shape": refusal if isinstance(refusal, Mapping) else None,
    }
    if target_row.get("tls_verified") is not True or target_row.get("origin_status") != "candidate_matched":
        return out
    target_ip = target_row.get("peer_ip")
    if not isinstance(target_ip, str) or not target_ip or random_row.get("peer_ip") != target_ip:
        return out
    if isinstance(refusal, Mapping) and refusal.get("kind") in _PEER_SNI_REFUSAL_KINDS:
        out.update(differential_observed=True, basis=f"refusal:{refusal['kind']}")
        return out
    for field, basis in (("certificate_sha256", "certificate_changed"), ("ja4x", "ja4x_changed"), ("ja4s", "ja4s_changed")):
        a, b = str(target_row.get(field) or ""), str(random_row.get(field) or "")
        if a and b and a != b:
            out.update(differential_observed=True, basis=basis)
            return out
    return out


_ORIGIN_STATUS_RANK = {"not_confirmed": 0, "mismatch": 1, "candidate_matched": 2, "confirmed": 3}


def _signal_families(signals: Any) -> set[str]:
    families: set[str] = set()
    if not isinstance(signals, (list, tuple, set)):
        return families
    for raw in signals:
        sig = str(raw or "")
        if sig.startswith("body_") or sig in {"header_etag_match", "header_last_modified_match"}:
            families.add("body")
        elif sig.startswith(("tls_", "quic_")):
            families.add("tls")
        elif sig.startswith(("header_", "host_compare_")):
            families.add("header_or_host")
    return families


def _confirmed_origin_peers(rows: list[dict[str, Any]]) -> list[str | None]:
    """Return distinct candidate peer IPs confirmed strictly by same-peer evidence."""
    if any(
        isinstance(r.get("reasons"), list) and "candidate_is_cdn_edge" in r["reasons"]
        for r in rows
    ):
        return []
    confirmed: list[str | None] = []
    seen_none = False
    seen_ips: set[str] = set()

    def _add(peer: str | None) -> None:
        nonlocal seen_none
        if peer is None:
            if not seen_none:
                seen_none = True
                confirmed.append(None)
        elif peer not in seen_ips:
            seen_ips.add(peer)
            confirmed.append(peer)

    resource_rows = [r for r in rows if r.get("check") == "resource"]
    for r in resource_rows:
        if r.get("origin_status") == "confirmed":
            _add(_row_candidate_peer_ip(r))
    matched_resource_rows = [
        r
        for r in resource_rows
        if r.get("origin_status") == "candidate_matched"
        and r.get("outcome") == "resource_bytes_match"
    ]
    for peer in list(dict.fromkeys(_row_candidate_peer_ip(r) for r in matched_resource_rows)):
        combined_families: set[str] = set()
        for r in matched_resource_rows:
            if _row_candidate_peer_ip(r) != peer:
                continue
            combined_families.update(_signal_families(r.get("matched_signals")))
            if r.get("outcome") == "resource_bytes_match":
                combined_families.add("body")
        other_positive = False
        for r in rows:
            if r.get("check") == "resource":
                continue
            if r.get("origin_status") not in {"candidate_matched", "confirmed"}:
                continue
            # Require strict same-peer match so a TLS match on IP A cannot confirm a body match on IP B
            # (peer-less synthetic rows only corroborate other peer-less rows).
            if _row_candidate_peer_ip(r) != peer:
                continue
            other_positive = True
            fams = _signal_families(r.get("matched_signals"))
            if not fams and (str(r.get("check") or "").startswith("tls") or r.get("check") == "quic"):
                fams.add("tls")
            elif not fams and r.get("check") == "host-compare":
                fams.add("header_or_host")
            combined_families.update(fams)
        if other_positive and "body" in combined_families and len(combined_families) >= 2:
            _add(peer)
    return confirmed


def aggregate_origin_status(rows: list[dict[str, Any]]) -> str:
    """Combine check-level origin statuses; require independent-IP ``resource`` for confirmed.

    Same-IP checks (``tls`` + ``host-compare``) never verify an independent reference IP
    vs candidate IP and cap at ``candidate_matched``. Any ``candidate_is_cdn_edge``
    observation caps the overall result at ``not_confirmed``. Corroboration across
    ``resource`` and another check requires at least two distinct signal families on
    the **same** candidate peer IP (never double-counting TLS alone or combining
    different peers), and a single unambiguous confirmed peer IP.
    """
    if any(
        isinstance(r.get("reasons"), list) and "candidate_is_cdn_edge" in r["reasons"]
        for r in rows
    ):
        return "not_confirmed"
    if len(_confirmed_origin_peers(rows)) == 1:
        return "confirmed"
    best = "not_confirmed"
    for row in rows:
        st = str(row.get("origin_status") or "not_confirmed")
        if st == "confirmed":
            st = "candidate_matched"
        if _ORIGIN_STATUS_RANK.get(st, 0) > _ORIGIN_STATUS_RANK.get(best, 0):
            best = st
    return best


def _row_candidate_peer_ip(row: Mapping[str, Any]) -> str | None:
    """Return the candidate peer IP for a check row (preferring explicit candidate/business request)."""
    reqs = row.get("requests")
    if isinstance(reqs, list):
        for target_label in ("candidate", "business"):
            cand = next(
                (
                    q.get("peer_ip")
                    for q in reqs
                    if isinstance(q, Mapping) and q.get("label") == target_label
                    and isinstance(q.get("peer_ip"), str) and q["peer_ip"]
                ),
                None,
            )
            if cand:
                return cand
    raw = row.get("peer_ip")
    return raw if isinstance(raw, str) and raw else None


def run_plan(plan: dict[str, Any], out: Path, report: dict, *, authorized: bool = False,
             ownership_material: bytes = b"", ownership_key: bytes = b"",
             binding_material: bytes = b"", binding_key: bytes = b"") -> Path:
    from fxapk.core.probe_checks import run_http_check
    from fxapk.core.tls_bindings import verify_tls_bindings

    if authorized is not True:
        raise ValueError("explicit_authorized_active_required")
    expected = build_plan(report, **{k: plan[k] for k in (
        "target", "business_host", "allow", "checks", "max_requests", "max_bytes", "window",
        "url", "resource_url", "object_url", "follow_edges", "max_objects")})
    if plan != expected:
        raise ValueError("plan_changed")
    _retained_active_files(report)  # Validate existing receipts before any new target traffic.
    directory = out / ("origin-check-" + uuid4().hex)
    directory.mkdir(parents=True, exist_ok=False)
    result = deepcopy(report)
    budget = {"bytes": plan["max_bytes"], "requests": plan["max_requests"], "deadline": time.monotonic() + plan["window"]}
    files = {}
    executed_rows: list[dict[str, Any]] = []
    for check in plan["checks"]:
        row: dict[str, Any] = {"check": check, "outcome": "skipped_not_allowed", "origin_status": "not_confirmed"}
        if check.startswith("tls"):
            der = b""
            remaining = budget["deadline"] - time.monotonic()
            if remaining <= 0 or budget["bytes"] <= 0 or budget["requests"] <= 0:
                row["outcome"] = "skipped_budget_exhausted"
            elif plan["target"] in plan["allow"]:
                budget["requests"] -= 1
                row, der = probe_tls({**plan, "tls_check": check, "window": remaining, "max_bytes": budget["bytes"]})
                budget["bytes"] -= max(len(der), int(row.get("consumed_bytes") or 0))
            row["certificate_ownership"] = verify_certificate_ownership(
                ownership_material, ownership_key, row.get("certificate_sha256", ""), plan["business_host"]) if check == "tls" else {"status": "unknown"}
            if der:
                row["certificate_der_base64"] = base64.b64encode(der).decode("ascii")
            row["independent_tls_bindings"] = verify_tls_bindings(binding_material, binding_key,
                row.get("peer_ip", ""), row.get("certificate_sha256", ""), row.get("observed_at", ""))
            if check == "tls-random-sni":
                prior_tls = next((r for r in executed_rows if r.get("check") == "tls"), None)
                if prior_tls is not None:
                    diff = evaluate_sni_differential(prior_tls, row)
                    row["sni_differential"] = diff
                    if diff["differential_observed"] is True:
                        row["origin_status"] = "candidate_matched"
                        row["matched_signals"] = sorted({*(row.get("matched_signals") or []), "tls_sni_differential_observed"})
        elif check == "quic":
            remaining = budget["deadline"] - time.monotonic()
            if remaining <= 0 or budget["bytes"] <= 0 or budget["requests"] <= 0:
                row["outcome"] = "skipped_budget_exhausted"
            elif plan["target"] in plan["allow"]:
                budget["requests"] -= 1
                row = probe_quic({**plan, "window": remaining, "max_bytes": budget["bytes"]})
                budget["bytes"] -= int(row.get("consumed_bytes") or 0)
        else:
            row = run_http_check(check, plan, budget)
        executed_rows.append(row)
        files[f"{check}.json"] = _append_observation(result, plan["target"], row)
    confirmed_peers = _confirmed_origin_peers(executed_rows)
    overall_origin_status = aggregate_origin_status(executed_rows)
    if overall_origin_status == "confirmed" and len(confirmed_peers) == 1:
        confirmed_peer = confirmed_peers[0]
        peer_ip = confirmed_peer or plan["target"]
        matched_signals = sorted({
            sig
            for r in executed_rows
            if r.get("origin_status") in {"candidate_matched", "confirmed"}
            and (
                _row_candidate_peer_ip(r) == confirmed_peer
                if confirmed_peer is not None
                else _row_candidate_peer_ip(r) in (None, peer_ip)
            )
            for sig in (r.get("matched_signals") or [])
        })
        for ep in result.get("endpoints", []):
            if ep.get("kind") == "domain" and str(ep.get("value") or "").lower().rstrip(".") == plan["business_host"]:
                ep.setdefault("enrichment", {})["origin"] = {
                    "ip": peer_ip,
                    "ips": [peer_ip],
                    "status": "confirmed",
                    "confirmed": True,
                    "matched_signals": matched_signals,
                }
    _refresh_active_views(result)
    # ★网络模式痕迹要如实：run_plan 走到这里已在授权档向目标发起过请求（authorized 门在入口），
    #   归档报告不能再声称全程被动；corpus 与 jsonl 把 mode 当可信度/可复现性依据在读。
    #   只改归档副本 result，调用方传入的 report 不变。
    meta = result.get("meta")
    if isinstance(meta, dict):
        meta["mode"] = ANALYSIS_MODE_AUTHORIZED_ACTIVE
    archived_plan = {**plan, "origin_status": overall_origin_status}
    files.update({"plan.json": json.dumps(archived_plan, sort_keys=True).encode(),
                  "report.json": json.dumps(result, ensure_ascii=False, sort_keys=True).encode()})
    files.update(_retained_active_files(result))
    if ownership_material:
        files["certificate-ownership.json"] = ownership_material
    if ownership_key:
        files["ownership-trust-anchor.pem"] = ownership_key
    if binding_material:
        files["tls-bindings.json"] = binding_material
    if binding_key:
        files["bindings-trust-anchor.pem"] = binding_key
    for name, data in sorted(files.items()):
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        if not atomic_create_bytes(directory / name, data):
            raise OSError("archive_file_exists")
    manifest = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())}
    atomic_create_bytes(directory / "SHA256.json", json.dumps(manifest, sort_keys=True).encode())
    return directory / f"{plan['checks'][0]}.json"


def _append_observation(result: dict, target: str, row: dict) -> bytes:
    encoded = json.dumps(row, sort_keys=True, ensure_ascii=True).encode()
    observation_sha = hashlib.sha256(encoded).hexdigest()
    relative = f"active_observations/{observation_sha}.json"
    # Bind every derived row to the exact archived receipt and retain all earlier checks.
    for endpoint in result.get("endpoints", []):
        if endpoint.get("value") != target:
            continue
        observation = {**row, "observation_sha256": observation_sha, "locator": {"stored_path": relative}}
        prior = endpoint.setdefault("enrichment", {}).get("active_observation", [])
        endpoint["enrichment"]["active_observation"] = sorted(
            [r for r in prior if isinstance(r, dict)] + [observation], key=lambda r: json.dumps(r, sort_keys=True))
        endpoint.setdefault("evidences", []).append(_to_jsonable(Evidence(
            source="active-probe", location=f"probe-target:{observation_sha}", snippet=row["outcome"],
            scope=EvidenceScope.CASE_EVIDENCE,
            observed_at=datetime.fromisoformat(row["observed_at"].replace("Z", "+00:00")).timestamp() if row.get("observed_at") else None,
            provenance={"artifact_sha256": observation_sha, "certificate_sha256": row.get("certificate_sha256")},
            locator={"stored_path": relative})))
    return encoded


def _retained_active_files(report: dict) -> dict[str, bytes]:
    """Keep earlier content-addressed active receipts valid in successive projections."""
    files = {}
    for endpoint in report.get("endpoints", []):
        for row in endpoint.get("enrichment", {}).get("active_observation", []):
            if not isinstance(row, dict):
                continue
            sha = row.get("observation_sha256")
            if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
                continue
            raw = {k: v for k, v in row.items() if k not in {"observation_sha256", "locator"}}
            data = json.dumps(raw, sort_keys=True, ensure_ascii=True).encode()
            if hashlib.sha256(data).hexdigest() != sha:
                raise ValueError("prior_active_receipt_hash_mismatch")
            files[f"active_observations/{sha}.json"] = data
            for material in [row, *row.get("requests", [])]:
                for field, hash_field, folder, extension in (
                    ("certificate_der_base64", "certificate_sha256", "certificates", "der"),
                    ("body_base64", "body_sha256", "bodies", "body"),
                ):
                    encoded = material.get(field)
                    if not isinstance(encoded, str):
                        continue
                    if len(encoded) > 3 * 1024 * 1024:
                        raise ValueError("prior_material_budget_exceeded")
                    raw = base64.b64decode(encoded, validate=True)
                    digest = hashlib.sha256(raw).hexdigest()
                    if digest != material.get(hash_field):
                        raise ValueError("prior_material_hash_mismatch")
                    files[f"{folder}/{digest}.{extension}"] = raw
    return files


def _refresh_active_views(result: dict) -> None:
    from fxapk.attribution.assemble import build_network_attribution
    from fxapk.core.report_io import report_from_dict

    typed = report_from_dict(result)
    view = build_network_attribution(typed.endpoints, artifact_id=str(typed.meta.get("sample_sha256") or typed.package_name), phase="probe-target")
    meta = result.setdefault("meta", {})
    if view is not None:
        meta["network_attribution"] = view
    closure = meta.get("closure")
    if not isinstance(closure, dict):
        return
    by_value = {endpoint.value: endpoint for endpoint in typed.endpoints}
    for target in closure.get("targets", []):
        value = target.get("value") if isinstance(target, dict) else None
        endpoint = by_value.get(value) if isinstance(value, str) else None
        if endpoint is None:
            continue
        refs = sorted({e.location for e in endpoint.evidences if e.source == "active-probe" and e.scope is EvidenceScope.CASE_EVIDENCE})
        layer = target.get("layers", {}).get("request_target")
        if refs and isinstance(layer, dict):
            layer.setdefault("evidence", {})["active_evidence"] = refs
    meta["closure"] = closure
