from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any

from fxapk.core.models import Endpoint, Evidence
from fxapk.dynamic import pcap_ingest
from fxapk.dynamic.capture_provenance import scoped_event_refs

ReviewWindows = dict[tuple[str, str], list[dict[str, Any]]]


def bind_verified_windows(endpoints: Sequence[Endpoint], verified: ReviewWindows) -> None:
    for endpoint in endpoints:
        runtime = endpoint.enrichment.get("runtime")
        if not isinstance(runtime, dict) or not runtime.get("review_flows"):
            continue
        matches = []
        omitted = runtime["review_flows_omitted"]
        for flow in runtime["review_flows"]:
            key = (flow["source"], f"{flow['proto']}/{flow['ip']}:{flow['port']}")
            windows = verified.get(key, [])
            if endpoint.kind == "domain":
                windows = [row for row in windows if endpoint.value in row["sni"]]
            if not windows:
                matches.append(flow)
            else:
                matches.extend({**flow, **row, "same_connection": True} for row in windows)
        runtime["review_flows"] = matches[:128]
        runtime["review_flows_omitted"] = omitted + max(0, len(matches) - 128)


def flow_payload_epochs(flow: Any) -> list[tuple[int, float, float]]:
    """提取单条 ``Flow`` 的纯载荷 ``(conn_gen, first_ts, last_ts)`` 列表；仅对无载荷时间戳的合成测试 Flow 回退。"""
    raw_epochs = getattr(flow, "payload_epochs", None)
    if isinstance(raw_epochs, list) and raw_epochs:
        return [(int(g), float(eft), float(elt)) for g, eft, elt in raw_epochs]
    p_ft = float(getattr(flow, "payload_first_ts", 0.0) or 0.0)
    p_lt = float(getattr(flow, "payload_last_ts", 0.0) or 0.0)
    if p_ft > 0.0 or p_lt > 0.0:
        return [(0, p_ft, p_lt)]
    if bool(getattr(flow, "epochs_overflow", False)):
        return []
    return [(0, float(getattr(flow, "first_ts", 0.0) or 0.0), float(getattr(flow, "last_ts", 0.0) or 0.0))]


def mark_modified(endpoints: Sequence[Endpoint], contacts: Collection[str], modified: str) -> None:
    for endpoint in endpoints:
        runtime_enrichment = endpoint.enrichment.setdefault("runtime", {})
        if isinstance(runtime_enrichment, dict):
            runtime_enrichment["variant"] = "modified-runtime"
        for evidence in endpoint.evidences:
            if evidence.source in contacts:
                evidence.source = modified


def annotate(runtime: dict[str, Any],
             matched_by_source: list[tuple[str, list[pcap_ingest.RemoteEndpoint], Mapping[str, Any]]]) -> None:
    from fxapk.dynamic.runtime_evidence import AttributionVerdict, verdict_for_endpoint

    review_flows = []
    omitted = 0
    for label, hits, attrs in matched_by_source:
        verdict_attrs = attrs if isinstance(attrs, dict) else dict(attrs)
        for remote in hits:
            attr = attrs.get(f"{remote.proto}/{remote.ip}:{remote.port}")
            if not isinstance(attr, dict) or type(attr.get("uid")) is not int:
                continue
            if len(review_flows) == 128:
                omitted += 1
                continue
            verdict = verdict_for_endpoint(verdict_attrs, remote.proto, remote.ip, remote.port)
            review_flows.append({
                "source": label, "ip": remote.ip, "port": remote.port, "proto": remote.proto,
                "uid": attr["uid"], "attributed": verdict is AttributionVerdict.TARGET,
                "sni": sorted(getattr(remote, "sni", set())), "same_connection": False,
                "first_ts": getattr(remote, "first_ts", None), "last_ts": getattr(remote, "last_ts", None),
                "out_payload": getattr(remote, "out_bytes", 0) > 0,
                "in_payload": getattr(remote, "in_bytes", 0) > 0,
            })
    if review_flows:
        runtime["review_flows"] = review_flows
        runtime["review_flows_omitted"] = omitted


def record(verified_windows: ReviewWindows, label: str, ep_key: str,
           windows: list[tuple[float, float]], lport: int, gen: int, sni: set[str]) -> None:
    verified_windows.setdefault((label, ep_key), []).append({
        "first_ts": min(t[0] for t in windows), "last_ts": max(t[1] for t in windows),
        "local_port": lport, "generation": gen,
        "sni": sorted(sni),
    })


def bridge_refs(hint: str, events: list[dict[str, Any]] | None, source: str) -> list[Evidence]:
    value = f"JSBridge:{hint}"
    refs = scoped_event_refs(events, source=source,
                             location="runtime", snippet=f"运行时暴露/调用：{hint}")
    for ref, event in zip(refs, events or []):
        if event.get("event") in ("call", "register") and ref.provenance.get("artifact_sha256"):
            from fxapk.core.runtime_links import bridge_binding

            kind = event["event"]
            ref.provenance["bridge_event"] = kind
            ref.provenance["bridge_binding"] = bridge_binding(value, vars(ref), kind)
    return refs
