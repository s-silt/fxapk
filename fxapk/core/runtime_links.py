from __future__ import annotations

from datetime import datetime
from math import isfinite
from typing import Any, NamedTuple

from fxapk.core.integrity import sha256_canonical_json as digest
from fxapk.core.method_links import mapping, rows
from fxapk.core.models import Report

Row = dict[str, Any]


class BusinessWindow(NamedTuple):
    round_name: str
    variant: str
    source: str
    start: float
    end: float


def _timestamp(value: object) -> float | None:
    if type(value) in (int, float) and isinstance(value, (int, float)) and 0 < value < 253402300800 and isfinite(value):
        return float(value)
    if isinstance(value, str):
        try:
            time = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return time.timestamp() if time.tzinfo else None
        except (OSError, ValueError, OverflowError):
            return None
    return None


def field_binding(binding: Row, link: Row) -> str:
    return digest([binding.get(k) for k in ("capture_ref", "artifact_sha256", "field_path", "value")]
                  + [{k: v for k, v in link.items() if k != "binding"}])


def bridge_binding(value: str, ref: Row, kind: str) -> str:
    origin = mapping(ref.get("provenance"))
    return digest([value, kind, origin.get("artifact_sha256"), origin.get("capture_context"),
                   ref.get("observed_at"), ref.get("locator"), ref.get("location")])


def _flow_matches(flow: Row, endpoint: Row, link: Row) -> bool:
    ip, port = flow.get("ip"), flow.get("port")
    target = endpoint.get("value")
    if not isinstance(ip, str) or type(port) is not int or not 1 <= port <= 65535:
        return False
    if endpoint.get("kind") == "ip":
        if ip != target:
            return False
    elif endpoint.get("kind") == "domain":
        if not isinstance(flow.get("sni"), list) or target not in flow["sni"]:
            return False
    else:
        return False
    if not link:
        return True
    if link.get("port") != port or (link.get("peer_ip") and link["peer_ip"] != ip):
        return False
    if link.get("protocol") not in (flow.get("proto"), "http", "https"):
        return False
    if link.get("protocol") in ("http", "https") and flow.get("proto") != "tcp":
        return False
    when = _timestamp(link.get("observed_at"))
    start, end = _timestamp(flow.get("first_ts")), _timestamp(flow.get("last_ts"))
    return bool(when and start and end and start <= when <= end)


class RuntimeReview:
    def __init__(self, report: Row) -> None:
        self.meta = meta = mapping(report.get("meta"))
        self.sample = meta.get("sample_sha256")
        self.package = report["package_name"] if isinstance(report.get("package_name"), str) else ""
        self.artifacts: dict[tuple, list[Row]] = {}
        self.network: dict[str, list[Row]] = {}
        self.rounds: dict[str, Row] = {}
        self.quality: Row = {}
        for artifact in rows(meta.get("remote_config_artifacts")):
            if not artifact.get("decoded"):
                continue
            for field in rows(artifact.get("fields")):
                key = (artifact.get("sha256"), field.get("path"), field.get("value"))
                if all(isinstance(k, str) and k for k in key):
                    self.artifacts.setdefault(key, []).append(artifact)
        entries = rows(meta.get("runtime_observations"))
        overflow = meta.get("runtime_observation_overflow")
        self.truncated = bool(meta.get("runtime_observations_truncated"))
        affected = mapping(overflow).get("affected_targets")
        self.overflow = len(entries) > 12000 or self.truncated or (bool(overflow) and not isinstance(affected, list))
        self.affected = {
            (str(key[0]), str(key[1])) for key in (affected if isinstance(affected, list) else [])
            if isinstance(key, (list, tuple)) and len(key) == 2
        }
        for entry in entries[:12000]:
            if isinstance(entry.get("value"), str):
                self.network.setdefault(entry["value"], []).append(entry)
        records = rows(meta.get("capture_rounds"))
        if not records and not meta.get("capture_quality") and not meta.get("runtime_capture_quality"):
            return
        from fxapk.core.closure.gates import _capture_meta, evaluate_capture_quality

        inputs = _capture_meta(Report(self.package, meta, [], [], [], []))
        for strict, key in ((False, "default"), (True, "strict")):
            quality = evaluate_capture_quality(inputs, strict_unmodified_closure=strict)
            self.quality[key] = quality.get("dynamic_status")
            self.quality[key + "_rounds"] = quality.get("proof_round_refs", [])
        for i, r in enumerate(records, 1):
            ref = "capture:" + str(r.get("runtime_report_sha256"))
            if ref in self.rounds:
                self.rounds[ref] = {}
                continue
            if not (r.get("sample_sha256") == r.get("original_sample_sha256") == self.sample
                    and self.sample and r.get("identity_which") in ("original", "wrapper")
                    and r.get("status") == r.get("merge_status") == "done"
                    and r.get("artifact_verified") is True and r.get("package_matches") is True
                    and r.get("runtime_variant") in ("original-runtime", "modified-runtime")
                    and mapping(r.get("quality_after_merge")).get("capture_apk_identity_which") != "unknown"):
                continue
            self.rounds[ref] = {**r, "round": f"round-{i}"}

    def contains(self, value: str) -> bool:
        return value in self.network or digest(value) in mapping(mapping(
            mapping(self.meta.get("jadx_judgment_ledger")).get("lead_references")).get("entries"))

    def _fields(self, endpoint: Row, gaps: set[str], conflicts: set[str]) -> list[Row]:
        found = []
        bindings = rows(mapping(endpoint.get("enrichment")).get("config_runtime_bindings"))
        for binding in bindings[:128]:
            key = (binding.get("artifact_sha256"), binding.get("field_path"), binding.get("value"))
            if not all(isinstance(k, str) for k in key) or key not in self.artifacts or key[2] != endpoint.get("value"):
                conflicts.add("field_unbound")
                continue
            for link in rows(binding.get("correlations"))[:128]:
                ref = str(link.get("capture_ref", ""))
                record = self.rounds.get(ref, {})
                if link.get("consumption") != "verified" or link.get("gaps"):
                    gaps.add("origin_missing")
                elif not (record and binding.get("capture_ref") == ref and link.get("sample_sha256") == self.sample
                          and link.get("runtime_variant") == record["runtime_variant"]
                          and link.get("target_attributed") is True and link.get("binding") == field_binding(binding, link)):
                    conflicts.add("field_scope_mismatch")
                else:
                    found.append({**link, "field_path": key[1], "artifact_sha256": key[0]})
        if len(bindings) > 128 or any(len(rows(r.get("correlations"))) > 128 for r in bindings[:128]):
            gaps.add("binding_limit")
        return found

    def resolve(self, value: str, endpoint: Row, refs: list[Row], gaps: set[str],
                *, windows: list[BusinessWindow] | None = None,
                ) -> tuple[Row, list[Row], set[str]]:
        facts = dict(consumed=False, contacted=False, bidirectional=False, bridge_registered=False, bridge_called=False)
        events: list[Row] = []
        conflicts: set[str] = set()
        affected = (endpoint.get("kind"), value) in self.affected
        if self.overflow or affected:
            gaps.add("runtime_limit")
        if not refs:
            return facts, events, conflicts
        if value.startswith("JSBridge:"):
            for ref in refs:
                origin = mapping(ref.get("provenance"))
                ctx = mapping(origin.get("capture_context"))
                kind = origin.get("bridge_event")
                if kind not in ("call", "register"):
                    continue
                cap = "capture:" + str(origin.get("artifact_sha256"))
                rec = self.rounds.get(cap)
                if not (rec and str(ref.get("location")).startswith(cap + "::")
                        and self.package and ctx.get("package") == self.package and ctx.get("sample_sha256") == self.sample
                        and type(ctx.get("uid")) is int and ctx["uid"] == rec.get("target_uid")
                        and not origin.get("capture_gaps") and _timestamp(ref.get("observed_at"))
                        and origin.get("bridge_binding") == bridge_binding(value, ref, kind)):
                    conflicts.add("bridge_scope_mismatch")
                    continue
                facts["bridge_called" if kind == "call" else "bridge_registered"] = True
                if len(events) < 128:
                    events.append({"kind": kind, "round": rec["round"], "variant": rec["runtime_variant"],
                                   "capture_ref": cap, "pointer": mapping(ref.get("locator")).get("json_pointer")})
            if not facts["bridge_called"]:
                gaps.add("bridge_call_missing")
            return facts, events, conflicts
        links = self._fields(endpoint, gaps, conflicts)
        facts["consumed"] = bool(links)
        for link in links:
            events.append({"kind": "consumed", "round": self.rounds[link["capture_ref"]]["round"],
                           "variant": link["runtime_variant"], "capture_ref": link["capture_ref"],
                           "field_path": link["field_path"], "events": link.get("evidence_event_ids")})
        admitted: dict[str, set[str]] = {}
        unlabelled_pcap: set[str] = set()
        for ref in refs:
            location = ref.get("location")
            if isinstance(location, str) and ref.get("source") in (
                "runtime", "runtime-pcap", "runtime-modified", "runtime-ebpf",
            ):
                label = mapping(ref.get("provenance")).get("capture_source", "")
                labels = admitted.setdefault(location, set())
                if isinstance(label, str):
                    labels.add(label)
                    if not label and ref.get("source") in ("runtime-pcap", "runtime-modified"):
                        unlabelled_pcap.add(location)
        observations = self.network.get(value, [])
        enrichment = mapping(endpoint.get("enrichment"))
        rejected = enrichment.get("runtime_observation_conflicts")
        blocked = {ref for ref in rejected if isinstance(ref, str)} if isinstance(rejected, list) else set()
        if observations and (self.truncated or affected):
            observations = []
            conflicts.add("observation_unconfirmed")
        if len(observations) > 128:
            gaps.add("observation_limit")
        for obs in observations[:128]:
            cap = str(obs.get("capture_ref") or "")
            if cap in blocked:
                conflicts.add("observation_conflict")
                continue
            rec = self.rounds.get(cap)
            rt = mapping(obs.get("runtime"))
            pointers = obs.get("contact_evidence_refs")
            if not (rec and obs.get("eligible") is True and obs.get("kind") == endpoint.get("kind")
                    and rt.get("target_attributed") is True
                    and rt.get("variant", "original-runtime") == rec["runtime_variant"]
                    and isinstance(pointers, list) and any(isinstance(p, str) and p.startswith(cap + "::")
                                                         and p in admitted for p in pointers)):
                conflicts.add("capture_scope_mismatch")
                continue
            evidence = rows(rt.get("review_flows"))
            if len(evidence) > 128 or rt.get("review_flows_omitted"):
                gaps.add("flow_limit")
            sources = set()
            if windows is not None:
                for pointer in pointers:
                    if isinstance(pointer, str) and pointer.startswith(cap + "::"):
                        sources.update(admitted.get(pointer, ()))
                pcap = cap + "::pcap"
                quality = mapping(rec.get("quality_after_merge"))
                if (pcap in pointers and pcap in unlabelled_pcap and sources == {""}
                        and quality.get("floor_parse_status") == "ok"
                        and quality.get("ecapture_parse_status", "absent") == "absent"
                        and all(f.get("source") == "floor" for f in evidence)):
                    sources.add("floor")
            for flow in evidence[:128]:
                start, end = _timestamp(flow.get("first_ts")), _timestamp(flow.get("last_ts"))
                if not (type(flow.get("uid")) is int and flow["uid"] == rec.get("target_uid")
                        and flow.get("attributed") is True and _flow_matches(flow, endpoint, {})
                        and start and end and start <= end):
                    conflicts.add("flow_mismatch")
                    continue
                if links and not any(link["capture_ref"] == cap and _flow_matches(flow, endpoint, link) for link in links):
                    conflicts.add("unrelated_contact")
                    continue
                facts["contacted"] = True
                both = (flow.get("same_connection") is True and flow.get("out_payload") is True
                        and flow.get("in_payload") is True and rec["round"] in self.quality["default_rounds"])
                facts["bidirectional"] |= both
                if both and windows is not None:
                    source = flow.get("source", "")
                    if isinstance(source, str) and source in sources:
                        windows.append(BusinessWindow(rec["round"], rec["runtime_variant"], source, start, end))
                events.append({"kind": "bidirectional" if both else "contact", "round": rec["round"],
                               "variant": rec["runtime_variant"], "capture_ref": cap, "flow": flow})
        if mapping(endpoint.get("enrichment")).get("config_runtime_bindings") and not facts["consumed"]:
            gaps.add("consumption_missing")
        if not facts["bidirectional"]:
            if admitted and gaps.intersection({"runtime_limit", "binding_limit", "observation_limit", "flow_limit"}):
                facts["bidirectional_incomplete"] = True
                gaps.add("bidirectional_incomplete")
            elif observations or links:
                gaps.add("bidirectional_missing")
        return facts, events, conflicts
