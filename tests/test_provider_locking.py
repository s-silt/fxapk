"""Offline local suffix label -> PUBLIC_CDN context / edge_provider candidate."""
from __future__ import annotations

import io
import json
import socket
from typing import Any

import pytest

from fxapk.attribution.models import AttributionEvidence
from fxapk.attribution.roles import (
    InfrastructureRole,
    RoleClassifier,
    RoleFeature,
    RoleSignal,
    public_cdn_suffix_feature,
)
from fxapk.core import provider_review, tld_policy
from fxapk.network import NetworkEntity

_RULES = (
    tld_policy._SnapshotSuffixRule("edge.test", "SyntheticEdge", "cdn", "synthetic-edge", ()),
    tld_policy._SnapshotSuffixRule("store.test", "SyntheticStore", "object_storage", "synthetic-store", ()),
)


@pytest.fixture(autouse=True)
def _offline_registry(monkeypatch):
    calls: list[str] = []
    real = tld_policy.provider_suffix_label

    def counting(host):
        calls.append(host)
        return real(host)

    def no_network(*_a, **_k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(tld_policy, "_load_provider_suffix_tables", lambda: (_RULES, ()))
    monkeypatch.setattr(tld_policy, "provider_suffix_label", counting)
    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname"):
        monkeypatch.setattr(socket, name, no_network)
    return calls


def _dom(value: str) -> NetworkEntity:
    return NetworkEntity("DOMAIN", value)


def _ev(target, signal: RoleSignal) -> RoleFeature:
    return RoleFeature(signal=signal, evidence=AttributionEvidence(
        id=f"syn-{signal.value}", source="synthetic", type="t", target=target,
        value=True, confidence=0.9))


@pytest.mark.parametrize("host", ["edge.test", "xedge.test", "a.edge.test.invalid", "a..edge.test",
                                  "a.store.test", "a.unknown.invalid"])
def test_boundary_no_match(host):
    assert public_cdn_suffix_feature(_dom(host)) is None


def test_feature_is_context_only_and_blocks_origin():
    target = _dom("App.Edge.Test.")
    feature = public_cdn_suffix_feature(target)
    assert feature is not None and feature.signal is RoleSignal.PUBLIC_CDN
    assert feature.evidence.timestamp is None and feature.evidence.raw_reference is None
    assert "SyntheticEdge" not in json.dumps(feature.to_dict())
    assert public_cdn_suffix_feature(NetworkEntity("IP", "192.0.2.1")) is None
    origin_signals = [RoleSignal.BUSINESS_API, RoleSignal.STABLE_IP, RoleSignal.HISTORICAL_DNS,
                      RoleSignal.BUSINESS_CERTIFICATE, RoleSignal.LOGIN_ENDPOINT]
    out = {a.role: a for a in RoleClassifier().assess(
        target, [feature, *(_ev(target, s) for s in origin_signals)])}
    assert not out[InfrastructureRole.ORIGIN_CANDIDATE].eligible
    assert out[InfrastructureRole.ORIGIN_CANDIDATE].negative_signals == (RoleSignal.PUBLIC_CDN,)
    assert not out[InfrastructureRole.EDGE_CANDIDATE].eligible
    assert not out[InfrastructureRole.CLOAKING_EDGE_NODE].eligible
    assert out[InfrastructureRole.EDGE_CANDIDATE].context_signals == (RoleSignal.PUBLIC_CDN,)


def _edge(row):
    return next(r for r in row["roles"] if r["role"] == "edge_provider")


def test_projection_partial_candidate_masked_and_capped(_offline_registry):
    targets = [{"kind": "domain", "value": "t1.edge.test"},
               {"kind": "domain", "value": "t2.unknown.invalid"},
               {"kind": "domain", "value": "bad..edge.test"},
               {"kind": "url", "value": "https://t3.edge.test/"},
               {"kind": "domain", "value": "t4.edge.test"}]
    plan = provider_review.build_provider_review_plan(targets, max_targets=4)
    assert len(_offline_registry) == 3  # cap: target 5 never read; url not looked up
    rows = plan["targets"]
    assert _edge(rows[0])["verification_status"] == "candidate_requires_review"
    assert _edge(rows[0])["existing_layer_status"] == "partial"
    assert _edge(rows[0])["verified"] is False
    for row in rows[1:]:
        assert _edge(row)["verification_status"] == "unresolved"
    op = next(r for r in rows[0]["roles"] if r["role"] == "service_operator")
    assert op["verification_status"] == "unresolved"
    assert plan["network_requests"] == 0 and plan["operator_identity_asserted"] is False
    assert plan["source_worklist"]["network_requests"] == 0
    assert all(i["automatic_query"] is False for i in plan["source_worklist"]["items"])
    dumped = json.dumps(plan)
    for leak in ("edge.test", "SyntheticEdge", "synthetic-edge", "unknown.invalid"):
        assert leak not in dumped
    raw = provider_review.project_provider_review(targets[:1], evidence_values="raw")
    assert _edge(raw["targets"][0])["candidate_entities"] == ["SyntheticEdge"]


class _FakeResource:
    """In-memory importlib Resource; records every requested read size."""

    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.reads: list[int] = []

    def __truediv__(self, _part: str) -> _FakeResource:
        return self

    def open(self, mode: str = "rb") -> io.BytesIO:
        assert mode == "rb"
        fake = self

        class _Reader(io.BytesIO):
            def read(self, size: int | None = -1) -> bytes:
                fake.reads.append(-1 if size is None else size)
                return super().read(size)

        return _Reader(self.payload)


def test_bounded_rule_read_rejects_oversized_without_parse(
        monkeypatch: pytest.MonkeyPatch, _offline_registry: list[str]) -> None:
    yaml = pytest.importorskip("yaml")
    limit = tld_policy._MAX_RULE_BYTES
    resource = _FakeResource(b"x" * (limit * 2))

    def no_parse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("YAML parse attempted")

    monkeypatch.setattr(tld_policy.importlib.resources, "files", lambda _pkg: resource)
    monkeypatch.setattr(yaml, "safe_load", no_parse)
    assert tld_policy._load_bounded_rule_yaml("synthetic.yaml") == {}
    assert resource.reads == [limit + 1]
    assert _offline_registry == []
