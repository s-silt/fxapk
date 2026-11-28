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


_SYNTHETIC_PSL = (
    "// ===BEGIN ICANN DOMAINS===\n"
    "icann.test\n"
    "// ===END ICANN DOMAINS===\n"
    "// ===BEGIN PRIVATE DOMAINS===\n"
    "// synthetic private rules\n"
    "svc.test\n"
    "deep.svc.test\n"
    "*.wild.test\n"
    "!exempt.wild.test\n"
    "!*.invalid-wildcard-exception.test\n"
    "// ===END PRIVATE DOMAINS===\n"
    "after.test\n"
).encode("utf-8")


def test_private_suffix_boundary_exact_wildcard_exception_and_markers(
        monkeypatch: pytest.MonkeyPatch) -> None:
    resource = _FakeResource(_SYNTHETIC_PSL)
    bare_before = frozenset(tld_policy.BARE_STRICT_TLDS)
    url_before = frozenset(tld_policy.URL_HOST_TLDS)
    monkeypatch.setattr(tld_policy.importlib.resources, "files", lambda _pkg: resource)
    tld_policy._load_psl_private_rules.cache_clear()
    try:
        # Exact + longest-label precedence + normalization
        assert tld_policy.private_suffix_boundary("app.svc.test") == ("svc.test", "app.svc.test")
        assert tld_policy.private_suffix_boundary("a.app.svc.test") == ("svc.test", "app.svc.test")
        assert tld_policy.private_suffix_boundary("App.Svc.Test.") == ("svc.test", "app.svc.test")
        assert tld_policy.private_suffix_boundary("svc.test") == ("svc.test", None)
        assert tld_policy.private_suffix_boundary("x.deep.svc.test") == ("deep.svc.test", "x.deep.svc.test")
        # Wildcard
        assert tld_policy.private_suffix_boundary("wild.test") is None
        assert tld_policy.private_suffix_boundary("a.wild.test") == ("a.wild.test", None)
        assert tld_policy.private_suffix_boundary("sub.a.wild.test") == ("a.wild.test", "sub.a.wild.test")
        # Exception overrides wildcard
        assert tld_policy.private_suffix_boundary("exempt.wild.test") == ("wild.test", "exempt.wild.test")
        assert tld_policy.private_suffix_boundary("sub.exempt.wild.test") == ("wild.test", "exempt.wild.test")
        # Outside private markers ignored; malformed host rejected
        assert tld_policy.private_suffix_boundary("a.icann.test") is None
        assert tld_policy.private_suffix_boundary("a.after.test") is None
        assert tld_policy.private_suffix_boundary("bad..svc.test") is None
        assert resource.reads == [tld_policy._MAX_PSL_BYTES + 1]
        assert tld_policy.BARE_STRICT_TLDS == bare_before
        assert tld_policy.URL_HOST_TLDS == url_before
    finally:
        tld_policy._load_psl_private_rules.cache_clear()


def test_private_suffix_boundary_rejects_oversized_and_missing_markers(
        monkeypatch: pytest.MonkeyPatch) -> None:
    limit = tld_policy._MAX_PSL_BYTES
    oversized = _FakeResource(b"a" * (limit + 64))
    monkeypatch.setattr(tld_policy.importlib.resources, "files", lambda _pkg: oversized)
    tld_policy._load_psl_private_rules.cache_clear()
    try:
        assert tld_policy.private_suffix_boundary("app.svc.test") is None
        assert oversized.reads == [limit + 1]
    finally:
        tld_policy._load_psl_private_rules.cache_clear()

    missing_end = _FakeResource(b"// ===BEGIN PRIVATE DOMAINS===\nsvc.test\n")
    monkeypatch.setattr(tld_policy.importlib.resources, "files", lambda _pkg: missing_end)
    tld_policy._load_psl_private_rules.cache_clear()
    try:
        assert tld_policy.private_suffix_boundary("app.svc.test") is None
    finally:
        tld_policy._load_psl_private_rules.cache_clear()


@pytest.mark.parametrize(
    ("host", "expected_suffix", "expected_provider", "expected_role"),
    [
        ("a.b.cloudfront.net", "cloudfront.net", "Amazon CloudFront", "cdn"),  # leak-scan: allow actual-label test proof for pinned cdncheck common.fqdn.amazon CloudFront CDN suffix
        ("app.edgekey.net", "edgekey.net", "Akamai", "cdn"),  # leak-scan: allow actual-label test proof for pinned cdncheck common.fqdn.akamai Akamai edgekey.net CDN suffix
        ("app.akamaiedge.net", "akamaiedge.net", "Akamai", "cdn"),  # leak-scan: allow actual-label test proof for pinned cdncheck common.fqdn.akamai Akamai akamaiedge.net CDN suffix
        ("app.fastly.net", "fastly.net", "Fastly", "cdn"),  # leak-scan: allow actual-label test proof for pinned cdncheck common.fqdn.fastly Fastly CDN suffix
        ("app.edgecastcdn.net", "edgecastcdn.net", "Edgecast", "cdn"),  # leak-scan: allow actual-label test proof for pinned cdncheck common.fqdn.edgecast Edgecast CDN suffix
        ("app.impervadns.net", "impervadns.net", "Imperva", "waf"),  # leak-scan: allow actual-label test proof for pinned cdncheck common.fqdn.incapsula Imperva WAF suffix
    ],
)
def test_selected_cdncheck_provider_is_never_origin(
        monkeypatch: pytest.MonkeyPatch,
        host: str,
        expected_suffix: str,
        expected_provider: str,
        expected_role: str) -> None:
    pytest.importorskip("yaml")
    real_tables = (tld_policy._build_snapshot_rules(), tld_policy._build_private_rules())
    monkeypatch.setattr(tld_policy, "_load_provider_suffix_tables", lambda: real_tables)

    match = tld_policy.provider_suffix_label(host)
    assert match is not None
    assert match.suffix == expected_suffix
    assert match.provider == expected_provider
    assert match.role == expected_role
    assert match.dataset == "cdn_provider_snapshot"
    assert match.tenant_label is None

    # Bare suffix and partial label must not match
    assert tld_policy.provider_suffix_label(expected_suffix) is None
    assert tld_policy.provider_suffix_label(f"not{expected_suffix}") is None

    target = _dom(host)
    feature = public_cdn_suffix_feature(target)
    assert feature is not None and feature.signal is RoleSignal.PUBLIC_CDN
    origin_signals = [RoleSignal.BUSINESS_API, RoleSignal.STABLE_IP, RoleSignal.HISTORICAL_DNS,
                      RoleSignal.BUSINESS_CERTIFICATE, RoleSignal.LOGIN_ENDPOINT]
    out = {a.role: a for a in RoleClassifier().assess(
        target, [feature, *(_ev(target, s) for s in origin_signals)])}
    assert not out[InfrastructureRole.ORIGIN_CANDIDATE].eligible
    assert out[InfrastructureRole.ORIGIN_CANDIDATE].negative_signals == (RoleSignal.PUBLIC_CDN,)
    assert not out[InfrastructureRole.EDGE_CANDIDATE].eligible


def test_cloudfront_private_resolver_precedence_preserved(
        monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("yaml")
    real_tables = (tld_policy._build_snapshot_rules(), tld_policy._build_private_rules())
    monkeypatch.setattr(tld_policy, "_load_provider_suffix_tables", lambda: real_tables)

    match = tld_policy.provider_suffix_label("d111111abcdef8.cloudfront.net")  # leak-scan: allow actual-label test proof that private CloudFront tenant resolver takes precedence over pinned cloudfront.net snapshot suffix
    assert match is not None
    assert match.dataset == "private_suffix_providers"
    assert match.provider == "Amazon CloudFront"
    assert match.role == "cdn"
    assert match.tenant_label == "d111111abcdef8"
