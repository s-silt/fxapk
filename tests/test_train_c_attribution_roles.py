"""Infrastructure roles distinguish shared context from same-target evidence."""

from __future__ import annotations

from itertools import combinations

import pytest

from fxapk.attribution.models import AttributionEvidence
from fxapk.attribution.roles import InfrastructureRole, RoleClassifier, RoleFeature, RoleSignal
from fxapk.network import NetworkEntity, NetworkEntityType

_SHARED = (RoleSignal.PUBLIC_CDN, RoleSignal.MANY_SHARED_DOMAINS, RoleSignal.SHARED_TLS)
_ORIGIN = (RoleSignal.BUSINESS_API, RoleSignal.LOGIN_ENDPOINT)
_RELAY = (
    RoleSignal.DIRECT_CONNECTION,
    RoleSignal.DOMESTIC_NETWORK,
    RoleSignal.SUBSEQUENT_OVERSEAS_CONNECTION,
)
_HOSTING_SUBSETS = tuple(
    subset
    for size in range(len(_SHARED) + 1)
    for subset in combinations(_SHARED, size)
)


def _features(target: NetworkEntity, signals: tuple[RoleSignal, ...]) -> tuple[RoleFeature, ...]:
    return tuple(
        RoleFeature(
            signal=signal,
            evidence=AttributionEvidence(
                id=f"fixture-{signal.value}",
                source="synthetic",
                type="role_signal",
                target=target,
                value=True,
                confidence=0.8,
            ),
        )
        for signal in signals
    )


@pytest.mark.parametrize("signals", _HOSTING_SUBSETS)
def test_shared_facts_leave_identity_unknown(signals: tuple[RoleSignal, ...]) -> None:
    target = NetworkEntity(NetworkEntityType.IP, "192.0.2.1")
    classifier = RoleClassifier()
    features = _features(target, signals)
    assessments = {item.role: item for item in classifier.assess(target, features + features[::-1])}
    assert not assessments[InfrastructureRole.ORIGIN_CANDIDATE].eligible
    assert not assessments[InfrastructureRole.DOMESTIC_RELAY_CANDIDATE].eligible
    assert not assessments[InfrastructureRole.CLOAKING_EDGE_NODE].eligible
    edge = assessments[InfrastructureRole.EDGE_CANDIDATE]
    assert edge.eligible == all(signal in signals for signal in _SHARED[1:])
    assert (RoleSignal.PUBLIC_CDN in edge.context_signals) == (RoleSignal.PUBLIC_CDN in signals)


@pytest.mark.parametrize(
    ("role", "signals"),
    (
        (InfrastructureRole.ORIGIN_CANDIDATE, _ORIGIN),
        (InfrastructureRole.DOMESTIC_RELAY_CANDIDATE, _RELAY),
    ),
)
def test_strong_peer_facts_never_cross_target(
    role: InfrastructureRole, signals: tuple[RoleSignal, ...]
) -> None:
    target = NetworkEntity(NetworkEntityType.IP, "192.0.2.1")
    peer = NetworkEntity(NetworkEntityType.IP, "192.0.2.2")
    shared = _features(target, _SHARED[1:]) + _features(peer, _SHARED[1:])
    features = _features(peer, signals) + shared

    classifier = RoleClassifier()
    peer_roles = {item.role for item in classifier.classify(peer, features)}
    assert role in peer_roles
    target_roles = classifier.classify(target, features)
    assert [item.role for item in target_roles] == [InfrastructureRole.EDGE_CANDIDATE]
    assert all(item.target == target for item in target_roles[0].matched_evidence)
