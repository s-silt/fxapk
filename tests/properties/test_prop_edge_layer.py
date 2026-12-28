"""边缘层判定与域名运营者隔离的属性测试。"""

from __future__ import annotations

from typing import Any

import pytest

from fxapk.core import attribution as A
from fxapk.core.subpoena_return import _refresh_endpoint_attribution

hypothesis = pytest.importorskip("hypothesis")
given, settings, st = hypothesis.given, hypothesis.settings, hypothesis.strategies
_SETTINGS = settings(max_examples=200, deadline=None, derandomize=True,
                     suppress_health_check=[hypothesis.HealthCheck.too_slow])

_VALUES = st.one_of(st.none(), st.booleans(), st.integers(-2, 2), st.text(max_size=6),
                    st.just("clustered"), st.just("direct"))
_EDGES = st.one_of(
    st.none(),
    st.dictionaries(st.sampled_from(["name", "tier", "inherited_from_domain", "source"]), _VALUES, max_size=4),
)


def _plan_rule(edge: dict[str, object] | None) -> bool:
    return isinstance(edge, dict) and (
        bool(edge.get("name")) or edge.get("tier") == "clustered" or edge.get("inherited_from_domain") is True
    )


@_SETTINGS
@given(edge=_EDGES)
def test_predicate_equals_the_three_clause_rule(edge: dict[str, object] | None) -> None:
    assert A.is_edge_layer(edge) is _plan_rule(edge)


@_SETTINGS
@given(edges=st.lists(_EDGES, min_size=1, max_size=6))
def test_domain_operator_never_lands_on_an_edge_ip_layer(edges: list[dict[str, object] | None]) -> None:
    ep: dict[str, Any] = {
        "kind": "domain",
        "value": "direct.example.test",
        "enrichment": {
            "source_status": {"icp": {"status": "hit"}},
            "icp": {"subject": "示例运营科技有限公司", "license_no": "浙ICP备2026000099号"},
            "attribution": {"ips": [
                {"ip": f"198.51.100.{index + 10}", "edge_provider": edge,
                 "service_operator": {"name": "陈旧继承运营方", "source": "icp_filing"}}
                for index, edge in enumerate(edges)
            ]},
        },
    }
    _refresh_endpoint_attribution(ep)
    for layer, edge in zip(ep["enrichment"]["attribution"]["ips"], edges, strict=True):
        name = layer["service_operator"]["name"]
        if _plan_rule(edge):
            assert name is None
        else:
            assert name == "示例运营科技有限公司"
