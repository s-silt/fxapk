"""分包容器的 sample_sha256 恒为外层容器哈希的属性测试。"""

from __future__ import annotations

import hashlib

import pytest

from fxapk.core import apk
from fxapk.core.models import AnalysisConfig
from tests.test_split_apk_bundle import SPLIT_HASHES, _wrap, members, verifier  # noqa: F401

hypothesis = pytest.importorskip("hypothesis")
given, settings, st = hypothesis.given, hypothesis.settings, hypothesis.strategies
HealthCheck = hypothesis.HealthCheck

_OPTIONAL = ["assets.apk", "config.arm64_v8a.apk", "config.en.apk"]
_COUNTER = {"n": 0}


@pytest.fixture(autouse=True)
def _clear_parser_limits(monkeypatch):
    for name in ("TIMEOUT_SEC", "MEMORY_MB", "OUTPUT_MB"):
        monkeypatch.delenv(f"FXAPK_PARSER_{name}", raising=False)


@settings(max_examples=12, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(chosen=st.sets(st.sampled_from(_OPTIONAL), min_size=1), suffix=st.sampled_from([".apks", ".xapk"]), data=st.data())
def test_sample_sha256_is_the_outer_container_hash(tmp_path, members, verifier, chosen, suffix, data) -> None:  # noqa: F811
    order = data.draw(st.permutations(["base.apk", *sorted(chosen)]))
    _COUNTER["n"] += 1
    container = _wrap(tmp_path / f"bundle-{_COUNTER['n']}{suffix}", {name: members[name] for name in order})
    outer = hashlib.sha256(container.read_bytes()).hexdigest()
    ctx = apk.load_apk(str(container), AnalysisConfig(online=False))
    assert ctx.sample_sha256 == outer
    assert outer not in SPLIT_HASHES.values()
    receipt = ctx.main_dex_report["split_bundle"]
    expected = {SPLIT_HASHES[name] for name in order}
    assert {row["sha256"] for row in receipt["members"]} == expected
    assert all(source["split_sha256"] in expected for source in receipt["file_sources"].values())
