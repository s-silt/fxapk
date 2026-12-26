"""契约（七层补充第 3.5 节）：每个注册阶段声明的 ``writes_meta`` 都是已登记的 meta 键。

登记来源与 ``test_meta_scan`` 相同：分析器声明汇总成的 ``META_KEY_REGISTRY``，以及各模块顶层
``META_WRITE_KEYS`` 声明（这里按源码静态读取，不依赖 pipeline 构造注册表时用的那份并集）。
"""

from __future__ import annotations

from pathlib import Path

from fxapk.core import pipeline
from fxapk.core.meta_contract import META_KEY_REGISTRY
from tests.contracts.test_meta_scan import _static_meta_declaration

ROOT = Path(__file__).resolve().parents[2]


def _declared_module_keys() -> dict[str, set[str]]:
    declared: dict[str, set[str]] = {}
    for path in (ROOT / "fxapk").rglob("*.py"):
        declaration = _static_meta_declaration(path)
        if declaration is not None:
            owner, keys, _categories, _pending = declaration
            declared[owner] = set(keys)
    return declared


def test_every_stage_writes_only_registered_meta_keys() -> None:
    modules = _declared_module_keys()
    assert {"core.pipeline", "core.flutter_analysis", "core.hermes_analysis", "core.web_supplement"} <= set(modules)
    registered = set(META_KEY_REGISTRY).union(*modules.values())
    unregistered = {
        name: sorted(pipeline.STAGES[name].writes_meta - registered)
        for name in pipeline.STAGES.names()
        if pipeline.STAGES[name].writes_meta - registered
    }
    assert unregistered == {}


def test_delegated_stages_declare_exactly_their_modules_keys() -> None:
    modules = _declared_module_keys()
    assert pipeline.STAGES["flutter"].writes_meta == modules["core.flutter_analysis"]
    assert pipeline.STAGES["hermes"].writes_meta == modules["core.hermes_analysis"]
    web = modules["core.web_supplement"] | modules["core.web_supplement_preservation"]
    assert pipeline.STAGES["web_supplement"].writes_meta == web | modules["core.web_supplement_runtime"]


def test_pipeline_own_stage_keys_are_declared_by_the_pipeline_module() -> None:
    """非委托、非 analyze 阶段的键必须出现在 pipeline 自己的 META_WRITE_KEYS 里。"""
    own = _declared_module_keys()["core.pipeline"]
    delegated = {"analyze", "flutter", "hermes", "web_supplement"}
    stray = {
        name: sorted(pipeline.STAGES[name].writes_meta - own)
        for name in pipeline.STAGES.names()
        if name not in delegated and pipeline.STAGES[name].writes_meta - own
    }
    assert stray == {}
