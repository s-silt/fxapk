"""Z3 模型：``StageHub`` 的取消检查点与结果发布（PB-1）。

模型变量与代码的对应（``fxapk/core/hub.py``）：

- ``raise_i``：第 i 个阶段函数自己抛出 ``KeyboardInterrupt``（``StageHub.run`` 的 ``except KeyboardInterrupt``）。
- ``nested_i``：第 i 个阶段执行期间，经同一 hub 嵌套执行的阶段被取消、阶段函数吞掉了该异常
  （``StageHub.run`` 返回前的 ``self._cancelled_at is not None`` 检查）。
- ``ok_i``：第 i 个阶段函数正常返回（否则抛普通异常，记 ``StageErrored``）。
- ``blocked_i``：进入第 i 个阶段时 hub 已记录取消（入口检查）。
- ``executed_i = ¬blocked_i``：阶段函数被调用。
- ``published_i = executed_i ∧ ¬raise_i ∧ ¬nested_i``：``stage_status`` 追加条目；``ran_i = published_i ∧ ok_i``。
- ``blocked_{i+1} = blocked_i ∨ (executed_i ∧ (raise_i ∨ nested_i))``。

证明的性质：任何阶段执行期间一旦发生取消（自身或嵌套），该阶段及之后的阶段都不发布条目，
成功条目也不会；取消之前正常结束的阶段照常发布。调用方每次取消后吞掉异常并继续调用下一阶段，
是模型覆盖的最坏情形；pipeline.run 实际不吞。

未证明：阶段函数自己捕获 ``KeyboardInterrupt``、且取消没有经过 hub（hub 无从得知）的情形；
富化内部的取消由 ``fxapk.core.enrichment`` 自己的检查点负责，不在本模型内。多线程共用一个 hub
不在模型内（一个 hub 只服务一次 pipeline 运行，阶段顺序执行）。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from itertools import product
from typing import Any

import pytest

from fxapk.core.hub import StageHub, StageRegistry, StageSpec

z3 = pytest.importorskip("z3", reason="formal checks require z3-solver")

N = 4


def _model() -> tuple[list[Any], list[Any], list[Any], list[Any], list[Any]]:
    raises = list(z3.Bools(" ".join(f"raise_{i}" for i in range(N))))
    nested = list(z3.Bools(" ".join(f"nested_{i}" for i in range(N))))
    oks = list(z3.Bools(" ".join(f"ok_{i}" for i in range(N))))
    published: list[Any] = []
    ran: list[Any] = []
    blocked: Any = z3.BoolVal(False)
    for i in range(N):
        executed = z3.Not(blocked)
        published.append(z3.And(executed, z3.Not(raises[i]), z3.Not(nested[i])))
        ran.append(z3.And(published[i], oks[i]))
        blocked = z3.Or(blocked, z3.And(executed, z3.Or(raises[i], nested[i])))
    return raises, nested, oks, published, ran


def _prove(*constraints: Any) -> None:
    solver = z3.Solver()
    solver.add(*constraints)
    verdict = solver.check()
    assert verdict == z3.unsat, solver.model() if verdict == z3.sat else verdict


def test_no_entry_is_published_at_or_after_a_cancellation() -> None:
    raises, nested, _oks, published, _ran = _model()
    for i in range(N):
        first = [z3.And(z3.Not(raises[j]), z3.Not(nested[j])) for j in range(i)]
        for cancel in (raises[i], nested[i]):
            for j in range(i, N):
                _prove(cancel, *first, published[j])


def test_stages_finishing_before_cancellation_are_still_published() -> None:
    raises, nested, oks, _published, ran = _model()
    for i in range(N):
        clean = [z3.And(z3.Not(raises[j]), z3.Not(nested[j])) for j in range(i + 1)]
        _prove(*clean, oks[i], z3.Not(ran[i]))


@dataclass
class _State:
    meta: dict[str, Any] = field(default_factory=dict)
    stage_status: list[dict[str, Any]] = field(default_factory=list)
    endpoints: list[Any] = field(default_factory=list)
    leads: list[Any] = field(default_factory=list)
    findings: list[Any] = field(default_factory=list)


def _cancel(_state: _State) -> None:
    raise KeyboardInterrupt


def _stage(hub: StageHub, name: str, raise_cancel: bool, nested: bool, ok: bool) -> Any:
    def fn(state: _State) -> None:
        if nested:
            try:
                hub.run(state, f"{name}.nested", _cancel)
            except KeyboardInterrupt:
                pass  # 阶段函数吞掉嵌套阶段的取消
        if raise_cancel:
            raise KeyboardInterrupt
        if not ok:
            raise RuntimeError("stage failed")
    return fn


def test_model_matches_the_real_hub_on_every_input() -> None:
    """回归：对 N 个阶段的全部 (raise, nested, ok) 组合跑真实 StageHub，逐阶段核对发布结果与模型一致。"""
    raises, nested, oks, published, ran = _model()
    names = [f"s{i}" for i in range(N)]
    specs = [StageSpec(n) for n in names] + [StageSpec(f"{n}.nested") for n in names]
    registry = StageRegistry(specs, registered_meta_keys=frozenset())
    for combo in product((False, True), repeat=3 * N):
        raise_vals, nested_vals, ok_vals = combo[:N], combo[N:2 * N], combo[2 * N:]
        hub, state = StageHub(registry, logging.getLogger("tests.z3.stage")), _State()
        for i, name in enumerate(names):
            try:
                hub.run(state, name, _stage(hub, name, raise_vals[i], nested_vals[i], ok_vals[i]))
            except KeyboardInterrupt:
                continue  # 最坏情形：调用方吞掉取消
        statuses = {entry["name"]: entry["status"] for entry in state.stage_status}
        assert set(statuses) <= set(names), statuses  # 被取消的嵌套阶段从不发布
        substitution = [
            *zip(raises, map(z3.BoolVal, raise_vals)),
            *zip(nested, map(z3.BoolVal, nested_vals)),
            *zip(oks, map(z3.BoolVal, ok_vals)),
        ]
        for i, name in enumerate(names):
            want_any = z3.is_true(z3.simplify(z3.substitute(published[i], *substitution)))
            want_ran = z3.is_true(z3.simplify(z3.substitute(ran[i], *substitution)))
            assert (name in statuses) == want_any, (combo, name)
            assert (statuses.get(name) == "ran") == want_ran, (combo, name)
