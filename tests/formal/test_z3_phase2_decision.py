# -*- coding: utf-8 -*-
"""Q1-B 形式化差分测试之三：Phase2 判决 replay stale 门 + run_gate 阻断模型。

被测：
- :func:`fxapk.core.phase2.chain.replay_stale`（委派 ``is_stale``）；
- :func:`fxapk.core.phase2.decision.run_gate`（``ok = not blockers``）。

不变量（证明对象 = 下列有限模型，不是生产代码本身）：
1. 判决记录的 ``decided_against.inventory_fingerprint`` 与当前清单指纹不一致
   （含缺失、非 SHA-256、指向另一份清单）→ 必须 stale；``not stale`` UNSAT。
2. 阳性控制：指纹一致时存在 ``not stale`` 的 SAT 解（门不是恒 stale 的重言）。
3. L1 交叉核对：对每个有限抽象状态构造安全合成输入，调用生产 Python，
   与 Z3 模型逐点比较；不一致直接失败，不抑制。
4. 门阻断模型：三个独立阻断条件
   - conflict：同一逻辑单元两条活动末端判决（无 supersedes）→ G2；
   - unbound：coverage 的 inventory_fingerprint 不绑定当前清单 → G3；
   - runtime_excluded：含 runtime_contact 信号的 parent 被人判 excluded → G8；
   任一成立时 PASS（``ok``）UNSAT；三者皆不成立时 PASS SAT，且真实 Python 门对
   有效普通 case 返回 ``ok=True``（阳性控制走真实行为，不伪造 ``.ok``）。

假设（未证明）：
- 抽象域 {missing, non_sha, fp_a, fp_b} × {fp_a, fp_b} 覆盖了比较语义：
  ``is_stale`` 只做 ``!=`` 比较，两个不同合法指纹足以区分相等/不等；
- 当前指纹非法时生产代码抛 ``ChainError``，不在本模型范围内（单独断言）；
- 门模型只覆盖上述三类阻断；「无证据」不等于 conflict/unbound，未作此假设；
  单个合成包、单条 lead、单个 parent；条件间可能连带产生其它 G 前缀（如
  conflict 同时令 G3 decisions fingerprint 不一致），差分只要求预期前缀出现。
"""
from __future__ import annotations

import itertools

import pytest

z3 = pytest.importorskip("z3", reason="z3-solver 为形式化矩阵可选依赖；QA 环境缺失时跳过")

from fxapk.core.phase2.chain import ChainError, replay_stale  # noqa: E402
import fxapk.core.phase2.decision as pd  # noqa: E402
import fxapk.core.phase2.inventory as coverage  # noqa: E402
import fxapk.core.phase2.triage as pt  # noqa: E402
from tests.phase2_fixtures import write_verified_package  # noqa: E402
from tests.test_p2src_phase2_decision import _da  # noqa: E402

_FP_A = "a" * 64
_FP_B = "b" * 64
_DECLARED = ("missing", "non_sha", "fp_a", "fp_b", "no_decided_against")
_CURRENT = ("fp_a", "fp_b")


def _concrete(declared: str) -> dict[str, object]:
    """安全合成判决记录；无真实清单/设备数据。"""
    if declared == "no_decided_against":
        return {}
    if declared == "missing":
        return {"decided_against": {}}
    value = {"non_sha": "not-a-sha", "fp_a": _FP_A, "fp_b": _FP_B}[declared]
    return {"decided_against": {"inventory_fingerprint": value}}


def _current(name: str) -> str:
    return {"fp_a": _FP_A, "fp_b": _FP_B}[name]


# Z3 编码：声明值作为枚举下标；仅 fp_a/fp_b 是合法指纹，可与当前相等。
_D = z3.Int("declared")
_C = z3.Int("current")
_DOMAIN = z3.And(_D >= 0, _D < len(_DECLARED), _C >= 0, _C < len(_CURRENT))


def _matches(d, c):
    ia, ib = _DECLARED.index("fp_a"), _DECLARED.index("fp_b")
    return z3.Or(z3.And(d == ia, c == 0), z3.And(d == ib, c == 1))


def _model_stale(d, c):
    return z3.Not(_matches(d, c))


def test_mismatch_never_fresh_unsat():
    s = z3.Solver()
    s.add(_DOMAIN, z3.Not(_matches(_D, _C)), z3.Not(_model_stale(_D, _C)))
    assert s.check() == z3.unsat


def test_positive_control_fresh_sat():
    s = z3.Solver()
    s.add(_DOMAIN, z3.Not(_model_stale(_D, _C)))
    assert s.check() == z3.sat


@pytest.mark.parametrize(
    "declared,current", list(itertools.product(_DECLARED, _CURRENT))
)
def test_production_matches_model(declared, current):
    expected = z3.simplify(
        _model_stale(z3.IntVal(_DECLARED.index(declared)), z3.IntVal(_CURRENT.index(current)))
    )
    assert z3.is_true(expected) or z3.is_false(expected)
    actual = replay_stale(_concrete(declared), _current(current))
    assert actual is z3.is_true(expected), (declared, current, actual)


def test_invalid_current_fingerprint_rejected():
    with pytest.raises(ChainError):
        replay_stale(_concrete("fp_a"), "not-a-sha")


# ---------- run_gate 有限阻断模型 ----------
_CONFLICT, _UNBOUND, _RUNTIME = z3.Bools("conflict unbound runtime_excluded")
_FLAGS = (_CONFLICT, _UNBOUND, _RUNTIME)
_FLAG_PREFIX = ("G2", "G3", "G8")


def _model_pass(conflict, unbound, runtime):
    return z3.Not(z3.Or(conflict, unbound, runtime))


def test_gate_no_pass_with_blocker_unsat():
    s = z3.Solver()
    s.add(z3.Or(*_FLAGS), _model_pass(*_FLAGS))
    assert s.check() == z3.unsat


@pytest.mark.parametrize("i", range(3))
def test_gate_each_blocker_alone_blocks_unsat(i):
    s = z3.Solver()
    s.add(_FLAGS[i], _model_pass(*_FLAGS))
    assert s.check() == z3.unsat


def test_gate_positive_control_sat():
    s = z3.Solver()
    s.add(_model_pass(*_FLAGS))
    assert s.check() == z3.sat


def _gate_case(tmp_path, conflict: bool, unbound: bool, runtime: bool):
    """合成单包单 lead（100.64 段）；excluded 人判；按标志独立注入阻断。"""
    write_verified_package(tmp_path, "pkg-1", leads=[{
        "category": "IP", "value": "100.64.9.1", "advice": "待核",
        "is_runtime_seen": runtime, "is_runtime_contact": runtime, "is_c2": False,
        "source_refs": [{"evidence_id": "ev-1", "scope": "case_evidence"}]}])
    inv = coverage.build_inventory(tmp_path)
    assert not inv.issues
    triage = pt.build_triage(inv, tmp_path)
    lead = [p for p in triage.parents if p.collection == "leads"][0]
    assert ("runtime_contact" in lead.signals) is runtime

    def _excluded(event_id: str, reason: str) -> dict:
        return pd.build_decision(
            case_id=tmp_path.name, decided_by="t", scope="parent", parent_id=lead.parent_id,
            candidate_id=None, disposition="excluded_with_reason", reason=reason,
            next_action=None, accepts=[], clue_id=None, supersedes=[],
            members_hash_value=pd.members_hash(lead.member_candidate_ids),
            decided_against=_da(inv, lead), event_id=event_id)

    d = _excluded("ev-a", "合成排除")
    cov = pd.materialize_snapshot(inv, triage, [d], [], case_id=tmp_path.name).coverage
    decisions = [d]
    if conflict:  # 同单元第二条活动末端，无 supersedes：真实分叉
        decisions = [d, _excluded("ev-b", "合成分叉")]
    if unbound:  # coverage 绑定到另一份清单
        cov = dict(cov)
        other = "f" * 64
        assert other != inv.fingerprint
        cov["inventory_fingerprint"] = other
    return pd.run_gate(inv, triage, decisions, [], cov, case_id=tmp_path.name,
                       allow_pending=True)


@pytest.mark.parametrize("flags", list(itertools.product((False, True), repeat=3)))
def test_gate_production_matches_model(tmp_path, flags):
    expected = z3.is_true(z3.simplify(_model_pass(*(z3.BoolVal(f) for f in flags))))
    report = _gate_case(tmp_path, *flags)
    assert report.ok is expected, (flags, report.blockers)
    assert report.ok is (not report.blockers)
    prefixes = {b.split(":", 1)[0] for b in report.blockers}
    for flag, prefix in zip(flags, _FLAG_PREFIX):
        if flag:
            assert prefix in prefixes, (flags, report.blockers)
    if not any(flags):
        assert report.blockers == (), report.blockers
