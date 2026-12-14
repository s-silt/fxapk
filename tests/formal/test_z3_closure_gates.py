# -*- coding: utf-8 -*-
"""Q1-B 形式化差分测试之二：闭环 capture-quality 门。

有限域 SMT 模型覆盖 :func:`fxapk.core.closure.gates.evaluate_capture_quality` 的
动态判据表面。三条独立不变量：

1. **缺同轮配对双向业务证据** → dynamic_status 不得为 complete；
2. **仅 modified-runtime（行为修改 shim 诱导）观测** → 封顶 partial，不得 complete；
3. 完整性条件本身不是重言 —— 存在满足全部条件的 SAT 正例（阳性控制）。

CDN origin 缺失的闭环效应在 ``evaluate_closure`` 一层（targets[].origin），由
本文件末尾的 target-gate 模型覆盖。

分层：
- L0：计数与枚举输入的有限域抽象（0/1/2 截断计数 —— 门控只区分 0 与 >0，
  故 3 值域忠实且无失）；
- L1：Python ``evaluate_capture_quality`` 与独立 Z3 编码逐点比较；
- L2：``evaluate_closure`` 的 origin gap 聚合。

适用性：直通分支为全叉积模型；``sequence_rounds`` 委派路径只覆盖两轮、每轮已验证
（artifact/sample/identity/variant 均合格）且 (t,b,bt) ∈ {0,1}³、bt≤t 的有限域；
未验证轮次与 ``_capture_meta`` 派生不在本模型范围内（如实声明）。
"""
from __future__ import annotations

import pytest

z3 = pytest.importorskip("z3", reason="z3-solver 为形式化矩阵可选依赖；QA 环境缺失时跳过")

from fxapk.core.closure.gates import evaluate_capture_quality, evaluate_closure  # noqa: E402
from fxapk.core.closure._shared import CLOSURE_COMPLETE, CLOSURE_PARTIAL, CLOSURE_FAILED  # noqa: E402

# ---------------------------------------------------------------------------
# L0 有限域：计数截断到 {0, 1, 2}（门控只消费 0/非0，2 用于区分「严格大于」）
# ---------------------------------------------------------------------------
_COUNT_DOMAIN = (0, 1, 2)
_VARIANTS = ("original-runtime", "modified-runtime")
_IDENTITY = ("original", "unknown")
_STRICT_MODES = (False, True)


def _z3_count(name: str):
    v = z3.Int(name)
    return v, z3.And(v >= 0, v <= 2)


def _capture_inputs(
    target_count: int,
    business_count: int,
    bidirectional_target: int,
    *,
    variant: str = "original-runtime",
    identity: str = "original",
) -> dict[str, object]:
    """构造直通分支的安全合成输入。无任何真实证据/设备/网络数据。"""
    return {
        "target_attributed_count": target_count,
        "business_candidate_count": business_count,
        "bidirectional_target_count": bidirectional_target,
        "bidirectional_business_count": 0,
        "bidirectional_floor_count": 0,
        "packet_count": 1,
        "pcap_valid": True,
        "floor_parse_status": "ok",
        "runtime_variant": variant,
        "capture_apk_identity_which": identity,
    }


def _python_dynamic_status(
    t: int, b: int, bt: int, variant: str, identity: str, *, strict_unmodified: bool = False,
) -> str:
    meta = _capture_inputs(t, b, bt, variant=variant, identity=identity)
    return str(
        evaluate_capture_quality(meta, strict_unmodified_closure=strict_unmodified)["dynamic_status"]
    )


def _z3_status_expr(
    t,
    b,
    bt,
    variant_is_modified: z3.BoolRef,
    identity_is_unknown: z3.BoolRef,
    strict_unmodified: z3.BoolRef | None = None,
):
    """独立 Z3 编码 evaluate_capture_quality 直通分支的判定优先级。

    状态编码：0=COMPLETE, 1=PARTIAL, 2=FAILED（档位枚举，非严重度）。
    优先级与 Python 源码顺序一致，但是独立重写的规格 —— 这是差分的意义。
    """
    COMPLETE, PARTIAL, FAILED = 0, 1, 2
    strict = z3.BoolVal(False) if strict_unmodified is None else strict_unmodified
    pos = lambda v: v > 0  # noqa: E731
    return z3.If(
        z3.And(identity_is_unknown, pos(t), pos(b)),
        z3.IntVal(PARTIAL),
        z3.If(
            z3.And(strict, variant_is_modified, pos(t), pos(b)),
            z3.IntVal(PARTIAL),
            z3.If(
                z3.And(pos(t), pos(b), pos(bt)),
                z3.IntVal(COMPLETE),
                z3.If(
                    z3.And(pos(t), pos(b)),
                    z3.IntVal(PARTIAL),
                    z3.If(pos(b), z3.IntVal(PARTIAL), z3.IntVal(FAILED)),
                ),
            ),
        ),
    )


def test_differential_capture_quality_cross_product() -> None:
    """核心差分：(t, b, bt, variant, identity, strict_unmodified) ∈ 3³×2×2×2 = 216 点叉积逐点比较。"""
    mismatches: list[tuple[dict, str, str]] = []
    points = 0
    for t in _COUNT_DOMAIN:
        for b in _COUNT_DOMAIN:
            for bt in _COUNT_DOMAIN:
                for variant in _VARIANTS:
                    for identity in _IDENTITY:
                        for strict in _STRICT_MODES:
                            points += 1
                            py = _python_dynamic_status(
                                t, b, bt, variant, identity, strict_unmodified=strict
                            )

                            s = z3.Solver()
                            tv, tc = _z3_count("t")
                            bv, bc = _z3_count("b")
                            btv, btc = _z3_count("bt")
                            s.add(tc, bc, btc, tv == t, bv == b, btv == bt)
                            mod = z3.Bool("mod")
                            unk = z3.Bool("unk")
                            st = z3.Bool("strict")
                            s.add(mod == (variant == "modified-runtime"))
                            s.add(unk == (identity == "unknown"))
                            s.add(st == strict)
                            expr = _z3_status_expr(tv, bv, btv, mod, unk, st)

                            status_var = z3.Int("status")
                            s.add(status_var == expr)
                            r = s.check()
                            assert r == z3.sat
                            model = s.model()
                            z3_code = model[status_var].as_long()
                            z3_status = {
                                0: CLOSURE_COMPLETE, 1: CLOSURE_PARTIAL, 2: CLOSURE_FAILED,
                            }[z3_code]
                            if z3_status != py:
                                mismatches.append((
                                    {"t": t, "b": b, "bt": bt, "variant": variant,
                                     "identity": identity, "strict": strict},
                                    z3_status, py,
                                ))
    assert points == 216
    assert not mismatches, (
        f"Z3/Python capture-quality 分歧 {len(mismatches)} 处；"
        f"首个反例: {mismatches[0] if mismatches else '<none>'}"
    )


def test_missing_paired_bidirectional_forbids_complete_unsat() -> None:
    """不变量 1：归因、业务候选均在，但同端点双向计数为 0 → 无论 strict 模式，complete 均为 UNSAT。"""
    s = z3.Solver()
    tv, tc = _z3_count("t")
    bv, bc = _z3_count("b")
    btv, btc = _z3_count("bt")
    s.add(tc, bc, btc)
    s.add(tv > 0, bv > 0, btv == 0)
    mod, unk, st = z3.Bools("mod unk strict")
    s.add(z3.Not(unk))
    expr = _z3_status_expr(tv, bv, btv, mod, unk, st)
    s.add(expr == z3.IntVal(0))  # COMPLETE
    assert s.check() == z3.unsat

    for variant in _VARIANTS:
        for strict in _STRICT_MODES:
            meta = _capture_inputs(1, 1, 0, variant=variant)
            assert (
                evaluate_capture_quality(meta, strict_unmodified_closure=strict)["dynamic_status"]
                != CLOSURE_COMPLETE
            )


def test_modified_runtime_only_caps_at_partial_unsat() -> None:
    """不变量 2：strict_unmodified=True 时 modified-runtime 封顶 partial (UNSAT)；默认模式放行且保留审计标签，unknown 身份仍 UNSAT。"""
    # (a) strict_unmodified=True -> complete UNSAT
    s = z3.Solver()
    tv, tc = _z3_count("t")
    bv, bc = _z3_count("b")
    btv, btc = _z3_count("bt")
    s.add(tc, bc, btc, tv > 0, bv > 0, btv > 0)
    mod, unk, st = z3.Bools("mod unk strict")
    s.add(mod, z3.Not(unk), st)
    s.add(_z3_status_expr(tv, bv, btv, mod, unk, st) == z3.IntVal(0))
    assert s.check() == z3.unsat

    meta = _capture_inputs(1, 1, 1, variant="modified-runtime")
    strict_result = evaluate_capture_quality(meta, strict_unmodified_closure=True)
    assert strict_result["dynamic_status"] == CLOSURE_PARTIAL
    assert strict_result["runtime_variant"] == "modified-runtime"

    # (b) default strict_unmodified=False -> UID 归属双向载荷可 complete，且保留 modified-runtime 审计标签
    unlocked_result = evaluate_capture_quality(meta, strict_unmodified_closure=False)
    assert unlocked_result["dynamic_status"] == CLOSURE_COMPLETE
    assert unlocked_result["runtime_variant"] == "modified-runtime"

    # (c) identity="unknown" -> 任何模式下 complete 均为 UNSAT
    s_unk = z3.Solver()
    tv2, tc2 = _z3_count("t2")
    bv2, bc2 = _z3_count("b2")
    btv2, btc2 = _z3_count("bt2")
    s_unk.add(tc2, bc2, btc2, tv2 > 0, bv2 > 0, btv2 > 0)
    mod2, unk2, st2 = z3.Bools("mod2 unk2 strict2")
    s_unk.add(unk2)
    s_unk.add(_z3_status_expr(tv2, bv2, btv2, mod2, unk2, st2) == z3.IntVal(0))
    assert s_unk.check() == z3.unsat

    unk_meta = _capture_inputs(1, 1, 1, variant="modified-runtime", identity="unknown")
    assert evaluate_capture_quality(unk_meta, strict_unmodified_closure=False)["dynamic_status"] == CLOSURE_PARTIAL


def test_positive_control_complete_is_sat() -> None:
    """阳性控制：完整采集（同端点双向 + 非 unknown 身份）→ complete 可达。"""
    s = z3.Solver()
    tv, tc = _z3_count("t")
    bv, bc = _z3_count("b")
    btv, btc = _z3_count("bt")
    s.add(tc, bc, btc)
    mod, unk, st = z3.Bools("mod unk strict")
    s.add(st)  # 严格模式下仍要求 original-runtime
    expr = _z3_status_expr(tv, bv, btv, mod, unk, st)
    s.add(expr == z3.IntVal(0))
    r = s.check()
    assert r == z3.sat
    m = s.model()
    assert m[tv].as_long() > 0 and m[bv].as_long() > 0 and m[btv].as_long() > 0
    assert z3.is_false(m[mod]) and z3.is_false(m[unk])

    meta = _capture_inputs(1, 1, 1)
    assert evaluate_capture_quality(meta)["dynamic_status"] == CLOSURE_COMPLETE


def test_mutant_dropping_pairing_requirement_diverges() -> None:
    """突变体灵敏度：单规则突变 —— 仅删掉「同端点配对 bt>0」条件，其余行为不变。

    对应历史洞：bidirectional_business_count（整机级）被误当配对证据。
    域限定在相关子域 t>0, b>0, bt=0（original-runtime / original 身份）。
    """
    def mutant_status(t, b, bt, variant, identity):
        real = _python_dynamic_status(t, b, bt, variant, identity)
        if (t > 0 and b > 0 and variant == "original-runtime"
                and identity == "original"):
            return CLOSURE_COMPLETE  # 唯一改动：不看 bt
        return real

    divergences = []
    for t in (1, 2):
        for b in (1, 2):
            real = _python_dynamic_status(t, b, 0, "original-runtime", "original")
            mut = mutant_status(t, b, 0, "original-runtime", "original")
            # 模型侧：真实规格在该点为 PARTIAL
            expr = z3.simplify(_z3_status_expr(
                z3.IntVal(t), z3.IntVal(b), z3.IntVal(0),
                z3.BoolVal(False), z3.BoolVal(False)))
            assert expr.as_long() == 1, (t, b)
            assert real == CLOSURE_PARTIAL, (t, b, real)
            assert mut == CLOSURE_COMPLETE
            divergences.append((t, b))
    assert len(divergences) == 4
    # 突变体在子域外与真实实现一致（单规则，无旁路差异）
    for t in _COUNT_DOMAIN:
        for b in _COUNT_DOMAIN:
            for bt in _COUNT_DOMAIN:
                if t > 0 and b > 0 and bt == 0:
                    continue
                assert (mutant_status(t, b, bt, "original-runtime", "original")
                        == _python_dynamic_status(t, b, bt, "original-runtime", "original"))


# ---------------------------------------------------------------------------
# L1'：两轮 sequence_rounds —— 每轮独立评估，不跨轮汇集证据
# ---------------------------------------------------------------------------
# 合理单轮形状：bt>0 蕴含 t>0（同端点双向本身即目标归因观测）
_ROUND_SHAPES = tuple(
    (t, b, bt) for t in (0, 1) for b in (0, 1) for bt in (0, 1) if bt <= t
)


def _verified_round(n: int, t: int, b: int, bt: int) -> dict[str, object]:
    """镜像 tests/test_capture_sequence_quality.py::row 的已验证轮次形状（安全合成）。"""
    return {
        "kind": "pcap" if n == 1 else "probe", "status": "done",
        "artifact_verified": True, "merge_status": "done",
        "runtime_report_sha256": str(n) * 64, "identity_which": "original",
        "sample_sha256": "a" * 64, "original_sample_sha256": "a" * 64,
        "runtime_variant": "original-runtime", "package_matches": True,
        "quality_after_merge": _capture_inputs(t, b, bt),
    }


def _z3_round(name: str):
    t, tc = _z3_count(f"{name}_t")
    b, bc = _z3_count(f"{name}_b")
    bt, btc = _z3_count(f"{name}_bt")
    dom = z3.And(tc, bc, btc, t <= 1, b <= 1, bt <= 1, z3.Implies(bt > 0, t > 0))
    return (t, b, bt), dom, _z3_status_expr(t, b, bt, z3.BoolVal(False), z3.BoolVal(False))


def _z3_sequence_status(s1, s2):
    """独立编码：complete ⇔ 两轮各自 complete（任一轮缺口即非 complete）。"""
    return z3.If(
        z3.And(s1 == 0, s2 == 0), z3.IntVal(0),
        z3.If(z3.Or(s1 <= 1, s2 <= 1), z3.IntVal(1), z3.IntVal(2)),
    )


def test_two_round_no_pooling_unsat() -> None:
    """不变量 4：两轮都不单独 complete，但计数逐字段取 OR 后 complete —— 序列 complete 仍 UNSAT。"""
    (t1, b1, bt1), d1, s1 = _z3_round("r1")
    (t2, b2, bt2), d2, s2 = _z3_round("r2")
    pooled = _z3_status_expr(
        z3.If(z3.Or(t1 > 0, t2 > 0), 1, 0), z3.If(z3.Or(b1 > 0, b2 > 0), 1, 0),
        z3.If(z3.Or(bt1 > 0, bt2 > 0), 1, 0), z3.BoolVal(False), z3.BoolVal(False))
    s = z3.Solver()
    s.add(d1, d2, s1 != 0, s2 != 0, pooled == 0)
    assert s.check() == z3.sat  # 跨轮汇集确实能“凑出” complete —— 场景非空
    s.add(_z3_sequence_status(s1, s2) == 0)
    assert s.check() == z3.unsat


def test_two_round_sequence_matches_model() -> None:
    """L1 差分：6×6 合理两轮组合逐点调用真实 evaluate_capture_quality(sequence_rounds=...)。"""
    names = {0: CLOSURE_COMPLETE, 1: CLOSURE_PARTIAL, 2: CLOSURE_FAILED}
    mismatches = []
    pooled_not_promoted = 0
    for r1 in _ROUND_SHAPES:
        for r2 in _ROUND_SHAPES:
            e1 = z3.simplify(_z3_status_expr(*map(z3.IntVal, r1), z3.BoolVal(False), z3.BoolVal(False)))
            e2 = z3.simplify(_z3_status_expr(*map(z3.IntVal, r2), z3.BoolVal(False), z3.BoolVal(False)))
            expected = names[z3.simplify(_z3_sequence_status(e1, e2)).as_long()]
            rows = [_verified_round(1, *r1), _verified_round(2, *r2)]
            result = evaluate_capture_quality({"sequence_rounds": rows})
            if result["dynamic_status"] != expected:
                mismatches.append((r1, r2, expected, result["dynamic_status"]))
            pooled = tuple(int(x or y) for x, y in zip(r1, r2))
            if (e1.as_long() != 0 and e2.as_long() != 0
                    and _python_dynamic_status(*pooled, "original-runtime", "original") == CLOSURE_COMPLETE):
                assert result["dynamic_status"] != CLOSURE_COMPLETE, (r1, r2)
                assert result["proof_round_refs"] == []
                pooled_not_promoted += 1
    assert not mismatches, mismatches[:3]
    assert pooled_not_promoted > 0  # 有限域内确实存在可被错误汇集的组合


def test_two_round_positive_control_complete() -> None:
    """阳性控制：两轮各自完整 → 序列 complete，两轮均为 proof round。"""
    rows = [_verified_round(1, 1, 1, 1), _verified_round(2, 1, 1, 1)]
    result = evaluate_capture_quality({"sequence_rounds": rows})
    assert result["dynamic_status"] == CLOSURE_COMPLETE
    assert result["proof_round_refs"] == ["round-1", "round-2"]
    assert result["incomplete_round_refs"] == []


def test_two_round_split_evidence_not_promoted() -> None:
    """具体反例：轮1 缺配对 (1,1,0)，轮2 缺业务 (1,0,1)；汇集后齐备，但真实结果不得 complete。"""
    rows = [_verified_round(1, 1, 1, 0), _verified_round(2, 1, 0, 1)]
    result = evaluate_capture_quality({"sequence_rounds": rows})
    assert result["dynamic_status"] == CLOSURE_PARTIAL
    assert result["proof_round_refs"] == []
    assert result["incomplete_round_refs"] == ["round-1", "round-2"]


# ---------------------------------------------------------------------------
# L2：evaluate_closure 的 origin 缺失门（CDN 后端源站未确认 → 不得 complete）
# ---------------------------------------------------------------------------
class _FakeReport:
    """evaluate_closure 消费的最小 report duck-type（安全合成）。"""

    def __init__(self, meta=None):
        self.meta = meta or {}
        self.critical_failures = []
        self.analysis_status = "complete"


def _target_with_origin(origin_required: bool, origin_status: str | None) -> dict:
    target = {
        "kind": "ip", "value": "198.51.100.1", "status": CLOSURE_COMPLETE,
        "source_status": {},
    }
    target["origin"] = {"required": origin_required, "status": origin_status}
    return target


def test_missing_confirmed_cdn_origin_forbids_closure_complete() -> None:
    """不变量 3：origin required 且未确认（≠complete）→ 总闭环不得 complete。"""
    for missing_state in (CLOSURE_PARTIAL, CLOSURE_FAILED, None, "unknown"):
        report = _FakeReport()
        target = _target_with_origin(True, missing_state)
        result = evaluate_closure(report, [target], require_dynamic=False)
        assert result["status"] != CLOSURE_COMPLETE, (
            f"origin status={missing_state!r} must not yield complete, got {result['status']}"
        )
        assert any("Origin" in g for g in result["gaps"])

    # 阳性控制：origin 确认 → 无该 gap
    report = _FakeReport()
    target = _target_with_origin(True, CLOSURE_COMPLETE)
    ok = evaluate_closure(report, [target], require_dynamic=False)
    assert not any("Origin" in g for g in ok["gaps"])
    assert ok["status"] == CLOSURE_COMPLETE


def test_origin_gap_z3_model_matches_python() -> None:
    """origin 门的有限域差分：required × status ∈ {complete, partial, failed, unknown}。"""
    origin_states = (CLOSURE_COMPLETE, CLOSURE_PARTIAL, CLOSURE_FAILED, "unknown")
    for required in (True, False):
        for st in origin_states:
            report = _FakeReport()
            target = _target_with_origin(required, st)
            py_complete = (
                evaluate_closure(report, [target], require_dynamic=False)["status"]
                == CLOSURE_COMPLETE
            )
            # Z3 独立规格：complete ⟺ ¬(required ∧ status ≠ complete)
            s = z3.Solver()
            req = z3.Bool("req")
            is_complete = z3.Bool("is_complete")
            s.add(req == required)
            s.add(is_complete == (st == CLOSURE_COMPLETE))
            z3_gap = z3.Bool("gap")
            s.add(z3_gap == z3.And(req, z3.Not(is_complete)))
            z3_complete = z3.Not(z3_gap)
            r = s.check()
            assert r == z3.sat
            z3_complete_val = z3.is_true(s.model().eval(z3_complete, model_completion=True))
            assert z3_complete_val == py_complete, (
                f"divergence at required={required} status={st}: "
                f"z3={z3_complete_val} python={py_complete}"
            )
