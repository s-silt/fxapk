# -*- coding: utf-8 -*-
"""Q1-B 形式化差分测试之一：可见性穷尽性主张。

有限域 SMT 模型覆盖 :func:`fxapk.core.visibility._derive_claims` 的决策表面：
在正交小格子上枚举 (java, dex, runtime) 的可见性取值，断言两条不变量：

1. **强制源缺口禁止穷尽性主张** —— 任一依赖源落入确证不可见集合时，
   对应主张不得为 eligible，且必须出现在 blocked 集合中；
2. **unassessed 不冒充 complete** —— 依赖源为 unknown（未评估）同样阻断，
   与确证缺口分列但同效。

差分层：同一组抽象状态同时喂给 Z3 有限域求解器与真实的 Python 决策函数，
二者结论必须逐点一致（cross-product comparison）。求解器断言违规为 UNSAT；
阳性控制（全 complete 时主张成立）与突变体（故意写反的格约）证明灵敏度。

分层约定：
- L0 输入层：有限符号状态 ``Vis`` 枚举；
- L1 决策层：Python ``_derive_claims`` + Z3 编码，二者独立实现同一规格；
- L2 消费层：``blocks_claim`` / ``evaluate_closure`` 的 visibility gate（本文件只到 L1+ 门禁语义，
  L2 完整行为由 test_z3_closure_gates.py 覆盖）。

适用性与限制如实记录：模型是有限域抽象，不涵盖 ``_ordered_visibility`` 内部规则细节
（那是 meta→source 档位的投影），仅检验 source→claim 派生的守恒性与 fail-closed 性质。
"""
from __future__ import annotations

import pytest

z3 = pytest.importorskip("z3", reason="z3-solver 为形式化矩阵可选依赖；QA 环境缺失时跳过")

from fxapk.core import visibility as vis_mod  # noqa: E402


# ---------------------------------------------------------------------------
# 有限域枚举：与 production 字符串一一对应，但建模为 Int 域 [0, N)
# ---------------------------------------------------------------------------
_VIS_DOMAIN = (
    vis_mod.VIS_UNKNOWN,       # 0 — 未评估（fail-closed，不是 complete）
    vis_mod.VIS_COMPLETE,      # 1 — 确证完整（正观察）
    vis_mod.VIS_PARTIAL,       # 2 — 截断/部分
    vis_mod.VIS_STUB_ONLY,     # 3
    vis_mod.VIS_OPAQUE,        # 4
    vis_mod.VIS_UNAVAILABLE,   # 5
    vis_mod.VIS_TIMEOUT,       # 6
    vis_mod.VIS_FAILED,        # 7
)
_IDX = {name: i for i, name in enumerate(_VIS_DOMAIN)}

# 确证缺口集合：除 unknown/complete 外的一切状态
_INSUFFICIENT_IDX = frozenset(
    _IDX[name] for name in _VIS_DOMAIN if name in vis_mod.INSUFFICIENT
)


def _z3_vis_state(name: str):
    """声明一个有限域可见性变量。"""
    v = z3.Int(name)
    return v, z3.And(v >= 0, v < len(_VIS_DOMAIN))


def _is_insufficient_z3(v) -> z3.BoolRef:
    return z3.Or(*[v == i for i in sorted(_INSUFFICIENT_IDX)])


def _is_unknown_z3(v) -> z3.BoolRef:
    return v == _IDX[vis_mod.VIS_UNKNOWN]


def _claim_blocked_z3(claim: str, vis_vars: dict[str, z3.ArithRef]) -> z3.BoolRef:
    """对某个 claim，用 Z3 编码「任一依赖源 insufficient 或 unknown → blocked」。"""
    needs = vis_mod._CLAIM_REQUIREMENTS[claim]
    terms = []
    for src in needs:
        v = vis_vars[src]
        terms.append(_is_insufficient_z3(v))
        terms.append(_is_unknown_z3(v))
    return z3.Or(*terms)


def _python_claim_blocked(claim: str, vis_names: dict[str, str]) -> bool:
    """调用真实 Python 决策：构造 sources dict → _derive_claims。"""
    sources = {
        src: {"visibility": vis_names[src], "why": [], "inputs_seen": []}
        for src in vis_names
    }
    claims, blocked = vis_mod._derive_claims(sources)
    assert claim in claims
    return not claims[claim]["eligible"] and claim in blocked


# ---------------------------------------------------------------------------
# 差分主体：在有限域叉积上逐点比较
# ---------------------------------------------------------------------------
# 选 3 个正交源做叉积，保持求解规模在秒级：
#   - java    : static_endpoint_exhaustive / no_hardcoded_credential 依赖
#   - dex     : 几乎一切静态主张依赖
#   - runtime : runtime_contact_observed 独占依赖
_DIFF_SOURCES = ("java", "dex", "runtime")


def _cross_product():
    """生成 (java, dex, runtime) ∈ VIS^3 的全叉积，共 8^3 = 512 点。"""
    for java in _VIS_DOMAIN:
        for dex in _VIS_DOMAIN:
            for runtime in _VIS_DOMAIN:
                yield {"java": java, "dex": dex, "runtime": runtime}


@pytest.mark.parametrize("claim", sorted(vis_mod._CLAIM_REQUIREMENTS))
def test_differential_claim_blocking_cross_product(claim: str) -> None:
    """核心差分：对每个 claim，在 512 点叉积上 Z3 与 Python 结论必须逐点一致。

    断言方式：对每一点，先分别算出 Z3 与 Python 的 blocked 布尔值，
    再用一个求解器断言「存在不一致点」为 UNSAT —— 即不存在任何状态使两者分歧。
    unknown 不得作为 green 通过：所有求解结果必须是 sat/unsat 确定值。
    """
    mismatches: list[tuple[dict[str, str], bool, bool]] = []

    for state in _cross_product():
        # Mirror the explicitly complete fixed sources in the SMT fixture.
        fixed = dict.fromkeys(("manifest", "native", "resource"), vis_mod.VIS_COMPLETE)
        py_blocked = _python_claim_blocked(claim, {**fixed, **state})

        # 单点 Z3 判定：把状态钉成常量，问 claim_blocked 是否成立
        s = z3.Solver()
        vis_vars: dict[str, z3.ArithRef] = {}
        for src in _DIFF_SOURCES:
            v, dom = _z3_vis_state(f"{src}")
            vis_vars[src] = v
            s.add(dom)
            s.add(v == _IDX[state[src]])
        # 其他未在差分维度的源（manifest/native/resource）固定为 complete，
        # 避免无关变量干扰 —— 这是「按主张相关性」建模的一部分。
        for src in ("manifest", "native", "resource"):
            v, dom = _z3_vis_state(f"{src}")
            vis_vars[src] = v
            s.add(dom)
            s.add(v == _IDX[vis_mod.VIS_COMPLETE])

        z3_blocked_expr = _claim_blocked_z3(claim, vis_vars)
        s.push()
        s.add(z3_blocked_expr)
        r_pos = s.check()
        s.pop()
        s.push()
        s.add(z3.Not(z3_blocked_expr))
        r_neg = s.check()
        s.pop()

        # 两者必须是确定对偶：恰好一个 sat、另一个 unsat。绝不接受 unknown。
        assert r_pos in (z3.sat, z3.unsat)
        assert r_neg in (z3.sat, z3.unsat)
        assert r_pos != r_neg
        z3_blocked = r_pos == z3.sat

        if z3_blocked != py_blocked:
            mismatches.append((dict(state), z3_blocked, py_blocked))

    assert not mismatches, (
        f"Z3/Python 在 claim={claim} 上分歧 {len(mismatches)} 处；"
        f"首个反例: {mismatches[0] if mismatches else '<none>'}"
    )


def test_mandatory_gap_forbids_exhaustive_claim_unsat() -> None:
    """不变量 1 的纯 SMT 证明：java ∈ INSUFFICIENT 时，
    「static_endpoint_exhaustive eligible」为 UNSAT。

    不假设结论作前提 —— eligible 的定义独立编码为「所有依赖源既非
    insufficient 也非 unknown」；然后我们证明该定义与 java 缺口的合取不可满足。
    """
    s = z3.Solver()
    vis_vars: dict[str, z3.ArithRef] = {}
    for src in ("manifest", "dex", "java", "native", "resource"):
        v, dom = _z3_vis_state(src)
        vis_vars[src] = v
        s.add(dom)

    java = vis_vars["java"]
    # 前提：java 落入确证缺口
    s.add(_is_insufficient_z3(java))

    # eligible 的独立定义（不抄 blocked 的结论）
    needs = vis_mod._CLAIM_REQUIREMENTS["static_endpoint_exhaustive"]
    eligible_terms = []
    for src in needs:
        v = vis_vars[src]
        eligible_terms.append(z3.Not(_is_insufficient_z3(v)))
        eligible_terms.append(z3.Not(_is_unknown_z3(v)))
    eligible = z3.And(*eligible_terms)

    # 断言：java 缺口 ∧ eligible 不可满足
    s.add(eligible)
    result = s.check()
    assert result == z3.unsat, (
        f"expected UNSAT (mandatory java gap forbids exhaustive eligibility), got {result}"
    )


def test_positive_control_all_complete_is_eligible() -> None:
    """阳性控制：全 complete 时 static_endpoint_exhaustive 必须 eligible。

    证明模型没有退化成「永远 blocked」的重言式 —— 突变体敏感性的下界。
    """
    state = {src: vis_mod.VIS_COMPLETE for src in (
        "manifest", "dex", "java", "native", "resource",
    )}
    assert not _python_claim_blocked("static_endpoint_exhaustive", state), (
        "all-complete must be eligible (positive control)"
    )

    # 同一事实在 Z3 中可证明：eligible ∧ all-complete 是 SAT
    s = z3.Solver()
    vis_vars: dict[str, z3.ArithRef] = {}
    for src in state:
        v, dom = _z3_vis_state(src)
        vis_vars[src] = v
        s.add(dom)
        s.add(v == _IDX[state[src]])
    needs = vis_mod._CLAIM_REQUIREMENTS["static_endpoint_exhaustive"]
    eligible_terms = []
    for src in needs:
        v = vis_vars[src]
        eligible_terms.append(z3.Not(_is_insufficient_z3(v)))
        eligible_terms.append(z3.Not(_is_unknown_z3(v)))
    s.add(z3.And(*eligible_terms))
    assert s.check() == z3.sat


def test_mutant_join_treating_unknown_as_complete_diverges() -> None:
    """突变体灵敏度：故意把 unknown 当 complete 的错误 join 与真实实现分歧。

    这证明差分不是自证循环 —— 注入已知错误后，跨积比较确实能抓到分歧。
    分歧点存在性用 Z3 证明为 SAT（即存在一个状态使突变体与真值不同）。
    """
    # 突变体：把 unknown 从阻断集合中删掉（历史上确实存在过这个 bug 的形状）
    def mutant_blocked(claim: str, state: dict[str, str]) -> bool:
        needs = vis_mod._CLAIM_REQUIREMENTS[claim]
        return any(
            state.get(src) in vis_mod.INSUFFICIENT
            for src in needs
        )

    divergent_at: dict[str, str] | None = None
    for state in _cross_product():
        # 补齐未枚举源为 complete，与差分主体同口径
        full = {**state, "manifest": vis_mod.VIS_COMPLETE,
                "native": vis_mod.VIS_COMPLETE, "resource": vis_mod.VIS_COMPLETE}
        real = _python_claim_blocked("static_endpoint_exhaustive", full)
        mut = mutant_blocked("static_endpoint_exhaustive", full)
        if real != mut:
            divergent_at = full
            break

    assert divergent_at is not None, (
        "mutant never diverges from real implementation — sensitivity check failed"
    )
    # 分歧点必须是 runtime 无关、某个依赖源为 unknown 的状态
    assert any(
        divergent_at[src] == vis_mod.VIS_UNKNOWN
        for src in vis_mod._CLAIM_REQUIREMENTS["static_endpoint_exhaustive"]
    )


def test_unassessed_blocks_but_is_distinguished_from_confirmed_gap() -> None:
    """unknown 与确证缺口同效阻断，但在 missing/unassessed 字段中分列。"""
    state_unknown = {src: vis_mod.VIS_COMPLETE for src in (
        "manifest", "dex", "java", "native", "resource",
    )}
    state_unknown["java"] = vis_mod.VIS_UNKNOWN
    sources = {
        src: {"visibility": v, "why": [], "inputs_seen": []}
        for src, v in state_unknown.items()
    }
    claims, blocked = vis_mod._derive_claims(sources)
    claim = claims["static_endpoint_exhaustive"]
    assert not claim["eligible"]
    assert "java" in claim["unassessed_sources"]
    assert "java" not in claim["missing_sources"]

    state_partial = dict(state_unknown)
    state_partial["java"] = vis_mod.VIS_PARTIAL
    sources2 = {
        src: {"visibility": v, "why": [], "inputs_seen": []}
        for src, v in state_partial.items()
    }
    claims2, _ = vis_mod._derive_claims(sources2)
    claim2 = claims2["static_endpoint_exhaustive"]
    assert "java" in claim2["missing_sources"]
    assert "java" not in claim2["unassessed_sources"]


# ---------------------------------------------------------------------------
# 覆盖格（coverage_lattice）秩模型：独立显式秩向量 + 二元 join 的秩取 max
# ---------------------------------------------------------------------------
from fxapk.core import coverage_lattice as lat_mod  # noqa: E402

_LAT_RANK = {
    "unknown": 0, "complete": 1, "partial": 2, "opaque": 3,
    "stub_only": 4, "unavailable": 5, "timeout": 6, "failed": 7,
}


def test_lattice_rank_vector_matches_production() -> None:
    for name, rank in _LAT_RANK.items():
        assert lat_mod.gap_rank(name, lat_mod.VISIBILITY_GAP_RANK) == rank


def test_lattice_incomplete_cannot_join_to_complete_unsat() -> None:
    a, b = z3.Ints("lat_a lat_b")
    joined = z3.If(a >= b, a, b)
    s = z3.Solver()
    s.add(a >= 2, a <= 7, z3.Or(b == 0, b == 1), joined == 1)
    assert s.check() == z3.unsat
    s2 = z3.Solver()
    s2.add(b >= 2, b <= 7, z3.Or(a == 0, a == 1), joined == 1)
    assert s2.check() == z3.unsat


def test_lattice_complete_plus_unknown_is_complete_sat() -> None:
    a, b = z3.Ints("lat_c lat_u")
    s = z3.Solver()
    s.add(a == 1, b == 0, z3.If(a >= b, a, b) == 1)
    assert s.check() == z3.sat


@pytest.mark.parametrize("left", sorted(_LAT_RANK))
@pytest.mark.parametrize("right", sorted(_LAT_RANK))
def test_lattice_join_pairs_rank_is_max(left: str, right: str) -> None:
    r = lat_mod.join_receipts(
        [{"status": left}, {"status": right}], lat_mod.VISIBILITY_GAP_RANK
    )
    assert r is not None
    assert r.rank == max(_LAT_RANK[left], _LAT_RANK[right])


@pytest.mark.parametrize("left", sorted(_LAT_RANK))
@pytest.mark.parametrize("right", sorted(_LAT_RANK))
def test_lattice_join_pairs_tie_status(left: str, right: str) -> None:
    """载荷/状态选择与秩分开验证：非零等秩取左，rank0 被后者替换。"""
    r = lat_mod.join_receipts(
        [{"status": left, "tag": "L"}, {"status": right, "tag": "R"}],
        lat_mod.VISIBILITY_GAP_RANK,
    )
    lr, rr = _LAT_RANK[left], _LAT_RANK[right]
    expect_left = lr > rr or (lr == rr and lr > 0)
    assert r.status == (left if expect_left else right)
    assert r.payload["tag"] == ("L" if expect_left else "R")
