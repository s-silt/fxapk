# -*- coding: utf-8 -*-
"""Q1-B 形式化差分测试之四：证据作用域门。

被测：
- :func:`fxapk.core.evidence_scope.serialized_has_case_evidence`
  （scope 精确令牌 + :func:`fxapk.core.models.evidence_source_is_direct`）；
- :func:`fxapk.core.evidence_scope.project_serialized_closure` 的不升级 / 空目标分支。

不变量（对下列有限模型证明）：
1. 非 ``case_evidence`` 精确令牌（batch_reference、legacy_unspecified、带空白、缺失）
   → 不得算直接证据（UNSAT）；
2. 来源为 derived-native / external-web-observation（大小写与空白归一后）
   → 即使 scope 为 case_evidence 也不得算直接证据（UNSAT）；
3. 投影不升级：输入 status 非 complete → 输出不得为 complete（UNSAT）；
   complete 但 targets 为空 → 输出必须 failed（非 failed UNSAT）；
4. 阳性控制：case_evidence + 直接来源 SAT；
5. L1：每个抽象状态构造安全合成输入，逐点比较生产 Python 与模型；
6. observed-contact 消费者（:attr:`fxapk.core.models.Lead.is_runtime_contact`、
   :func:`fxapk.core.enrichment._endpoint_runtime_observed`）：直接来源 × EvidenceScope
   有限域上，仅 ``case_evidence`` × {runtime, runtime-pcap} 可为真；runtime-derived /
   decrypted / tshark 等「运行时出现」标签、静态 / 网页 / 派生来源、batch / legacy
   作用域一律为假（UNSAT）；宽口径 ``is_runtime_seen`` 与 contact 不等价（SAT 反例）。

假设 / 范围外（未证明）：
- 单条 ref 抽象；多条 ref 的语义为「任一成立」，依赖生产代码的列表推导，未建模；
- 非空 targets 的投影仅对单目标匹配与顶层 gaps 做差分，不证明其他闭环层次；
- 来源域为有限代表值，未穷举任意字符串。
"""
from __future__ import annotations

import itertools

import pytest

z3 = pytest.importorskip("z3", reason="z3-solver 为形式化矩阵可选依赖；QA 环境缺失时跳过")

from fxapk.core.evidence_scope import (  # noqa: E402
    project_serialized_closure,
    serialized_has_case_evidence,
)
from fxapk.core.enrichment import _endpoint_runtime_observed  # noqa: E402
from fxapk.core.models import (  # noqa: E402
    Endpoint,
    Evidence,
    EvidenceScope,
    Lead,
    LeadCategory,
)

_MISSING = object()
_SCOPES = ("case_evidence", "batch_reference", "legacy_unspecified", " case_evidence ", _MISSING)
_SOURCES = ("runtime", "dex", "derived-native", " External-Web-Observation ", None)
_SOURCE_DIRECT = (True, True, False, False, True)  # None：非字符串来源按「只看 scope」
_STATUSES = ("complete", "partial", "failed", " complete ")

_S = z3.Int("scope")
_R = z3.Int("source")
_REF_DOMAIN = z3.And(_S >= 0, _S < len(_SCOPES), _R >= 0, _R < len(_SOURCES))


def _source_direct(r):
    return z3.Or(*[r == i for i, ok in enumerate(_SOURCE_DIRECT) if ok])


def _model_direct(s, r):
    return z3.And(s == 0, _source_direct(r))


def _check(*constraints):
    s = z3.Solver()
    s.add(*constraints)
    return s.check()


def test_non_case_scope_never_direct_unsat():
    assert _check(_REF_DOMAIN, _S != 0, _model_direct(_S, _R)) == z3.unsat


def test_non_direct_source_never_direct_unsat():
    assert _check(_REF_DOMAIN, z3.Not(_source_direct(_R)), _model_direct(_S, _R)) == z3.unsat


def test_ref_positive_control_sat():
    assert _check(_REF_DOMAIN, _model_direct(_S, _R)) == z3.sat


@pytest.mark.parametrize(
    "si,ri", list(itertools.product(range(len(_SCOPES)), range(len(_SOURCES))))
)
def test_ref_production_matches_model(si, ri):
    ref: dict[str, object] = {"location": "synthetic", "source": _SOURCES[ri]}
    if _SCOPES[si] is not _MISSING:
        ref["scope"] = _SCOPES[si]
    expected = z3.is_true(z3.simplify(_model_direct(z3.IntVal(si), z3.IntVal(ri))))
    actual = serialized_has_case_evidence({"evidence": [ref]}, "evidence")
    assert actual is expected, (_SCOPES[si], _SOURCES[ri], actual)


# 投影模型：输入 status 枚举 × targets 是否为空（仅空目标分支）。
_IN = z3.Int("status_in")
_OUT_COMPLETE, _OUT_FAILED, _OUT_SAME = 0, 1, 2


def _model_projection(i):
    """输出类别：strip 后为 complete 且目标为空 → failed；否则原样。"""
    is_complete = z3.Or(i == 0, i == 3)
    return z3.If(is_complete, _OUT_FAILED, _OUT_SAME)


def test_projection_never_upgrades_unsat():
    dom = z3.And(_IN >= 0, _IN < len(_STATUSES))
    assert _check(dom, _IN != 0, _IN != 3, _model_projection(_IN) == _OUT_COMPLETE) == z3.unsat


def test_projection_empty_targets_complete_must_fail_unsat():
    assert _check(z3.Or(_IN == 0, _IN == 3), _model_projection(_IN) != _OUT_FAILED) == z3.unsat


@pytest.mark.parametrize("ii", range(len(_STATUSES)))
@pytest.mark.parametrize("targets", [_MISSING, []])
def test_projection_production_matches_model(ii, targets):
    closure: dict[str, object] = {"status": _STATUSES[ii]}
    if targets is not _MISSING:
        closure["targets"] = targets
    out = project_serialized_closure({"meta": {"closure": closure}})
    category = z3.simplify(_model_projection(z3.IntVal(ii))).as_long()
    if category == _OUT_FAILED:
        assert out["status"] == "failed"
    else:
        assert out["status"] == _STATUSES[ii]
        assert out["status"] != "complete"


# ---------- observed-contact 消费者：来源 × EvidenceScope ----------
# 合成善意标签；逐项手写期望，不从生产常量推导。
_OC_SOURCES = (
    "runtime", "runtime-pcap", "runtime-derived", "runtime-decrypted", "runtime-tshark",
    "dex", "resource", "static-dex-xref", "external-web-observation", "derived-native",
    " runtime ",
)
_OC_CONTACT = (True, True, False, False, False, False, False, False, False, False, False)
_OC_SEEN = (True, True, True, True, True, False, False, False, False, False, False)
_OC_SCOPES = (EvidenceScope.CASE_EVIDENCE, EvidenceScope.BATCH_REFERENCE,
              EvidenceScope.LEGACY_UNSPECIFIED)

_OS = z3.Int("oc_scope")
_OR = z3.Int("oc_source")
_OC_DOMAIN = z3.And(_OS >= 0, _OS < len(_OC_SCOPES), _OR >= 0, _OR < len(_OC_SOURCES))


def _flag(r, table):
    hits = [r == i for i, ok in enumerate(table) if ok]
    return z3.Or(*hits) if hits else z3.BoolVal(False)


def _model_contact(s, r):
    return z3.And(s == 0, _flag(r, _OC_CONTACT))


def _model_seen(s, r):
    return z3.And(s == 0, _flag(r, _OC_SEEN))


def test_contact_non_case_scope_unsat():
    assert _check(_OC_DOMAIN, _OS != 0, _model_contact(_OS, _OR)) == z3.unsat


def test_contact_non_observed_source_unsat():
    assert _check(_OC_DOMAIN, z3.Not(_flag(_OR, _OC_CONTACT)), _model_contact(_OS, _OR)) == z3.unsat


def test_contact_positive_control_sat():
    assert _check(_OC_DOMAIN, _model_contact(_OS, _OR)) == z3.sat


def test_contact_implies_seen_unsat():
    assert _check(_OC_DOMAIN, _model_contact(_OS, _OR), z3.Not(_model_seen(_OS, _OR))) == z3.unsat


def test_seen_not_equivalent_to_contact_sat():
    assert _check(_OC_DOMAIN, _model_seen(_OS, _OR), z3.Not(_model_contact(_OS, _OR))) == z3.sat


@pytest.mark.parametrize(
    "si,ri", list(itertools.product(range(len(_OC_SCOPES)), range(len(_OC_SOURCES))))
)
def test_contact_consumers_match_model(si, ri):
    ev = Evidence(source=_OC_SOURCES[ri], location="synthetic/loc", scope=_OC_SCOPES[si])
    contact = z3.is_true(z3.simplify(_model_contact(z3.IntVal(si), z3.IntVal(ri))))
    seen = z3.is_true(z3.simplify(_model_seen(z3.IntVal(si), z3.IntVal(ri))))
    lead = Lead(category=LeadCategory.IP, value="100.64.7.1", source_refs=[ev])
    endpoint = Endpoint(value="100.64.7.1", kind="ip", evidences=[ev])
    case = (_OC_SCOPES[si].value, _OC_SOURCES[ri])
    assert lead.is_runtime_contact is contact, case
    assert _endpoint_runtime_observed(endpoint) is contact, case
    assert lead.is_runtime_seen is seen, case


def test_saved_gap_blocks_complete_with_matching_contact():
    """Single matching target: check the gap veto and its positive control."""
    gap = z3.Bool("top_level_gap")
    model = z3.And(_model_contact(_OS, _OR), z3.Not(gap))
    assert _check(_OC_DOMAIN, gap, model) == z3.unsat
    assert _check(_OC_DOMAIN, z3.Not(gap), model) == z3.sat
    target = {"kind": "domain", "value": "backend.example"}
    for si, ri, gaps in itertools.product(
        range(len(_OC_SCOPES)), range(len(_OC_SOURCES)), ([], ["unresolved"]),
    ):
        ref = {"scope": _OC_SCOPES[si].value, "source": _OC_SOURCES[ri]}
        report = {
            "meta": {"closure": {"status": "complete", "targets": [target], "gaps": gaps}},
            "endpoints": [{**target, "evidences": [ref]}],
        }
        expected = _check(model, _OS == si, _OR == ri, gap == bool(gaps)) == z3.sat
        assert project_serialized_closure(report)["status"] == ("complete" if expected else "partial")


def test_contact_mixed_refs_any_observed():
    """派生 + batch 标 runtime 不得借位；混入一条 case runtime-pcap 才为真。"""
    weak = [
        Evidence(source="runtime-derived", location="synthetic/a"),
        Evidence(source="runtime", location="synthetic/b", scope=EvidenceScope.BATCH_REFERENCE),
        Evidence(source="runtime-pcap", location="synthetic/c",
                 scope=EvidenceScope.LEGACY_UNSPECIFIED),
        Evidence(source="external-web-observation", location="synthetic/d"),
    ]
    strong = Evidence(source="runtime-pcap", location="synthetic/e")
    for refs, expected in ((weak, False), (weak + [strong], True)):
        lead = Lead(category=LeadCategory.IP, value="100.64.7.2", source_refs=list(refs))
        endpoint = Endpoint(value="100.64.7.2", kind="ip", evidences=list(refs))
        assert lead.is_runtime_contact is expected
        assert _endpoint_runtime_observed(endpoint) is expected
