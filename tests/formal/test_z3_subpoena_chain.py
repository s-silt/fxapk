# -*- coding: utf-8 -*-
"""NX-1B Z3 formal proof aligned with fxapk.core.subpoena_return predicates.

Proved invariants over the finite decision domains:
1. Chain completion (``can_complete_chain`` / ``evaluate_chain_status``):
   - Unbound return -> never ``complete`` (UNSAT).
   - Unverified local bytes, non-direct scope, invalid provenance, or missing
     independent authentication (e.g., manifest self-assertion) -> never ``complete`` (UNSAT).
   - Pending hops > 0 or empty return count -> never ``complete`` (UNSAT).
   - Positive control when all requirements hold and pending_hops == 0 (SAT).
   - Exhaustive differential check: production Python == Z3 model at every state.
2. Closure non-promotion (``project_closure_after_return``):
   - Non-complete input closure can never be promoted to ``complete`` (UNSAT).
   - Complete input closure with pending or unverified return must downgrade to ``partial`` (UNSAT).
   - Exhaustive differential check against production Python.
3. Hop letter eligibility (``hop_is_confirmed_pending``):
   - Unbound, unverified bytes, non-direct scope, invalid provenance, unconfirmed,
     non-pending, invalid target, missing recipient, or missing evidence -> never eligible (UNSAT).
   - Positive control (SAT) + exhaustive differential check against production Python.
4. Exclusive atomic output (``can_publish_exclusive_output``):
   - Pre-existing destination -> never publish (no overwrite, UNSAT).
   - Symlink destination or symlink ancestor -> never publish (UNSAT).
   - Input path alias -> never publish (UNSAT).
   - Positive control (SAT) + exhaustive differential check against production Python.
"""

from __future__ import annotations

import itertools

import pytest

z3 = pytest.importorskip("z3", reason="z3-solver is optional for formal verification suites")

from fxapk.core.subpoena_return import (  # noqa: E402
    can_complete_chain,
    can_publish_exclusive_output,
    evaluate_chain_status,
    hop_is_confirmed_pending,
    project_closure_after_return,
)

# Status enum indices for Z3 chain-status model.
_ST_EMPTY = 0
_ST_UNVERIFIED = 1
_ST_PENDING_HOPS = 2
_ST_AWAITING_AUTH = 3
_ST_COMPLETE = 4
_STATUS_NAMES = ("empty", "unverified", "pending_hops", "awaiting_independent_auth", "complete")

# Closure enum indices.
_CL_NONE = 0
_CL_FAILED = 1
_CL_PARTIAL = 2
_CL_COMPLETE = 3
_CLOSURE_VALUES = (None, "failed", "partial", "complete")


def _check(*constraints: object) -> object:
    solver = z3.Solver()
    solver.add(*constraints)
    return solver.check()


# ---------------------------------------------------------------------------
# 1. Chain completion & status
# ---------------------------------------------------------------------------


def _model_chain_status(
    ret_cnt: object,
    bound: object,
    bytes_ok: object,
    scope_ok: object,
    prov_ok: object,
    auth_ok: object,
    pending: object,
) -> object:
    verified_local = z3.And(bound, bytes_ok, scope_ok, prov_ok)
    return z3.If(
        ret_cnt <= 0,
        _ST_EMPTY,
        z3.If(
            z3.Not(verified_local),
            _ST_UNVERIFIED,
            z3.If(
                pending > 0,
                _ST_PENDING_HOPS,
                z3.If(z3.Not(auth_ok), _ST_AWAITING_AUTH, _ST_COMPLETE),
            ),
        ),
    )


def _model_chain_complete(
    ret_cnt: object,
    bound: object,
    bytes_ok: object,
    scope_ok: object,
    prov_ok: object,
    auth_ok: object,
    pending: object,
) -> object:
    return z3.And(ret_cnt > 0, bound, bytes_ok, scope_ok, prov_ok, auth_ok, pending == 0)


def test_unbound_chain_never_complete_unsat() -> None:
    rc, pend = z3.Ints("rc pend")
    bound, b_ok, s_ok, p_ok, a_ok = z3.Bools("bound b_ok s_ok p_ok a_ok")
    dom = z3.And(rc >= 0, pend >= 0)
    status = _model_chain_status(rc, bound, b_ok, s_ok, p_ok, a_ok, pend)
    assert _check(dom, z3.Not(bound), status == _ST_COMPLETE) == z3.unsat
    assert _check(dom, z3.Not(bound), _model_chain_complete(rc, bound, b_ok, s_ok, p_ok, a_ok, pend)) == z3.unsat


def test_unverified_or_unauthenticated_chain_never_complete_unsat() -> None:
    rc, pend = z3.Ints("rc pend")
    bound, b_ok, s_ok, p_ok, a_ok = z3.Bools("bound b_ok s_ok p_ok a_ok")
    dom = z3.And(rc >= 0, pend >= 0)
    status = _model_chain_status(rc, bound, b_ok, s_ok, p_ok, a_ok, pend)
    unverified = z3.Or(z3.Not(b_ok), z3.Not(s_ok), z3.Not(p_ok), z3.Not(a_ok))
    assert _check(dom, unverified, status == _ST_COMPLETE) == z3.unsat


def test_pending_hops_or_empty_never_complete_unsat() -> None:
    rc, pend = z3.Ints("rc pend")
    bound, b_ok, s_ok, p_ok, a_ok = z3.Bools("bound b_ok s_ok p_ok a_ok")
    dom = z3.And(rc >= 0, pend >= 0)
    status = _model_chain_status(rc, bound, b_ok, s_ok, p_ok, a_ok, pend)
    assert _check(dom, z3.Or(rc == 0, pend > 0), status == _ST_COMPLETE) == z3.unsat


def test_chain_complete_positive_control_sat() -> None:
    rc, pend = z3.Ints("rc pend")
    bound, b_ok, s_ok, p_ok, a_ok = z3.Bools("bound b_ok s_ok p_ok a_ok")
    dom = z3.And(rc >= 0, pend >= 0)
    status = _model_chain_status(rc, bound, b_ok, s_ok, p_ok, a_ok, pend)
    assert _check(dom, status == _ST_COMPLETE) == z3.sat


@pytest.mark.parametrize(
    "rc,bound,b_ok,s_ok,p_ok,a_ok,pend",
    list(itertools.product((0, 1), (False, True), (False, True), (False, True), (False, True), (False, True), (0, 1))),
)
def test_chain_production_matches_model(
    rc: int,
    bound: bool,
    b_ok: bool,
    s_ok: bool,
    p_ok: bool,
    a_ok: bool,
    pend: int,
) -> None:
    expected_idx = z3.simplify(
        _model_chain_status(
            z3.IntVal(rc),
            z3.BoolVal(bound),
            z3.BoolVal(b_ok),
            z3.BoolVal(s_ok),
            z3.BoolVal(p_ok),
            z3.BoolVal(a_ok),
            z3.IntVal(pend),
        )
    ).as_long()
    expected_complete = z3.is_true(
        z3.simplify(
            _model_chain_complete(
                z3.IntVal(rc),
                z3.BoolVal(bound),
                z3.BoolVal(b_ok),
                z3.BoolVal(s_ok),
                z3.BoolVal(p_ok),
                z3.BoolVal(a_ok),
                z3.IntVal(pend),
            )
        )
    )
    actual_status = evaluate_chain_status(
        return_count=rc,
        all_bound=bound,
        all_bytes_verified=b_ok,
        all_scope_direct=s_ok,
        all_provenance_valid=p_ok,
        all_independently_authenticated=a_ok,
        pending_hop_count=pend,
    )
    actual_complete = can_complete_chain(
        return_count=rc,
        all_bound=bound,
        all_bytes_verified=b_ok,
        all_scope_direct=s_ok,
        all_provenance_valid=p_ok,
        all_independently_authenticated=a_ok,
        pending_hop_count=pend,
    )
    assert actual_status == _STATUS_NAMES[expected_idx]
    assert actual_complete is expected_complete


# ---------------------------------------------------------------------------
# 2. Closure non-promotion
# ---------------------------------------------------------------------------


def _model_closure_after(cl_in: object, chain_complete: object, pending_or_unverified: object) -> object:
    return z3.If(
        cl_in == _CL_COMPLETE,
        z3.If(z3.Or(z3.Not(chain_complete), pending_or_unverified), _CL_PARTIAL, _CL_COMPLETE),
        cl_in,
    )


def test_closure_never_promoted_unsat() -> None:
    cl_in = z3.Int("cl_in")
    cc, pou = z3.Bools("cc pou")
    dom = z3.And(cl_in >= 0, cl_in < len(_CLOSURE_VALUES))
    cl_out = _model_closure_after(cl_in, cc, pou)
    assert _check(dom, cl_in != _CL_COMPLETE, cl_out == _CL_COMPLETE) == z3.unsat
    assert _check(dom, cl_in == _CL_COMPLETE, z3.Or(z3.Not(cc), pou), cl_out != _CL_PARTIAL) == z3.unsat


@pytest.mark.parametrize(
    "cl_idx,cc,pou",
    list(itertools.product(range(len(_CLOSURE_VALUES)), (False, True), (False, True))),
)
def test_closure_projection_production_matches_model(cl_idx: int, cc: bool, pou: bool) -> None:
    expected_idx = z3.simplify(
        _model_closure_after(z3.IntVal(cl_idx), z3.BoolVal(cc), z3.BoolVal(pou))
    ).as_long()
    actual = project_closure_after_return(
        _CLOSURE_VALUES[cl_idx], chain_complete=cc, has_pending_or_unverified=pou
    )
    assert actual == _CLOSURE_VALUES[expected_idx]


# ---------------------------------------------------------------------------
# 3. Hop letter eligibility
# ---------------------------------------------------------------------------


def _model_hop_eligible(
    bound: object,
    b_ok: object,
    s_ok: object,
    p_ok: object,
    confirmed: object,
    is_pending: object,
    target_ok: object,
    has_recip: object,
    has_ev: object,
) -> object:
    return z3.And(bound, b_ok, s_ok, p_ok, confirmed, is_pending, target_ok, has_recip, has_ev)


def test_unbound_or_unverified_hop_never_eligible_unsat() -> None:
    flags = z3.Bools("bound b_ok s_ok p_ok confirmed is_pending target_ok has_recip has_ev")
    elig = _model_hop_eligible(*flags)
    for flag in flags:
        assert _check(z3.Not(flag), elig) == z3.unsat
    assert _check(elig) == z3.sat


@pytest.mark.parametrize(
    "bound,b_ok,s_ok,p_ok,confirmed,status,target_ok,has_recip,has_ev",
    list(
        itertools.product(
            (False, True),
            (False, True),
            (False, True),
            (False, True),
            (False, True),
            ("pending", "resolved"),
            (False, True),
            (False, True),
            (False, True),
        )
    ),
)
def test_hop_eligibility_production_matches_model(
    bound: bool,
    b_ok: bool,
    s_ok: bool,
    p_ok: bool,
    confirmed: bool,
    status: str,
    target_ok: bool,
    has_recip: bool,
    has_ev: bool,
) -> None:
    expected = z3.is_true(
        z3.simplify(
            _model_hop_eligible(
                z3.BoolVal(bound),
                z3.BoolVal(b_ok),
                z3.BoolVal(s_ok),
                z3.BoolVal(p_ok),
                z3.BoolVal(confirmed),
                z3.BoolVal(status == "pending"),
                z3.BoolVal(target_ok),
                z3.BoolVal(has_recip),
                z3.BoolVal(has_ev),
            )
        )
    )
    actual = hop_is_confirmed_pending(
        return_bound=bound,
        bytes_verified=b_ok,
        scope_direct=s_ok,
        provenance_valid=p_ok,
        hop_confirmed=confirmed,
        hop_status=status,
        target_valid=target_ok,
        has_recipient=has_recip,
        has_evidence_items=has_ev,
    )
    assert actual is expected


# ---------------------------------------------------------------------------
# 4. Exclusive atomic output (no overwrite, no symlink, no alias)
# ---------------------------------------------------------------------------


def _model_can_publish(exists: object, dest_sym: object, anc_sym: object, alias: object) -> object:
    return z3.And(z3.Not(exists), z3.Not(dest_sym), z3.Not(anc_sym), z3.Not(alias))


def test_no_overwrite_symlink_or_alias_unsat() -> None:
    exists, dest_sym, anc_sym, alias = z3.Bools("exists dest_sym anc_sym alias")
    pub = _model_can_publish(exists, dest_sym, anc_sym, alias)
    assert _check(exists, pub) == z3.unsat
    assert _check(z3.Or(dest_sym, anc_sym), pub) == z3.unsat
    assert _check(alias, pub) == z3.unsat
    assert _check(pub) == z3.sat


@pytest.mark.parametrize(
    "exists,dest_sym,anc_sym,alias",
    list(itertools.product((False, True), (False, True), (False, True), (False, True))),
)
def test_exclusive_output_production_matches_model(
    exists: bool, dest_sym: bool, anc_sym: bool, alias: bool
) -> None:
    expected = z3.is_true(
        z3.simplify(
            _model_can_publish(
                z3.BoolVal(exists),
                z3.BoolVal(dest_sym),
                z3.BoolVal(anc_sym),
                z3.BoolVal(alias),
            )
        )
    )
    actual = can_publish_exclusive_output(
        destination_exists=exists,
        destination_is_symlink=dest_sym,
        ancestor_is_symlink=anc_sym,
        aliases_input=alias,
    )
    assert actual is expected
