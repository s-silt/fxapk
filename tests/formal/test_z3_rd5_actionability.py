"""Prove the policy invariants against the live integer kernel."""
from __future__ import annotations

import ast
import inspect
from typing import Any

import pytest

from fxapk.core import _rd5_actionability as policy

z3 = pytest.importorskip("z3", reason="z3-solver is optional for formal verification suites")

_OPS = {
    ast.Add: lambda a, b: a + b,
    ast.Sub: lambda a, b: a - b,
    ast.Mult: lambda a, b: a * b,
    ast.Eq: lambda a, b: a == b,
    ast.GtE: lambda a, b: a >= b,
    ast.Lt: lambda a, b: a < b,
    ast.Gt: lambda a, b: a > b,
}


def _expr(node: ast.expr, env: dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.BinOp):
        return _OPS[type(node.op)](_expr(node.left, env), _expr(node.right, env))
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        return _OPS[type(node.ops[0])](_expr(node.left, env), _expr(node.comparators[0], env))
    if isinstance(node, ast.BoolOp):
        op = z3.And if isinstance(node.op, ast.And) else z3.Or
        return op(*(_expr(value, env) for value in node.values))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return z3.Not(_expr(node.operand, env))
    if isinstance(node, ast.IfExp):
        return z3.If(_expr(node.test, env), _expr(node.body, env), _expr(node.orelse, env))
    if isinstance(node, ast.Tuple):
        return tuple(_expr(value, env) for value in node.elts)
    raise AssertionError(ast.dump(node))


def _branch(node: ast.stmt, env: dict[str, Any]) -> tuple[str, Any]:
    if isinstance(node, ast.Assign):
        assert len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
        return node.targets[0].id, _expr(node.value, env)
    assert isinstance(node, ast.If)
    assert len(node.body) == len(node.orelse) == 1
    yes_key, yes = _branch(node.body[0], env)
    no_key, no = _branch(node.orelse[0], env)
    assert yes_key == no_key
    return yes_key, z3.If(_expr(node.test, env), yes, no)


def _symbolic() -> tuple[Any, dict[str, Any], list[Any]]:
    tree = ast.parse(inspect.getsource(policy._compute_exact_tier_and_score_ints)).body[0]
    assert isinstance(tree, ast.FunctionDef)
    weights = policy._weights()
    assert weights is not None
    args = [a.arg for a in tree.args.args]
    # The live adapter defines the positional order, so use its AST rather than
    # reconstructing the coefficient mapping in the test.
    adapter = ast.parse(inspect.getsource(policy._compute_exact_tier_and_score_fast)).body[0]
    assert isinstance(adapter, ast.FunctionDef)
    statement = adapter.body[-1]
    assert isinstance(statement, ast.Return) and isinstance(statement.value, ast.Call)
    env: dict[str, Any] = {}
    state: dict[str, Any] = {}
    for arg, indexed in zip(args, statement.value.args, strict=True):
        assert isinstance(indexed, ast.Subscript) and isinstance(indexed.value, ast.Name)
        assert isinstance(indexed.slice, ast.Constant) and isinstance(indexed.slice.value, str)
        if indexed.value.id == "weights":
            env[arg] = weights[indexed.slice.value]
        else:
            assert indexed.value.id == "state"
            state[arg] = env[arg] = z3.Int(arg)
    for name in ("TIER_SUPPRESSED_NOISE", "TIER_STANDARD_REVIEW", "TIER_HIGH_PRIORITY",
                 "TIER_TOP_PRIORITY", "SUBSCORE_MIN", "SUBSCORE_MAX", "TIER_STRIDE"):
        env[name] = getattr(policy, name)
    for stmt in tree.body[1:]:
        if isinstance(stmt, ast.Return):
            assert stmt.value is not None
            result = _expr(stmt.value, env)
            break
        key, value = _branch(stmt, env)
        env[key] = value
    else:
        raise AssertionError("kernel did not return")
    bounds = {"f_jur": 2, "f_anc": 4, "f_turn": 2, "f_hd": 3, "f_pf": 3}
    return result, state, [z3.And(v >= 0, v <= bounds.get(k, 1)) for k, v in state.items()]


def test_rd5_z3_priority_invariants() -> None:
    (tier, subscore, score), s, domain = _symbolic()

    def prove(*conditions: Any) -> None:
        solver = z3.Solver()
        solver.set(timeout=5_000)
        solver.add(*domain, *conditions)
        assert solver.check() == z3.unsat

    noise = z3.Or(s["is_sdk"] == 1, s["is_sink"] == 1)
    authenticated = z3.And(s["f_sha"] == 1, s["f_chain"] == 1)
    verified_origin = z3.And(authenticated, s["f_h2"] == 1, s["f_anc"] == 2, s["f_hd"] >= 2)
    prove(z3.Not(noise), s["f_jur"] == 2, s["f_anc"] == 3, score < 200_000)
    prove(z3.Not(noise), s["f_jur"] == 0, s["f_anc"] == 0, score >= 200_000)
    prove(noise, z3.Or(tier != 0, subscore != 0, score != 0))
    prove(z3.Not(noise), (tier == 3) != verified_origin)
    prove(z3.substitute(subscore, (s["f_mod"], z3.IntVal(1))) >
          z3.substitute(subscore, (s["f_mod"], z3.IntVal(0))))

