"""Finite truth table of the display-only count gate, checked against the real renderer."""
from __future__ import annotations

from itertools import product

import pytest

from fxapk.core.provider_review import SCHEMA_VERSION
from fxapk.report.digest import render_case_review_overview

z3 = pytest.importorskip("z3")


def test_single_target_count_is_disclosed_iff_its_display_shape_is_authorized() -> None:
    # The model is intentionally limited to one synthetic row. It says nothing
    # about case identity, ownership, validity of a target, or access to a file.
    names = ("kind", "version", "status", "typed_count", "row_matches", "typed_flag")
    flags = [z3.Bool(name) for name in names]
    accepted = []
    missing = render_case_review_overview({}, None)
    positive = render_case_review_overview({}, {
        "kind": "pre_report_provider_review", "schema_version": SCHEMA_VERSION,
        "status": "needs_review", "selected_target_count": 1, "targets": [{}], "truncated": False,
    })
    assert positive != missing
    for k, v, s, c, r, t in product((False, True), repeat=len(names)):
        plan = {
            "kind": "pre_report_provider_review" if k else "unrecognized",
            "schema_version": SCHEMA_VERSION if v else None,
            "status": "needs_review" if s else "unrecognized",
            "selected_target_count": 1 if c else True,
            "targets": [{"local_note": "ordinary fixture text"}] if r else [],
            "truncated": False if t else None,
        }
        rendered = render_case_review_overview({}, plan)
        assert rendered in {positive, missing}
        if rendered == positive:
            accepted.append(z3.And(*[
                flag == value for flag, value in zip(flags, (k, v, s, c, r, t), strict=True)
            ]))
    guard = z3.And(*flags)
    solver = z3.Solver()
    solver.add(z3.Xor(z3.Or(*accepted), guard))
    assert solver.check() == z3.unsat
