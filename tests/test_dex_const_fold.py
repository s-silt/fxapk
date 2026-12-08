from __future__ import annotations

import pytest

from fxapk.core.dex_const_fold import FoldResult, fold_literal_expression


def test_bounded_literal_pipeline() -> None:
    result = fold_literal_expression((
        ("literal", b"dn"), ("literal", b"5m"), ("concat", None),
        ("base64", None), ("xor_byte", 1),
    ))
    assert result == FoldResult(bytes(v ^ 1 for v in b"v~f"), None)


def test_empty_and_exact_cumulative_budget() -> None:
    assert fold_literal_expression((("literal", b""),), max_bytes=0) == FoldResult(b"", None)
    ops = (("literal", b"YQ=="), ("base64", None))
    assert fold_literal_expression(ops, max_bytes=5) == FoldResult(b"a", None)
    assert fold_literal_expression(ops, max_bytes=4) == FoldResult(None, "budget")
    assert fold_literal_expression(ops, max_steps=1) == FoldResult(None, "budget")


@pytest.mark.parametrize("bad", [b"YQ", b"YR==", b"!!!!", b"YQ==\n", b"===="])
def test_noncanonical_or_invalid_base64(bad: bytes) -> None:
    assert fold_literal_expression((("literal", bad), ("base64", None))) == FoldResult(None, "invalid")


def test_no_partial_values_or_arbitrary_operations() -> None:
    assert fold_literal_expression((("literal", b"safe"), ("invoke", None))) == FoldResult(None, "unsupported")
    assert fold_literal_expression((("concat", None),)) == FoldResult(None, "invalid")
    assert fold_literal_expression((("literal", b"a"), ("literal", b"b"))) == FoldResult(None, "invalid")
    assert fold_literal_expression((("literal", b"a"), ("xor_byte", True))) == FoldResult(None, "invalid")
