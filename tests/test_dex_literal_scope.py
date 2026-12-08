"""The exact DEX reference gate proves literals, not inferred concatenation."""
from __future__ import annotations

import hashlib

import pytest

from fxapk.core import dex_query
from tests.fixtures.dex_query.dexgen import (
    DexClassSpec,
    DexMethodSpec,
    ExpectedHit,
    build_dex,
    zip_bytes,
)

_LEFT = "toy-left"
_RIGHT = "-right"
_JOINED = _LEFT + _RIGHT


def _original(*, two_members: bool = False) -> tuple[bytes, int, ExpectedHit, ExpectedHit]:
    dex = build_dex(
        (DexClassSpec("Lorg/example/SafeFixture;", (
            DexMethodSpec("left", (), "Ljava/lang/String;", _LEFT),
            DexMethodSpec("right", (), "Ljava/lang/String;", _RIGHT),
        )),),
        extra_strings=(_JOINED,),
    )
    assert _JOINED in dex.strings
    left, right = dex.hits
    assert (left.string, right.string) == (_LEFT, _RIGHT)
    members = [("classes.dex", dex.data)]
    if two_members:
        members.append(("classes2.dex", dex.data))
    return zip_bytes(members), len(dex.data), left, right


def _claimed_at(locator: ExpectedHit, claimed: str) -> tuple[dict, dict]:
    hit = {
        "descriptor": locator.descriptor,
        "offset": locator.code_unit_offset,
        "offset_unit": "code_units",
        "file_offset": locator.file_offset,
        "grade": "static-reference",
        "precision": "exact",
        "value_sha256": hashlib.sha256(claimed.encode("utf-8")).hexdigest(),
    }
    receipt = {
        "query_values": [claimed],
        "members": [{"name": "classes.dex", "ordinal": 0, "status": "hit", "hits": [hit]}],
    }
    return receipt, hit


@pytest.mark.parametrize("locator_index", (0, 1))
def test_unreferenced_pool_string_is_not_a_proven_join(locator_index: int) -> None:
    original, _, left, right = _original()
    locator = (left, right)[locator_index]
    receipt, hit = _claimed_at(locator, locator.string)
    exact = dex_query._verify_xref_hits(original, receipt)
    assert exact.verified and exact.status == "verified_against_apk"
    assert exact.hit_ids == frozenset({id(hit)})

    # Both pieces and even the combined string are present in the original.
    # That does not prove either exact method reference returned the combination.
    inferred, _ = _claimed_at(locator, _JOINED)
    with pytest.raises(dex_query.DexQueryError, match="xref_mismatch") as exc:
        dex_query._verify_xref_hits(original, inferred)
    assert exc.value.reason == "xref_mismatch"


def test_per_member_budget_rejects_before_read(monkeypatch: pytest.MonkeyPatch) -> None:
    original, body_size, _, _ = _original()
    limits = dex_query.DexQueryLimits(uncompressed_bytes=body_size - 1)

    def not_called(*_args: object, **_kwargs: object) -> None:
        pytest.fail("over-budget DEX member was read")

    monkeypatch.setattr(dex_query, "_read_member", not_called)
    with pytest.raises(dex_query.DexQueryError, match="oversize") as exc:
        dex_query.inventory_dex_bytes(original, limits)
    assert exc.value.reason == "oversize"


def test_aggregate_budget_records_gap_and_does_not_parse_skipped_member(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original, body_size, left, _ = _original(two_members=True)
    limits = dex_query.DexQueryLimits(uncompressed_bytes=body_size)
    read = dex_query._read_member
    names = []

    def track_read(handle, entry, bounds):
        names.append(entry["name"])
        return read(handle, entry, bounds)

    def no_parse(*_args: object, **_kwargs: object) -> None:
        pytest.fail("verification parsed a skipped DEX member")

    monkeypatch.setattr(dex_query, "_read_member", track_read)
    monkeypatch.setattr(dex_query, "_parse_dex", no_parse)
    members, skipped, truncated = dex_query.inventory_dex_bytes(original, limits)
    assert [m.name for m in members] == names == ["classes.dex"]
    assert truncated
    assert skipped == [{"ordinal": 1, "name": "classes2.dex", "status": "skipped", "reason": "oversize"}]

    # Use the same real inventory path with a tiny policy, not a fake parser answer.
    monkeypatch.setattr(dex_query, "DexQueryLimits", lambda: limits)
    receipt, _ = _claimed_at(left, left.string)
    receipt["members"][0].update(name="classes2.dex", ordinal=1)
    limited = dex_query._verify_xref_hits(original, receipt)
    assert names == ["classes.dex", "classes.dex"]
    assert not limited.verified and limited.status == "parse_unavailable"
    assert not limited.hit_ids
