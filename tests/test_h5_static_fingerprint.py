"""Benign same-member structure fixtures, not attribution or fraud classifications."""

from __future__ import annotations

import json

import pytest

from fxapk.analyzers.h5_static_fingerprint import H5Fingerprint, fingerprint_h5_asset

_NUMBER = '<input autocomplete="cc-number">'
_EXP = '<input autocomplete="cc-exp">'


def html(markup: str) -> H5Fingerprint:
    return fingerprint_h5_asset(markup.encode(), kind="html")


def test_benign_checkout_exports_only_marker() -> None:
    page = f'<!doctype html><form data-private="sample-note">{_NUMBER}{_EXP}</form>'
    assert html(page) == H5Fingerprint("payment_form_fields")


@pytest.mark.parametrize("page", [
    f"<form>{_NUMBER}</form><form>{_EXP}</form>",
    f"<template><form>{_NUMBER}{_EXP}</form></template>",
    f"<script>const example = '<form>{_NUMBER}{_EXP}</form>';</script>",
    f"<!-- <form>{_NUMBER}{_EXP}</form> -->",
    f'<form>{_NUMBER}<input form="other" autocomplete="cc-exp"></form>',
    f"<form>{_NUMBER}{_EXP}</form><section>",
    f"<form>{_NUMBER}<input autocomplete='cc-exp' autocomplete='off'></form>",
])
def test_ambiguous_or_inert_never_promoted(page: str) -> None:
    assert html(page).marker == "unknown"


def test_unconsumed_trailing_comment_voids_positive() -> None:
    page = f"<form>{_NUMBER}{_EXP}</form><!-- incomplete>"
    assert html(page) == H5Fingerprint(gap="malformed")


def test_browser_reinterpreted_select_fields_are_unknown() -> None:
    page = f"<select><option><form>{_NUMBER}{_EXP}</form></option></select>"
    assert html(page).marker == "unknown"


def test_resource_bounds_fail_closed_even_after_positive() -> None:
    positive = f"<form>{_NUMBER}{_EXP}</form>"
    assert html(positive + "<br>" * 513) == H5Fingerprint(gap="budget")
    assert html(positive + "x" * 32_768) == H5Fingerprint(gap="budget")


def test_local_source_map_declaration_only() -> None:
    doc = {"version": 3, "sources": ["webpack:///src/index.ts"], "mappings": "", "names": []}
    assert fingerprint_h5_asset(json.dumps(doc).encode(), kind="source_map") == H5Fingerprint(
        "webpack_source_map"
    )
    doc["sources"] = ["./index.ts"]
    doc["sourcesContent"] = ["webpack:///sample"]
    assert fingerprint_h5_asset(json.dumps(doc).encode(), kind="source_map") == H5Fingerprint()


@pytest.mark.parametrize("raw", [
    b'{"version":3,"sources":["webpack:///x"]}',
    b'{"version":3,"version":3,"sources":[]}',
    b'{"version":3,"sources":["webpack:///x"],"mappings":"","names":[null]}',
    b'{"version":3,"sources":["webpack:///x"],"mappings":"","names":[],"extension":NaN}',
    b"[" * 1500,
    b"\xff",
])
def test_invalid_source_map_returns_unknown(raw: bytes) -> None:
    assert fingerprint_h5_asset(raw, kind="source_map") == H5Fingerprint(gap="malformed")