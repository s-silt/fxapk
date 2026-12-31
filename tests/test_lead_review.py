from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from fxapk.core.dex_query import import_receipt
from fxapk.core.evidence_scope import project_serialized_leads
from tests.test_dex_query_import_trust import _case_report, _store, _two_method_receipt
from tests.test_lead_changes import lead, report


def imported(tmp_path: Path, *, original: bool = True) -> dict:
    apk, receipt, _, _ = _two_method_receipt(tmp_path)
    saved = _case_report(str(receipt["apk_sha256"]))
    _store(tmp_path / "receipt", receipt)
    (tmp_path / "original").write_text(json.dumps(saved), encoding="utf-8")
    out = tmp_path / "imported"
    import_receipt(tmp_path / "receipt", tmp_path / "original", out, apk=apk if original else None)
    return json.loads((out / "report.json").read_bytes())


def test_real_import_receipt_survives_replay_and_local_damage(tmp_path: Path) -> None:
    data = imported(tmp_path)
    ref = data["leads"][0]["source_refs"][-1]
    assert ref["provenance"].get("method_binding")
    from fxapk.core.lead_review import review_leads

    item = review_leads(data)["items"][0]
    assert item["claims"]["reference"] == "exact"
    assert "hasValue" in item["methods"][0]["method"]
    for section, field, bad in (
        ("locator", "method_descriptor", "Lexample/invalid/Trust;->hasValue(I)Ljava/lang/String;"),
        ("provenance", "member_path", "classes2.dex"),
        ("provenance", "member_sha256", "b" * 64),
        ("locator", "instruction_offset", 333),
    ):
        copy = deepcopy(data)
        copy["leads"][0]["source_refs"][-1][section][field] = bad
        result = review_leads(copy)["items"][0]
        assert result["claims"]["reference"] == "missing"
        assert "receipt_mismatch" in result["gaps"]
        assert [r["source"] for r in project_serialized_leads(copy)[0]["source_refs"]] == ["runtime"]
        assert result["advice"] == item["advice"]
    data["meta"]["sample_sha256"] = "a"*64
    assert review_leads(data)["items"][0]["claims"]["reference"] == "missing"


def test_unverified_import_is_locatable_but_not_an_exact_match(tmp_path: Path) -> None:
    from fxapk.core.lead_review import review_leads
    item = review_leads(imported(tmp_path, original=False))["items"][0]
    assert item["claims"]["reference"] == "missing"
    assert "unverified_receipt" in item["gaps"]
    assert item["sources"]


def test_cached_method_and_callers_are_bound_to_one_index(tmp_path: Path) -> None:
    from fxapk.core.lead_review import review_leads
    from fxapk.core.method_links import indexed_links
    from tests.test_jadx_usage_context import _build_index

    root = tmp_path / "fixture"
    index = _build_index(root, {"com/a/Boot.java": '''
package com.a;
class Boot {
    void start() {
        open();
    }
    String open() {
        return "demo.example.test";
    }
    String open(int i) {
        return "demo.example.test";
    }
}
'''}, ["demo.example.test"])
    data = report([lead("demo", "建议调证")])
    meta = data["meta"]
    meta["jadx_index_key"] = index.manifest.index_key
    anchor = {"replay_ok": True, "digest": "a"*64}
    meta["jadx_judgment_ledger"] = anchor
    value = data["leads"][0]["value"]
    anchor["lead_references"] = indexed_links(index, [value], meta, max_hits=8)
    item = review_leads(data)["items"][0]
    assert {r["method"] for r in item["methods"]} == {"com.a.Boot#open/0", "com.a.Boot#open/1"}
    assert item["claims"]["reference"] == "method_context"
    assert any(row["paths"] for row in item["methods"])
    anchor["lead_references"] = indexed_links(index, [value], meta, max_hits=1)
    item = review_leads(data)["items"][0]
    assert len(item["methods"]) == 1 and "method_limit" in item["gaps"]
    meta["jadx_index_key"] = "b"*64
    item = review_leads(data)["items"][0]
    assert item["methods"] == [] and "index_mismatch" in item["gaps"]
    assert item["sources"] and item["advice"] == "建议调证"


@pytest.mark.parametrize("recovered", [1, 2])
def test_real_multi_dex_keeps_exact_survivor_and_overloads(tmp_path: Path, recovered: int) -> None:
    import hashlib

    from fxapk.core.dex_query import DexQueryLimits, _receipt_from_worker, inventory_dex_members
    from fxapk.core.lead_review import review_leads
    from tests.fixtures.dex_query.dexgen import DexClassSpec, DexMethodSpec, build_dex, zip_bytes
    from tests.test_dex_query_import_trust import _VALUE

    dexes = [build_dex((DexClassSpec(f"Lexample/invalid/{name};", (
        DexMethodSpec("read", args, "Ljava/lang/String;", _VALUE),
    )),)) for name, args in (("One", ()), ("Two", ("I",)))]
    apk = tmp_path / "fixture.apk"
    apk.write_bytes(zip_bytes([("classes.dex", dexes[0].data), ("classes2.dex", dexes[1].data)]))
    members, skipped, truncated = inventory_dex_members(apk)
    rows = []
    for m, dex in zip(members, dexes, strict=True):
        hit, = dex.hits
        rows.append({
            "name": m.name, "ordinal": m.ordinal, "sha256": m.sha256, "status": "hit",
            "precision": "exact", "truncated": False, "hits": [{
                "value_sha256": hashlib.sha256(_VALUE.encode()).hexdigest(),
                "descriptor": hit.descriptor, "offset": hit.code_unit_offset, "offset_unit": "code_units",
                "file_offset": hit.file_offset, "precision": "exact",
            }],
        })
    sample = hashlib.sha256(apk.read_bytes()).hexdigest()
    receipt = _receipt_from_worker({"members": rows}, sample, [_VALUE], members, skipped, truncated, DexQueryLimits())
    _store(tmp_path / "receipt", receipt)
    (tmp_path / "original").write_text(json.dumps(_case_report(sample)), encoding="utf-8")
    output = tmp_path / "output"
    import_receipt(tmp_path / "receipt", tmp_path / "original", output, apk=apk)
    data = json.loads((output / "report.json").read_bytes())
    assert len(review_leads(data)["items"][0]["methods"]) == 2
    if recovered == 1:
        ref = next(r for r in data["leads"][0]["source_refs"]
                   if r.get("provenance", {}).get("member_path") == "classes2.dex")
        ref["locator"]["method_descriptor"] = dexes[0].hits[0].descriptor
    row = review_leads(data)["items"][0]
    assert row["claims"]["reference"] == "exact"
    assert {m["method"] for m in row["methods"]} == {d.hits[0].descriptor for d in dexes[:recovered]}
    assert ("receipt_mismatch" in row["gaps"]) == (recovered == 1)
    assert {m["dex"]["member_path"] for m in row["methods"]} == {m.name for m in members[:recovered]}


@pytest.mark.parametrize("category,value", [("REMOTE_CONFIG", "cfg.example.test"), ("CONFIG_KEY", "JSBridge:TestBridge")])
def test_sources_without_runtime_do_not_claim_use(tmp_path: Path, category: str, value: str) -> None:
    from fxapk.core.lead_review import review_leads
    from fxapk.core.method_links import indexed_links
    from tests.test_jadx_usage_context import _build_index

    item = lead("cfg", "待核")
    item.update(category=category, value=value)
    data = report([item])
    meta = data["meta"]
    static = review_leads(data)["items"][0]
    assert static["claims"]["declaration"] and not static["methods"]
    assert "method_missing" in static["gaps"]
    token = value.removeprefix("JSBridge:")
    source = '''package com.a;
class Boot {
    static final String NAME = "TOKEN";
    String read() {
        return "TOKEN";
    }
}
'''.replace("TOKEN", token)
    index = _build_index(tmp_path / "index", {"com/a/Boot.java": source}, [token])
    meta["jadx_index_key"] = index.manifest.index_key
    ledger = {"replay_ok": True, "digest": "a"*64}
    meta["jadx_judgment_ledger"] = ledger
    ledger["lead_references"] = indexed_links(index, [value], meta)
    row = review_leads(data)["items"][0]
    assert [m["method"] for m in row["methods"]] == ["com.a.Boot#read/0"]
    assert "outside_method" in row["gaps"]
    assert not any(row["claims"][k] for k in ("consumed", "contacted", "bridge_called", "bridge_registered"))
    ledger["lead_references"] = indexed_links(index, [value], meta, max_hits=0)
    row = review_leads(data)["items"][0]
    assert "method_limit" in row["gaps"] and not row["methods"]
    ledger["replay_ok"] = False
    assert "index_mismatch" in review_leads(data)["items"][0]["gaps"]
    data["leads"][0]["source_refs"] = []
    assert not review_leads(data)["items"][0]["claims"]["declaration"]
