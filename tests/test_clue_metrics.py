from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from fxapk.core import recognition_evaluation as ev
from fxapk.core.models import ADVICE_INVESTIGATE, ADVICE_REVIEW
from tests.test_recognition_group_clue import SHA_A, SHA_B, _clue, _label_set, _MANIFEST

A, B, C, U = "suspect_first_party", "inherited_third_party", "shared_infrastructure", "unknown"
SPLIT = "test_temporal_seen"


def six():
    truth = [("valid", A), ("valid", B), ("valid", C), ("valid", U), ("invalid", U), None, ("valid", C)]
    labels = _label_set(*(replace(_clue(f"t{i}", *item), sample_sha256=SHA_A)
                          for i, item in enumerate(truth) if item))
    rows = tuple(ev.CluePrediction(f"t{i}", SHA_A, "valid", owner, "unresolvable")
                 for i, owner in enumerate([A, A, U, U, A, A]))
    return labels, rows


def score(labels, rows, top_n=6):
    from fxapk.core.clue_metrics import evaluate_clues_v2

    return evaluate_clues_v2(labels, _MANIFEST, SPLIT, rows, top_n=top_n, layers=("gold_external",))


def test_v2_hand_calculation_and_f6() -> None:
    labels, rows = six()
    legacy = ev.evaluate_clues(labels, _MANIFEST, SPLIT, rows, top_n=6, layers=("gold_external",))
    assert legacy.validity_precision == 4 / 5 and legacy.valid_and_ownership_precision == 2 / 5
    assert legacy.evidence_ref_completeness == 1
    result = score(labels, rows)
    for metric, expected in {
        "strict_joint": (1, 5), "validity_precision": (4, 5), "ownership_hit": (1, 3),
        "ownership_error": (1, 3), "ownership_abstain": (1, 3), "unknown_retention": (1, 1),
        "unlabeled": (1, 6), "target_recall": (4, 5), "evidence_resolved": (0, 6),
    }.items():
        assert result["ratios"][metric] == {"numerator": expected[0], "denominator": expected[1]}
        assert result["metrics"][metric] == expected[0] / expected[1]
    assert result["rows"][3]["ownership"] == "unknown_retained"
    assert result["rows"][4]["validity"] == "false_positive"
    assert result["rows"][5]["validity"] == "unlabeled"
    assert len(result["missed"]) == 1 and result["metrics"]["returned"] == 6


def test_verdict_and_top_order_affect_classification() -> None:
    labels, rows = six()
    bad = (replace(rows[0], predicted_verdict="invalid"), *rows[1:])
    assert score(labels, bad)["metrics"]["strict_joint"] == 0
    assert score(labels, bad)["metrics"]["validity_precision"] == 3 / 4
    assert score(labels, bad)["metrics"]["target_recall"] == 3 / 5
    assert score(labels, rows, 1)["metrics"]["strict_joint"] == 1
    assert score(labels, rows[::-1], 1)["metrics"]["strict_joint"] is None
    unknown = tuple(replace(r, predicted_verdict=U, predicted_ownership=U) for r in rows)
    m = score(labels, unknown)["metrics"]
    assert m["validity_coverage"] == m["strict_joint"] == m["target_recall"] == 0
    assert m["validity_precision"] is None
    assert score(_label_set(), rows)["metrics"]["unlabeled"] == 1
    assert score(_label_set(), ())["metrics"]["unlabeled"] is None


def test_unresolved_truth_and_mismatched_identities() -> None:
    labels, rows = six()
    first = labels.effective[0]
    unknown = score(_label_set(replace(first, verdict=U)), rows[:1])
    assert unknown["metrics"]["truth_unknown"] == 1
    assert unknown["metrics"]["validity_precision"] is None
    assert unknown["metrics"]["unlabeled"] == 0
    for bad in ((rows[0], rows[0]), (replace(rows[0], subject_sha256=SHA_B),)):
        with pytest.raises(ValueError):
            score(labels, bad)
    with pytest.raises(ValueError):
        score(_label_set(first, replace(first, verdict="invalid")), rows)


def test_actor_kind_advice_and_identity_are_independent() -> None:
    from fxapk.core.clue_metrics import actor_ref

    labels, rows = six()
    first = replace(labels.effective[0], subject_ref=actor_ref("DOMAIN", "owner", "same"),
                    recipient_ref=actor_ref("DOMAIN", "registrar", "same"), advice=ADVICE_INVESTIGATE)
    pred = replace(rows[0], subject_ref=actor_ref("DOMAIN", "owner", "other"),
                   recipient_ref=actor_ref("IP", "registrar", "same"), advice=ADVICE_REVIEW)
    result = score(_label_set(first), (pred,))
    assert result["metrics"]["ownership_hit"] == 1
    for key in ("subject", "recipient", "advice"):
        assert result["metrics"][key + "_hit"] == 0
        assert result["rows"][0][key] == "wrong"
    assert "same" not in json.dumps(result)


def _run(*args, code=0):
    from typer.testing import CliRunner

    from fxapk import cli

    result = CliRunner().invoke(cli.app, ["recognize", *map(str, args)])
    assert result.exit_code == code, (result.output, result.exception)
    return result


def _json(path: Path, value: object) -> Path:
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    return path


def test_export_uses_production_order_and_no_labels(tmp_path: Path) -> None:
    from fxapk.core.clue_metrics import clue_ref
    from fxapk.report.digest import build_digest
    from tests.test_lead_changes import lead, report

    a, b = [lead(k, ADVICE_INVESTIGATE) for k in ("first", "second")]
    a["source_refs"][0]["scope"] = "batch_reference"
    data = report([a, b])
    path = _json(tmp_path / "input", data)
    out = tmp_path / "out"
    _run("clue-export", "--report", path, "--out", out)
    encoded = out.read_bytes()
    result = json.loads(encoded)
    assert "provider A" not in encoded.decode() and b".example.test" not in encoded and b"gold" not in encoded
    assert [x["value"] for x in build_digest(data)["leads"]] == [b["value"], a["value"]]
    assert [r["position"] for r in result["bindings"]] == [1, 0]
    assert [r["advice"] for r in result["candidates"]] == [ADVICE_INVESTIGATE, ADVICE_REVIEW]
    assert result["candidates"][0]["clue_ref"] == clue_ref("a"*64, "DOMAIN", b["value"])
    assert result["candidates"][0]["evidence_ref"] and result["candidates"][1]["evidence_ref"] is None
    assert result["candidates"][1]["predicted_verdict"] == U
    _run("clue-export", "--report", path, "--out", out, code=2)
    _run("clue-export", "--report", path, "--out", tmp_path/"again")
    assert (tmp_path/"again").read_bytes() == encoded


def test_saved_roles_and_predictions_survive_rewrite_but_bindings_do_not(tmp_path: Path) -> None:
    from fxapk.core.clue_metrics import actor_ref
    from fxapk.core.report_io import load_report, write_report
    from fxapk.report.clue_predictions import export_predictions, replay_predictions
    from tests.test_lead_changes import lead, report

    row = dict(lead("shared", ADVICE_INVESTIGATE), recipient_role="registrar", subject_role="operator",
               predicted_verdict="invalid", predicted_ownership=C, evidence_ref="stale", gold="external")
    other = dict(lead("shared", ADVICE_INVESTIGATE, "provider B", slot=2), recipient_role="hosting",
                 predicted_verdict=U, predicted_ownership=B)
    old = _json(tmp_path / "old.json", report([row, other]))
    before = export_predictions(old)
    restored = load_report(old)
    restored.leads.reverse()
    new = tmp_path / "new.json"
    write_report(restored, new)
    out = tmp_path / "predictions.json"
    _run("clue-export", "--report", new, "--out", out)
    after = json.loads(out.read_bytes())
    saved = json.loads(new.read_bytes())["leads"]
    assert [r["where_to_request"] for r in saved] == ["provider B", "provider A"]
    assert all("gold" not in r and "evidence_ref" not in r for r in saved)
    assert after["report_sha256"] != before["report_sha256"]
    prior = {r["clue_ref"]: r for r in before["candidates"]}
    assert len(prior) == len(after["candidates"]) == 2
    for current in after["candidates"]:
        original = prior[current["clue_ref"]]
        assert current["evidence_ref"] and current["evidence_ref"] != original["evidence_ref"]
        assert current == {**original, "evidence_ref": current["evidence_ref"]}
    by_actor = {r["recipient_ref"]: r for r in after["candidates"]}
    first = by_actor[actor_ref("DOMAIN", "registrar", "provider A")]
    assert first["subject_ref"] == actor_ref("DOMAIN", "operator", "holder")
    assert (first["predicted_verdict"], first["predicted_ownership"]) == ("invalid", C)
    second = by_actor[actor_ref("DOMAIN", "hosting", "provider B")]
    assert (second["predicted_verdict"], second["predicted_ownership"]) == (U, B)
    with pytest.raises(ValueError, match="report_binding_mismatch"):
        replay_predictions(before, new)
    assert not replay_predictions({"candidates": before["candidates"]}, new)[1]
    assert len(replay_predictions(after, new)[1]) == 2


def test_closure_replacement_does_not_relabel_the_new_recipient(tmp_path: Path) -> None:
    from fxapk.core.clue_metrics import actor_ref
    from fxapk.core.closure import ClosureConfig, close_report
    from fxapk.core.report_io import report_from_dict
    from fxapk.report.clue_predictions import export_predictions
    from fxapk.report.json import to_dict
    from tests.test_closure import _complete_endpoint, _report

    data = to_dict(_report(_complete_endpoint()))
    data["meta"].update(sample_sha256=SHA_A, tool_version="1", ruleset_digest="abcd")
    data["leads"][0].update(subject="holder", subject_role="registrar", where_to_request="prior provider",
                            recipient_role="payment", predicted_verdict="invalid", predicted_ownership=C)
    current = report_from_dict(data)
    close_report(current, ClosureConfig(online=False, require_dynamic=False), enrichers=[])
    saved = to_dict(current)
    row, = saved["leads"]
    assert row["where_to_request"] == "Example Hosting Ltd" and "tenant identity" in row["evidence_to_obtain"]
    assert row["recipient_role"] == U and row["subject_role"] == "registrar"
    candidate, = export_predictions(_json(tmp_path / "closed.json", saved))["candidates"]
    assert candidate["recipient_ref"] == actor_ref("IP", U, "Example Hosting Ltd")
    assert candidate["subject_ref"] == actor_ref("IP", "registrar", "holder")
    assert (candidate["predicted_verdict"], candidate["predicted_ownership"]) == ("invalid", C)


def test_malformed_inline_predictions_cannot_turn_into_default_success(tmp_path: Path) -> None:
    from fxapk.core.report_io import report_from_dict
    from fxapk.report.clue_predictions import export_predictions
    from fxapk.report.json import to_dict
    from tests.test_lead_changes import lead, report

    for key, value in (("recipient_role", None), ("subject_role", ""), ("predicted_verdict", []),
                       ("predicted_ownership", "unrecognized")):
        data = report([{**lead("one", ADVICE_INVESTIGATE), key: value}])
        for payload in (data, to_dict(report_from_dict(data))):
            with pytest.raises(ValueError, match="report_field_invalid|prediction_invalid"):
                export_predictions(_json(tmp_path / "input.json", payload))


def test_v2_cli_replays_bindings_and_gates(tmp_path: Path) -> None:
    import hashlib

    from fxapk.core.clue_metrics import actor_ref, clue_ref
    from fxapk.core.recognition_training import encode_split_manifest
    from tests.test_evaluate_cli import _label_line
    from tests.test_lead_changes import lead, report

    sample = SHA_A
    row = {**lead("first", ADVICE_INVESTIGATE), "predicted_ownership": A}
    source = report([row], sample=sample)
    path = _json(tmp_path/"input", source)
    key = clue_ref(sample, row["category"], row["value"])
    label = _label_line("clue_judgment", schema_version="2.0", sample_sha256=sample, clue_ref=key,
                        verdict="valid", ownership=A, subject_ref=actor_ref("DOMAIN", "subject", row["subject"]),
                        recipient_ref=actor_ref("DOMAIN", "recipient", row["where_to_request"]),
                        advice=ADVICE_INVESTIGATE)
    labels = tmp_path/"labels"
    labels.write_bytes(label.encode())
    manifest = tmp_path/"manifest"
    manifest.write_bytes(encode_split_manifest(replace(
        _MANIFEST, labels_digest=hashlib.sha256(labels.read_bytes()).hexdigest(),
    )).encode())
    _json(tmp_path/"independent", {"test": "review"})
    refs = _json(tmp_path/"refs", {json.loads(label)["evidence_ref"]: {
        "path": "independent", "sha256": hashlib.sha256((tmp_path/"independent").read_bytes()).hexdigest(),
        "sample_sha256": sample, "clue_ref": key,
    }})
    params = _json(tmp_path/"params", {"top_n": 10, "layers": ["gold_external"]})
    pred = tmp_path/"pred"
    _run("clue-export", "--report", path, "--out", pred)
    strict = _json(tmp_path/"gate", {"strict_joint": {"min": 1}, "ownership_error": {"max": 0}})
    args = ["evaluate", "--task", "clue-v2", "--manifest", manifest, "--labels", labels, "--params", params,
            "--predictions", pred, "--split", SPLIT, "--gates", strict]
    flags = ["--report", path, "--evidence", refs]
    _run(*args, *flags, "--out", tmp_path/"metrics")
    result = json.loads((tmp_path/"metrics").read_bytes())
    assert result["gates"]["status"] == "pass"
    assert result["metrics"]["evidence_resolved"] == result["metrics"]["subject_hit"] == 1
    assert result["metrics"]["recipient_hit"] == result["metrics"]["strict_joint"] == 1
    _run(*args, *flags, "--out", tmp_path/"again")
    assert (tmp_path/"again").read_bytes() == (tmp_path/"metrics").read_bytes()
    _run(*args, "--out", tmp_path/"unbound", code=4)
    assert json.loads((tmp_path/"unbound").read_bytes())["metrics"]["evidence_resolved"] == 0
    _json(strict, {"strict_joint": {"max": 0}})
    _run(*args, *flags, "--out", tmp_path/"over", code=4)
    assert json.loads((tmp_path/"over").read_bytes())["gates"]["status"] == "fail"
    _json(strict, {"strict_joint": {"min": 1}})
    (tmp_path/"independent").write_bytes(b"changed")
    _run(*args, *flags, "--out", tmp_path/"stale", code=4)
    for field in ("ruleset_digest", "sample_sha256", "tool_version"):
        _json(path, {**source, "meta": {**source["meta"], field: "b"*64}})
        _run(*args, *flags, "--out", tmp_path/"wrong", code=2)
    _json(path, source)
    old = json.loads(pred.read_bytes())
    for fake in (" ", "missing"):
        _json(pred, {"candidates": [{**old["candidates"][0], "evidence_ref": fake}]})
        dest = tmp_path/("fake"+str(len(fake)))
        _run(*args, *flags, "--out", dest, code=4)
        assert json.loads(dest.read_bytes())["metrics"]["evidence_resolved"] == 0

    _json(path, {**source, "analysis_status": "failed"})
    failed = tmp_path/"failed"
    _run("clue-export", "--report", path, "--out", failed)
    _run(*args[:args.index(pred)], failed, *args[args.index(pred)+1:], *flags, "--out", tmp_path/"failed-score", code=4)
    m = json.loads((tmp_path/"failed-score").read_bytes())["metrics"]
    assert m["execution_failed"] == 1 and m["target_recall"] == 0 and m["selected"] == 0


def test_v1_wire_keys_stable_and_readable_as_manual_prediction() -> None:
    from dataclasses import asdict

    labels, _ = six()
    row = ev.ClueCandidate("t0", SHA_A, "valid", A, "opaque")
    assert set(asdict(row)) == {
        "clue_ref", "subject_sha256", "predicted_verdict", "predicted_ownership", "evidence_ref",
    }
    assert score(labels, (row,))["metrics"]["strict_joint"] == 1


def test_duplicate_observations_never_overwrite_predictions(tmp_path: Path) -> None:
    from tests.test_lead_changes import lead, report

    data = report([lead("first", ADVICE_INVESTIGATE), lead("first", ADVICE_REVIEW)])
    path = _json(tmp_path/"input", data)
    _run("clue-export", "--report", path, "--out", tmp_path/"bad", code=2)
    assert not (tmp_path/"bad").exists()


@pytest.mark.parametrize("bad", ["invalid_sample", "actor_name", "bad_advice", "contradiction"])
def test_v2_labels_reject_ambiguous_or_invalid_rows(tmp_path: Path, bad: str) -> None:
    from fxapk.core.recognition_labels import RecognitionLabelValidationError, load_recognition_labels
    from tests.test_evaluate_cli import _label_line

    record = json.loads(_label_line("clue_judgment", schema_version="2.0", sample_sha256=SHA_A, clue_ref="t0",
                                   verdict="valid", ownership=A, subject_ref=None, recipient_ref=None, advice=None))
    if bad == "invalid_sample":
        record["sample_sha256"] = "unbound"
    if bad == "actor_name":
        record["subject_ref"] = "untyped-name"
    if bad == "bad_advice":
        record["advice"] = "typo"
    lines = [record]
    if bad == "contradiction":
        lines.append({**record, "record_id": "another", "verdict": "invalid"})
    path = tmp_path/"labels"
    path.write_text("\n".join(map(json.dumps, lines)), encoding="utf-8")
    with pytest.raises(RecognitionLabelValidationError):
        load_recognition_labels(path)
