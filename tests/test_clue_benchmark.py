from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from fxapk.core.clue_metrics import actor_ref, clue_ref
from fxapk.core.models import ADVICE_INVESTIGATE
from tests.test_clue_metrics import A, B, SPLIT, _json, _run
from tests.test_evaluate_cli import _label_line
from tests.test_lead_changes import lead, report
from tests.test_split_cli import _build, _catalog_row, _write_inputs

BASE = "1" * 40
CANDIDATE = "2" * 40
X, Y, Z = ("a" * 64, "b" * 64, "c" * 64)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def gold(sample: str, target: str, **fields) -> str:
    defaults = dict(
        schema_version="2.0", sample_sha256=sample, clue_ref=clue_ref(sample, "DOMAIN", target + ".example.test"),
        verdict="valid", ownership=A, subject_ref=actor_ref("DOMAIN", "subject", "holder"),
        recipient_ref=actor_ref("DOMAIN", "recipient", "provider A"), advice=ADVICE_INVESTIGATE,
    )
    return _label_line("clue_judgment", **{**defaults, **fields})


def setup_suite(root: Path, population: str = "synthetic", **label_fields):
    rows = [_catalog_row(X, "case-a"), _catalog_row(Y, "case-a"), _catalog_row(Z, "case-b")]
    labels = [gold(X, "only", **label_fields), gold(X, "missed"), gold(Y, "only"),
              gold(Z, "only"), gold(Z, "negative", verdict="invalid")]
    paths = _write_inputs(root, rows=rows, time_table={"case-a": "2026-03-01", "case-b": "2026-04-01"},
                          labels_text="\n".join(labels) + "\n")
    assert _build(paths).exit_code == 0
    protocol = {
        "population": population, "top_n": 10, "stopping_rule": "one paired run",
        "versions": {
            side: {"revision": revision, "tool_version": version, "ruleset_digest": "abcd"}
            for side, revision, version in [("base", BASE, "1"), ("candidate", CANDIDATE, "2")]
        },
    }
    args = ["--labels", paths["labels"], "--manifest", paths["out"]]
    seal = ["clue-seal", *args, "--corpus", paths["corpus"], "--time-table", paths["time"],
            "--config", paths["config"], "--protocol", _json(root/"protocol", protocol), "--out", root/"seal"]
    return paths, seal, args


def run_table(root: Path) -> dict:
    entries = []
    for sample in (X, Y, Z):
        for mode in ("offline", "supplemented"):
            for side, version, revision in [("base", "1", BASE), ("candidate", "2", CANDIDATE)]:
                item = dict(sample_sha256=sample, side=side, mode=mode, revision=revision)
                if sample == Y:
                    entries.append({**item, "status": "missing" if mode == "supplemented" else "failed"})
                    continue
                rows = [{**lead("only", ADVICE_INVESTIGATE), "predicted_ownership": A}]
                if side == "candidate" and sample == X:
                    rows[0].update(predicted_ownership=B, where_to_request="provider B")
                    if mode == "supplemented":
                        rows.append({**lead("missed", ADVICE_INVESTIGATE), "predicted_ownership": A})
                data = report(rows, version=version, sample=sample)
                if mode == "supplemented":
                    data["meta"]["run_id"] = "extra"
                path = _json(root/f"{sample[:1]}-{mode}-{side}", data)
                entries.append({**item, "status": "complete", "report": path.name, "sha256": digest(path)})
    return {"entries": entries}


def pair_args(root: Path):
    _, seal, shared = setup_suite(root)
    _run(*seal)
    return ["clue-pair", *shared, "--seal", root/"seal", "--seal-sha256", digest(root/"seal"),
            "--runs", _json(root/"runs", run_table(root)), "--out", root/"result"]


def test_freeze_checks_units_and_provenance(tmp_path: Path) -> None:
    paths, seal, _ = setup_suite(tmp_path)
    _run(*seal)
    frozen = json.loads((tmp_path/"seal").read_bytes())
    assert frozen["counts"]["units"] == 2 and frozen["counts"]["samples"] == 3
    assert frozen["counts"]["positive"] == 4 and frozen["counts"]["negative"] == 1
    assert frozen["counts"]["unresolved"] == 5
    assert "case-a" not in str(frozen) and "provider A" not in str(frozen)
    _run(*seal, code=2)
    config = json.loads(paths["config"].read_bytes())
    _json(paths["config"], {**config, "derivations": [[X, Z]]})
    _run(*seal[:-1], tmp_path/"forged", code=2)
    assert not (tmp_path/"forged").exists()


def test_mixed_external_rejected(tmp_path: Path) -> None:
    _, seal, _ = setup_suite(tmp_path, "external", layer="gold_internal", label_lineage="queue-internal")
    _run(*seal, code=2)
    assert not (tmp_path/"seal").exists()


def test_real_entry_paired_deltas_and_denominators(tmp_path: Path) -> None:
    args = pair_args(tmp_path)
    _run(*args)
    result = json.loads((tmp_path/"result").read_bytes())
    _run(*args[:-1], tmp_path/"again")
    assert (tmp_path/"again").read_bytes() == (tmp_path/"result").read_bytes()
    assert result["real_effect"]["status"] == "synthetic"
    assert result["engineering"]["new_wrong_recipients"] == 2
    assert result["engineering"]["new_ownership_errors"] == 2
    assert not result["ranking_or_advice_change_eligible"]
    offline = result["groups"]["offline"]["overall"]
    assert offline["units"] == 2
    row = offline["primary"]["candidate"]
    assert row["target_recall"] == {"numerator": 2, "denominator": 4, "value": 0.5}
    assert row["successful_recall"]["value"] == 2 / 3
    assert row["failed"] == 1 and row["missing"] == 0
    assert offline["primary"]["delta"]["strict_joint"]["value"] == -0.5
    assert offline["primary"]["delta"]["strict_joint"]["interval95"] == [-1.0, 0.0]
    assert result["groups"]["supplemented"]["overall"]["primary"]["candidate"]["target_recall"]["value"] == 1
    assert result["groups"]["supplemented"][SPLIT]["primary"]["candidate"]["missing"] == 1
    assert result["worst_group"]["offline"] == SPLIT
    assert "provider B" not in str(result) and ".example.test" not in str(result)
    assert "true_positive_added" in str(result["samples"]) and "missed_both" in str(result["samples"])


@pytest.mark.parametrize("fault", ["drop_failed", "omit_group", "swap", "top_n", "truth", "report", "duplicate"])
def test_pair_refuses_changed_population_and_protocol(tmp_path: Path, fault: str) -> None:
    args = pair_args(tmp_path)
    data = json.loads((tmp_path/"runs").read_bytes())
    rows = data["entries"]
    if fault == "drop_failed":
        data["entries"] = [r for r in rows if r["status"] != "failed"]
    if fault == "omit_group":
        data["entries"] = [r for r in rows if r["mode"] != "supplemented"]
    if fault == "swap":
        for item in rows:
            item["side"] = "base" if item["side"] == "candidate" else "candidate"
    if fault == "top_n":
        frozen = json.loads((tmp_path/"seal").read_bytes())
        frozen["protocol"]["top_n"] = 30
        _json(tmp_path/"seal", frozen)
    if fault == "truth":
        path = tmp_path/"labels.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join([lines[0], *lines[2:]]), encoding="utf-8")
    if fault == "report":
        (tmp_path/rows[0]["report"]).write_bytes(b"{}")
    if fault == "duplicate":
        rows.append(rows[0])
    _json(tmp_path/"runs", data)
    _run(*args, code=2)
    assert not (tmp_path/"result").exists()


@pytest.mark.parametrize("kind", ["unknown", "empty", "fewer"])
def test_workload_and_lost_targets_survive_apparent_precision_gain(tmp_path: Path, kind: str) -> None:
    args = pair_args(tmp_path)
    runs = json.loads((tmp_path/"runs").read_bytes())
    for entry in runs["entries"]:
        if entry["status"] != "complete" or entry["side"] == "base":
            continue
        path = tmp_path/entry["report"]
        payload = json.loads(path.read_bytes())
        if kind == "unknown":
            for row in payload["leads"]:
                row.update(predicted_verdict="unknown", predicted_ownership="unknown", advice="待核")
        elif kind == "empty" or entry["sample_sha256"] == X:
            payload["leads"] = []
        _json(path, payload)
        entry["sha256"] = digest(path)
    _run(*args[:-3], _json(tmp_path/"runs", runs), *args[-2:])
    result = json.loads((tmp_path/"result").read_bytes())
    assert result["engineering"]["status"] == "review"
    assert result["engineering"]["lost_targets"] >= 2
    window = result["groups"]["offline"]["overall"]["primary"]
    assert window["candidate"]["target_recall"]["value"] < window["base"]["target_recall"]["value"]
    if kind == "fewer":
        assert window["candidate"]["strict_joint"]["value"] == 1
        assert window["candidate"]["returned"] < window["base"]["returned"]
    else:
        assert window["candidate"]["strict_joint"]["value"] in (0, None)


def test_object_label_cannot_silently_cover_two_unassessed_recipients(tmp_path: Path) -> None:
    args = pair_args(tmp_path)
    runs = json.loads((tmp_path/"runs").read_bytes())
    for entry in runs["entries"]:
        if entry["sample_sha256"] != X:
            continue
        new = entry["side"] == "candidate"
        rows = [lead("only", ADVICE_INVESTIGATE, slot=1),
                lead("only", ADVICE_INVESTIGATE, "provider C" if new else "provider B", slot=2)]
        path = _json(tmp_path/entry["report"], report(rows, version="2" if new else "1", sample=X))
        entry["sha256"] = digest(path)
    _json(tmp_path/"runs", runs)
    _run(*args)
    data = json.loads((tmp_path/"result").read_bytes())
    assert data["engineering"]["status"] == "review"
    assert data["engineering"]["unbound_object_labels"] == 2
    assert data["engineering"]["new_wrong_recipients"] == 0
    for sample in data["samples"]:
        if sample["sample_sha256"] == X:
            for side in ("base", "candidate"):
                assert sample[side]["unbound_object_labels"] == [clue_ref(X, "DOMAIN", "only.example.test")]
                assert [r["recipient"] for r in sample[side]["rows"]] == ["unlabeled", "unlabeled"]


def test_occurrence_review_follows_the_changed_recipient_through_clue_pair(tmp_path: Path) -> None:
    from fxapk.core.integrity import sha256_canonical_json
    from fxapk.core.observations import occurrence_id
    from tools.release_lead_review import binding, compare, read_report, resolve

    paths, seal, shared = setup_suite(tmp_path)
    a = lead("only", ADVICE_INVESTIGATE, slot=1)
    b = lead("only", ADVICE_INVESTIGATE, "provider B", slot=2)
    labels = paths["labels"].read_text(encoding="utf-8").splitlines()[1:]
    keys = []
    for row in (a, b):
        anchor = occurrence_id(row["source_refs"][0])
        assert anchor
        key = clue_ref(X, "DOMAIN", "only.example.test", anchors=(anchor,))
        keys.append(key)
        labels.append(gold(X, "only", clue_ref=key, recipient_ref=actor_ref(
            "DOMAIN", "recipient", row["where_to_request"],
        )))
    paths["labels"].write_text("\n".join(labels) + "\n", encoding="utf-8")
    paths["out"] = tmp_path / "instances.json"
    for command in (seal, shared):
        command[command.index("--manifest") + 1] = paths["out"]
    built = _build(paths)
    assert built.exit_code == 0, built.output
    _run(*seal)
    runs = run_table(tmp_path)
    for entry in runs["entries"]:
        if entry["sample_sha256"] != X:
            continue
        new = entry["side"] == "candidate"
        rows = [{**b, "where_to_request": "provider C"}, a] if new and entry["mode"] == "offline" else [a, b]
        path = _json(tmp_path/entry["report"], report(rows, version="2" if new else "1", sample=X))
        entry["sha256"] = digest(path)
    left = read_report(tmp_path/"a-offline-base")
    right = read_report(tmp_path/"a-offline-candidate")
    outcome = compare(left, right)
    stamp = binding(left, right, sample=X, channel="saved", revisions=(BASE, CANDIDATE, "a"*64))
    item, = resolve(outcome, stamp, {})
    review = _json(tmp_path/"review", {"samples": {}, "report_pairs": [outcome]})
    _run("clue-pair", *shared, "--seal", tmp_path/"seal", "--seal-sha256", digest(tmp_path/"seal"),
         "--runs", _json(tmp_path/"runs", runs), "--review", review, "--review-sha256", digest(review),
         "--out", tmp_path/"result")
    data = json.loads((tmp_path/"result").read_bytes())
    assert data["engineering"]["new_wrong_recipients"] == 1 and data["engineering"]["status"] == "review"
    assert not data["engineering"].get("unbound_object_labels")
    sample = next(x for x in data["samples"] if x["sample_sha256"] == X and x["mode"] == "offline")
    assert len(sample["changes"]) == 2
    changed, = [v for v in sample["changes"] if v["reviews"]]
    assert changed["reviews"] == [item] and changed["id"] == sha256_canonical_json([X, keys[1]])
    assert changed["old"]["rank"] == 2 and changed["new"]["rank"] == 1
    assert changed["signals"] == ["new_wrong_recipient", "abstained"]
    assert changed["new"]["recipient"] == "wrong" and changed["new"]["ownership"] == "abstain"
    assert "provider C" not in str(data) and "only.example.test" not in str(data)


def test_d04_review_id_attached_only_to_matching_pair(tmp_path: Path) -> None:
    from tools.release_lead_review import binding, compare, read_report, resolve

    args = pair_args(tmp_path)
    left = read_report(tmp_path/"a-offline-base")
    right = read_report(tmp_path/"a-offline-candidate")
    outcome = compare(left, right)
    stamp = binding(left, right, sample=X, channel="saved", revisions=(BASE, CANDIDATE, "a"*64))
    item, = resolve(outcome, stamp, {})
    assert item["status"] == "pending"
    review = _json(tmp_path/"review", {"samples": {}, "report_pairs": [outcome]})
    _run(*args, "--review", review, "--review-sha256", digest(review))
    data = json.loads((tmp_path/"result").read_bytes())
    assert data["engineering"]["review_states"] == {"pending": 1}
    expected = next(x for x in data["samples"] if x["sample_sha256"] == X and x["mode"] == "offline")
    assert [v for change in expected["changes"] for v in change["reviews"]] == [item]
    outcome["lead_review"][0]["id"] = "f"*64
    _json(review, {"samples": {}, "report_pairs": [outcome]})
    _run(*args[:-1], tmp_path/"bad-ref", "--review", review, "--review-sha256", digest(review), code=2)


def test_seal_rebuilds_confirmed_families_relations_and_derivatives(tmp_path: Path) -> None:
    paths, seal, _ = setup_suite(tmp_path)
    with paths["labels"].open("a", encoding="utf-8") as f:
        for sample in (X, Z):
            f.write(_label_line("family_assignment", level="product_line",
                                sample_sha256=sample, family_id="family-one") + "\n")
        f.write(_label_line("relation_judgment", left_sha256=Y, right_sha256=Z, relation="positive",
                            relation_subtype="same_operator") + "\n")
    config = json.loads(paths["config"].read_bytes())
    _json(paths["config"], {**config, "derivations": [[X, Z]]})
    _run(*seal, code=2)
    paths["out"] = tmp_path/"rebuilt"
    assert _build(paths).exit_code == 0
    seal[seal.index("--manifest")+1] = paths["out"]
    _run(*seal)
    assert json.loads((tmp_path/"seal").read_bytes())["counts"]["units"] == 1
    assert set(json.loads(paths["out"].read_bytes())[SPLIT][0]["merge_reasons"]) == {
        "same_case", "confirmed_family", "confirmed_positive_relation", "derivation",
    }


def test_external_decision_requires_frozen_limits_and_paired_support() -> None:
    from copy import deepcopy

    from fxapk.core.clue_benchmark import MODES, SPLITS, _decision

    seal = {"protocol": {"population": "external"}, "counts": {
        "unresolved": 0, "proposed": 0, "unlabeled_samples": 0,
    }}
    engineering = {"status": "pass", "identical_material_reports": 0}
    assert _decision(seal, {}, engineering)["improvement"] is None
    policy = {"primary": "strict_joint", "min_coverage": 0.95, "max_recall_loss": 0.01, "min_units": 20}
    seal["protocol"]["criteria"] = policy
    window = {
        "base": {"coverage": {"value": 1.0}}, "candidate": {"coverage": {"value": 1.0}},
        "delta": {
            "strict_joint": {"interval95": [0.01, 0.3], "units": 20},
            "target_recall": {"interval95": [0, 0.1], "units": 20},
        },
    }
    groups = {mode: {k: {"primary": deepcopy(window)} for k in (*SPLITS, "overall")} for mode in MODES}
    assert _decision(seal, groups, engineering)["improvement"] is True
    for key in ("unresolved", "proposed", "unlabeled_samples"):
        assert _decision({**seal, "counts": {**seal["counts"], key: 1}}, groups, engineering)["improvement"] is None
    changed = deepcopy(groups)
    changed["offline"]["overall"]["primary"]["delta"]["strict_joint"]["interval95"] = [-0.1, 0.5]
    assert _decision(seal, changed, engineering)["improvement"] is None
    groups["supplemented"][SPLIT]["primary"]["candidate"]["coverage"]["value"] = 0.5
    assert _decision(seal, groups, engineering)["improvement"] is None


def test_repeat_preserves_shared_gaps_outside_changes(tmp_path: Path) -> None:
    _, seal, shared = setup_suite(tmp_path)
    protocol = json.loads((tmp_path/"protocol").read_bytes())
    protocol["versions"]["candidate"] = protocol["versions"]["base"]
    _json(tmp_path/"protocol", protocol)
    _run(*seal)
    data = run_table(tmp_path)
    baseline = {(r["sample_sha256"], r["mode"]): r for r in data["entries"] if r["side"] == "base"}
    for candidate in data["entries"]:
        if candidate["side"] == "base":
            continue
        base = baseline[candidate["sample_sha256"], candidate["mode"]]
        if base["status"] == "complete":
            path = tmp_path/base["report"]
            payload = json.loads(path.read_bytes())
            payload["leads"][0]["predicted_ownership"] = "unknown"
            _json(path, payload)
            base["sha256"] = digest(path)
        candidate.update({**base, "side": "candidate"})
    _run("clue-pair", *shared, "--seal", tmp_path/"seal", "--seal-sha256", digest(tmp_path/"seal"),
         "--runs", _json(tmp_path/"runs", data), "--out", tmp_path/"result")
    result = json.loads((tmp_path/"result").read_bytes())
    assert all(case["base"] == case["candidate"] for case in result["samples"])
    assert all(case["changes"] == [] for case in result["samples"])
    assert {reason for case in result["samples"] for row in case["shared_gaps"]
            for reason in row["signals"]} == {"missed_both", "abstained"}


def _ranked_leads(rank: int, recipient: str = "provider A") -> list[dict]:
    rows = [lead(f"filler{i}", ADVICE_INVESTIGATE) for i in range(11)]
    rows.insert(rank - 1, lead("only", ADVICE_INVESTIGATE, recipient))
    return [dict(row, predicted_ownership=A, evidence_to_obtain=["测试记录"]) for row in rows]


def _ranked_pair(root: Path, base: list[dict], candidate: list[dict], *, offline_only: bool = False) -> dict:
    args = pair_args(root)
    runs = json.loads((root / "runs").read_bytes())
    for entry in runs["entries"]:
        sample, mode, side = entry["sample_sha256"], entry["mode"], entry["side"]
        rows = [dict(lead("only", ADVICE_INVESTIGATE), predicted_ownership=A)]
        if sample == X:
            rows = candidate if side == "candidate" and (mode == "offline" or not offline_only) else base
        payload = report(rows, version="1" if side == "base" else "2", sample=sample)
        if mode == "supplemented":
            payload["meta"]["run_id"] = "extra"
        path = _json(root / f"{sample[0]}-{mode}-{side}", payload)
        entry.update(status="complete", report=path.name, sha256=digest(path))
    _json(root / "runs", runs)
    _run(*args)
    return json.loads((root / "result").read_bytes())


@pytest.mark.parametrize("rank,wrong", [(1, True), (10, True), (11, True), (12, True), (11, False)])
def test_pair_checks_wrong_recipients_at_every_rank(tmp_path: Path, rank: int, wrong: bool) -> None:
    from fxapk.report.letters import build_letters

    recipient = "provider B" if wrong else "provider A"
    result = _ranked_pair(tmp_path, _ranked_leads(rank), _ranked_leads(rank, recipient))
    assert result["real_effect"] == {"status": "synthetic", "improvement": None}
    assert result["engineering"]["incomplete_runs"] == 0
    assert result["engineering"]["new_wrong_recipients"] == (2 if wrong else 0)
    assert result["engineering"]["status"] == ("review" if wrong else "pass")
    assert "provider B" not in str(result) and ".example.test" not in str(result)
    cases = {s["mode"]: s for s in result["samples"] if s["sample_sha256"] == X}
    assert set(cases) == {"offline", "supplemented"}
    ids = set()
    for mode, case in cases.items():
        payload = json.loads((tmp_path / f"a-{mode}-candidate").read_bytes())
        drafts = build_letters(payload)
        assert len(drafts) == 12
        draft, = [d for d in drafts if d["target"] == "only.example.test"]
        assert draft["recipient"] == recipient and recipient in draft["body_md"]
        current = case["candidate"]
        assert len(current["rows"]) == 10
        assert len(current["missed"]) == (1 if rank <= 10 else 2)
        for name, size in (("top5", 5), ("primary", 10), ("all", 12)):
            metrics = current[name]["metrics"]
            assert case["base"][name]["metrics"]["wrong_recipient"] == 0
            assert metrics["selected"] == size and metrics["returned"] == 12
            assert metrics["wrong_recipient"] == int(wrong and rank <= size)
            assert current[name]["ratios"]["target_recall"] == {"numerator": int(rank <= size), "denominator": 2}
        assert len(case["shared_gaps"]) == 1
        assert case["shared_gaps"][0]["signals"] == ["missed_both"]
        if wrong:
            change, = case["changes"]
            assert change["signals"] == ["new_wrong_recipient"]
            assert change["old"]["rank"] == change["new"]["rank"] == rank
            assert change["old"]["recipient"] == "hit" and change["new"]["recipient"] == "wrong"
            assert change["new"]["recipient_ref"] == actor_ref("DOMAIN", "recipient", "provider B")
            ids.add(change["id"])
        else:
            assert not case["changes"]
    assert len(ids) == int(wrong)


def test_pair_tail_errors_cannot_cancel_across_targets_or_modes(tmp_path: Path) -> None:
    base, candidate = _ranked_leads(11, "provider B"), _ranked_leads(11)
    for rows, party in ((base, "provider A"), (candidate, "provider B")):
        rows[-1].update(value="missed.example.test", where_to_request=party)
    result = _ranked_pair(tmp_path, base, candidate, offline_only=True)
    cases = {s["mode"]: s for s in result["samples"] if s["sample_sha256"] == X}
    case = cases["offline"]
    assert case["base"]["all"]["metrics"]["wrong_recipient"] == 1
    assert case["candidate"]["all"]["metrics"]["wrong_recipient"] == 1
    assert not cases["supplemented"]["changes"]
    assert {r["new"]["rank"]: r["signals"] for r in case["changes"]} == {11: [], 12: ["new_wrong_recipient"]}
    assert result["engineering"]["new_wrong_recipients"] == 1
    assert result["engineering"]["status"] == "review"


def test_pair_tail_keeps_owner_subject_and_target_losses_visible(tmp_path: Path) -> None:
    base, candidate = _ranked_leads(11), _ranked_leads(11)
    base[-1]["value"] = "missed.example.test"
    candidate.pop()
    candidate[-1].update(predicted_ownership=B, subject="other holder")
    result = _ranked_pair(tmp_path, base, candidate, offline_only=True)
    engineering = result["engineering"]
    assert engineering["status"] == "review"
    assert engineering["lost_targets"] == engineering["new_wrong_subjects"] == 1
    assert engineering["new_ownership_errors"] == 1 and engineering["lost_confirmed_owners"] == 2
    assert engineering["new_wrong_recipients"] == 0
    case, = [s for s in result["samples"] if s["sample_sha256"] == X and s["mode"] == "offline"]
    changes = {row["old"]["rank"]: row for row in case["changes"]}
    assert set(changes[11]["signals"]) == {"known_owner_lost", "new_ownership_error", "new_wrong_subject"}
    assert set(changes[12]["signals"]) == {"known_owner_lost", "target_lost"}
    assert not changes[12]["new"] and not case["shared_gaps"]


def test_pair_moving_existing_error_into_top_ten_does_not_create_another(tmp_path: Path) -> None:
    result = _ranked_pair(tmp_path, _ranked_leads(11, "provider B"), _ranked_leads(10, "provider B"))
    for mode in ("offline", "supplemented"):
        summary = result["groups"][mode]["overall"]
        assert summary["primary"]["base"]["wrong_recipient"] == 0
        assert summary["primary"]["candidate"]["wrong_recipient"] == 1
        assert summary["all"]["base"]["wrong_recipient"] == summary["all"]["candidate"]["wrong_recipient"] == 1
    assert result["engineering"]["new_wrong_recipients"] == result["engineering"]["added_targets"] == 0


def test_pair_tail_replacing_one_wrong_recipient_with_another_requires_review(tmp_path: Path) -> None:
    result = _ranked_pair(
        tmp_path, _ranked_leads(11, "provider B"), _ranked_leads(11, "provider C"), offline_only=True,
    )
    case, = [s for s in result["samples"] if s["sample_sha256"] == X and s["mode"] == "offline"]
    change, = case["changes"]
    assert change["old"]["recipient"] == change["new"]["recipient"] == "wrong"
    assert change["old"]["recipient_ref"] != change["new"]["recipient_ref"]
    assert change["signals"] == ["new_wrong_recipient"]
    assert result["engineering"]["new_wrong_recipients"] == 1
    assert result["engineering"]["status"] == "review"
