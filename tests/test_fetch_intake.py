from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from fxapk.core import fetch_intake
from fxapk.core.offline_review.runner import write_json


def fake_fetch(tmp_path, monkeypatch, *, web_state="completed", invalid=False, packages=None, report_health="complete"):
    package_data = b"synthetic original package"
    packages = packages if packages is not None else [{"kind": "package", "package_kind": "apk", "path": "attachments/original.apk",
                  "sha256": hashlib.sha256(package_data).hexdigest(), "size": len(package_data), "complete": True,
                  "validation": {"status": "passed", "reason_code": None}}]
    archive = tmp_path / "source.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for package in packages:
            bundle.writestr(package["path"], package_data)
    commands = []
    monkeypatch.setattr(fetch_intake, "_resolve_executable", lambda value: value)
    monkeypatch.setattr(fetch_intake, "_default_fxapk", lambda: "synthetic-fxapk")

    def execute(command, prefix, deadline):
        commands.append(command)
        out = Path(command[command.index("--out") + 1])
        out.mkdir(parents=True)
        if command[1] == "analyze-data":
            import shutil
            shutil.copyfile(archive, out / "source.zip")
            (out / "report").mkdir()
            write_json(out / "report/input.json", {"analysis_status": "complete", "meta": {"online": False}})
            write_json(out / "analysis.json", {
                "schema_version": "fxfetch.analysis-handoff.v1",
                "source_archive": {"sha256": fetch_intake.file_hash(archive, 100000), "integrity_verified": not invalid},
                "source_manifest": {"attachments": packages, "external_packages": []},
                "analysis": {"state": web_state, "reason_code": "web_failed" if web_state == "failed" else None,
                             "report": {"sha256": fetch_intake.file_hash(out / "report/input.json", 100000), "load_errors": []}},
            })
        else:
            assert "analyze" in command and "--offline" in command
            assert Path(command[command.index("analyze") + 1]).read_bytes() == package_data
            write_json(out / "original.json", {"schema_version": "1.2", "package_name": "synthetic",
                       "meta": {"sample_sha256": hashlib.sha256(package_data).hexdigest(), "online": False},
                       "leads": [], "endpoints": [], "findings": [], "analyzer_status": [],
                       "analysis_status": report_health})
            (out / "original.html").write_text("synthetic report")
        return {"state": "ok", "reason_codes": [], "returncode": 0, "timed_out": False, "process_tree_complete": True}

    monkeypatch.setattr(fetch_intake, "_process", execute)
    return archive, commands


def test_verified_web_and_apk_route_to_distinct_reports(tmp_path, monkeypatch):
    archive, commands = fake_fetch(tmp_path, monkeypatch)
    result = fetch_intake.run(archive, tmp_path / "out")
    assert result["state"] == "ok"
    assert commands[0][1] == "analyze-data"
    assert commands[1][1:4] == ["-m", "fxapk.cli", "analyze"]
    assert "--offline" in commands[1] and "--no-companion" in commands[1]
    assert result["stages"][3]["report_path"] == "package-001/report/original.html"
    assert result["stages"][2]["state"] == "not_run"
    assert "explicit_review_manifest_required" in (tmp_path / "out/index.html").read_text(encoding="utf-8")


def test_unverified_archive_never_executes_apk(tmp_path, monkeypatch):
    archive, commands = fake_fetch(tmp_path, monkeypatch, invalid=True)
    result = fetch_intake.run(archive, tmp_path / "out")
    assert result["state"] == "failed" and len(commands) == 1
    assert result["stages"][1]["state"] == "not_run"
    assert result["reason_code"] == "fetch_handoff_not_verified"


def test_web_failure_does_not_swallow_independent_apk(tmp_path, monkeypatch):
    archive, commands = fake_fetch(tmp_path, monkeypatch, web_state="failed")
    result = fetch_intake.run(archive, tmp_path / "out")
    assert len(commands) == 2 and result["state"] == "partial"
    assert result["stages"][0]["state"] == "failed" and result["stages"][3]["state"] == "ok"


@pytest.mark.parametrize("kind,validation,expected", [("dmg", "passed", "unsupported"), ("apk", "failed", "not_run")])
def test_unsupported_and_invalid_original_have_visible_states(tmp_path, monkeypatch, kind, validation, expected):
    archive, commands = fake_fetch(tmp_path, monkeypatch, packages=[{
        "kind": "package", "package_kind": kind, "path": "attachments/original.bin", "size": 26,
        "sha256": "a" * 64, "complete": True, "validation": {"status": validation}}])
    result = fetch_intake.run(archive, tmp_path / "out")
    assert len(commands) == 1 and result["stages"][3]["state"] == expected
    assert result["stages"][3]["reason_codes"]


def test_child_partial_health_is_not_hidden_by_exit_zero(tmp_path, monkeypatch):
    archive, commands = fake_fetch(tmp_path, monkeypatch, report_health="partial")
    result = fetch_intake.run(archive, tmp_path / "out")
    assert result["state"] == "partial"
    assert result["stages"][3]["reason_codes"] == ["apk_analysis_incomplete"]


def test_review_manifest_is_consumed_after_matching_apk_and_visible(tmp_path, monkeypatch):
    archive, commands = fake_fetch(tmp_path, monkeypatch)
    plan = tmp_path / "review-plan.json"
    plan.write_text(json.dumps({"schema_version": "fxapk.offline-review.v1",
                                "sample_sha256": hashlib.sha256(b"synthetic original package").hexdigest(),
                                "tasks": [{"id": "unsupported", "kind": "future"}]}))
    result = fetch_intake.run(archive, tmp_path / "out", review_manifest=plan)
    assert result["stages"][2]["state"] == "partial"
    assert result["stages"][2]["report_path"] == "targeted-review/report.html"
    digest = json.loads((tmp_path / "out/targeted-review/digest.json").read_text(encoding="utf-8"))
    assert digest["offline_evidence_review"]["tasks"][0]["state"] == "unsupported"


def test_missing_cli_has_terminal_failure_receipt(tmp_path, monkeypatch):
    path = tmp_path / "source.zip"
    path.write_bytes(b"synthetic")
    monkeypatch.setattr(fetch_intake.tools.shutil, "which", lambda value: None)
    result = fetch_intake.run(path, tmp_path / "out")
    assert result["reason_code"] == "executable_unavailable"
    assert result["stages"][1]["reason_codes"] == ["executable_unavailable"]
    assert (tmp_path / "out/intake.json").is_file()


def test_timeout_or_unowned_process_cannot_publish_or_continue(tmp_path, monkeypatch):
    archive, commands = fake_fetch(tmp_path, monkeypatch)
    monkeypatch.setattr(fetch_intake, "_process", lambda *args: {
        "state": "failed", "timed_out": True, "process_tree_complete": True,
        "reason_codes": ["subprocess_timeout"]})
    result = fetch_intake.run(archive, tmp_path / "out")
    assert result["state"] == "failed" and result["reason_code"] == "fetch_process_incomplete"
    assert result["stages"][1]["state"] == "not_run"
    assert "subprocess_timeout" in result["stages"][0]["reason_codes"]
    assert not (tmp_path / "out/package-001").exists()


def test_all_failed_intake_is_not_partial(tmp_path, monkeypatch):
    archive, _ = fake_fetch(tmp_path, monkeypatch, web_state="failed", packages=[])
    result = fetch_intake.run(archive, tmp_path / "out")
    assert result["state"] == "failed"


def test_later_malformed_package_preserves_earlier_skip_reason(tmp_path, monkeypatch):
    packages = [{"kind": "package", "package_kind": "apk", "path": "attachments/first.apk",
                 "sha256": "a" * 64, "size": 26, "complete": True, "validation": {"status": "failed"}},
                {"kind": "package", "package_kind": "apk", "path": "attachments/second.apk"}]
    archive, _ = fake_fetch(tmp_path, monkeypatch, packages=packages)
    result = fetch_intake.run(archive, tmp_path / "out")
    first = next(row for row in result["stages"] if row["id"] == "package-001")
    assert first["state"] == "not_run"
    assert "original_package_validation_failed" in first["reason_codes"]
    assert "fetch_intake_failed" in first["reason_codes"]


def test_offline_process_disables_device_probes_only_in_child(tmp_path, monkeypatch):
    import os
    import time
    from fxapk.core import tools
    from fxapk.core.proctree import OwnedRun

    monkeypatch.delenv("FXAPK_NO_DEVICE_PROBE", raising=False)
    observed = []
    def execute(command, **kwargs):
        observed.append(kwargs["env"])
        return OwnedRun(0, "", "", False, True, True, False, ())
    monkeypatch.setattr(fetch_intake, "run_owned", execute)
    fetch_intake._process(["synthetic"], tmp_path / "offline", time.monotonic() + 10)
    fetch_intake._process(["synthetic"], tmp_path / "capture", time.monotonic() + 10, allow_device=True)
    assert observed[0]["FXAPK_NO_DEVICE_PROBE"] == "1"
    assert "FXAPK_NO_DEVICE_PROBE" not in observed[1] and "FXAPK_NO_DEVICE_PROBE" not in os.environ
    monkeypatch.setenv("FXAPK_NO_DEVICE_PROBE", "1")
    monkeypatch.setattr(tools, "executable_path", lambda name: pytest.fail("device resolution must not run"))
    assert tools.adb_path() == ""


def test_failed_child_report_cannot_become_partial_success(tmp_path, monkeypatch):
    archive, _ = fake_fetch(tmp_path, monkeypatch, web_state="failed", report_health="failed")
    receipt = fetch_intake.run(archive, tmp_path / "out")
    assert receipt["state"] == "failed" and receipt["stages"][3]["state"] == "failed"


def test_duplicate_archive_member_is_rejected(tmp_path, monkeypatch):
    payload = b"synthetic original package"
    sha = hashlib.sha256(payload).hexdigest()
    packages = [{
        "kind": "package", "package_kind": "apk", "path": "attachments/original.apk",
        "sha256": sha, "size": len(payload), "complete": True,
        "validation": {"status": "passed", "reason_code": None},
    }]
    archive, commands = fake_fetch(tmp_path, monkeypatch, packages=packages)
    with zipfile.ZipFile(archive, "a") as bundle:
        bundle.writestr("attachments/original.apk", b"second duplicate copy")
    receipt = fetch_intake.run(archive, tmp_path / "out")
    pkg_stage = next(row for row in receipt["stages"] if row["id"] == "package-001")
    assert pkg_stage["state"] == "failed"
    assert "archive_member_duplicate" in pkg_stage["reason_codes"]
    assert len(commands) == 1


def test_cumulative_archive_extraction_budget_enforced(tmp_path, monkeypatch):
    import shutil

    blob = b"\x00" * 4096
    sha = hashlib.sha256(blob).hexdigest()
    packages = [
        {"kind": "package", "package_kind": "apk", "path": "attachments/a.apk",
         "sha256": sha, "size": len(blob), "complete": True, "validation": {"status": "passed"}},
        {"kind": "package", "package_kind": "apk", "path": "attachments/b.apk",
         "sha256": sha, "size": len(blob), "complete": True, "validation": {"status": "passed"}},
    ]
    archive = tmp_path / "budget.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("attachments/a.apk", blob)
        bundle.writestr("attachments/b.apk", blob)
    assert archive.stat().st_size < 1000
    monkeypatch.setattr(fetch_intake, "_resolve_executable", lambda value: value)
    monkeypatch.setattr(fetch_intake, "_default_fxapk", lambda: "synthetic-fxapk")
    monkeypatch.setattr(fetch_intake, "MAX_ARCHIVE", 5000)

    def execute(command, prefix, deadline):
        out = Path(command[command.index("--out") + 1])
        out.mkdir(parents=True)
        if command[1] == "analyze-data":
            shutil.copyfile(archive, out / "source.zip")
            (out / "report").mkdir()
            write_json(out / "report/input.json", {"analysis_status": "complete", "meta": {"online": False}})
            write_json(out / "analysis.json", {
                "schema_version": "fxfetch.analysis-handoff.v1",
                "source_archive": {"sha256": fetch_intake.file_hash(archive, 5000), "integrity_verified": True},
                "source_manifest": {"attachments": packages, "external_packages": []},
                "analysis": {"state": "completed", "reason_code": None,
                             "report": {"sha256": fetch_intake.file_hash(out / "report/input.json", 100000), "load_errors": []}},
            })
        else:
            write_json(out / "original.json", {"schema_version": "1.2", "package_name": "synthetic",
                       "meta": {"sample_sha256": sha, "online": False},
                       "leads": [], "endpoints": [], "findings": [], "analyzer_status": [],
                       "analysis_status": "complete"})
            (out / "original.html").write_text("ok", encoding="utf-8")
        return {"state": "ok", "reason_codes": [], "returncode": 0, "timed_out": False, "process_tree_complete": True}

    monkeypatch.setattr(fetch_intake, "_process", execute)
    receipt = fetch_intake.run(archive, tmp_path / "out")
    second = next(row for row in receipt["stages"] if row["id"] == "package-002")
    assert second["state"] == "failed"
    assert "attachment_byte_budget" in second["reason_codes"]


def test_run_sanitizes_lone_surrogates_in_returned_receipt(tmp_path, monkeypatch):
    archive, _ = fake_fetch(tmp_path, monkeypatch, packages=[])
    monkeypatch.setattr(
        fetch_intake,
        "decode_same_archive_configs",
        lambda *a, **k: {
            "state": "ok",
            "reason_codes": ["tag\ud800clean"],
            "items": [{"state": "ok", "note": "bad\ud800val"}],
            "control_chains": [],
        },
    )
    out_dir = tmp_path / "out_surr"
    receipt = fetch_intake.run(archive, out_dir)
    encoded = json.dumps(receipt, ensure_ascii=False, allow_nan=False).encode("utf-8")
    assert b"tagclean" in encoded
    cfg_raw = (out_dir / "config-decode" / "results.json").read_bytes()
    assert b"badval" in cfg_raw



@pytest.mark.parametrize("kind", ["ipa", "exe", "msi", "zip"])
def test_cross_platform_original_is_analyzed_but_not_sideload_assessed(tmp_path, monkeypatch, kind):
    data = b"synthetic original package"
    archive, commands = fake_fetch(tmp_path, monkeypatch, packages=[{
        "kind": "package", "package_kind": kind, "path": f"attachments/original.{kind}", "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(), "complete": True, "validation": {"status": "passed"}}])
    result = fetch_intake.run(archive, tmp_path / "out")
    stage = result["stages"][3]
    assert stage["state"] == "ok" and stage["json_report_path"] == "package-001/report/original.json"
    # analyze 按后缀识别平台：落盘名保留原始包类型。
    assert Path(commands[1][commands[1].index("analyze") + 1]).name == f"original.{kind}"
    # 侧载评估只对 APK：非 APK 原件不进入候选。
    assert "no_analyzed_apk_packages" in result["sideload_assessment"]["reason_codes"]


def test_cross_platform_partial_report_keeps_package_reason(tmp_path, monkeypatch):
    data = b"synthetic original package"
    archive, _ = fake_fetch(tmp_path, monkeypatch, report_health="partial", packages=[{
        "kind": "package", "package_kind": "ipa", "path": "attachments/original.ipa", "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(), "complete": True, "validation": {"status": "passed"}}])
    stage = fetch_intake.run(archive, tmp_path / "out")["stages"][3]
    assert stage["state"] == "partial" and stage["reason_codes"] == ["package_analysis_incomplete"]



def test_apks_keep_analysis_slots_ahead_of_other_kinds(tmp_path, monkeypatch):
    data = b"synthetic original package"
    sha = hashlib.sha256(data).hexdigest()
    pkg = lambda kind, i: {"kind": "package", "package_kind": kind, "path": f"attachments/p{i}.{kind}",  # noqa: E731
                           "size": len(data), "sha256": sha, "complete": True, "validation": {"status": "passed"}}
    packages = [pkg("ipa", i) for i in range(fetch_intake.MAX_PACKAGES)] + [pkg("apk", 99)]
    archive, _ = fake_fetch(tmp_path, monkeypatch, packages=packages)
    result = fetch_intake.run(archive, tmp_path / "out")
    stages = [row for row in result["stages"] if row["id"].startswith("package-")]
    budget = [row["package_kind"] for row in stages if "package_analysis_budget" in row["reason_codes"]]
    # 9 个原件只有 8 个名额：被挤掉的是最后一个 IPA，不是排在末尾的 APK。
    assert budget == ["ipa"] and stages[-1]["package_kind"] == "apk" and stages[-1]["state"] == "ok"



def test_over_budget_packages_do_not_shrink_later_time_shares(tmp_path, monkeypatch):
    import time

    data = b"synthetic original package"
    sha = hashlib.sha256(data).hexdigest()
    pkg = lambda kind, i: {"kind": "package", "package_kind": kind, "path": f"attachments/p{i}.{kind}",  # noqa: E731
                           "size": len(data), "sha256": sha, "complete": True, "validation": {"status": "passed"}}
    packages = [pkg("ipa", i) for i in range(7)] + [pkg("apk", 7), pkg("apk", 8)]
    archive, _ = fake_fetch(tmp_path, monkeypatch, packages=packages)
    inner = fetch_intake._process
    shares: list[tuple[str, float]] = []

    def timed(command, prefix, deadline):
        if "analyze" in command:
            shares.append((Path(command[command.index("analyze") + 1]).suffix, deadline - time.monotonic()))
        return inner(command, prefix, deadline)

    monkeypatch.setattr(fetch_intake, "_process", timed)
    fetch_intake.run(archive, tmp_path / "out", timeout=600)
    apk_shares = [left for suffix, left in shares if suffix == ".apk"]
    # 约 585 秒可分（600 − 15 秒收尾预留）。名额外的第 7 个 IPA 不分时限：第 1 个 APK 只拿两份中的一份（约 292 秒）。
    assert len(apk_shares) == 2 and 250 < apk_shares[0] < 350
