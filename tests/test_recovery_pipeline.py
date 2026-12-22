from __future__ import annotations

import hashlib
import json
import logging
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Literal, NoReturn

import pytest

from fxapk.core.offline_review import acquisition, dex, jni, recover, runner
from fxapk.dynamic import recovery
from tests.first_failure_diagnostic import (
    FirstFailureDiagnostic,
    observe_posix_verification_stage,
)


def plan_task(identifier, kind, path, **options):
    return {"id": identifier, "kind": kind, "input": str(path),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), **options}


def elf(code, *, p_offset: int = 0x1000, p_vaddr: int = 0x4000, p_align: int = 0x1000):
    data = bytearray(p_offset) + code
    data[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, 3, 183, 1, p_vaddr, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, p_offset, p_vaddr, p_vaddr, len(code), len(code), p_align)
    return bytes(data)


def emu_options(**extra):
    return {"format": "raw_aarch64", "entry": 0,
            "vectors": [{"args": [3, 4], "expected_return": 7},
                        {"args": [9, 5], "expected_return": 14}], **extra}


def execute(code: bytes, options: dict[str, Any], tmp_path: Path) -> dict[str, Any]:
    import uuid
    return runner.isolated_review(code, {**options, "kind": "emulate", "id": uuid.uuid4().hex}, tmp_path)


def _observe_recovery_execution(
    code: bytes,
    options: dict[str, Any],
    tmp_path: Path,
    request: pytest.FixtureRequest,
    *,
    test: Literal["recovery_unicorn", "recovery_vectors"],
    stage: Literal["positive_result", "negative_result", "validation_result"],
) -> tuple[dict[str, Any], FirstFailureDiagnostic]:
    """Observe one worker call, then let its caller diagnose the real assertions."""
    details: dict[str, str] = {}
    with observe_posix_verification_stage(details=details) as observed:
        result = execute(code, options, tmp_path)
    worker = getattr(request.config, "workerinput", {}).get("workerid", "master")
    diagnostic = FirstFailureDiagnostic(test, worker)
    diagnostic.observe(stage=stage, reasons=result.get("reason_codes"),
                       posix_verification_stage=observed(),
                       posix_probe=details.get("posix_probe"), posix_error=details.get("posix_error"))
    return result, diagnostic


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_real_unicorn_calls_and_negative_vectors(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    pytest.importorskip("unicorn")
    code = bytes.fromhex("0000018bc0035fd6")  # add x0,x0,x1; ret
    good, positive = _observe_recovery_execution(
        code, emu_options(), tmp_path, request, test="recovery_unicorn", stage="positive_result",
    )
    with positive:
        positive_matches = good["state"] == "ok" and all(row["returned"] for row in good["vectors"])
        assert positive_matches
    bad, negative = _observe_recovery_execution(
        code, emu_options(vectors=[{"args": [1, 2], "expected_return": 4}]),
        tmp_path, request, test="recovery_unicorn", stage="negative_result",
    )
    with negative:
        negative_matches = bad["state"] == "failed" and "emulation_output_mismatch" in bad["reason_codes"]
        assert negative_matches
    with positive:
        algorithm_is_not_independent = good["independent_algorithm"] is False
        assert algorithm_is_not_independent


@pytest.mark.parametrize(("target", "failure_stage", "verification_stage", "metadata"), [
    ("arithmetic", "positive_result", "ownership_scan", "valid"),
    ("arithmetic", "positive_result", "ownership_scan", None),
    ("arithmetic", "positive_result", "individual_signal", "valid"),
    ("arithmetic", "positive_result", "unknown", None),
    ("arithmetic", "negative_result", "ownership_scan", "opaque_probe"),
    ("arithmetic", "negative_result", "ownership_scan", "opaque_error"),
    ("arithmetic", "negative_result", "individual_signal", None),
    ("arithmetic", "negative_result", "unknown", None),
    ("budget", "validation_result", "ownership_scan", "valid"),
    ("budget", "validation_result", "ownership_scan", "invalid_label"),
    ("budget", "validation_result", "individual_signal", None),
    ("budget", "validation_result", "unknown", None),
    ("duplicates", "validation_result", "ownership_scan", "valid"),
    ("duplicates", "validation_result", "individual_signal", None),
    ("duplicates", None, None, None),
    ("arithmetic", None, None, None),
    ("budget", None, None, None),
    ("arithmetic", "execute_error", None, None),
    ("budget", "execute_error", None, None),
    ("arithmetic", "dependency_missing", None, None),
    ("budget", "dependency_missing", None, None),
])
def test_recovery_execution_diagnostic_contract(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    request: pytest.FixtureRequest,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    target: str,
    failure_stage: str | None,
    verification_stage: str | None,
    metadata: str | None,
) -> None:
    import subprocess
    from types import ModuleType

    from fxapk.core import proctree

    unicorn = None if failure_stage == "dependency_missing" else ModuleType("unicorn")
    monkeypatch.setitem(sys.modules, "unicorn", unicorn)
    receipts: list[Path] = []
    reads: list[Path] = []
    real_read = runner.read_bytes
    logger = proctree.logger
    template = "POSIX tree verification unavailable: stage=%s"
    execute_error = AssertionError("synthetic execute error")

    class Opaque:
        def __repr__(self) -> str:
            raise AssertionError("opaque logging metadata must not be formatted")

        __str__ = __repr__

        def __eq__(self, other: object) -> bool:
            raise AssertionError("opaque logging metadata must not be compared")

        def __hash__(self) -> int:
            raise AssertionError("opaque logging metadata must not be hashed")

    first_extra: dict[str, object] = {}
    if metadata == "valid":
        first_extra = {"posix_probe": "environ", "posix_error": "AccessDenied"}
    elif metadata == "opaque_probe":
        first_extra = {"posix_probe": Opaque(), "posix_error": "AccessDenied"}
    elif metadata == "opaque_error":
        first_extra = {"posix_probe": "environ", "posix_error": Opaque()}
    elif metadata == "invalid_label":
        first_extra = {"posix_probe": "synthetic-unreviewed-probe", "posix_error": "PermissionError"}

    later_extra = {"posix_probe": "getpgid", "posix_error": "PermissionError"}

    def fake_worker(argv: list[str], **_kwargs: object) -> proctree.OwnedRun:
        result_stage = "negative_result" if receipts else "positive_result"
        if target in {"budget", "duplicates"}:
            result_stage = "validation_result"
        unavailable = result_stage == failure_stage
        destination = Path(argv[-1])
        receipts.append(destination)
        if failure_stage == "execute_error":
            logger.debug(template, "ownership_scan")
            raise execute_error
        if target == "duplicates":
            payload = {"state": "partial", "reason_codes": ["distinct_validation_inputs_required"]}
        elif target == "budget":
            payload = {"state": "failed", "reason_codes": ["emulation_budget_exhausted"]}
        elif result_stage == "negative_result":
            payload = {"state": "failed", "reason_codes": ["emulation_output_mismatch"]}
        else:
            payload = {"state": "ok", "reason_codes": [], "vectors": [{"returned": True}, {"returned": True}],
                       "independent_algorithm": False}
        destination.write_text(json.dumps(payload), encoding="utf-8")
        logger.debug(template, "synthetic-unreviewed-stage", extra=later_extra)
        if not unavailable:
            logger.debug(template, "ownership_scan", extra=later_extra)
        elif verification_stage != "unknown":
            logger.debug(template, verification_stage, extra=first_extra)
            logger.debug(template, verification_stage, extra=later_extra)
            later_stage = "individual_signal" if verification_stage == "ownership_scan" else "ownership_scan"
            logger.debug(template, later_stage, extra=later_extra)
        return proctree.OwnedRun(
            returncode=0, stdout="", stderr="synthetic-worker-private-stderr", timed_out=False,
            ownership_complete=True, termination_complete=not unavailable, forced_tree_kill=False,
            reason_codes=("tree_state_unverified",) if unavailable else (),
        )

    def observe_read(path: Path, *args: int, **kwargs: int) -> bytes:
        assert path in receipts
        reads.append(path)
        return real_read(path, *args, **kwargs)

    def reject_spawn(*_args: object, **_kwargs: object) -> NoReturn:
        pytest.fail("the synthetic diagnostic contract must not spawn a worker")

    def run_assertions() -> None:
        if target == "budget":
            test_execution_budgets_and_missing_environment_fail_explicitly(
                "00000014", "emulation_budget_exhausted", tmp_path, request,
            )
        elif target == "duplicates":
            test_same_vectors_do_not_count_as_distinct_validation(tmp_path, request)
        else:
            test_real_unicorn_calls_and_negative_vectors(tmp_path, request)

    monkeypatch.setattr(proctree, "run_owned", fake_worker)
    monkeypatch.setattr(runner, "read_bytes", observe_read)
    monkeypatch.setattr(subprocess, "Popen", reject_spawn)

    with caplog.at_level(logging.INFO, logger=logger.name):
        original = (logger.level, tuple(logger.filters))
        if failure_stage is None:
            run_assertions()
        elif failure_stage == "dependency_missing":
            with pytest.raises(pytest.skip.Exception):
                run_assertions()
        else:
            with pytest.raises(AssertionError) as caught:
                run_assertions()
            if failure_stage == "execute_error":
                assert caught.value is execute_error
        assert (logger.level, tuple(logger.filters)) == original

    out, err = capsys.readouterr()
    assert out == ""
    if failure_stage in {"dependency_missing", "execute_error"}:
        assert not err and not reads and len(receipts) == int(failure_stage == "execute_error")
        return

    expected_calls = 2 if target == "arithmetic" and failure_stage != "positive_result" else 1
    assert len(receipts) == expected_calls
    if failure_stage is None:
        assert err == "" and reads == receipts
    else:
        assert reads == receipts[:-1]
        lines = err.splitlines()
        assert len(lines) == 1 and lines[0].startswith("first-failure: ")
        expected = {
            "test": "recovery_unicorn" if target == "arithmetic" else "recovery_vectors",
            "worker": getattr(request.config, "workerinput", {}).get("workerid", "master"),
            "stage": failure_stage,
            "ownership": "unknown",
            "read_error": "unknown",
            "reasons": ["review_worker_process_tree_incomplete", "tree_state_unverified"],
            "posix_verification_stage": verification_stage,
        }
        if verification_stage == "ownership_scan" and metadata == "valid":
            expected.update(posix_probe="environ", posix_error="AccessDenied")
        assert json.loads(lines[0].removeprefix("first-failure: ")) == expected


@pytest.mark.parametrize("hex_code,reason", [
    ("00000014", "emulation_budget_exhausted"),  # b self
    ("010000d4", "system_instruction_unsupported"),  # svc 0
    ("000040f9c0035fd6", "emulation_fault"),  # ldr x0,[x0];ret -> unmapped
])
@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_execution_budgets_and_missing_environment_fail_explicitly(
    hex_code: str, reason: str, tmp_path: Path, request: pytest.FixtureRequest,
) -> None:
    pytest.importorskip("unicorn")
    value, diagnostic = _observe_recovery_execution(
        bytes.fromhex(hex_code), emu_options(instruction_limit=16),
        tmp_path, request, test="recovery_vectors", stage="validation_result",
    )
    with diagnostic:
        failure_matches = value["state"] == "failed" and reason in value["reason_codes"]
        assert failure_matches


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_emulation_obeys_buffer_comparison_and_elf_mapping(tmp_path):
    pytest.importorskip("unicorn")
    pytest.importorskip("elftools")
    code = bytes.fromhex("01000039c0035fd6")  # strb w1,[x0];ret
    vectors = [{"args": [{"hex": "00", "expected_hex": "07"}, 7]},
               {"args": [{"hex": "00", "expected_hex": "09"}, 9]}]
    checked = execute(elf(code), {"format": "elf", "entry": 0x4000, "vectors": vectors}, tmp_path)
    assert checked["state"] == "ok" and checked["vectors"][0]["outputs"][0]["matches"]
    assert "actual_return" not in checked["vectors"][0]


def test_jni_zero_hits_loss_and_truncation_are_visible():
    rows = [{"type": "hook_installed", "hook": "RegisterNatives"}, {"type": "end"}]
    def encoded(values):
        return b"\n".join(json.dumps({**v, "seq": i, "run_id": "test"}).encode() for i, v in enumerate(values, 1))
    assert jni.review(encoded(rows), {"run_id": "test"})["reason_codes"] == ["jni_no_hits_in_window"]
    rows.insert(1, {"type": "jni_registration", "name": "f", "signature": "()I", "address": "0x1000", "module": "libtest.so"})
    assert jni.review(encoded(rows), {"run_id": "test"})["state"] == "ok"
    rows[-1]["truncated"] = True
    assert "jni_event_budget" in jni.review(encoded(rows), {"run_id": "test"})["reason_codes"]
    assert "jni_capture_incomplete" in jni.review(encoded(rows[:-1]), {"run_id": "test"})["reason_codes"]


def test_field_recovery_does_not_invent_full_size_or_original_names():
    pytest.importorskip("capstone")
    pytest.importorskip("elftools")
    # ldr w1,[x0,#8]; str w1,[x0,#12]; ret
    value = recover.review(elf(bytes.fromhex("010840b9010c00b9c0035fd6")),
                           {"functions": [{"address": 0x4000, "size": 12}]})
    assert [(r["offset"], r["width"]) for r in value["fields"]] == [(8, 4), (12, 4)]
    assert value["minimum_observed_extent"] == 16 and value["structure_size"] == "unknown"
    assert value["state"] == "partial" and value["original_names_recovered"] is False


def test_dex_header_corruption_never_repaired():
    data = bytearray(112)
    data[:8] = b"dex\n035\0"
    value = dex.review(bytes(data), {"targets": ["LTest;->f()I"]})
    assert value["state"] == "failed" and value["repair_performed"] is False


def test_recovered_dex_exact_descriptor_and_missing_body_are_separate():
    import base64
    data = base64.b64decode((Path(__file__).parent / "fixtures/recovery/synthetic.dex.b64").read_bytes())
    value = dex.review(data, {"targets": ["LRecoveryFixture;->add(II)I", "LRecoveryFixture;->add(I)I"]})
    assert [row["state"] for row in value["targets"]] == ["decoded", "missing"]
    assert value["targets"][0]["instructions"] == 2
    assert "dex_target_missing" in value["reason_codes"]
    assert "jadx_not_requested" in value["reason_codes"]
    assert value["all_dex_recovered"] == "unknown"


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_same_vectors_do_not_count_as_distinct_validation(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    pytest.importorskip("unicorn")
    value, diagnostic = _observe_recovery_execution(
        bytes.fromhex("0000018bc0035fd6"),
        emu_options(vectors=[{"args": [3, 4], "expected_return": 7}, {"args": [3, 4], "expected_return": 7}]),
        tmp_path, request, test="recovery_vectors", stage="validation_result",
    )
    with diagnostic:
        assert value["state"] == "partial" and "distinct_validation_inputs_required" in value["reason_codes"]


def test_native_worker_crash_becomes_terminal_receipt(monkeypatch, tmp_path):
    from fxapk.core import proctree
    monkeypatch.setattr(proctree, "run_owned", lambda *a, **k: proctree.OwnedRun(
        returncode=7, stdout="", stderr="", timed_out=False, ownership_complete=True,
        termination_complete=True, forced_tree_kill=False, reason_codes=()))
    value = runner.isolated_review(b"bad", {"id": "crash", "kind": "emulate"}, tmp_path)
    assert value["state"] == "failed" and "review_worker_exit" in value["reason_codes"]


def test_dependencies_fail_closed_but_independent_tasks_publish(tmp_path):
    source = tmp_path / "events.jsonl"
    source.write_text('{"type":"end","run_id":"test","seq":1}\n')
    plan = {"schema_version": "fxapk.offline-review.v1", "sample_sha256": "a" * 64, "tasks": [
        plan_task("first", "jni", source, run_id="test"),
        plan_task("dependent", "jni", source, run_id="test", depends_on=["first"]),
        plan_task("independent", "jni", source, run_id="test")]}
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    value = runner.run(path, tmp_path / "out")
    assert [r["state"] for r in value["tasks"]] == ["partial", "not_run", "partial"]
    assert (tmp_path / "out/feedback.json").exists()
    for name in ("report.json", "digest.json", "report.html"):
        assert "dependency_not_verified" in (tmp_path / "out" / name).read_text(encoding="utf-8")


def test_failed_review_with_unrun_dependency_has_no_partial_success(tmp_path):
    source = tmp_path / "events.jsonl"
    source.write_text('{"type":"end","run_id":"test","seq":1}\n')
    first = plan_task("first", "jni", source, run_id="test")
    first["sha256"] = "0" * 64
    plan = {"schema_version": "fxapk.offline-review.v1", "sample_sha256": "a" * 64,
            "tasks": [first, plan_task("dependent", "jni", source, depends_on=["first"])]}
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    receipt = runner.run(path, tmp_path / "out")
    assert [row["state"] for row in receipt["tasks"]] == ["failed", "not_run"]
    assert receipt["state"] == "failed"
    report = json.loads((tmp_path / "out/report.json").read_text(encoding="utf-8"))
    assert report["analysis_status"] == "failed" and report["completeness"] == 0.0


def test_capture_failure_cannot_be_hidden_by_other_stages():
    raw = json.dumps({"schema_version": "fxapk.runtime-recovery-result.v1", "source_binding_verified": False,
                      "stages": [{"id": "capture", "state": "failed", "reason_codes": ["adb_command_failed"]}]}).encode()
    result = acquisition.review(raw, {})
    assert result["state"] == "failed" and "adb_command_failed" in result["reason_codes"]


def test_proc_memory_collector_preserves_original_bytes_and_identity(monkeypatch, tmp_path):
    import base64
    data = bytearray(4096)
    data[:8] = b"dex\n035\0"
    struct.pack_into("<I", data, 32, 112)
    def adb(serial, command, limit=0):
        if "getconf PAGESIZE" in command:
            return "4096\n"
        if command.endswith("cmdline"):
            return "test.synthetic\x00"
        if command.endswith("stat"):
            return "1 (test.synthetic) " + " ".join(["1"] * 20)
        if command.endswith("maps"):
            return "1000-2000 r--p 00000000 00:00 0 /synthetic.dex"
        return base64.b64encode(data).decode()
    monkeypatch.setattr(recovery, "_adb", adb)
    value = recovery.capture({"serial": "device", "process_name": "test.synthetic", "pid": 1,
                              "backend": "proc_mem", "map_name_contains": "synthetic.dex"}, tmp_path)
    assert value["state"] == "ok" and len(value["dex_files"]) == 1
    assert Path(value["dex_files"][0]["path"]).read_bytes() == data[:112]
    assert value["source_binding_verified"] is False

    # An exit after bytes were read must retain the recovered-byte inventory.
    identity = recovery._identity
    calls = 0
    def exits_after_capture(*args):
        nonlocal calls
        calls += 1
        if calls > 1:
            raise ValueError("adb_command_failed")
        return identity(*args)
    monkeypatch.setattr(recovery, "_identity", exits_after_capture)
    second = tmp_path / "exited"
    second.mkdir()
    with pytest.raises(ValueError, match="adb_command_failed"):
        recovery.capture({"serial": "device", "process_name": "test.synthetic", "pid": 1,
                          "backend": "proc_mem", "map_name_contains": "synthetic.dex"}, second)
    retained = json.loads((second / "capture.json").read_text(encoding="utf-8"))
    assert retained["dex_files"][0]["sha256"] == value["dex_files"][0]["sha256"]


def test_recovery_failure_receipt_publishes_report(monkeypatch, tmp_path):
    apk = tmp_path / "synthetic.apk"
    apk.write_bytes(b"synthetic-original")
    plan = {"schema_version": "fxapk.runtime-recovery.v1", "apk": str(apk),
            "sample_sha256": hashlib.sha256(apk.read_bytes()).hexdigest(), "capture": {"backend": "frida"}}
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps(plan))
    monkeypatch.setattr(recovery, "_process", lambda *a, **k: {"state": "failed", "reason_codes": ["capture_timeout"]})
    value = recovery.run(plan_path, tmp_path / "result")
    assert value["state"] == "failed"
    assert "capture_timeout" in (tmp_path / "result/reviewed/report.html").read_text(encoding="utf-8")
    assert all(s["state"] != "running" for s in value["stages"])


@pytest.mark.parametrize("analysis_status", ["partial", "failed", "complete"])
@pytest.mark.parametrize("process_failed", [False, True])
@pytest.mark.parametrize("extra_loaded", [True, False])
def test_reanalysis_status_reaches_recovery_and_report(monkeypatch, tmp_path, analysis_status, process_failed, extra_loaded, request):
    from fxapk.core.models import Report
    from fxapk.report.json import to_dict

    apk = tmp_path / "synthetic.apk"
    apk.write_bytes(b"synthetic-original")
    sample = hashlib.sha256(apk.read_bytes()).hexdigest()
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps({
        "schema_version": "fxapk.runtime-recovery.v1", "apk": str(apk),
        "sample_sha256": sample, "capture": {"backend": "proc_mem"},
    }))
    output = tmp_path / "result"

    def process(command, prefix, deadline, **kwargs):
        if prefix.name == "capture-process":
            dex_path = output / "capture/dex/synthetic.dex"
            dex_path.parent.mkdir()
            dex_path.write_bytes(b"synthetic-dex")
            recovery.write_json(output / "capture/capture.json", {
                "state": "ok", "reason_codes": [],
                "dex_files": [{"path": str(dex_path), "sha256": hashlib.sha256(dex_path.read_bytes()).hexdigest()}],
            })
            return {"state": "ok", "reason_codes": []}
        report_dir = output / "reanalyzed"
        report_dir.mkdir()
        report = Report(package_name="test.synthetic", meta={"sample_sha256": sample, "online": False,
                        "extra_dex_visibility": {"requested": 1, "loaded": int(extra_loaded), "failed": int(not extra_loaded)}},
                        leads=[], endpoints=[], findings=[], analyzer_status=[], analysis_status=analysis_status)
        recovery.write_json(report_dir / "synthetic.json", to_dict(report))
        return {"state": "failed" if process_failed else "ok",
                "reason_codes": ["subprocess_timeout"] if process_failed else []}

    monkeypatch.setattr(recovery, "_process", process)
    monkeypatch.setattr(runner, "isolated_review", lambda *a: {"state": "ok", "reason_codes": []})
    value = recovery.run(plan_path, output)
    reanalyzed = next(row for row in value["stages"] if row["id"] == "reanalyze")
    expected = "failed" if process_failed or analysis_status == "failed" else analysis_status
    if expected == "complete" and not extra_loaded:
        expected = "partial"
    diagnostic = FirstFailureDiagnostic("recovery_reanalysis", getattr(request.config, "workerinput", {}).get("workerid", "master"))
    diagnostic.observe(stage="reanalyze", reasons=reanalyzed.get("reason_codes"))
    with diagnostic:
        assert reanalyzed["state"] == ("ok" if expected == "complete" else expected)
        if process_failed:
            assert "subprocess_timeout" in reanalyzed["reason_codes"]
        if not extra_loaded:
            assert "reanalyzed_extra_dex_not_loaded" in reanalyzed["reason_codes"]
            for name in ("report.json", "digest.json", "report.html"):
                assert "reanalyzed_extra_dex_not_loaded" in (output / "reviewed" / name).read_text(encoding="utf-8")
        if analysis_status != "complete":
            reason = "reanalyzed_report_" + analysis_status
            assert reason in reanalyzed["reason_codes"]
            for name in ("report.json", "digest.json", "report.html"):
                assert reason in (output / "reviewed" / name).read_text(encoding="utf-8")


_CLI_TASK_STATES = frozenset({"ok", "partial", "failed", "not_run", "unsupported"})
_CLI_TASK_REASONS = frozenset({
    "jadx_not_requested", "dependency_not_verified", "tree_state_unverified",
    "survivors_after_kill", "descendants_after_root_exit", "process_exit_unverified",
    "review_worker_timeout", "review_worker_exit", "review_worker_process_tree_incomplete",
    "review_worker_receipt_missing", "review_worker_receipt_invalid",
    "platform_memory_limit_unavailable", "output_limit",
})


def _cli_review_task_summary(tasks: object) -> list[dict[str, object]]:
    if type(tasks) is not list:
        return []
    summary = []
    for row in tasks[:3]:
        state = row.get("state") if type(row) is dict else None
        reasons = row.get("reason_codes") if type(row) is dict else None
        summary.append({
            "state": state if type(state) is str and state in _CLI_TASK_STATES else "unknown",
            "reasons": sorted({
                reason if type(reason) is str and reason in _CLI_TASK_REASONS else "unknown"
                for reason in reasons[:8]
            }) if type(reasons) is list else [],
        })
    return summary


def test_cli_review_task_summary_reports_only_fixed_fields() -> None:
    tasks = [
        {"state": "ok", "id": "/synthetic/private/task", "reason_codes": []},
        {"state": "failed", "reason_codes": [
            "tree_state_unverified", "/synthetic/private/message", "review_worker_process_tree_incomplete",
        ]},
        {"state": "/synthetic/private/state"},
    ]
    assert _cli_review_task_summary([*tasks, {"state": "ok"}]) == [
        {"state": "ok", "reasons": []},
        {"state": "failed", "reasons": ["review_worker_process_tree_incomplete", "tree_state_unverified", "unknown"]},
        {"state": "unknown", "reasons": []},
    ]


_CLI_SETUP_REASONS = frozenset({
    "evidence_review_failed", "review_manifest_schema_invalid", "review_task_budget_or_shape",
    "sample_sha256_required", "task_identifier_invalid", "reserved_task_identifier",
    "duplicate_task_identifier", "dependencies_must_reference_prior_tasks", "task_kind_invalid",
    "review_report_sample_mismatch", "review_output_exists", "review_input_required",
    "review_input_inside_output", "review_input_hash_mismatch", "review_publication_failed",
})


def _cli_review_setup_reason(stderr: bytes) -> str:
    for line in reversed(stderr[-8192:].splitlines()):
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if type(item) is dict and item.get("state") == "failed" and "exception_type" in item:
            reason = item.get("reason_code")
            return reason if type(reason) is str and reason in _CLI_SETUP_REASONS else "unknown"
    return "unknown"


def _assert_public_cli_review(run: subprocess.CompletedProcess[bytes], output: Path) -> None:
    try:
        receipt = json.loads((output / "review.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        receipt = None
    tasks = receipt.get("tasks") if type(receipt) is dict else None
    summary = _cli_review_task_summary(tasks)
    expected = ["ok", "partial", "not_run"]
    if run.returncode != 5 or type(tasks) is not list or len(tasks) != len(expected) or [
        row["state"] for row in summary
    ] != expected:
        diagnostic: dict[str, object] = {"exit": run.returncode, "tasks": summary}
        if type(tasks) is not list:
            diagnostic["setup_reason"] = _cli_review_setup_reason(run.stderr)
        pytest.fail("evidence-review diagnostic: " + json.dumps(diagnostic, sort_keys=True), pytrace=False)


def _run_public_cli_review(tmp_path: Path) -> Path:
    import base64

    code = tmp_path / "add.bin"
    code.write_bytes(bytes.fromhex("0000018bc0035fd6"))
    recovered = tmp_path / "synthetic.dex"
    recovered.write_bytes(base64.b64decode((Path(__file__).parent / "fixtures/recovery/synthetic.dex.b64").read_bytes()))
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({
        "schema_version": "fxapk.offline-review.v1", "sample_sha256": "a" * 64,
        "tasks": [plan_task("function", "emulate", code, **emu_options()),
                  plan_task("dex", "dex", recovered, targets=["LRecoveryFixture;->add(II)I"]),
                  plan_task("dependent", "emulate", code, depends_on=["dex"], **emu_options())],
    }), encoding="utf-8")
    output = tmp_path / "review"
    run = subprocess.run([sys.executable, "-m", "fxapk.cli", "evidence-review", str(plan),
                          "--out", str(output)], capture_output=True, timeout=90)
    _assert_public_cli_review(run, output)
    return output


@pytest.mark.parametrize(("exit_code", "receipt_states", "setup_reason"), [
    (5, ("failed", "failed"), None),
    (6, ("failed", "failed"), None),
    (6, ("ok", "partial"), None),
    (2, None, "review_manifest_schema_invalid"),
    (2, None, "unknown"),
])
def test_public_cli_review_failure_wires_only_safe_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int,
    receipt_states: tuple[str, str] | None, setup_reason: str | None,
) -> None:
    private = "/synthetic/private/value"
    first_state, second_state = receipt_states or ("unknown", "unknown")
    expected_tasks = [
        {"state": first_state, "reasons": ["tree_state_unverified", "unknown"]},
        {"state": second_state, "reasons": ["review_worker_exit"]},
        {"state": "not_run", "reasons": ["dependency_not_verified"]},
    ]

    def fake_run(command: list[str], *, capture_output: bool, timeout: int) -> subprocess.CompletedProcess[bytes]:
        assert command[1:4] == ["-m", "fxapk.cli", "evidence-review"]
        assert capture_output and timeout == 90
        if receipt_states is not None:
            output = Path(command[-1])
            output.mkdir()
            (output / "review.json").write_text(json.dumps({
                "tasks": [
                    {"id": private, "state": first_state, "reason_codes": ["tree_state_unverified", private]},
                    {"state": second_state, "reason_codes": ["review_worker_exit"]},
                    {"state": "not_run", "reason_codes": ["dependency_not_verified"]},
                ],
            }), encoding="utf-8")
        stderr = private.encode() + b"\n" + json.dumps({
            "state": "failed",
            "reason_code": private if setup_reason == "unknown" else setup_reason,
            "exception_type": private,
        }).encode()
        return subprocess.CompletedProcess(command, exit_code, private.encode(), stderr)

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(pytest.fail.Exception) as error:
        _run_public_cli_review(tmp_path)
    expected: dict[str, object] = {"exit": exit_code, "tasks": expected_tasks if receipt_states is not None else []}
    if setup_reason is not None:
        expected["setup_reason"] = setup_reason
    assert str(error.value) == "evidence-review diagnostic: " + json.dumps(expected, sort_keys=True)
    assert private not in str(error.value)


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_public_cli_runs_real_review_workers_and_publishes_states(tmp_path: Path) -> None:
    pytest.importorskip("unicorn")
    output = _run_public_cli_review(tmp_path)
    function = json.loads((output / "function.json").read_text(encoding="utf-8"))
    assert function["process_isolation"]["termination_complete"] is True
    dex_result = json.loads((output / "dex.json").read_text(encoding="utf-8"))
    assert dex_result["targets"][0]["state"] == "decoded"
    for name in ("report.json", "digest.json", "report.html", "feedback.json"):
        text = (output / name).read_text(encoding="utf-8")
        assert "jadx_not_requested" in text and "dependency_not_verified" in text


def test_public_recovery_cli_retains_unavailable_device_stage(tmp_path):
    import os
    import subprocess
    import sys

    apk = tmp_path / "synthetic.apk"
    apk.write_bytes(b"synthetic-original")
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({
        "schema_version": "fxapk.runtime-recovery.v1", "apk": str(apk),
        "sample_sha256": hashlib.sha256(apk.read_bytes()).hexdigest(),
        "capture": {"serial": "synthetic-device", "pid": 1, "process_name": "test.synthetic",
                    "backend": "proc_mem", "ranges": [{"address": 4096, "size": 4096}]},
    }), encoding="utf-8")
    toolchain = tmp_path / "tools.json"
    toolchain.write_text(json.dumps({"schema": 1, "tools": {"adb": str(tmp_path / "missing-adb")}}), encoding="utf-8")
    output = tmp_path / "recovery"
    run = subprocess.run([sys.executable, "-m", "fxapk.cli", "recover-runtime", str(plan),
                          "--out", str(output)], env={**os.environ, "FXAPK_TOOLCHAIN_FILE": str(toolchain)},
                         capture_output=True, timeout=90)
    assert run.returncode == 6, run.stderr.decode("utf-8", errors="replace")
    receipt = json.loads((output / "recovery.json").read_text(encoding="utf-8"))
    expected = "platform_memory_limit_unavailable" if sys.platform == "darwin" else "adb_unavailable"
    assert receipt["stages"][0]["state"] == ("unsupported" if sys.platform == "darwin" else "failed")
    assert expected in receipt["stages"][0]["reason_codes"]
    for name in ("report.json", "digest.json", "report.html", "feedback.json"):
        assert expected in (output / "reviewed" / name).read_text(encoding="utf-8")


def test_memory_limit_unavailable_is_explicit_unsupported(monkeypatch, tmp_path):
    from fxapk.core import proctree
    from fxapk.core.fetch_intake import _process
    import time

    monkeypatch.setattr(proctree, "run_owned", lambda *a, **k: proctree.OwnedRun(
        None, "", "", False, False, True, False, ("memory_limit_unavailable",)))
    value = runner.isolated_review(b"test", {"id": "platform", "kind": "emulate"}, tmp_path)
    assert value["state"] == "unsupported"
    assert value["reason_codes"] == ["platform_memory_limit_unavailable"]
    monkeypatch.setattr("fxapk.core.fetch_intake.run_owned", proctree.run_owned)
    process = _process(["synthetic"], tmp_path / "process", time.monotonic() + 5)
    assert process["state"] == "unsupported"


def test_standalone_failed_review_has_failed_report_health(tmp_path):
    source = tmp_path / "data.bin"
    source.write_bytes(b"synthetic")
    plan = tmp_path / "plan.json"
    task = plan_task("bad", "jni", source)
    task["sha256"] = "f" * 64
    plan.write_text(json.dumps({"schema_version": "fxapk.offline-review.v1", "sample_sha256": "a" * 64,
                               "tasks": [task]}), encoding="utf-8")
    output = tmp_path / "review"
    assert runner.run(plan, output)["state"] == "failed"
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    assert report["analysis_status"] == "failed" and report["completeness"] == 0.0
    assert report["analyzer_status"][0]["status"] == "error"


@pytest.mark.parametrize("worker_elapsed", [0.0, 0.75, 1.0])
def test_intake_deadline_stops_tasks_and_bounds_worker(monkeypatch, tmp_path, worker_elapsed):
    from types import SimpleNamespace
    from fxapk.core import proctree

    source = tmp_path / "data.bin"
    source.write_bytes(b"synthetic")
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"schema_version": "fxapk.offline-review.v1", "sample_sha256": "a" * 64,
                               "tasks": [plan_task("later", "jni", source)]}), encoding="utf-8")
    # Keep real receipt setup and deadline calculations; elapsed wall time is not
    # the contract. Replace only this module reference, never the shared clock.
    clock = SimpleNamespace(monotonic=lambda: 100.0)
    monkeypatch.setattr(runner, "time", clock)
    observed = []
    def timed_out(*args, **kwargs):
        observed.append(kwargs["timeout"])
        return proctree.OwnedRun(None, "", "", True, True, True, False, ("timeout",))
    monkeypatch.setattr(proctree, "run_owned", timed_out)
    receipt = runner.run(plan, tmp_path / "expired", deadline=99.0)
    assert receipt["tasks"][0]["state"] == "not_run"
    assert receipt["tasks"][0]["reason_codes"] == ["intake_time_budget"]
    assert observed == []

    original_isolated_review = runner.isolated_review
    def advance_before_worker(*args, **kwargs):
        clock.monotonic = lambda: 100.0 + worker_elapsed
        return original_isolated_review(*args, **kwargs)
    monkeypatch.setattr(runner, "isolated_review", advance_before_worker)
    receipt = runner.run(plan, tmp_path / "bounded", deadline=101.0)
    if worker_elapsed < 1.0:
        assert observed == [1.0 - worker_elapsed]
        assert receipt["tasks"][0]["state"] == "failed"
        assert "review_worker_timeout" in receipt["tasks"][0]["reason_codes"]
    else:
        assert observed == []
        assert receipt["tasks"][0]["state"] == "not_run"
    assert "intake_time_budget" in receipt["tasks"][0]["reason_codes"]


def test_select_memory_ranges_from_maps_priority_exclusions_and_chunking() -> None:
    """PR-R5：/proc/<pid>/maps 自动筛选优先级（deleted DEX > memfd > app dalvik > anon）、
    排除系统库/boot.art，超 8 MiB 自动页对齐切片且严守 32 块 / 32 MiB 上限。"""
    big_start = 0x10000000
    big_end = big_start + 12 * 1024 * 1024  # 12 MiB -> 应切为 8 MiB + 4 MiB
    raw_maps = "\n".join([
        "00001000-00003000 r--p 00000000 00:00 0 /system/framework/boot.art",
        "00004000-00006000 r--p 00000000 00:00 0 /apex/com.android.art/javalib/core.vdex",
        "00007000-00009000 r--p 00000000 00:00 0 /vendor/lib64/libvendor.so",
        "00010000-00014000 rw-p 00000000 00:00 0 [anon:dalvik-main]",
        "00020000-00024000 r--p 00000000 00:00 0 memfd:jit-dex (deleted)",
        "00030000-00034000 r--p 00000000 00:00 0 /data/user/0/com.example.packed/cache/hidden.dex (deleted)",
        f"{big_start:x}-{big_end:x} r--p 00000000 00:00 0 /data/app/com.example.packed/oat/base.vdex",
        "00040000-00042000 ---p 00000000 00:00 0 /data/user/0/com.example.packed/unreadable.dex (deleted)",
    ])
    selected = recovery.select_memory_ranges_from_maps(raw_maps, "com.example.packed")
    assert selected
    assert selected[0] == {"address": 0x30000, "size": 0x4000}
    assert selected[1] == {"address": 0x20000, "size": 0x4000}
    addrs = {r["address"] for r in selected}
    assert not ({0x1000, 0x4000, 0x7000, 0x40000} & addrs)
    assert {"address": big_start, "size": 8 * 1024 * 1024} in selected
    assert {"address": big_start + 8 * 1024 * 1024, "size": 4 * 1024 * 1024} in selected
    assert len(selected) <= 32
    assert sum(r["size"] for r in selected) <= 32 * 1024 * 1024
    assert all(r["address"] % 4096 == 0 and r["size"] % 4096 == 0 for r in selected)


def test_capture_records_compact_dex_inventory(monkeypatch, tmp_path: Path) -> None:
    """PR-R5：CompactDEX（cdex001\\0）应单独入账到 compact_dex_files 而不冒充标准 DEX。"""
    import base64

    buf = bytearray(4096)
    buf[:8] = b"cdex001\x00"
    struct.pack_into("<I", buf, 32, 256)

    def adb(serial, command, limit=0):
        if command.endswith("cmdline"):
            return "com.example.cdex\x00"
        if command.endswith("stat"):
            return "42 (com.example.cdex) " + " ".join(["1"] * 20)
        if command.endswith("maps"):
            return "1000-2000 r--p 00000000 00:00 0 /data/app/com.example.cdex/base.vdex"
        return base64.b64encode(buf).decode()

    monkeypatch.setattr(recovery, "_adb", adb)
    res = recovery.capture(
        {"serial": "dev1", "process_name": "com.example.cdex", "pid": 42, "backend": "proc_mem", "auto_select_maps": True},
        tmp_path,
    )
    assert res["dex_files"] == []
    assert len(res["compact_dex_inventory"]) == 1
    assert res["compact_dex_inventory"][0]["magic"] == "cdex001"
    assert res["compact_dex_inventory"][0]["file_size"] == 256


def test_run_package_pulls_base_apk_and_cli_plan_xor_package(monkeypatch, tmp_path: Path) -> None:
    """PR-R5：fxapk recover-runtime 支持 --package 自动寻 PID + pm path 拉包，并强制 plan XOR --package。"""
    import base64
    from typer.testing import CliRunner
    from fxapk import cli
    from fxapk.core import device, proctree, tools

    runner_cli = CliRunner()
    bad_empty = runner_cli.invoke(cli.app, ["recover-runtime", "--out", str(tmp_path / "empty")])
    assert bad_empty.exit_code == 2
    dummy_plan = tmp_path / "plan.json"
    dummy_plan.write_text("{}", encoding="utf-8")
    bad_both = runner_cli.invoke(
        cli.app,
        ["recover-runtime", str(dummy_plan), "--package", "com.example.app", "--out", str(tmp_path / "both")],
    )
    assert bad_both.exit_code == 2

    dex_buf = bytearray(4096)
    dex_buf[:8] = b"dex\n035\x00"
    struct.pack_into("<I", dex_buf, 32, 112)
    pulled_bytes = b"PK\x05\x06" + b"\x00" * 18

    def fake_adb(serial, command, limit=0):
        if command.startswith("pidof "):
            return "777"
        if command.endswith("cmdline"):
            return "com.example.packed\x00"
        if command.endswith("stat"):
            return "777 (com.example.packed) " + " ".join(["1"] * 20)
        if command.endswith("maps"):
            return "1000-2000 r--p 00000000 00:00 0 /data/user/0/com.example.packed/hidden.dex (deleted)"
        if command.startswith("pm path "):
            return "package:/data/app/com.example.packed/base.apk\n"
        if command.startswith("wc -c < "):
            return str(len(pulled_bytes))
        return base64.b64encode(dex_buf).decode()

    def fake_run_owned(argv: list[str], **_kw: Any) -> proctree.OwnedRun:
        if len(argv) >= 5 and argv[3] == "pull":
            Path(argv[5]).write_bytes(pulled_bytes)
            return proctree.OwnedRun(0, "", "", False, True, True, False, ())
        return proctree.OwnedRun(0, "", "", False, True, True, False, ())

    monkeypatch.setattr(tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(device, "select_target_serial", lambda serial=None: serial or "DEV_REC_1")
    monkeypatch.setattr(recovery, "_adb", fake_adb)
    monkeypatch.setattr(recovery, "run_owned", fake_run_owned)

    captured_plan: dict[str, Any] = {}
    apk_existed_during_run = False

    def fake_recovery_run(plan_path: Path, output: Path, **_kw: Any) -> dict[str, Any]:
        nonlocal apk_existed_during_run
        captured_plan.update(json.loads(plan_path.read_text(encoding="utf-8")))
        apk_existed_during_run = Path(captured_plan["apk"]).is_file()
        return {"state": "ok", "stages": [{"id": "capture", "state": "ok", "reason_codes": []}]}

    monkeypatch.setattr(recovery, "run", fake_recovery_run)
    out_dir = tmp_path / "pkg_out"
    res = runner_cli.invoke(
        cli.app,
        ["recover-runtime", "--package", "com.example.packed", "--serial", "DEV_REC_1", "--out", str(out_dir), "--no-launch"],
    )
    assert res.exit_code == 0, res.output
    assert captured_plan["capture"]["auto_select_maps"] is True
    assert captured_plan["capture"]["pid"] == 777
    assert captured_plan["capture"]["process_name"] == "com.example.packed"
    assert apk_existed_during_run is True
    assert not Path(captured_plan["apk"]).exists()  # temp staging cleaned up


def test_recovery_redteam_hardening_quotes_activity_fails_closed_size_broken_symlink_and_identity_changed(
    monkeypatch, tmp_path: Path,
) -> None:
    """PR-R5 红队 #6：引用 $Inner 内部类 Activity、wc -c 不可读 fail-closed、悬空 symlink 拒绝、
    runtime_identity_changed 时排除 DEX 不进 --extra-dex 重分析。"""
    from fxapk.core import device, tools

    # 1) am start -n 必须用单引号保护 $Inner
    seen_shell: list[list[str]] = []

    def fake_shell_plain(serial: str, args: list[str], *, timeout: float = 15.0) -> str:
        seen_shell.append(list(args))
        if args[0] == "monkey":
            raise ValueError("monkey_failed")
        if args[0] == "cmd":
            return "priority=0\ncom.example.app/.Main$Inner\n"
        return ""

    monkeypatch.setattr(recovery, "_adb_shell_plain", fake_shell_plain)
    recovery._launch_package_for_recovery("DEV1", "com.example.app")
    assert any(cmd == ["am start -n 'com.example.app/.Main$Inner'"] for cmd in seen_shell)

    # 2) _pull_base_apk 遇到非数字 / 空 / 0 wc -c 必须 fail-closed 抛 apk_size_unreadable，不调用 adb pull
    monkeypatch.setattr(tools, "adb_path", lambda: "adb")
    pull_called = {"n": 0}
    monkeypatch.setattr(recovery, "run_owned", lambda *a, **k: pull_called.__setitem__("n", pull_called["n"] + 1))
    for bad_wc in ("", "error: permission denied", "0"):
        monkeypatch.setattr(
            recovery,
            "_adb",
            lambda serial, cmd, limit=0, _wc=bad_wc: "package:/data/app/com.example.app/base.apk\n" if cmd.startswith("pm path") else _wc,
        )
        with pytest.raises(ValueError, match="apk_size_unreadable"):
            recovery._pull_base_apk("DEV1", "com.example.app", tmp_path / "base.apk")
    assert pull_called["n"] == 0

    # 3) 悬空 symlink（exists() False、is_symlink() True）在 run 与 run_package 均拒绝
    broken_out = tmp_path / "broken_out"
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == broken_out or orig_is_symlink(self))
    monkeypatch.setattr(device, "select_target_serial", lambda serial=None: "DEV1")
    with pytest.raises(ValueError, match="runtime_output_exists"):
        recovery.run_package("com.example.app", broken_out, serial="DEV1", launch=False)

    apk = tmp_path / "orig.apk"
    apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    plan_file = tmp_path / "p.json"
    plan_file.write_text(json.dumps({
        "schema_version": "fxapk.runtime-recovery.v1",
        "apk": str(apk),
        "sample_sha256": hashlib.sha256(apk.read_bytes()).hexdigest(),
        "capture": {"serial": "DEV1", "pid": 1, "process_name": "com.example.app", "backend": "proc_mem"},
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="runtime_output_exists"):
        recovery.run(plan_file, broken_out)
    monkeypatch.setattr(Path, "is_symlink", orig_is_symlink)

    # 4) runtime_identity_changed 时绝不把 carved DEX 送进 --extra-dex 重分析
    reanalyze_invoked = {"yes": False}

    def fake_process(cmd: list[str], folder: Path, deadline: float, allow_device: bool = False) -> dict:
        if "-m" in cmd and "fxapk.dynamic.recovery" in cmd:
            cap_dir = Path(cmd[-1])
            dex_dir = cap_dir / "dex"
            dex_dir.mkdir(parents=True, exist_ok=True)
            dex_path = dex_dir / "carved.dex"
            dex_path.write_bytes(b"dex\n035\x00" + b"\x00" * 104)
            (cap_dir / "capture.json").write_text(json.dumps({
                "state": "partial",
                "reason_codes": ["runtime_identity_changed"],
                "dex_files": [{"path": str(dex_path), "sha256": hashlib.sha256(dex_path.read_bytes()).hexdigest()}],
            }), encoding="utf-8")
            return {"state": "ok", "reason_codes": []}
        if "analyze" in cmd:
            reanalyze_invoked["yes"] = True
        return {"state": "ok", "reason_codes": []}

    monkeypatch.setattr(recovery, "_process", fake_process)
    rec = recovery.run(plan_file, tmp_path / "identity_changed_out")
    assert reanalyze_invoked["yes"] is False
    reanalyze_stage = next(s for s in rec["stages"] if s["id"] == "reanalyze")
    assert reanalyze_stage["state"] == "not_run"
    assert "runtime_identity_changed" in reanalyze_stage["reason_codes"]


def test_probe_device_page_size_16kb_and_proc_mem_dd_alignment(monkeypatch, tmp_path: Path) -> None:
    """Android 15/16 16KB 页支持：getconf PAGESIZE=16384 驱动 maps 选段、页校验与 dd 块大小。"""
    import base64

    # 1) probe_device_page_size: 4096 / 16384 / 65536 valid; non-pow2 / out-of-range / None / error -> 4096
    for raw_out, expected in (
        ("16384\n", 16384),
        ("4096\n", 4096),
        ("65536\n", 65536),
        ("12288\n", 4096),
        ("2048\n", 4096),
        ("131072\n", 4096),
        ("0016384\n", 4096),
        ("１６３８４\n", 4096),
        ("²\n", 4096),
        ("not-a-number\n", 4096),
    ):
        monkeypatch.setattr(recovery, "_adb", lambda _s, cmd, _lim=0, _o=raw_out: _o if "getconf PAGESIZE" in cmd else "")
        assert recovery.probe_device_page_size("DEV16K") == expected

    assert recovery.probe_device_page_size(None) == 4096

    def boom(_s, _cmd, _lim=0):
        raise ValueError("adb_unavailable")

    monkeypatch.setattr(recovery, "_adb", boom)
    assert recovery.probe_device_page_size("DEV16K") == 4096

    # 2) select_memory_ranges_from_maps with page_size=16384 skips 4KB-only ranges and slices at 16KB
    maps_16k = "\n".join([
        "00001000-00003000 r--p 00000000 00:00 0 /data/user/0/com.example.p16/only4k.dex (deleted)",
        "00004000-0000c000 r--p 00000000 00:00 0 /data/user/0/com.example.p16/aligned16k.dex (deleted)",
    ])
    selected = recovery.select_memory_ranges_from_maps(maps_16k, "com.example.p16", page_size=16384)
    assert selected == [{"address": 0x4000, "size": 0x8000}]

    # 3) proc_mem capture on 16KB device uses dd bs=16384 skip=... count=...
    dex_buf = bytearray(0x8000)
    dex_buf[:8] = b"dex\n035\x00"
    struct.pack_into("<I", dex_buf, 32, 112)
    seen_dd: list[str] = []

    def fake_adb_16k(serial, command, limit=0):
        if "getconf PAGESIZE" in command:
            return "16384\n"
        if command.endswith("cmdline"):
            return "com.example.p16\x00"
        if command.endswith("stat"):
            return "99 (com.example.p16) " + " ".join(["1"] * 20)
        if command.endswith("maps"):
            return maps_16k
        if command.startswith("dd "):
            seen_dd.append(command)
            return base64.b64encode(dex_buf).decode()
        return ""

    monkeypatch.setattr(recovery, "_adb", fake_adb_16k)
    cap_dir = tmp_path / "cap16k"
    cap_dir.mkdir()
    res = recovery.capture(
        {"serial": "DEV16K", "process_name": "com.example.p16", "pid": 99, "backend": "proc_mem", "auto_select_maps": True},
        cap_dir,
    )
    assert res["state"] == "ok"
    assert res["page_size"] == 16384
    assert len(res["dex_files"]) == 1
    assert seen_dd == ["dd if=/proc/99/mem bs=16384 skip=1 count=2 2>/dev/null | base64"]

    # Unaligned 4KB explicit range must be rejected on live 16KB device
    with pytest.raises(ValueError, match="runtime_ranges_require_page_alignment"):
        recovery._ranges(
            "DEV16K",
            99,
            {"process_name": "com.example.p16", "ranges": [{"address": 0x1000, "size": 0x2000}]},
            tmp_path,
        )


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_emulation_16kb_elf_congruent_offset_and_base_alignment(tmp_path: Path) -> None:
    """Unicorn ELF 仿真支持 p_align=0x4000 且 p_vaddr%0x4000==p_offset%0x4000==0x1240，并校验 base 16KB 对齐。"""
    pytest.importorskip("unicorn")
    pytest.importorskip("elftools")
    code = bytes.fromhex("0000018bc0035fd6")  # add x0, x0, x1; ret
    elf_16k = elf(code, p_offset=0x1240, p_vaddr=0x5240, p_align=0x4000)
    vectors = [
        {"args": [10, 5], "expected_return": 15},
        {"args": [20, 7], "expected_return": 27},
    ]
    ok = execute(elf_16k, {"format": "elf", "base": 0x100000, "entry": 0x5240, "vectors": vectors}, tmp_path)
    assert ok["state"] == "ok" and all(row["output_matches"] for row in ok["vectors"])

    # base=0x101000 is only 4KB-aligned, not 16KB-aligned -> rejected
    bad = execute(elf_16k, {"format": "elf", "base": 0x101000, "entry": 0x5240, "vectors": vectors}, tmp_path)
    assert bad["state"] == "failed" and "emulation_code_alignment" in bad["reason_codes"]


def _emulate_stubbed(code: bytes, stubs: list[dict[str, Any]], tmp_path: Path, **extra: Any) -> dict[str, Any]:
    # 与生产一致走隔离 worker：unicorn 在进程内会触发 Windows 首次机会访问冲突（faulthandler 会打印）。
    pytest.importorskip("unicorn")
    options = {"format": "raw_aarch64", "entry": 0, "stubs": stubs,
               "vectors": [{"args": [1], "expected_return": 42}, {"args": [2], "expected_return": 42}],
               **extra}
    return execute(code, options, tmp_path)


def _calls_external(stub_offset: int) -> bytes:
    # stp x29,x30,[sp,#-16]!; bl stub; ldp x29,x30,[sp],#16; ret
    words = [0xa9bf7bfd, 0x94000000 | ((stub_offset - 4) // 4 & 0x3ffffff), 0xa8c17bfd, 0xd65f03c0]
    return b"".join(struct.pack("<I", word) for word in words)


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_emulation_stub_outside_load_segments_returns_declared_value(tmp_path: Path) -> None:
    """A47：PT_LOAD 之外的导入桩映射执行页，先判桩再读指令，不再取指缺页失败。"""
    result = _emulate_stubbed(_calls_external(0x10000),
                              [{"address": 0x10000, "return_value": 42, "reason": "import"}], tmp_path)
    assert result["state"] == "partial"
    assert result["reason_codes"] == ["declared_stubs_limit_equivalence"]
    assert all(row["returned"] and row["output_matches"] and row["stub_calls"] == 1
               for row in result["vectors"])


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_emulation_stub_alignment_and_fixed_region_overlap_fail_closed(tmp_path: Path) -> None:
    code = _calls_external(0x10000)
    unaligned = _emulate_stubbed(code, [{"address": 0x10002, "return_value": 42, "reason": "import"}], tmp_path)
    assert unaligned["state"] == "failed" and "emulation_stub_alignment" in unaligned["reason_codes"]
    overlap = _emulate_stubbed(code, [{"address": 0x7000000000 - 0x100000, "return_value": 42, "reason": "x"}],
                               tmp_path)
    assert overlap["state"] == "failed" and "emulation_mapping_overlap" in overlap["reason_codes"]


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_emulation_stub_returning_to_itself_stops_with_reason(tmp_path: Path) -> None:
    # movz x30,#0x11,lsl#16 (= base 0x100000 + 0x10000); br x30
    code = struct.pack("<II", 0xd2a0023e, 0xd61f03c0)
    result = _emulate_stubbed(code, [{"address": 0x10000, "return_value": 1, "reason": "self"}], tmp_path)
    assert result["state"] == "failed"
    assert all(row["reason_codes"] == ["emulation_stub_self_return"] and row["stub_calls"] == 0
               for row in result["vectors"])


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_emulation_instruction_budget_counts_stub_hits_and_never_overruns(tmp_path: Path) -> None:
    result = _emulate_stubbed(_calls_external(0x10000),
                              [{"address": 0x10000, "return_value": 42, "reason": "import"}], tmp_path,
                              instruction_limit=2)
    assert result["state"] == "failed"
    assert all(row["instructions"] <= 2 and row["stub_calls"] == 0
               and row["reason_codes"] == ["emulation_budget_exhausted"] for row in result["vectors"])
