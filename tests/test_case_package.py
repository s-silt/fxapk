from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import threading

import pytest

from fxapk.core import atomic, case_package
from fxapk.core.case_package import (
    CasePackageErrorCode,
    CasePackageError,
    create_case_package,
    create_case_review,
    project_case_status,
    verify_case_package,
)
from fxapk.core.models import Report
from fxapk.core.report_io import write_report


def _write_report(root, *, analysis: str = "complete", closure: str = "partial"):  # noqa: ANN001, ANN202
    path = root / "report.json"
    report = Report(
        package_name="com.example.synthetic",
        meta={
            "sample_sha256": "a" * 64,
            "tool_version": "1.5.4",
            "ruleset_digest": "b" * 16,
            "closure": {"schema_version": "1.0", "status": closure},
        },
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
        analysis_status=analysis,
    )
    write_report(report, path, render_existing_html=False)
    return path


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sample_sha256", None),
        ("sample_sha256", "a" * 63),
        ("sample_sha256", "g" * 64),
        ("ruleset_digest", None),
        ("ruleset_digest", "unknown"),
        ("ruleset_digest", "b" * 15),
        ("tool_version", None),
        ("tool_version", " dev-local "),
        ("tool_version", "de\u0301v-local"),
        ("tool_version", "dev\nlocal"),
        ("tool_version", "dev\u200blocal"),
        ("tool_version", "v" * 121),
    ],
)
def test_phase1_package_requires_valid_reproducibility_anchors_before_writing(
    tmp_path, field, value  # noqa: ANN001
) -> None:
    report = _write_report(tmp_path)
    payload = json.loads(report.read_text(encoding="utf-8"))
    if value is None:
        payload["meta"].pop(field)
    else:
        payload["meta"][field] = value
    report.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    manifest = tmp_path / "case-package.json"

    with pytest.raises(CasePackageError, match=field):
        create_case_package(
            report,
            manifest,
            case_id="case-001",
            producer="analyst-a",
        )

    assert not manifest.exists()


def test_phase1_package_pins_normalized_reproducibility_anchors(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    payload = json.loads(report.read_text(encoding="utf-8"))
    payload["meta"]["sample_sha256"] = "A" * 64
    payload["meta"]["ruleset_digest"] = "B" * 16
    payload["meta"]["tool_version"] = "1.5.4+local"
    report.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    manifest = tmp_path / "case-package.json"

    created = create_case_package(
        report,
        manifest,
        case_id="case-001",
        producer="analyst-a",
    )

    assert created["sample_sha256"] == "a" * 64
    assert created["ruleset_digest"] == "b" * 16
    assert created["tool_version"] == "1.5.4+local"
    assert verify_case_package(manifest)["status"] == "verified"


@pytest.mark.parametrize("field", ["sample_sha256", "tool_version", "ruleset_digest"])
def test_verifier_rejects_forged_or_missing_reproducibility_anchor(
    tmp_path, field  # noqa: ANN001
) -> None:
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload.pop(field)
    body = {key: value for key, value in payload.items() if key != "package_id"}
    payload["package_id"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert any(field in issue for issue in result["issues"])


def test_phase1_package_projects_four_independent_statuses(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path, analysis="complete", closure="partial")
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"pcap")
    batch = tmp_path / "batch.csv"
    batch.write_text("reference", encoding="utf-8")
    manifest = tmp_path / "case-package.json"

    create_case_package(
        report,
        manifest,
        case_id="case-001",
        producer="analyst-a",
        case_evidence=[pcap],
        batch_reference=[batch],
    )
    status = project_case_status(manifest)
    payload = json.loads(manifest.read_text(encoding="utf-8"))

    assert status == {
        "package_integrity": "verified",
        "analysis": "complete",
        "closure": "partial",
        "review": "not_reviewed",
    }
    assert {item["scope"] for item in payload["artifacts"]} == {
        "case_evidence",
        "batch_reference",
    }


def test_package_integrity_detects_modified_artifact(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")

    report.write_text(report.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    result = verify_case_package(manifest)
    assert result["status"] == "failed"
    assert result["issues"]


def test_package_integrity_detects_missing_artifact(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"pcap")
    manifest = tmp_path / "case-package.json"
    create_case_package(
        report,
        manifest,
        case_id="case-001",
        producer="analyst-a",
        case_evidence=[pcap],
    )

    pcap.unlink()

    result = verify_case_package(manifest)
    assert result["status"] == "failed"
    assert any("missing" in issue for issue in result["issues"])


def test_package_integrity_projects_unreadable_artifact_as_failed(
    tmp_path, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    report = _write_report(tmp_path)
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"pcap")
    manifest = tmp_path / "case-package.json"
    create_case_package(
        report,
        manifest,
        case_id="case-001",
        producer="analyst-a",
        case_evidence=[pcap],
    )
    original_sha256 = case_package._sha256

    def unreadable_artifact(path: Path) -> str:
        if path.resolve() == pcap.resolve():
            raise PermissionError("simulated unreadable evidence")
        return original_sha256(path)

    monkeypatch.setattr(case_package, "_sha256", unreadable_artifact)

    verified = verify_case_package(manifest)
    status = project_case_status(manifest)

    assert verified["status"] == "failed"
    # issues 已收敛成固定文案 + 本地序号：不回显包内路径（来自待校验的包，是不可信输入），
    # 也不回显 OS 异常消息（可能带绝对路径、挂载点、账户名）。
    assert any("is unreadable" in issue for issue in verified["issues"])
    assert all("OSError" not in issue for issue in verified["issues"])
    assert status["package_integrity"] == "failed"


def test_phase_record_never_overwrites_preexisting_target(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    original = b"preexisting-record"
    manifest.write_bytes(original)

    with pytest.raises(CasePackageError, match="already exists"):
        create_case_package(report, manifest, case_id="case-001", producer="analyst-a")

    assert manifest.read_bytes() == original


def test_manifest_temp_name_cannot_destroy_a_packaged_attachment(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    attachment = manifest.with_suffix(manifest.suffix + ".tmp")
    original = b"original-evidence"
    attachment.write_bytes(original)

    create_case_package(
        report,
        manifest,
        case_id="case-001",
        producer="analyst-a",
        case_evidence=[attachment],
    )

    assert attachment.read_bytes() == original
    assert verify_case_package(manifest)["status"] == "verified"


def test_constructor_rejects_same_attachment_in_case_and_batch_scopes(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    attachment = tmp_path / "shared.bin"
    attachment.write_bytes(b"evidence")
    manifest = tmp_path / "case-package.json"

    with pytest.raises(CasePackageError, match="conflicting artifact kind/scope"):
        create_case_package(
            report,
            manifest,
            case_id="case-001",
            producer="analyst-a",
            case_evidence=[attachment],
            batch_reference=[attachment],
        )

    assert not manifest.exists()


def test_constructor_deduplicates_exact_same_artifact_classification(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    attachment = tmp_path / "capture.pcap"
    attachment.write_bytes(b"pcap")
    manifest = tmp_path / "case-package.json"

    payload = create_case_package(
        report,
        manifest,
        case_id="case-001",
        producer="analyst-a",
        case_evidence=[attachment, attachment],
    )

    assert [item["path"] for item in payload["artifacts"]].count("capture.pcap") == 1


def test_concurrent_phase_record_creation_has_exactly_one_winner(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    barrier = threading.Barrier(2)
    original_exists = Path.exists

    # Force the historical ``exists() -> fixed .tmp -> replace()`` implementation
    # through its TOCTOU window.  The corrected implementation does not consult
    # ``exists()`` and relies on an atomic create-if-absent operation instead.
    def synchronized_exists(path: Path) -> bool:
        if path == manifest:
            barrier.wait(timeout=5)
            return False
        return original_exists(path)

    monkeypatch.setattr(Path, "exists", synchronized_exists)

    def produce(actor: str) -> str:
        try:
            create_case_package(
                report,
                manifest,
                case_id="case-001",
                producer=actor,
            )
        except Exception as exc:  # noqa: BLE001 - assert the public failure type below
            return type(exc).__name__
        return "ok"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = sorted(pool.map(produce, ("analyst-a", "analyst-b")))

    assert outcomes == ["CasePackageError", "ok"]
    assert verify_case_package(manifest)["status"] == "verified"


def test_immutable_write_falls_back_when_hard_links_are_unsupported(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"

    def unsupported_link(_source: object, _target: object) -> None:
        raise OSError(errno.EPERM, "hard links unsupported")

    monkeypatch.setattr(atomic.os, "link", unsupported_link)

    if os.name != "nt":
        with pytest.raises(atomic.AtomicCreateUnsupportedError):
            create_case_package(
                report,
                manifest,
                case_id="case-001",
                producer="analyst-a",
            )
        assert not manifest.exists()
        return

    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")

    assert verify_case_package(manifest)["status"] == "verified"

    original = manifest.read_bytes()
    with pytest.raises(CasePackageError, match="already exists"):
        create_case_package(report, manifest, case_id="case-001", producer="analyst-b")
    assert manifest.read_bytes() == original


def test_hard_link_unavailable_concurrent_publish_never_overwrites(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    target = tmp_path / "immutable.json"
    payloads = (b'{"owner":"alpha"}\n', b'{"owner":"bravo"}\n')

    def unsupported_link(_source: object, _target: object) -> None:
        raise OSError(errno.EPERM, "hard links unsupported")

    monkeypatch.setattr(atomic.os, "link", unsupported_link)

    def publish(payload: bytes) -> bool | str:
        try:
            return atomic.atomic_create_bytes(target, payload)
        except atomic.AtomicCreateUnsupportedError:
            return "unsupported"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(publish, payloads))

    if os.name == "nt":
        assert sorted(outcomes) == [False, True]
        assert target.read_bytes() in payloads
    else:
        assert outcomes == ["unsupported", "unsupported"]
        assert not target.exists()


def test_hard_link_fallback_never_publishes_partial_record_after_hard_exit(
    tmp_path: Path,
) -> None:
    manifest = tmp_path / "case-package.json"
    payload = {"payload": "complete phase record"}
    script = """
import errno
import os
import sys
from pathlib import Path
from fxapk.core import case_package

real_fdopen = os.fdopen
real_write = os.write
fdopen_calls = 0

def unsupported_link(_source, _target):
    raise OSError(errno.EPERM, "hard links unsupported")

def crash_write(descriptor, data):
    written = real_write(descriptor, data[:1])
    os.fsync(descriptor)
    os._exit(92)

def crash_on_legacy_target(descriptor, *args, **kwargs):
    global fdopen_calls
    fdopen_calls += 1
    if fdopen_calls == 1:
        return real_fdopen(descriptor, *args, **kwargs)
    real_write(descriptor, b"{")
    os.fsync(descriptor)
    os._exit(92)

os.link = unsupported_link
os.write = crash_write
os.fdopen = crash_on_legacy_target
case_package._write_new_json(
    Path(sys.argv[1]),
    {"payload": "complete phase record"},
)
"""

    completed = subprocess.run(
        [sys.executable, "-c", script, str(manifest)],
        cwd=Path(__file__).resolve().parents[1],
        check=False,
    )

    assert completed.returncode == 92
    assert not manifest.exists(), "a crash before publication left a partial immutable record"
    case_package._write_new_json(manifest, payload)
    assert json.loads(manifest.read_text(encoding="utf-8")) == payload


def test_atomic_create_failure_removes_only_its_own_temporary_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    real_fsync = atomic.os.fsync

    def unsupported_link(_source: object, _target: object) -> None:
        raise OSError(errno.EPERM, "hard links unsupported")

    def fail_temporary_fsync(descriptor: int) -> None:
        real_fsync(descriptor)
        raise OSError(errno.EIO, "simulated temporary fsync failure")

    monkeypatch.setattr(atomic.os, "link", unsupported_link)
    monkeypatch.setattr(atomic.os, "fsync", fail_temporary_fsync)

    with pytest.raises(OSError, match="temporary fsync failure"):
        create_case_package(report, manifest, case_id="case-001", producer="analyst-a")

    assert not manifest.exists()
    assert list(tmp_path.glob(f".{manifest.name}.*.tmp")) == []


def test_package_verifier_rejects_recomputed_path_escape(tmp_path) -> None:  # noqa: ANN001
    package_root = tmp_path / "package"
    package_root.mkdir()
    report = _write_report(package_root)
    manifest = package_root / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["artifacts"][0]["path"] = "../outside.json"
    body = {key: value for key, value in payload.items() if key != "package_id"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload["package_id"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert any("escapes package root" in issue for issue in result["issues"])


def test_resolve_package_artifact_path_keeps_both_absolute_path_policies(tmp_path: Path) -> None:
    package = tmp_path / "package"
    package.mkdir()
    report = package / "report.json"
    report.write_text("{}", encoding="utf-8")
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")

    verdict, resolved = case_package.resolve_package_artifact_path(package, "report.json")
    assert verdict is case_package.ArtifactPathVerdict.INSIDE
    assert resolved == report.resolve()

    unsafe, _ = case_package.resolve_package_artifact_path(package, str(report.resolve()))
    assert unsafe is case_package.ArtifactPathVerdict.UNSAFE

    escapes, _ = case_package.resolve_package_artifact_path(package, "../outside.json")
    assert escapes is case_package.ArtifactPathVerdict.ESCAPES

    missing, _ = case_package.resolve_package_artifact_path(
        package, "missing.json", strict=True,
    )
    assert missing is case_package.ArtifactPathVerdict.UNRESOLVED

    absolute_inside, resolved_abs = case_package.resolve_package_artifact_path(
        package, str(report.resolve()), strict=True, reject_absolute=False,
    )
    assert absolute_inside is case_package.ArtifactPathVerdict.INSIDE
    assert resolved_abs == report.resolve()
    absolute_outside, _ = case_package.resolve_package_artifact_path(
        package, str(outside.resolve()), strict=True, reject_absolute=False,
    )
    assert absolute_outside is case_package.ArtifactPathVerdict.ESCAPES


def _rewrite_first_artifact_path(manifest: Path, rel: str) -> None:
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["artifacts"][0]["path"] = rel
    body = {key: value for key, value in payload.items() if key != "package_id"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload["package_id"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


@pytest.mark.parametrize("rel", ["sub/../report.json", "sub\\..\\report.json", "./sub/../report.json"])
def test_package_verifier_rejects_inside_root_parent_alias(tmp_path: Path, rel: str) -> None:
    package_root = tmp_path / "package"
    package_root.mkdir()
    (package_root / "sub").mkdir()
    report = _write_report(package_root)
    manifest = package_root / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    assert verify_case_package(manifest)["status"] != "failed"
    _rewrite_first_artifact_path(manifest, rel)

    result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert "artifact[0] has unsafe path" in result["issues"]
    assert not any("report.json" in issue for issue in result["issues"])
    # 共享 Phase2 解析器口径不变：包内别名仍判为 INSIDE。
    verdict, resolved = case_package.resolve_package_artifact_path(
        package_root, "sub/../report.json"
    )
    assert verdict is case_package.ArtifactPathVerdict.INSIDE
    assert resolved == report.resolve()


def test_package_verifier_parent_check_matches_exact_component_only(tmp_path: Path) -> None:
    package_root = tmp_path / "package"
    package_root.mkdir()
    report = _write_report(package_root)
    manifest = package_root / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    baseline = verify_case_package(manifest)
    assert baseline["status"] != "failed"
    renamed = package_root / "..report.json"
    report.rename(renamed)
    _rewrite_first_artifact_path(manifest, "..report.json")

    result = verify_case_package(manifest)

    assert result["status"] == baseline["status"]
    assert not any("unsafe path" in issue for issue in result["issues"])


def _passing_receipt(tmp_path: Path, manifest: Path) -> Path:
    """合成一张覆盖该包的 PASS 回执。只给复核绑定测试用，不代表跑过 phase2 gate。"""
    import hashlib

    package = json.loads(manifest.read_text(encoding="utf-8"))
    coverage = tmp_path / "coverage.json"
    decisions = tmp_path / "decisions.jsonl"
    coverage.write_bytes(b'{"entries":[]}\n')
    decisions.write_bytes(b"")
    coverage_sha256 = hashlib.sha256(coverage.read_bytes()).hexdigest()
    receipt = {
        "schema_version": "phase2-gate-receipt/1.0",
        "case_id": package["case_id"],
        "result": "PASS",
        "inventory_fingerprint": "c" * 64,
        "packages": [{
            "package_id": package["package_id"],
            "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
            "directory_name": "pkg",
        }],
        "coverage_sha256": coverage_sha256,
        "decisions_sha256": hashlib.sha256(decisions.read_bytes()).hexdigest(),
        "blocker_count": 0,
        "warning_count": 0,
        "previous_link": "coverage",
        "previous_sha256": coverage_sha256,
    }
    path = tmp_path / "gate-receipt.json"
    path.write_text(json.dumps(receipt), encoding="utf-8")
    return path


def test_review_is_bound_to_exact_package_and_becomes_stale_after_change(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path, closure="partial")
    manifest = tmp_path / "case-package.json"
    review = tmp_path / "case-review.json"
    create_case_package(report, manifest, case_id="case-001", producer="same-analyst")
    create_case_review(
        manifest,
        review,
        reviewer="same-analyst",
        status="accepted",
        findings=["reviewed"],
        gate_receipt=_passing_receipt(tmp_path, manifest),
    )

    before = project_case_status(manifest, review)
    report.write_text(report.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    after = project_case_status(manifest, review)

    assert before["review"] == "accepted"
    assert before["closure"] == "partial"
    assert after["package_integrity"] == "failed"
    assert after["review"] == "stale"


def test_package_rejects_artifact_outside_manifest_root(tmp_path) -> None:  # noqa: ANN001
    package_root = tmp_path / "package"
    package_root.mkdir()
    outside = tmp_path / "report.json"
    _write_report(tmp_path)

    with pytest.raises(CasePackageError, match="outside package root"):
        create_case_package(
            outside,
            package_root / "case-package.json",
            case_id="case-001",
            producer="analyst-a",
        )


def test_case_package_uses_shared_nfc_case_identity(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"

    payload = create_case_package(
        report,
        manifest,
        case_id="Cafe\u0301",
        producer="analyst-a",
    )

    assert payload["case_id"] == "Caf\u00e9"


def test_case_package_rejects_control_character_case_identity(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)

    with pytest.raises(ValueError, match="控制字符"):
        create_case_package(
            report,
            tmp_path / "case-package.json",
            case_id="case\n001",
            producer="analyst-a",
        )


def test_phase1_refuses_report_with_invalid_analysis_status(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    payload = json.loads(report.read_text(encoding="utf-8"))
    payload["analysis_status"] = "bogus"
    report.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(CasePackageError, match="analysis status"):
        create_case_package(
            report,
            tmp_path / "case-package.json",
            case_id="case-001",
            producer="analyst-a",
        )

    assert not (tmp_path / "case-package.json").exists()


def test_report_without_manifest_is_explicitly_unverified(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path, analysis="partial", closure="failed")

    status = project_case_status(report)

    assert status == {
        "package_integrity": "unverified",
        "analysis": "partial",
        "closure": "failed",
        "review": "not_reviewed",
    }


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("case_id", ""),
        ("producer", ""),
        ("analysis_snapshot", "bogus"),
        ("closure_snapshot", "accepted"),
        ("created_at", "not-a-time"),
        ("created_at", "2026-08-11T12:00:00"),
    ],
)
def test_semantically_invalid_manifest_fails_even_with_recomputed_package_id(
    tmp_path, field, bad_value  # noqa: ANN001
) -> None:
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload[field] = bad_value
    body = {key: value for key, value in payload.items() if key != "package_id"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload["package_id"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert any(field in issue for issue in result["issues"])


@pytest.mark.parametrize(
    ("field", "forged"),
    [
        ("analysis_snapshot", "failed"),
        ("closure_snapshot", "complete"),
        ("report_schema_version", "1.1"),
    ],
)
def test_manifest_status_snapshot_must_match_hashed_report(
    tmp_path, field, forged  # noqa: ANN001
) -> None:
    report = _write_report(tmp_path, analysis="complete", closure="partial")
    manifest = tmp_path / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload[field] = forged
    body = {key: value for key, value in payload.items() if key != "package_id"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload["package_id"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert any(field in issue for issue in result["issues"])


def test_verifier_rejects_invalid_report_closure_status_even_when_snapshot_is_not_run(
    tmp_path,
) -> None:  # noqa: ANN001
    report = _write_report(tmp_path, closure="partial")
    manifest = tmp_path / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")

    report_payload = json.loads(report.read_text(encoding="utf-8"))
    report_payload["meta"]["closure"]["status"] = "bogus"
    report.write_text(json.dumps(report_payload, ensure_ascii=False), encoding="utf-8")

    payload = json.loads(manifest.read_text(encoding="utf-8"))
    artifact = next(item for item in payload["artifacts"] if item["kind"] == "report")
    artifact["size"] = report.stat().st_size
    artifact["sha256"] = hashlib.sha256(report.read_bytes()).hexdigest()
    payload["closure_snapshot"] = "not_run"
    body = {key: value for key, value in payload.items() if key != "package_id"}
    payload["package_id"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert any("invalid closure status" in issue for issue in result["issues"])


def test_report_artifact_cannot_be_relabelled_as_batch_reference(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    report_artifact = next(item for item in payload["artifacts"] if item["kind"] == "report")
    report_artifact["scope"] = "batch_reference"
    body = {key: value for key, value in payload.items() if key != "package_id"}
    payload["package_id"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert any("report artifact" in issue and "scope" in issue for issue in result["issues"])


def test_same_artifact_cannot_claim_case_and_batch_scopes(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    duplicate = dict(payload["artifacts"][0])
    duplicate.update({"kind": "reference", "scope": "batch_reference"})
    payload["artifacts"].append(duplicate)
    body = {key: value for key, value in payload.items() if key != "package_id"}
    payload["package_id"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert any("duplicates an earlier artifact path" in issue for issue in result["issues"])


def test_batch_or_legacy_only_report_cannot_snapshot_complete_closure(tmp_path) -> None:  # noqa: ANN001
    for scope in ("batch_reference", "legacy_unspecified"):
        root = tmp_path / scope
        root.mkdir()
        report = _write_report(root, closure="complete")
        payload = json.loads(report.read_text(encoding="utf-8"))
        evidence = {"source": "runtime-pcap", "location": "capture.pcap", "scope": scope}
        payload["meta"]["closure"]["targets"] = [
            {"kind": "domain", "value": "backend.example"}
        ]
        payload["endpoints"] = [
            {
                "value": "backend.example",
                "kind": "domain",
                "evidences": [evidence],
            }
        ]
        payload["leads"] = [
            {
                "category": "DOMAIN",
                "value": "backend.example",
                "advice": "建议调证",
                "base_advice": "建议调证",
                "confidence": "HIGH",
                "source_refs": [evidence],
            }
        ]
        report.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

        with pytest.raises(CasePackageError, match="direct case evidence"):
            create_case_package(
                report,
                root / "case-package.json",
                case_id="case-001",
                producer="analyst-a",
            )


def test_case_plus_batch_evidence_can_snapshot_complete_closure(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path, closure="complete")
    payload = json.loads(report.read_text(encoding="utf-8"))
    payload["meta"]["closure"]["targets"] = [
        {"kind": "domain", "value": "backend.example"}
    ]
    payload["endpoints"] = [
        {
            "value": "backend.example",
            "kind": "domain",
            "evidences": [
                {
                    "source": "runtime-pcap",
                    "location": "capture.pcap",
                    "scope": "case_evidence",
                },
                {
                    "source": "batch",
                    "location": "batch.csv",
                    "scope": "batch_reference",
                },
            ],
        }
    ]
    report.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    manifest = tmp_path / "case-package.json"

    create_case_package(
        report,
        manifest,
        case_id="case-001",
        producer="analyst-a",
    )

    assert verify_case_package(manifest)["status"] == "verified"


def test_complete_closure_requires_direct_evidence_for_every_target(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path, closure="complete")
    payload = json.loads(report.read_text(encoding="utf-8"))
    payload["meta"]["closure"]["targets"] = [
        {"kind": "domain", "value": "direct.example"},
        {"kind": "domain", "value": "batch-only.example"},
    ]
    payload["endpoints"] = [
        {
            "value": "direct.example",
            "kind": "domain",
            "evidences": [
                {
                    "source": "runtime-pcap",
                    "location": "capture.pcap",
                    "scope": "case_evidence",
                }
            ],
        },
        {
            "value": "batch-only.example",
            "kind": "domain",
            "evidences": [
                {
                    "source": "batch",
                    "location": "batch.csv",
                    "scope": "batch_reference",
                }
            ],
        },
    ]
    report.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    with pytest.raises(CasePackageError) as excinfo:
        create_case_package(
            report,
            tmp_path / "case-package.json",
            case_id="case-001",
            producer="analyst-a",
        )



    # 断错误码而非文案；并锁住案件目标值不得回显进公开诊断。
    assert excinfo.value.code is CasePackageErrorCode.CLOSURE_TARGET_LACKS_EVIDENCE
    assert "batch-only.example" not in excinfo.value.public_message
def test_unrelated_direct_endpoint_cannot_license_batch_only_closure_target(
    tmp_path,
) -> None:  # noqa: ANN001
    report = _write_report(tmp_path, closure="complete")
    payload = json.loads(report.read_text(encoding="utf-8"))
    payload["meta"]["closure"]["targets"] = [
        {"kind": "domain", "value": "batch-only.example"}
    ]
    payload["endpoints"] = [
        {
            "value": "unrelated.example",
            "kind": "domain",
            "evidences": [
                {
                    "source": "runtime-pcap",
                    "location": "capture.pcap",
                    "scope": "case_evidence",
                }
            ],
        },
        {
            "value": "batch-only.example",
            "kind": "domain",
            "evidences": [
                {
                    "source": "batch",
                    "location": "batch.csv",
                    "scope": "batch_reference",
                }
            ],
        },
    ]
    report.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    with pytest.raises(CasePackageError) as excinfo:
        create_case_package(
            report,
            tmp_path / "case-package.json",
            case_id="case-001",
            producer="analyst-a",
        )



    # 断错误码而非文案；并锁住案件目标值不得回显进公开诊断。
    assert excinfo.value.code is CasePackageErrorCode.CLOSURE_TARGET_LACKS_EVIDENCE
    assert "batch-only.example" not in excinfo.value.public_message
def test_complete_closure_without_target_inventory_is_rejected(tmp_path) -> None:  # noqa: ANN001
    report = _write_report(tmp_path, closure="complete")
    payload = json.loads(report.read_text(encoding="utf-8"))
    payload["endpoints"] = [
        {
            "value": "direct.example",
            "kind": "domain",
            "evidences": [
                {
                    "source": "runtime-pcap",
                    "location": "capture.pcap",
                    "scope": "case_evidence",
                }
            ],
        }
    ]
    report.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    with pytest.raises(CasePackageError, match="closure targets"):
        create_case_package(
            report,
            tmp_path / "case-package.json",
            case_id="case-001",
            producer="analyst-a",
        )


@pytest.mark.parametrize(
    ("analysis_snapshot", "closure_snapshot", "expected_analysis", "expected_closure"),
    [
        ("bogus", "partial", "failed", "partial"),
        ("complete", "accepted", "complete", "not_run"),
        ("bogus", "accepted", "failed", "not_run"),
    ],
)
def test_failed_manifest_status_projection_never_exposes_out_of_contract_enums(
    tmp_path,
    analysis_snapshot,
    closure_snapshot,
    expected_analysis,
    expected_closure,
) -> None:  # noqa: ANN001
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["analysis_snapshot"] = analysis_snapshot
    payload["closure_snapshot"] = closure_snapshot
    body = {key: value for key, value in payload.items() if key != "package_id"}
    payload["package_id"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    status = project_case_status(manifest)

    assert status == {
        "package_integrity": "failed",
        "analysis": expected_analysis,
        "closure": expected_closure,
        "review": "not_reviewed",
    }


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("reviewer", ""),
        ("reviewed_at", ""),
        ("reviewed_at", "not-a-time"),
        ("reviewed_at", "2026-08-11T12:00:00"),
        ("findings", "not-a-list"),
        ("findings", ["valid", 7]),
    ],
)
def test_review_required_fields_are_validated_before_projecting_status(
    tmp_path, field, bad_value  # noqa: ANN001
) -> None:
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    review = tmp_path / "case-review.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    create_case_review(
        manifest,
        review,
        reviewer="reviewer-a",
        status="accepted",
        findings=["checked"],
        gate_receipt=_passing_receipt(tmp_path, manifest),
    )
    payload = json.loads(review.read_text(encoding="utf-8"))
    payload[field] = bad_value
    review.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    status = project_case_status(manifest, review)

    assert status["review"] == "stale"


def test_old_review_without_gate_binding_still_projects_accepted(tmp_path) -> None:  # noqa: ANN001
    """P7 只强制新出具。旧 review 没有 phase2_gate 时，其余形状合法仍投影 accepted。"""
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    review = tmp_path / "case-review.json"
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    create_case_review(
        manifest,
        review,
        reviewer="reviewer-a",
        status="accepted",
        findings=["checked"],
        gate_receipt=_passing_receipt(tmp_path, manifest),
    )
    payload = json.loads(review.read_text(encoding="utf-8"))
    del payload["phase2_gate"]
    review.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    assert project_case_status(manifest, review)["review"] == "accepted"


@pytest.mark.parametrize("value", [None, [], "note\0.txt"])
def test_invalid_artifact_path_is_an_indexed_issue(tmp_path, value):
    manifest = tmp_path / "case-package.json"
    create_case_package(_write_report(tmp_path), manifest, case_id="case-001", producer="analyst-a")
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["artifacts"][0]["path"] = value
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    check = verify_case_package(manifest)
    assert check["status"] == "failed"
    assert "artifact[0] has unsafe path" in check["issues"]


@pytest.mark.parametrize("error", [OSError("synthetic"), ValueError("synthetic")])
def test_resolution_error_reports_unreadable_not_escape(tmp_path, monkeypatch, error):
    manifest = tmp_path / "case-package.json"
    report = _write_report(tmp_path)
    create_case_package(report, manifest, case_id="case-001", producer="analyst-a")
    original = Path.resolve
    def resolve(path, **kwargs):
        if path == report:
            raise error
        return original(path, **kwargs)
    monkeypatch.setattr(Path, "resolve", resolve)
    result = verify_case_package(manifest)
    assert "artifact[0] is unreadable" in result["issues"]
    assert "synthetic" not in str(result["issues"])


def test_bare_report_projects_unknown_if_reader_has_no_analysis_evidence(tmp_path, monkeypatch):
    from types import SimpleNamespace

    path = _write_report(tmp_path)
    monkeypatch.setattr(case_package, "load_report", lambda _: SimpleNamespace(analysis_status=None, meta={}))
    status = project_case_status(path)
    assert status["analysis"] == "unknown"
    assert status["package_integrity"] == "unverified"


def test_manifest_canonical_encoding_failure_is_public_and_stable(tmp_path, monkeypatch):
    manifest = tmp_path / "case-package.json"
    create_case_package(_write_report(tmp_path), manifest, case_id="case-001", producer="analyst-a")

    def cannot_encode(_body):
        raise UnicodeEncodeError("utf-8", "internal detail", 0, 1, "mock encoder")

    monkeypatch.setattr(case_package, "_canonical_sha256", cannot_encode)
    assert verify_case_package(manifest) == {
        "status": "failed",
        "issues": ["package manifest cannot be encoded as canonical UTF-8"],
        "package_id": "",
    }


def test_bare_report_status_distinguishes_omitted_explicit_null_and_invalid(tmp_path):
    omitted_dir = tmp_path / "omitted"
    omitted_dir.mkdir()
    omitted = _write_report(omitted_dir)
    payload = json.loads(omitted.read_text(encoding="utf-8"))
    del payload["analysis_status"]
    omitted.write_text(json.dumps(payload), encoding="utf-8")

    null_dir = tmp_path / "explicit-null"
    null_dir.mkdir()
    explicit_null = _write_report(null_dir)
    payload_null = json.loads(explicit_null.read_text(encoding="utf-8"))
    payload_null["analysis_status"] = None
    explicit_null.write_text(json.dumps(payload_null), encoding="utf-8")

    invalid_dir = tmp_path / "invalid"
    invalid_dir.mkdir()
    invalid = _write_report(invalid_dir)
    payload_bad = json.loads(invalid.read_text(encoding="utf-8"))
    payload_bad["analysis_status"] = "bogus"
    invalid.write_text(json.dumps(payload_bad), encoding="utf-8")

    assert project_case_status(omitted)["analysis"] == "complete"
    assert project_case_status(explicit_null)["analysis"] == "unknown"
    assert project_case_status(invalid)["analysis"] == "failed"


def test_constructor_rejects_windows_drive_anchor_relative_artifact_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _write_report(tmp_path)
    manifest = tmp_path / "case-package.json"
    if os.name == "nt":
        evidence = tmp_path / "notes.txt"
        evidence.write_text("inert evidence\n", encoding="utf-8")
        target = evidence.resolve()
        original_relative_to = Path.relative_to

        def _relative_to(path: Path, *other: object, **kwargs: object):  # noqa: ANN202
            if path == target:
                return PurePosixPath("C:notes.txt")
            return original_relative_to(path, *other, **kwargs)

        monkeypatch.setattr(Path, "relative_to", _relative_to)
    else:
        evidence = tmp_path / "C:notes.txt"
        evidence.write_text("inert evidence\n", encoding="utf-8")

    verdict, _ = case_package.resolve_package_artifact_path(tmp_path, "C:notes.txt")
    assert verdict is case_package.ArtifactPathVerdict.UNSAFE

    with pytest.raises(CasePackageError) as excinfo:
        create_case_package(
            report,
            manifest,
            case_id="case-001",
            producer="analyst-a",
            case_evidence=[evidence],
        )

    assert excinfo.value.code is CasePackageErrorCode.ARTIFACT_UNSAFE_PATH
    assert excinfo.value.diagnostic_code == "artifact_unsafe_path"
    assert excinfo.value.public_message == "artifact has unsafe path"
    assert "C:notes.txt" not in excinfo.value.public_message
    assert not manifest.exists()
