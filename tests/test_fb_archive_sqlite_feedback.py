"""FB-B regressions: structured read-failure codes and the SQLite 3.49.1 gate.

All fixtures are synthetic. Injected OSErrors carry a fake absolute path and a
marker string that must never reach archive or corpus verification output.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fxapk.core import _corpus_verify as corpus_verify, corpus, corpus_sqlite
from fxapk.core.evidence_archive import ArchiveError, EvidenceArchive, pack

SECRET_PATH = r"C:\Users\victim\evidence\SYNTHETIC-ABS-PATH\payload.bin"
SECRET_TEXT = "SYNTHETIC-RAW-EXCEPTION-TEXT"
TARGET_MEMBER = "nested/原始.bin"


class _SyntheticVirusReadError(OSError):
    """Portable stand-in for a Windows read failure with winerror 225."""

    winerror = 225


def _read_error() -> OSError:
    # errno 22 (EINVAL) is what CPython maps winerror 225 to; both stay separate.
    return _SyntheticVirusReadError(22, SECRET_TEXT, SECRET_PATH)


def _archive(tmp_path: Path) -> Path:
    root = tmp_path / "source"
    (root / "nested").mkdir(parents=True)
    (root / TARGET_MEMBER).write_bytes(bytes(range(256)) * 64)
    (root / "events.jsonl").write_bytes(b'{"event":"synthetic"}\n' * 50)
    archive = tmp_path / "evidence.zip"
    pack(root, archive, compression="deflate")
    return archive


def _inject_member_read_error(monkeypatch: pytest.MonkeyPatch, reader: EvidenceArchive) -> None:
    original = reader._deflate_blocks

    def failing(info, limit):
        if info.filename == TARGET_MEMBER:
            raise _read_error()
        return original(info, limit)

    monkeypatch.setattr(reader, "_deflate_blocks", failing)


def _assert_no_leak(text: str, tmp_path: Path) -> None:
    assert SECRET_TEXT not in text
    assert "SYNTHETIC-ABS-PATH" not in text
    assert str(tmp_path) not in text


@pytest.mark.parametrize("entry", ["verify", "copy", "read"])
def test_archive_member_read_oserror_is_structured_failure(tmp_path, monkeypatch, entry):
    archive = _archive(tmp_path)
    with EvidenceArchive(archive) as reader:
        _inject_member_read_error(monkeypatch, reader)
        with pytest.raises(ArchiveError) as caught:
            if entry == "verify":
                reader.verify()
            elif entry == "copy":
                with open(tmp_path / "sink.bin", "wb") as sink:
                    reader.copy(TARGET_MEMBER, sink)
            else:
                reader.read(TARGET_MEMBER, 1 << 20)
        # Unaffected members still verify on the same handle after the failure.
        assert reader.read("events.jsonl", 1 << 20).startswith(b'{"event"')

    error = caught.value
    assert str(error) == "archive_member_read_failed"
    assert error.details() == {
        "state": "failed",
        "reason": "archive_member_read_failed",
        "member": TARGET_MEMBER,
        "errno": 22,
        "winerror": 225,
    }
    assert error.__cause__ is None and error.__suppress_context__ is True
    _assert_no_leak(json.dumps(error.details(), ensure_ascii=False) + repr(error) + str(error.args), tmp_path)


def test_archive_read_oserror_without_winerror_keeps_winerror_absent(tmp_path, monkeypatch):
    archive = _archive(tmp_path)
    with EvidenceArchive(archive) as reader:
        original = reader._deflate_blocks

        def failing(info, limit):
            if info.filename == TARGET_MEMBER:
                raise PermissionError(13, SECRET_TEXT, SECRET_PATH)
            return original(info, limit)

        monkeypatch.setattr(reader, "_deflate_blocks", failing)
        with pytest.raises(ArchiveError) as caught:
            reader.verify()
    assert caught.value.details()["errno"] == 13
    assert caught.value.details()["winerror"] is None
    assert caught.value.member == TARGET_MEMBER


def _report(sha: str) -> dict:
    return {
        "schema_version": "1.1",
        "package_name": "com.example.synthetic",
        "analysis_status": "complete",
        "completeness": 1.0,
        "leads": [],
        "endpoints": [],
        "findings": [],
        "meta": {"sample_sha256": sha, "tool_version": "1.5.4", "ruleset_digest": "rules-a"},
    }


def _seed(root: Path) -> None:
    for sha in ("a" * 64, "b" * 64):
        report = _report(sha)
        corpus.add_report(root, report, json.dumps(report), case_id="case-synthetic")


def _inject_report_read_error(monkeypatch: pytest.MonkeyPatch, victim_sha: str) -> None:
    original = Path.read_bytes

    def failing(self: Path) -> bytes:
        data = original(self)
        if self.name.endswith(".report.json") and victim_sha.encode() in data:
            raise _read_error()
        return data

    monkeypatch.setattr(Path, "read_bytes", failing)


def test_verify_reports_read_oserror_keeps_row_failed_with_separate_codes(tmp_path, monkeypatch):
    root = tmp_path / "corpus"
    _seed(root)
    _inject_report_read_error(monkeypatch, "b" * 64)

    result = corpus.verify_reports(root)

    assert result["counts"]["ok"] == 1
    assert result["counts"]["missing"] == 1
    [failed] = [row for row in result["entries"] if row["sample_sha256"] == "b" * 64]
    assert failed["status"] == corpus.VERIFY_MISSING
    assert failed["read_errno"] == 22 and type(failed["read_errno"]) is int
    assert failed["read_winerror"] == 225 and type(failed["read_winerror"]) is int
    rel = failed["report_path"]
    assert isinstance(rel, str) and rel.startswith("reports/") and not Path(rel).is_absolute()
    _assert_no_leak(json.dumps(result, ensure_ascii=False), tmp_path)
    assert failed["failure_kind"] == "read_failed"


def test_verify_reports_stat_oserror_after_resolution_is_metadata_failure(tmp_path, monkeypatch):
    root = tmp_path / "corpus"
    _seed(root)
    victim = next(e for e in corpus.load_manifest_strict(root) if e["sample_sha256"] == "b" * 64)
    victim_path = (root / victim["report_path"]).resolve()
    original = Path.stat
    original_check = corpus_verify._regular_file_failure
    armed = False

    def failing(self: Path, *args, **kwargs):
        # Only the exact validated victim path, only during the post-resolution
        # regular-file check; the containment resolver is never affected.
        if armed and Path(self) == victim_path:
            raise _read_error()
        return original(self, *args, **kwargs)

    def staged_check(target: Path):
        nonlocal armed
        armed = True
        try:
            return original_check(target)
        finally:
            armed = False

    monkeypatch.setattr(Path, "stat", failing)
    monkeypatch.setattr(corpus_verify, "_regular_file_failure", staged_check)
    result = corpus.verify_reports(root)

    assert result["counts"]["ok"] == 1 and result["counts"]["missing"] == 1
    [failed] = [row for row in result["entries"] if row["sample_sha256"] == "b" * 64]
    assert failed["status"] == corpus.VERIFY_MISSING
    assert failed["failure_kind"] == "stat_failed"
    assert failed["read_errno"] == 22 and type(failed["read_errno"]) is int
    assert failed["read_winerror"] == 225 and type(failed["read_winerror"]) is int
    assert failed["report_path"] == victim["report_path"]
    _assert_no_leak(json.dumps(result, ensure_ascii=False), tmp_path)


def test_verify_reports_orphan_stat_oserror_logs_codes_only(tmp_path, monkeypatch, caplog):
    root = tmp_path / "corpus"
    _seed(root)
    orphan = root / "reports" / "orphan-synthetic.report.json"
    orphan.write_bytes(json.dumps(_report("c" * 64)).encode())
    orphan_path = orphan.resolve()
    original = Path.stat

    def failing(self: Path, *args, **kwargs):
        if Path(self) == orphan_path:
            raise _read_error()
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", failing)
    with caplog.at_level("WARNING"):
        result = corpus.verify_reports(root)

    assert result["counts"]["ok"] == 2
    assert result["orphans"] == []
    messages = [r for r in caplog.records if "orphan" in r.getMessage()]
    assert len(messages) == 1
    record = messages[0]
    assert record.exc_info is None
    assert "errno=22 winerror=225" in record.getMessage()
    _assert_no_leak(caplog.text, tmp_path)
    assert "orphan-synthetic" not in caplog.text


def test_verify_reports_orphan_resolve_runtime_error_skips_loop_only(tmp_path, monkeypatch, caplog):
    root = tmp_path / "corpus"
    _seed(root)
    loop_orphan = root / "reports" / "orphan-loop.report.json"
    loop_orphan.write_bytes(json.dumps(_report("c" * 64)).encode())
    regular_orphan = root / "reports" / "orphan-regular.report.json"
    regular_orphan.write_bytes(json.dumps(_report("d" * 64)).encode())
    original = Path.resolve

    def failing(self: Path, *args, **kwargs):
        if self.name == "orphan-loop.report.json":
            raise RuntimeError(f"Symlink loop from {SECRET_PATH}: {SECRET_TEXT}")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", failing)
    with caplog.at_level("WARNING"):
        result = corpus.verify_reports(root)

    assert result["counts"]["ok"] == 2
    assert result["counts"]["orphan"] == 1
    assert result["orphans"] == ["reports/orphan-regular.report.json"]
    messages = [r for r in caplog.records if "orphan" in r.getMessage()]
    assert len(messages) == 1
    assert messages[0].exc_info is None
    _assert_no_leak(json.dumps(result, ensure_ascii=False) + caplog.text, tmp_path)
    assert "orphan-loop" not in caplog.text


def test_verify_reports_ordinary_missing_has_no_error_codes(tmp_path):
    root = tmp_path / "corpus"
    _seed(root)
    victim = next(e for e in corpus.load_manifest_strict(root) if e["sample_sha256"] == "b" * 64)
    (root / victim["report_path"]).unlink()

    result = corpus.verify_reports(root)

    [failed] = [row for row in result["entries"] if row["sample_sha256"] == "b" * 64]
    assert failed["status"] == corpus.VERIFY_MISSING
    assert failed["failure_kind"] == "absent"
    assert "read_errno" not in failed and "read_winerror" not in failed


def test_load_stored_report_checked_read_oserror_reports_numbers_only(tmp_path, monkeypatch):
    root = tmp_path / "corpus"
    _seed(root)
    entry = next(e for e in corpus.load_manifest_strict(root) if e["sample_sha256"] == "b" * 64)
    _inject_report_read_error(monkeypatch, "b" * 64)

    report, detail = corpus.load_stored_report_checked(root, entry)

    assert report is None
    assert detail == "cannot read stored report: errno=22 winerror=225"
    _assert_no_leak(detail, tmp_path)


def _pin_runtime_sqlite(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(corpus_sqlite.sqlite3, "sqlite_version_info", (3, 49, 1))
    monkeypatch.setattr(corpus_sqlite.sqlite3, "sqlite_version", "3.49.1")


def test_sqlite_3_49_1_is_rejected_by_version_gate() -> None:
    # 3.49.x predates the WAL-reset fix releases (3.44.6 / 3.50.7 / 3.51.3+).
    assert corpus_sqlite.is_supported_sqlite_version((3, 49, 1)) is False


def test_runtime_sqlite_3_49_1_reports_unavailable_without_cache_write(tmp_path, monkeypatch):
    _pin_runtime_sqlite(monkeypatch)
    cache_dir = tmp_path / "cache"

    availability = corpus_sqlite.check_backend_availability(cache_dir)

    assert availability.available is False
    assert availability.reason == "unsupported_sqlite_version"
    assert availability.sqlite_version == "3.49.1"
    assert not cache_dir.exists()


def test_runtime_sqlite_3_49_1_falls_back_to_jsonl_without_mutation(tmp_path, monkeypatch):
    root = tmp_path / "corpus"
    _seed(root)
    expected = corpus.load_materialized_manifest(root, use_derived_index=False)
    before = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    _pin_runtime_sqlite(monkeypatch)

    actual = corpus.load_materialized_manifest(root, use_derived_index=True)

    assert actual == expected
    assert not corpus._derived_index_dir(root).exists()
    after = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert after == before
