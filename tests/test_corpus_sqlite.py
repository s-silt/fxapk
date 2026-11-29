"""Integration and fallback regressions for the derived SQLite corpus index."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess

import pytest

from fxapk.core import corpus
from fxapk.core import corpus_catalog as catalog
from fxapk.core import corpus_sqlite


_WAL_SUPPORTED = corpus_sqlite.is_supported_sqlite_version()
_SKIP_UNSUPPORTED_SQLITE = pytest.mark.skipif(
    not _WAL_SUPPORTED,
    reason=f"SQLite {sqlite3.sqlite_version} does not meet WAL version gate",
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _report(*, sha: str, package_name: str = "com.example.synthetic") -> dict:
    return {
        "schema_version": "1.1",
        "package_name": package_name,
        "analysis_status": "complete",
        "completeness": 1.0,
        "leads": [],
        "endpoints": [],
        "findings": [],
        "meta": {
            "sample_sha256": sha,
            "tool_version": "1.5.4",
            "ruleset_digest": "rules-a",
        },
    }


def _raw(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)


def _make_private_local_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)
    elif os.name == "nt":
        user = os.environ.get("USERNAME") or ""
        grants = [
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ]
        if user:
            grants.insert(0, f"{user}:(OI)(CI)F")
        cmd = ["icacls", str(path), "/inheritance:r", "/grant:r", *grants]
        subprocess.run(
            cmd,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    return path


def _require_private_local_dir(path: Path) -> Path:
    directory = _make_private_local_dir(path)
    avail = corpus_sqlite.check_backend_availability(directory)
    if not avail.available:
        pytest.skip(f"private local dir unavailable in test env: {avail.reason}")
    return directory


def _seed_corpus(root: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    rep_a = _report(sha="a" * 64, package_name="com.example.alpha")
    raw_a = _raw(rep_a)
    corpus.add_report(root, rep_a, raw_a, case_id="  case-alpha  ")
    corpus.add_report(root, rep_a, raw_a, case_id="\u3000case-e\u0301\u3000")

    rep_b = _report(sha="b" * 64, package_name="com.example.beta")
    raw_b = _raw(rep_b)
    corpus.add_report(root, rep_b, raw_b, case_id="case-beta")

    entries = corpus.load_manifest_strict(root)
    key_a = catalog.key_of(entries[0])
    key_b = catalog.key_of(entries[1])

    catalog.set_record_state(
        root,
        key_b,
        state=catalog.RECORD_QUARANTINED,
        reason="synthetic-quarantine",
    )

    # Simulate a legacy row missing report_bytes_sha256 alongside a recorded row.
    manifest_rows = corpus.load_manifest_strict(root)
    for row in manifest_rows:
        if catalog.key_of(row) == key_b:
            row.pop("report_bytes_sha256", None)
            row.pop("report_bytes_sha256_source", None)
    corpus.manifest_path(root).write_text(
        "".join(
            json.dumps(row, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
            for row in manifest_rows
        ),
        encoding="utf-8",
    )
    return key_a, key_b


def _snapshot_report_hashes(root: Path) -> dict[str, str]:
    reports_dir = root / corpus.REPORTS_DIR
    return {
        str(p.relative_to(root)): _sha256_file(p)
        for p in sorted(reports_dir.rglob("*"))
        if p.is_file()
    }


def test_version_gate_matrix() -> None:
    assert corpus_sqlite.is_supported_sqlite_version((3, 44, 5)) is False
    assert corpus_sqlite.is_supported_sqlite_version((3, 44, 6)) is True
    assert corpus_sqlite.is_supported_sqlite_version((3, 47, 1)) is False
    assert corpus_sqlite.is_supported_sqlite_version((3, 50, 6)) is False
    assert corpus_sqlite.is_supported_sqlite_version((3, 50, 7)) is True
    assert corpus_sqlite.is_supported_sqlite_version((3, 51, 2)) is False
    assert corpus_sqlite.is_supported_sqlite_version((3, 51, 3)) is True
    assert corpus_sqlite.is_supported_sqlite_version((3, 53, 4)) is True


def test_opt_out_creates_no_derived_dir_and_skips_post_write_recheck(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "corpus"
    _seed_corpus(root)

    cat_calls = 0
    man_calls = 0
    orig_cat_rev = catalog.catalog_revision
    orig_man_rev = corpus.manifest_revision

    def _count_cat(path: str | Path) -> str:
        nonlocal cat_calls
        cat_calls += 1
        return orig_cat_rev(path)

    def _count_man(path: str | Path) -> str:
        nonlocal man_calls
        man_calls += 1
        return orig_man_rev(path)

    monkeypatch.setattr(catalog, "catalog_revision", _count_cat)
    monkeypatch.setattr(corpus, "manifest_revision", _count_man)

    rows = corpus.load_materialized_manifest(root, use_derived_index=False)

    assert not corpus._derived_index_dir(root).exists()
    assert len(rows) == 2
    assert cat_calls == 3
    assert man_calls == 3


def test_unsupported_sqlite_creates_no_derived_dir_and_matches_jsonl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "corpus"
    _seed_corpus(root)
    expected = corpus.load_materialized_manifest(root, use_derived_index=False)

    if _WAL_SUPPORTED:
        monkeypatch.setattr(
            corpus_sqlite, "is_supported_sqlite_version", lambda *a, **kw: False
        )

    cat_calls = 0
    man_calls = 0
    orig_cat_rev = catalog.catalog_revision
    orig_man_rev = corpus.manifest_revision

    def _count_cat(path: str | Path) -> str:
        nonlocal cat_calls
        cat_calls += 1
        return orig_cat_rev(path)

    def _count_man(path: str | Path) -> str:
        nonlocal man_calls
        man_calls += 1
        return orig_man_rev(path)

    monkeypatch.setattr(catalog, "catalog_revision", _count_cat)
    monkeypatch.setattr(corpus, "manifest_revision", _count_man)

    actual = corpus.load_materialized_manifest(root, use_derived_index=True)

    assert actual == expected
    assert not corpus._derived_index_dir(root).exists()
    assert cat_calls == 3
    assert man_calls == 3


@_SKIP_UNSUPPORTED_SQLITE
def test_cold_warm_parity_and_warm_avoids_strict_parse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _require_private_local_dir(tmp_path / "corpus")
    key_a, key_b = _seed_corpus(root)
    expected = corpus.load_materialized_manifest(root, use_derived_index=False)

    cold = corpus.load_materialized_manifest(root, use_derived_index=True)
    assert cold == expected
    db_file = corpus._derived_index_dir(root) / corpus_sqlite.DEFAULT_DB_FILENAME
    assert db_file.is_file()

    def _fail_strict(*_args: object, **_kwargs: object) -> list[dict]:
        raise AssertionError("warm cache should avoid strict JSONL parse")

    monkeypatch.setattr(corpus, "load_manifest_strict", _fail_strict)
    monkeypatch.setattr(catalog, "load_catalog_strict", _fail_strict)

    warm = corpus.load_materialized_manifest(root, use_derived_index=True)
    assert warm == expected

    by_key = {catalog.key_of(row): row for row in warm}
    assert by_key[key_a]["case_ids"] == ["case-alpha", "case-é"]
    assert by_key[key_a]["record_state"] == catalog.RECORD_ACTIVE
    assert by_key[key_a].get("report_bytes_sha256")

    assert by_key[key_b]["case_ids"] == ["case-beta"]
    assert by_key[key_b]["record_state"] == catalog.RECORD_QUARANTINED
    assert by_key[key_b]["record_state_reason"] == "synthetic-quarantine"
    assert not by_key[key_b].get("report_bytes_sha256")


@_SKIP_UNSUPPORTED_SQLITE
def test_catalog_change_invalidates_stale_cache_and_rebuild_preserves_originals(
    tmp_path: Path,
) -> None:
    root = _require_private_local_dir(tmp_path / "corpus")
    key_a, _key_b = _seed_corpus(root)
    orig_hashes = _snapshot_report_hashes(root)

    first = corpus.load_materialized_manifest(root, use_derived_index=True)
    assert corpus._derived_index_dir(root).is_dir()

    catalog.bind_case(root, key_a, "case-gamma")
    expected_after = corpus.load_materialized_manifest(root, use_derived_index=False)
    assert expected_after != first

    refreshed = corpus.load_materialized_manifest(root, use_derived_index=True)
    assert refreshed == expected_after

    # Remove ONLY the derived cache directory and verify clean rebuild parity.
    shutil.rmtree(corpus._derived_index_dir(root))
    assert not corpus._derived_index_dir(root).exists()

    rebuilt = corpus.load_materialized_manifest(root, use_derived_index=True)
    assert rebuilt == expected_after
    assert corpus._derived_index_dir(root).is_dir()
    assert _snapshot_report_hashes(root) == orig_hashes


def test_refuses_foreign_ordinary_sqlite_without_modifying_data(
    tmp_path: Path,
) -> None:
    cache_dir = _make_private_local_dir(tmp_path / "foreign_cache")
    db_path = cache_dir / corpus_sqlite.DEFAULT_DB_FILENAME

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("CREATE TABLE foreign_tbl (id INTEGER PRIMARY KEY, val TEXT)")
        conn.execute("INSERT INTO foreign_tbl (id, val) VALUES (1, 'keep-me')")
        conn.commit()
    finally:
        conn.close()

    before_sha = _sha256_file(db_path)
    assert corpus_sqlite._verify_writable_db_target(db_path) is False

    if _WAL_SUPPORTED and corpus_sqlite.check_backend_availability(cache_dir).available:
        idx = corpus_sqlite.CorpusSqliteIndex(cache_dir)
        rev = corpus_sqlite.CorpusRevision(revision_id="rev-foreign")
        assert idx.replace_rows([{"id": "1"}], revision=rev) is None
        assert idx.read_snapshot(expected_revision=rev) is None

    assert _sha256_file(db_path) == before_sha


def test_refuses_hardlink_and_symlink_without_modifying_targets(
    tmp_path: Path,
) -> None:
    # 1. Hardlinked DB target must be refused without touching the target file.
    hard_dir = _make_private_local_dir(tmp_path / "hardlink_cache")
    victim = tmp_path / "victim.bin"
    victim.write_bytes(b"unrelated-payload")
    if os.name != "nt":
        victim.chmod(0o600)
    victim_sha = _sha256_file(victim)
    hard_db = hard_dir / corpus_sqlite.DEFAULT_DB_FILENAME
    os.link(victim, hard_db)

    ok_file, reason_file = corpus_sqlite._validate_existing_cache_file(hard_db)
    assert ok_file is False
    assert reason_file == "cache_file_hardlinked"
    if _WAL_SUPPORTED:
        avail = corpus_sqlite.check_backend_availability(hard_dir)
        assert avail.available is False
        idx = corpus_sqlite.CorpusSqliteIndex(hard_dir)
        assert idx.replace_rows([{"id": "1"}], revision="rev-hard") is None
    assert _sha256_file(victim) == victim_sha

    # 2. Symlink / reparse directory must be refused without touching its target.
    real_dir = _make_private_local_dir(tmp_path / "real_target_dir")
    sentinel = real_dir / "sentinel.txt"
    sentinel.write_text("do-not-touch", encoding="utf-8")
    sentinel_sha = _sha256_file(sentinel)

    link_dir = tmp_path / "symlink_cache"
    try:
        os.symlink(real_dir, link_dir, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation not permitted in this environment")

    ok_dir, reason_dir = corpus_sqlite._validate_private_local_dir(link_dir)
    assert ok_dir is False
    assert reason_dir == "cache_dir_symlink_or_reparse"
    if _WAL_SUPPORTED:
        avail = corpus_sqlite.check_backend_availability(link_dir)
        assert avail.available is False
        idx = corpus_sqlite.CorpusSqliteIndex(link_dir)
        assert idx.replace_rows([{"id": "1"}], revision="rev-sym") is None
    assert _sha256_file(sentinel) == sentinel_sha


@_SKIP_UNSUPPORTED_SQLITE
def test_cold_init_failure_before_row_publication_recovers_on_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = _require_private_local_dir(tmp_path / "cold_retry_cache")
    idx = corpus_sqlite.CorpusSqliteIndex(cache_dir)
    rev = corpus_sqlite.CorpusRevision(revision_id="rev-cold-retry")
    rows = [{"id": "row-1", "package_name": "com.example.retry", "status": "ok"}]

    real_ensure_schema = corpus_sqlite._ensure_schema
    calls = 0

    def _fail_once(conn: sqlite3.Connection) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("simulated cold-init failure")
        real_ensure_schema(conn)

    monkeypatch.setattr(corpus_sqlite, "_ensure_schema", _fail_once)

    assert idx.replace_rows(rows, revision=rev) is None
    assert calls == 1
    assert idx.db_path.is_file()
    assert corpus_sqlite._verify_writable_db_target(idx.db_path) is True
    assert idx.read_snapshot(expected_revision=rev) is None

    meta = idx.replace_rows(rows, revision=rev)
    assert meta is not None
    assert meta.row_count == 1
    snap = idx.read_snapshot(expected_revision=rev)
    assert snap is not None
    assert list(snap.rows) == rows


def test_exclusive_create_and_stamp_fail_closed_on_existing_foreign_db(
    tmp_path: Path,
) -> None:
    cache_dir = _make_private_local_dir(tmp_path / "foreign_stamp_cache")
    db_path = cache_dir / corpus_sqlite.DEFAULT_DB_FILENAME

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("CREATE TABLE foreign_tbl (id INTEGER PRIMARY KEY, val TEXT)")
        conn.execute("INSERT INTO foreign_tbl (id, val) VALUES (1, 'untouched')")
        conn.commit()
    finally:
        conn.close()

    before_sha = _sha256_file(db_path)
    assert corpus_sqlite._create_exclusive_new_db_file(db_path) is False

    conn = sqlite3.connect(db_path, isolation_level=None)
    try:
        assert corpus_sqlite._stamp_new_db_application_id(conn) is False
        app_id = conn.execute("PRAGMA application_id").fetchone()
        assert app_id is not None and int(app_id[0]) == 0
    finally:
        conn.close()

    assert _sha256_file(db_path) == before_sha


def _snapshot_corpus_tree(root: Path) -> dict[str, bytes | None]:
    return {
        p.relative_to(root).as_posix(): (p.read_bytes() if p.is_file() else None)
        for p in sorted(root.rglob("*"))
    }


@_SKIP_UNSUPPORTED_SQLITE
def test_readonly_reconcile_and_verify_reports_leave_cold_corpus_unchanged(
    tmp_path: Path,
) -> None:
    root = _require_private_local_dir(tmp_path / "corpus")
    _seed_corpus(root)
    assert not corpus._derived_index_dir(root).exists()

    inv_dir = tmp_path / "inventory"
    inv_dir.mkdir()
    report_file = inv_dir / "unique.report.json"
    report_file.write_text(
        _raw(_report(sha="c" * 64, package_name="com.example.gamma")),
        encoding="utf-8",
    )
    inventory_file = inv_dir / "inventory.jsonl"
    inventory_file.write_text(
        json.dumps(
            {"case_id": "case-gamma", "report_path": report_file.name},
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    before = _snapshot_corpus_tree(root)

    plan = corpus.reconcile_inventory(root, inventory_file)
    assert plan["applied"] is False
    assert plan["added"] == 0
    assert plan["case_bound"] == 0
    assert plan["counts"]["missing_record"] == 1
    assert len(plan["items"]) == 1
    assert plan["items"][0]["status"] == "missing_record"
    assert not corpus._derived_index_dir(root).exists()
    assert _snapshot_corpus_tree(root) == before

    verified = corpus.verify_reports(root)
    assert verified["counts"] == {
        "ok": 1,
        "mismatch": 0,
        "unverifiable": 1,
        "missing": 0,
        "orphan": 0,
    }
    assert not corpus._derived_index_dir(root).exists()
    assert _snapshot_corpus_tree(root) == before
