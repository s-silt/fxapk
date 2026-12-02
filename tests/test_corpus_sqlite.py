"""Integration and fallback regressions for the derived SQLite corpus index."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile

import pytest

from fxapk.core import corpus
from fxapk.core import corpus_catalog as catalog
from fxapk.core import corpus_sqlite

try:
    from hypothesis import given, settings, strategies as st
except ImportError:  # pragma: no cover - optional dev dependency
    _HAS_HYPOTHESIS = False
else:
    _HAS_HYPOTHESIS = True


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
    assert corpus_sqlite.is_supported_sqlite_version((3, 49, 1)) is False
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


def _warm_index(root: Path) -> tuple[corpus_sqlite.CorpusSqliteIndex, object]:
    corpus.load_materialized_manifest(root, use_derived_index=True)
    index = corpus_sqlite.CorpusSqliteIndex(corpus._derived_index_dir(root))
    revision = corpus._derived_index_revision(
        corpus_sqlite,
        catalog.catalog_revision(root),
        corpus.manifest_revision(root),
    )
    return index, revision


@_SKIP_UNSUPPORTED_SQLITE
def test_package_candidates_match_full_path_and_keep_quarantine(tmp_path: Path) -> None:
    root = _require_private_local_dir(tmp_path / "corpus")
    _seed_corpus(root)
    full = corpus.load_materialized_manifest(root, use_derived_index=False)
    _warm_index(root)
    for pkg in ("com.example.alpha", "com.example.beta", "com.example.none"):
        got = corpus.load_materialized_package_candidates(root, pkg, strip=False)
        assert got is not None
        assert corpus.query(got, package_name=pkg) == corpus.query(full, package_name=pkg)
        seen = corpus.load_materialized_package_candidates(root, f" {pkg}\u3000", strip=True)
        assert seen is not None
        assert corpus.find_by(seen, f" {pkg}\u3000", by="package_name") == corpus.find_by(
            full, f" {pkg}\u3000", by="package_name"
        )
    beta = corpus.load_materialized_package_candidates(root, "com.example.beta", strip=False)
    assert corpus.visible_entries(beta) == []
    for odd in ("", "   ", "a\x00b", "\udcff", 5, None):
        assert corpus.load_materialized_package_candidates(root, odd, strip=True) is None


@_SKIP_UNSUPPORTED_SQLITE
@pytest.mark.parametrize(
    ("column", "payload_pkg"),
    [
        ("com.example.other", "com.example.alpha"),  # stale column hides a match
        ("", "com.example.alpha"),
        ("", 5),  # non-string would stringify into a match
        ("com.example.alpha", ["com.example.alpha"]),
    ],
)
def test_package_candidates_reject_corrupt_projection(
    tmp_path: Path, column: str, payload_pkg: object
) -> None:
    root = _require_private_local_dir(tmp_path / "corpus")
    _seed_corpus(root)
    index, revision = _warm_index(root)
    with sqlite3.connect(index.db_path) as conn:
        seq, payload = conn.execute(
            "SELECT seq, payload_json FROM manifest_rows ORDER BY seq LIMIT 1"
        ).fetchone()
        row = json.loads(payload)
        row["package_name"] = payload_pkg
        conn.execute(
            "UPDATE manifest_rows SET package_name = ?, payload_json = ? WHERE seq = ?",
            (column, json.dumps(row, sort_keys=True), seq),
        )
    assert index.read_package_candidates("com.example.alpha", expected_revision=revision) is None


@_SKIP_UNSUPPORTED_SQLITE
@pytest.mark.parametrize(
    "mutate",
    [
        # duplicate key: Python keeps the last value, SQLite reads the first
        lambda p: p[:-1] + ',"package_name":"com.example.alpha"}',
        # escaped key spelling is invisible to a literal key comparison
        lambda p: p.replace('"package_name"', '"package\\u005fname"', 1),
        # escaped spelling of an unrelated top-level key is also uncertain
        lambda p: p[:-1] + ',"package\\u005Fname":"com.example.alpha"}',
        lambda p: p[:-1],
    ],
)
def test_package_candidates_reject_ambiguous_payload(tmp_path: Path, mutate) -> None:
    root = _require_private_local_dir(tmp_path / "corpus")
    _seed_corpus(root)
    index, revision = _warm_index(root)
    with sqlite3.connect(index.db_path) as conn:
        conn.execute(
            "UPDATE manifest_rows SET package_name = 'com.example.beta',"
            " payload_json = ? WHERE package_name = 'com.example.beta'",
            (mutate(conn.execute(
                "SELECT payload_json FROM manifest_rows WHERE package_name = 'com.example.beta'"
            ).fetchone()[0]),),
        )
    assert index.read_package_candidates("com.example.alpha", expected_revision=revision) is None


@_SKIP_UNSUPPORTED_SQLITE
@pytest.mark.parametrize(
    "suffix",
    [
        # oversize nonmatching row: the full read rejects the whole cache
        ',"pad":"' + "x" * 65_536 + '"}',
        # over-depth nonmatching row
        ',"deep":' + "[" * 40 + "]" * 40 + "}",
        # overflowing real decodes to a non-finite float
        ',"num":1e999}',
    ],
    ids=["oversize-row", "excessive-depth", "nonfinite-float"],
)
def test_package_candidates_reject_nonmatching_row_outside_bounds(
    tmp_path: Path, suffix: str
) -> None:
    root = _require_private_local_dir(tmp_path / "corpus")
    _seed_corpus(root)
    index, revision = _warm_index(root)
    with sqlite3.connect(index.db_path) as conn:
        payload = conn.execute(
            "SELECT payload_json FROM manifest_rows WHERE package_name = 'com.example.beta'"
        ).fetchone()[0]
        conn.execute(
            "UPDATE manifest_rows SET payload_json = ? WHERE package_name = 'com.example.beta'",
            (payload[:-1] + suffix,),
        )
    assert index.read_snapshot(expected_revision=revision) is None
    assert index.read_package_candidates("com.example.alpha", expected_revision=revision) is None



@_SKIP_UNSUPPORTED_SQLITE
def test_package_seen_rejects_edge_whitespace_projection(tmp_path: Path) -> None:
    root = _require_private_local_dir(tmp_path / "corpus")
    _seed_corpus(root)
    index, revision = _warm_index(root)
    with sqlite3.connect(index.db_path) as conn:
        seq, payload = conn.execute(
            "SELECT seq, payload_json FROM manifest_rows ORDER BY seq LIMIT 1"
        ).fetchone()
        row = json.loads(payload)
        row["package_name"] = "com.example.alpha\u2029"
        conn.execute(
            "UPDATE manifest_rows SET package_name = ?, payload_json = ? WHERE seq = ?",
            (row["package_name"], json.dumps(row, sort_keys=True, ensure_ascii=False), seq),
        )
    assert (
        index.read_package_candidates(
            "com.example.alpha", expected_revision=revision, require_unstripped_values=True
        )
        is None
    )
    assert index.read_package_candidates("com.example.alpha", expected_revision=revision) == []


@_SKIP_UNSUPPORTED_SQLITE
def test_package_candidates_none_on_concurrent_catalog_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _require_private_local_dir(tmp_path / "corpus")
    key_a, _ = _seed_corpus(root)
    _warm_index(root)
    orig = corpus_sqlite.CorpusSqliteIndex.read_package_candidates

    def _racing(self, *args, **kwargs):
        out = orig(self, *args, **kwargs)
        catalog.set_record_state(
            root, key_a, state=catalog.RECORD_QUARANTINED, reason="synthetic-race"
        )
        return out

    monkeypatch.setattr(corpus_sqlite.CorpusSqliteIndex, "read_package_candidates", _racing)
    assert corpus.load_materialized_package_candidates(
        root, "com.example.alpha", strip=False
    ) is None


def _create_fast_private_dir(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        status = corpus_sqlite._create_private_windows_dir(path)
        if status == "error":
            path.mkdir(parents=True, exist_ok=True)
    else:
        os.mkdir(path, 0o700)
    return path


def _seed_synthetic_rows(root: Path, specs: list[dict[str, object]]) -> None:
    """Write deterministic synthetic manifest.jsonl + catalog.jsonl rows into ``root``."""
    manifest_lines: list[str] = []
    catalog_lines: list[str] = []
    for idx, spec in enumerate(specs):
        sha = hashlib.sha256(f"fxapk-syn-row-{idx}".encode("utf-8")).hexdigest()
        surface = str(spec["surface"])
        suffix = "" if surface == "static" else f"_{surface}"
        report_path = f"reports/{sha}/2.1.0_hyprules{suffix}.report.json"
        pkg = str(spec["package_name"])
        case_ids = sorted(set(str(c) for c in spec["case_ids"]))  # type: ignore[union-attr]
        state = str(spec["record_state"])
        reason = "synthetic-quarantine" if state == catalog.RECORD_QUARANTINED else None
        sign_sha = hashlib.sha256(
            f"fxapk-syn-cert-{spec['sign_bucket']}".encode("utf-8")
        ).hexdigest()
        domain = f"node-{idx:04d}.synthetic.test"
        manifest_row = {
            "analysis_status": "complete",
            "app_score": 80 if spec["app_type"] == "fraud" else 15,
            "app_type": str(spec["app_type"]),
            "build_environments": [],
            "case_id": case_ids[0] if len(case_ids) == 1 else None,
            "case_ids": case_ids,
            "case_ioc_scope_indexed": True,
            "catalog_authority_materialized": True,
            "cname_edges": [],
            "completeness": 1.0,
            "counts": {"endpoints": 1, "findings": 0, "leads": 1},
            "dependency_versions": None,
            "domains": [domain],
            "evidence_surface": surface,
            "finding_ids": [],
            "ingest_sequence": idx + 1,
            "is_hardened": spec["packer"] is not None,
            "key_iocs": [domain],
            "mode": "passive",
            "native_lib_hashes": [],
            "package_name": pkg,
            "packer": spec["packer"],
            # Deliberately keep manifest record_state active even when catalog quarantines it,
            # verifying catalog authority wins identically across both routes.
            "record_state": catalog.RECORD_ACTIVE,
            "record_state_reason": None,
            "relation_index_version": corpus.RELATION_INDEX_VERSION,
            "relation_status": "qualified_candidates",
            "remote_config_objects": [],
            "report_bytes_sha256": hashlib.sha256(f"bytes-{sha}".encode("utf-8")).hexdigest(),
            "report_bytes_sha256_origin": "ingest",
            "report_path": report_path,
            "ruleset_digest": "hyprules",
            "sample_sha256": sha,
            "sample_sha256_synthetic": False,
            "schema_version": "1.2",
            "sign_sha256": sign_sha,
            "tool_version": "2.1.0",
            "version_code": 100 + idx,
            "version_name": f"1.{idx}.0",
            "visibility": None,
        }
        cat_row = {
            "case_ids": case_ids,
            "evidence_surface": surface,
            "ingest_sequence": idx + 1,
            "record_state": state,
            "record_state_reason": reason,
            "ruleset_digest": "hyprules",
            "sample_sha256": sha,
            "tool_version": "2.1.0",
        }
        manifest_lines.append(
            json.dumps(manifest_row, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        )
        catalog_lines.append(
            json.dumps(cat_row, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        )
    corpus.manifest_path(root).write_text(
        "\n".join(manifest_lines) + ("\n" if manifest_lines else ""),
        encoding="utf-8",
    )
    catalog.catalog_path(root).write_text(
        "\n".join(catalog_lines) + ("\n" if catalog_lines else ""),
        encoding="utf-8",
    )


def _canon_bytes(obj: object) -> bytes:
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def test_sqlite_3_49_1_unsupported_version_fallback_and_session(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _create_fast_private_dir(tmp_path / "corpus_3491")
    _seed_corpus(root)
    expected = corpus.load_materialized_manifest(root, use_derived_index=False)

    monkeypatch.setattr(corpus_sqlite.sqlite3, "sqlite_version", "3.49.1")
    monkeypatch.setattr(corpus_sqlite.sqlite3, "sqlite_version_info", (3, 49, 1))

    avail = corpus_sqlite.check_backend_availability(root)
    assert avail.available is False
    assert avail.reason == "unsupported_sqlite_version"
    assert avail.sqlite_version == "3.49.1"

    assert corpus.load_materialized_manifest(root, use_derived_index=True) == expected
    assert not corpus._derived_index_dir(root).exists()

    with corpus.CorpusQuerySession(root) as session:
        assert session.load_manifest() == expected
        assert session.load_package_candidates("com.example.alpha", strip=False) is None
    assert not corpus._derived_index_dir(root).exists()


def test_threshold_routing_small_vs_large_and_bounds(tmp_path: Path) -> None:
    empty_dir = _create_fast_private_dir(tmp_path / "empty")
    assert corpus.should_use_derived_index(empty_dir) is False
    assert corpus.load_materialized_manifest(empty_dir) == []
    assert not corpus._derived_index_dir(empty_dir).exists()

    small_dir = _create_fast_private_dir(tmp_path / "small")
    small_specs = [
        {
            "surface": "static",
            "package_name": f"com.synthetic.small.app{i}",
            "case_ids": [f"case-{i % 2}"],
            "record_state": catalog.RECORD_ACTIVE,
            "packer": None,
            "app_type": "benign",
            "sign_bucket": i % 3,
        }
        for i in range(5)
    ]
    _seed_synthetic_rows(small_dir, small_specs)
    assert corpus.should_use_derived_index(small_dir, min_rows=8) is False
    assert corpus.should_use_derived_index(small_dir) is False

    small_auto = corpus.load_materialized_manifest(small_dir, min_rows=8)
    small_ref = corpus.load_materialized_manifest(small_dir, use_derived_index=False)
    assert _canon_bytes(small_auto) == _canon_bytes(small_ref)
    assert not corpus._derived_index_dir(small_dir).exists()

    # Package lookup in auto mode (< threshold) skips SQLite without creating derived dir.
    assert (
        corpus.load_materialized_package_candidates(
            small_dir,
            "com.synthetic.small.app1",
            strip=False,
            use_derived_index=None,
            min_rows=8,
        )
        is None
    )
    assert not corpus._derived_index_dir(small_dir).exists()

    # At/above threshold routes to SQLite WAL when supported and stays byte-identical.
    large_dir = _create_fast_private_dir(tmp_path / "large")
    large_specs = [
        {
            "surface": "static" if i % 2 == 0 else "unpacked",
            "package_name": f"com.synthetic.large.app{i % 4}",
            "case_ids": [f"case-{i % 3}"],
            "record_state": catalog.RECORD_QUARANTINED if i == 1 else catalog.RECORD_ACTIVE,
            "packer": "pack-a" if i % 3 == 0 else None,
            "app_type": "fraud" if i % 2 == 0 else "benign",
            "sign_bucket": i % 2,
        }
        for i in range(8)
    ]
    _seed_synthetic_rows(large_dir, large_specs)
    assert corpus.should_use_derived_index(large_dir, min_rows=8) is True
    assert corpus.should_use_derived_index(large_dir, min_rows=9) is False
    # Default min_rows * 64 byte floor masks the 8-entry fixture even below a tight scan cap.
    assert corpus.should_use_derived_index(large_dir, min_rows=256, max_scan_bytes=64) is False
    # Disabling the byte floor exercises the max_scan_bytes early-route cap directly.
    assert (
        corpus.should_use_derived_index(
            large_dir, min_rows=256, min_bytes=0, max_scan_bytes=64
        )
        is True
    )

    large_auto = corpus.load_materialized_manifest(large_dir, min_rows=8)
    large_ref = corpus.load_materialized_manifest(large_dir, use_derived_index=False)
    assert _canon_bytes(large_auto) == _canon_bytes(large_ref)
    if _WAL_SUPPORTED and corpus_sqlite.check_backend_availability(large_dir).available:
        assert (
            corpus._derived_index_dir(large_dir) / corpus_sqlite.DEFAULT_DB_FILENAME
        ).is_file()


@_SKIP_UNSUPPORTED_SQLITE
def test_corpus_query_session_reuses_connection_and_detects_catalog_changes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _require_private_local_dir(tmp_path / "session_corpus")
    key_a, _key_b = _seed_corpus(root)
    expected_before = corpus.load_materialized_manifest(root, use_derived_index=False)

    with corpus.CorpusQuerySession(root) as session:
        first = session.load_manifest()
        assert first == expected_before
        assert session._index is not None

        # Second read warms & caches the single read-only WAL connection.
        second = session.load_manifest()
        assert second == expected_before
        conn_first = session._index._read_conn
        assert conn_first is not None

        # Third read reuses the exact same SQLite connection without parsing JSONL.
        def _fail_strict(*_a: object, **_kw: object) -> list[dict]:
            raise AssertionError("warm session should reuse SQLite connection")

        monkeypatch.setattr(corpus, "load_manifest_strict", _fail_strict)
        monkeypatch.setattr(catalog, "load_catalog_strict", _fail_strict)

        third = session.load_manifest()
        assert third == expected_before
        assert session._index._read_conn is conn_first

        cand = session.load_package_candidates("com.example.alpha", strip=False)
        assert cand is not None
        assert corpus.query(cand, package_name="com.example.alpha") == corpus.query(
            expected_before, package_name="com.example.alpha"
        )
        assert session._index._read_conn is conn_first

        monkeypatch.undo()
        catalog.bind_case(root, key_a, "case-session-refresh")
        expected_after = corpus.load_materialized_manifest(root, use_derived_index=False)
        assert expected_after != expected_before

        refreshed = session.load_manifest()
        assert refreshed == expected_after

    assert session._index is None


if _HAS_HYPOTHESIS:
    _ROW_SPEC_STRATEGY = st.fixed_dictionaries(
        {
            "surface": st.sampled_from(["static", "unpacked"]),
            "package_name": st.sampled_from(
                [
                    "com.synthetic.alpha",
                    "com.synthetic.beta",
                    "com.synthetic.gamma",
                    "com.synthetic.MixedCase",
                ]
            ),
            "case_ids": st.lists(
                st.sampled_from(["case-01", "case-02", "case-03"]),
                min_size=0,
                max_size=3,
                unique=True,
            ),
            "record_state": st.sampled_from(
                [catalog.RECORD_ACTIVE, catalog.RECORD_QUARANTINED]
            ),
            "packer": st.sampled_from([None, "packer-a", "packer-b"]),
            "app_type": st.sampled_from(["fraud", "benign"]),
            "sign_bucket": st.integers(min_value=0, max_value=3),
        }
    )

    @settings(max_examples=25, deadline=None)
    @given(
        specs=st.lists(_ROW_SPEC_STRATEGY, min_size=0, max_size=10),
        threshold=st.integers(min_value=1, max_value=6),
        include_quarantined=st.booleans(),
        target_pkg=st.sampled_from(
            [
                "com.synthetic.alpha",
                "com.synthetic.beta",
                "com.synthetic.MixedCase",
                "com.synthetic.absent",
            ]
        ),
        target_case=st.sampled_from(["", "case-01", "case-02"]),
        target_packer=st.sampled_from(["", "packer-a"]),
        target_type=st.sampled_from(["", "fraud"]),
    )
    def test_hypothesis_streaming_vs_sqlite_wal_exact_equivalence(
        specs: list[dict[str, object]],
        threshold: int,
        include_quarantined: bool,
        target_pkg: str,
        target_case: str,
        target_packer: str,
        target_type: str,
    ) -> None:
        """Property test: small-corpus streaming and SQLite WAL routes are 100% byte-identical."""
        with tempfile.TemporaryDirectory(prefix="fxapk-hyp-corpus-") as tmp:
            base = Path(tmp)
            auto_dir = _create_fast_private_dir(base / "auto")
            wal_dir = _create_fast_private_dir(base / "wal")
            _seed_synthetic_rows(auto_dir, specs)
            _seed_synthetic_rows(wal_dir, specs)

            expected_route_sqlite = len(specs) >= threshold
            assert corpus.should_use_derived_index(auto_dir, min_rows=threshold) is expected_route_sqlite

            stream_rows = corpus.load_materialized_manifest(auto_dir, use_derived_index=False)
            auto_rows = corpus.load_materialized_manifest(auto_dir, min_rows=threshold)
            wal_cold = corpus.load_materialized_manifest(wal_dir, use_derived_index=True)
            wal_warm = corpus.load_materialized_manifest(wal_dir, use_derived_index=True)

            with corpus.CorpusQuerySession(wal_dir) as session:
                sess_rows = session.load_manifest()
                sess_pkg_cand = session.load_package_candidates(target_pkg, strip=False)
                sess_seen_cand = session.load_package_candidates(f" {target_pkg} ", strip=True)

            expected_bytes = _canon_bytes(stream_rows)
            assert _canon_bytes(auto_rows) == expected_bytes
            assert _canon_bytes(wal_cold) == expected_bytes
            assert _canon_bytes(wal_warm) == expected_bytes
            assert _canon_bytes(sess_rows) == expected_bytes

            if not expected_route_sqlite:
                assert not corpus._derived_index_dir(auto_dir).exists()
            elif (
                _WAL_SUPPORTED
                and specs
                and corpus_sqlite.check_backend_availability(auto_dir).available
            ):
                assert (
                    corpus._derived_index_dir(auto_dir) / corpus_sqlite.DEFAULT_DB_FILENAME
                ).is_file()

            # Compare visible_entries, query filters, and find_by outputs byte-for-byte.
            vis_stream = corpus.visible_entries(stream_rows, include_quarantined=include_quarantined)
            vis_auto = corpus.visible_entries(auto_rows, include_quarantined=include_quarantined)
            vis_wal = corpus.visible_entries(wal_warm, include_quarantined=include_quarantined)
            assert _canon_bytes(vis_auto) == _canon_bytes(vis_stream)
            assert _canon_bytes(vis_wal) == _canon_bytes(vis_stream)

            q_stream = corpus.query(
                vis_stream,
                package_name=target_pkg,
                case_id=target_case,
                packer=target_packer,
                app_type=target_type,
            )
            q_auto = corpus.query(
                vis_auto,
                package_name=target_pkg,
                case_id=target_case,
                packer=target_packer,
                app_type=target_type,
            )
            q_wal = corpus.query(
                vis_wal,
                package_name=target_pkg,
                case_id=target_case,
                packer=target_packer,
                app_type=target_type,
            )
            assert _canon_bytes(q_auto) == _canon_bytes(q_stream)
            assert _canon_bytes(q_wal) == _canon_bytes(q_stream)

            # Package candidate fast-path equivalence (both strip=False and strip=True).
            cand_wal = corpus.load_materialized_package_candidates(
                wal_dir, target_pkg, strip=False, use_derived_index=True
            )
            q_cand_wal = corpus.query(
                corpus.visible_entries(
                    cand_wal if cand_wal is not None else wal_warm,
                    include_quarantined=include_quarantined,
                ),
                package_name=target_pkg,
                case_id=target_case,
                packer=target_packer,
                app_type=target_type,
            )
            q_cand_sess = corpus.query(
                corpus.visible_entries(
                    sess_pkg_cand if sess_pkg_cand is not None else sess_rows,
                    include_quarantined=include_quarantined,
                ),
                package_name=target_pkg,
                case_id=target_case,
                packer=target_packer,
                app_type=target_type,
            )
            assert _canon_bytes(q_cand_wal) == _canon_bytes(q_stream)
            assert _canon_bytes(q_cand_sess) == _canon_bytes(q_stream)

            seen_stream = corpus.find_by(vis_stream, f" {target_pkg} ", by="package_name")
            cand_seen_wal = corpus.load_materialized_package_candidates(
                wal_dir, f" {target_pkg} ", strip=True, use_derived_index=True
            )
            seen_wal = corpus.find_by(
                corpus.visible_entries(
                    cand_seen_wal if cand_seen_wal is not None else wal_warm,
                    include_quarantined=include_quarantined,
                ),
                f" {target_pkg} ",
                by="package_name",
            )
            seen_sess = corpus.find_by(
                corpus.visible_entries(
                    sess_seen_cand if sess_seen_cand is not None else sess_rows,
                    include_quarantined=include_quarantined,
                ),
                f" {target_pkg} ",
                by="package_name",
            )
            assert _canon_bytes(seen_wal) == _canon_bytes(seen_stream)
            assert _canon_bytes(seen_sess) == _canon_bytes(seen_stream)
