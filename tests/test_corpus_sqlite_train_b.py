"""Snapshot performance-path parity on synthetic data only."""

from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from fxapk.core import corpus_sqlite


@pytest.mark.parametrize(
    ("payload", "max_depth", "accepted"),
    [
        ('{"outer":[{"n":1.5}]}', 3, True),
        ('{"outer":[{"n":1.5}]}', 2, False),
        ('{"outer":[{}]}', 2, True),
        ('{"outer":[[]]}', 2, True),
        ('{"outer":[[]]}', 1, False),
        ('{"outer":{"n":1e999}}', 2, False),
        ('{"outer":[NaN]}', 2, False),
        ('{"n":-Infinity}', 1, False),
        ('{"n":0,"b":true,"nil":null,"s":"example"}', 1, True),
        ('["not an object"]', 2, False),
        ('{broken', 2, False),
    ],
)
def test_decoded_row_matches_existing_validation(
    payload: str, max_depth: int, accepted: bool
) -> None:
    limits = corpus_sqlite.CacheLimits(max_json_depth=max_depth)
    result = corpus_sqlite._decode_row_json(payload, limits=limits)
    if accepted:
        assert result == (json.loads(payload), len(payload.encode("utf-8")))
    else:
        assert result is None


def test_utf8_byte_limit_is_not_a_character_limit() -> None:
    payload = '{"label":"样本"}'
    max_bytes = len(payload.encode("utf-8"))
    limits = corpus_sqlite.CacheLimits(max_row_json_bytes=max_bytes)
    assert corpus_sqlite._decode_row_json(payload, limits=limits) is not None
    smaller = corpus_sqlite.CacheLimits(max_row_json_bytes=max_bytes - 1)
    assert corpus_sqlite._decode_row_json(payload, limits=smaller) is None


@pytest.fixture()
def private_dir(tmp_path: Path) -> Path:
    if not corpus_sqlite.is_supported_sqlite_version():
        pytest.skip(f"unsupported SQLite version: {sqlite3.sqlite_version}")
    root = tmp_path / "private"
    if os.name == "nt":
        if corpus_sqlite._create_private_windows_dir(root) != "created":
            pytest.skip("could not create owner-private Windows fixture directory")
    else:
        root.mkdir(mode=0o700)
    availability = corpus_sqlite.check_backend_availability(root)
    if not availability.available:
        pytest.skip(f"private local cache unavailable: {availability.reason}")
    return root


def _rows(count: int) -> list[dict[str, Any]]:
    return [
        {
            "row_key": f"fixture-{seq:05d}",
            "kind": "report",
            "package_name": f"example.synthetic.p{seq % 31}",
            "status": "complete",
            "score": seq % 7,
            "meta": {"flags": ["synthetic", None], "weight": 0.125},
        }
        for seq in range(count)
    ]


def _file_state(root: Path) -> dict[str, tuple[bytes, int]]:
    return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()}


def test_checkpointed_snapshot_10k_preserves_order_and_cutoff(private_dir: Path) -> None:
    rows = _rows(10_000)
    manifest = private_dir / "synthetic.jsonl"
    manifest.write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )
    index = corpus_sqlite.CorpusSqliteIndex(private_dir)
    assert index.replace_rows(rows, revision="train-b5-v1") is not None
    before = _file_state(private_dir)

    snapshot = index.read_snapshot_immutable(expected_revision="train-b5-v1")
    assert snapshot is not None
    assert snapshot.metadata.row_count == len(rows)
    authoritative = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines()]
    assert snapshot.rows == tuple(authoritative)
    # A stable rank sort cuts through a same-score group in manifest order.
    expected = sorted(authoritative, key=lambda row: -row["score"])[:19]
    assert len({row["score"] for row in expected}) == 1
    assert sorted(snapshot.rows, key=lambda row: -row["score"])[:19] == expected
    assert index.read_snapshot_immutable(expected_revision="stale") is None
    assert _file_state(private_dir) == before


def test_uncheckpointed_wal_never_opens_sqlite_for_read(
    private_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    index = corpus_sqlite.CorpusSqliteIndex(private_dir)
    assert index.replace_rows(_rows(8), revision="train-b5-v1") is not None
    db = private_dir / corpus_sqlite.DEFAULT_DB_FILENAME
    with closing(sqlite3.connect(db)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint = 0")
        writer.execute("UPDATE cache_meta SET revision_id = ?", ("train-b5-v2",))
        writer.commit()
        before = _file_state(private_dir)
        assert any(name.endswith("-wal") and content for name, (content, _) in before.items())

        def unexpected_connect(*_args: object, **_kwargs: object) -> None:
            pytest.fail("immutable reader tried to open an uncheckpointed cache")

        monkeypatch.setattr(sqlite3, "connect", unexpected_connect)
        # Preserve the caller's existing JSONL fallback signal; never return the
        # checkpointed old revision while a newer transaction sits in the WAL.
        assert index.read_snapshot_immutable(expected_revision="train-b5-v1") is None
        assert index.read_snapshot_immutable(expected_revision="train-b5-v2") is None
        assert _file_state(private_dir) == before
