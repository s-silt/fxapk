"""PB-2b：拆出的 ``_corpus_store`` 运行期经门面 ``fxapk.core.corpus`` 取可打桩函数（早绑定变异 G3 / G5 原先存活）。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from fxapk.core import _corpus_store, corpus


class _StrictCalled(Exception):
    pass


def test_cold_materialization_reads_the_manifest_through_the_facade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def strict(*_args: object, **_kwargs: object) -> list[dict]:
        raise _StrictCalled

    monkeypatch.setattr(corpus, "load_manifest_strict", strict)
    with pytest.raises(_StrictCalled):
        corpus.load_materialized_manifest(tmp_path, use_derived_index=False)


def test_query_session_falls_back_through_the_facade_loader(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Path, dict[str, Any]]] = []
    rows = [{"package_name": "com.example.facade"}]

    def fake_loader(root: Path, **kwargs: Any) -> list[dict]:
        calls.append((root, kwargs))
        return rows

    monkeypatch.setattr(_corpus_store, "_load_derived_index_backend", lambda: None)  # 无派生索引 → 权威回退
    monkeypatch.setattr(corpus, "load_materialized_manifest", fake_loader)
    with corpus.CorpusQuerySession(tmp_path) as session:
        assert session.load_manifest() is rows
    assert calls == [(tmp_path, {"use_derived_index": True, "sqlite_index": None})]
