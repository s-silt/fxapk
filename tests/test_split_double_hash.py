"""C2 Split 双哈希：Hermes 在分包上运行时 ``meta.sample_sha256`` 恒为外层容器哈希，
隔离 worker 只收到按 ``file_sources`` 成员哈希核验过的分包。"""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
import types
from typing import Any
import zipfile

import pytest

from fxapk.core import hermes_analysis
from fxapk.core.models import AnalysisConfig
from tests.test_hermes_cli_bridge import (
    RN_BUNDLE,
    _build_hbc,
    _in_process_rich_inspector,
    _install_fake_hermes_plugin,
)


def _zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _split_state(tmp_path: Path, *, tamper_member_sha: bool = False) -> tuple[Any, str, str]:
    bundle = _build_hbc(version=90, strings=(("https://api.example.test/v1/order", True, False),))
    base = _zip({"AndroidManifest.xml": b"<manifest/>"})
    feature = _zip({"AndroidManifest.xml": b"<manifest/>", RN_BUNDLE: bundle})
    container = tmp_path / "sample.xapk"
    container.write_bytes(_zip({"base.apk": base, "split_rn.apk": feature}))
    container_sha, member_sha = _sha(container.read_bytes()), _sha(feature)
    recorded = "0" * 64 if tamper_member_sha else member_sha
    split_bundle = {
        "input_kind": "xapk",
        "file_sources": {
            RN_BUNDLE: {"split_id": "rn", "split_member_path": RN_BUNDLE, "split_sha256": recorded},
            "AndroidManifest.xml": {"split_id": "", "split_member_path": "AndroidManifest.xml",
                                    "split_sha256": _sha(base)},
        },
        "members": [{"split_id": "", "path": "base.apk", "sha256": _sha(base)},
                    {"split_id": "rn", "path": "split_rn.apk", "sha256": recorded}],
    }
    ctx = types.SimpleNamespace(apk_path="", sample_sha256=container_sha,
                                main_dex_report={"split_bundle": split_bundle},
                                _split_container_path=str(container))
    state = types.SimpleNamespace(config=AnalysisConfig(hermes="required"), platform="android", ctx=ctx,
                                  meta={}, endpoints=[], analyzer_status=[])
    return state, container_sha, member_sha


def test_split_hermes_binds_member_hash_and_keeps_container_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_plugin, rich = _in_process_rich_inspector(monkeypatch)
    seen: list[str | None] = []

    def _spy(path: Path, *, timeout: int = 30, expected_sha256: str | None = None) -> dict[str, Any]:
        seen.append(expected_sha256)
        return rich(path, timeout=timeout, expected_sha256=expected_sha256)

    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, _spy)
    state, container_sha, member_sha = _split_state(tmp_path)
    hermes_analysis.run_hermes_stage(state)

    receipt = state.meta["hermes_analysis"]
    assert seen == [member_sha]
    assert receipt["status"] == "ok"
    assert receipt["container_sha256"] == container_sha == state.ctx.sample_sha256
    assert receipt["member_sha256"] == member_sha
    provs = [ev.provenance for ep in state.endpoints for ev in ep.evidences]
    assert provs and all(p["apk_sha256"] == p["container_sha256"] == container_sha and p["member_sha256"] == member_sha
                         for p in provs)


def test_assets_bundle_members_select_the_holding_split() -> None:
    ctx = types.SimpleNamespace(main_dex_report={"split_bundle": {
        "input_kind": "apks",
        "file_sources": {"assets/app/main.bundle": {"split_id": "rn", "split_member_path": "assets/app/main.bundle",
                                                    "split_sha256": "a" * 64}},
        "members": [{"split_id": "rn", "path": "split_rn.apk", "sha256": "a" * 64}],
    }})
    assert hermes_analysis._split_hermes_member(ctx) == ("split_rn.apk", "a" * 64, 0)


def test_split_member_hash_mismatch_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_plugin, rich = _in_process_rich_inspector(monkeypatch)

    def _never(*_a: object, **_k: object) -> dict[str, Any]:
        raise AssertionError("worker must not run on an unverified split member")

    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, _never)
    state, _container_sha, _member_sha = _split_state(tmp_path, tamper_member_sha=True)
    hermes_analysis.run_hermes_stage(state)
    assert state.meta["hermes_analysis"]["status"] == "failed"
    assert state.meta["hermes_analysis"]["reason"] == "split_member_sha256_mismatch"
    assert state.endpoints == []


def test_container_replaced_after_load_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_plugin, rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, rich)
    state, _container_sha, _member_sha = _split_state(tmp_path)
    Path(state.ctx._split_container_path).write_bytes(b"PK\x05\x06" + b"\0" * 18)
    hermes_analysis.run_hermes_stage(state)
    assert state.meta["hermes_analysis"]["reason"] == "sample_sha256_mismatch"
    assert state.endpoints == []


def test_hbc_split_is_preferred_over_plain_bundle_split() -> None:
    ctx = types.SimpleNamespace(main_dex_report={"split_bundle": {
        "input_kind": "apks",
        "file_sources": {
            "assets/web/app.bundle": {"split_id": "a_web", "split_member_path": "assets/web/app.bundle", "split_sha256": "b" * 64},
            "assets/x.hbc": {"split_id": "rn", "split_member_path": "assets/x.hbc", "split_sha256": "c" * 64},
        },
        "members": [{"split_id": "a_web", "path": "split_a_web.apk", "sha256": "b" * 64},
                    {"split_id": "rn", "path": "split_rn.apk", "sha256": "c" * 64}],
    }})
    assert hermes_analysis._split_hermes_member(ctx) == ("split_rn.apk", "c" * 64, 1)


def test_unscanned_hermes_splits_downgrade_the_receipt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_plugin, rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, rich)
    state, _container, _member = _split_state(tmp_path)
    split = state.ctx.main_dex_report["split_bundle"]
    split["file_sources"]["assets/other.hbc"] = {"split_id": "zz", "split_member_path": "assets/other.hbc",
                                                 "split_sha256": "d" * 64}
    hermes_analysis.run_hermes_stage(state)
    receipt = state.meta["hermes_analysis"]
    assert receipt["status"] == "partial" and "split_hermes_members_not_scanned" in receipt["coverage_gaps"]
