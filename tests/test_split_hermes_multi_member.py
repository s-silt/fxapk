"""Split 输入里多个含 Hermes 字节码的分包：逐个扫描、各带自己的成员哈希，超出上限与失败如实降级。"""

from __future__ import annotations

import json
import types
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import hermes_analysis
from fxapk.core.models import AnalysisConfig
from tests.test_hermes_cli_bridge import (
    RN_BUNDLE,
    _build_hbc,
    _in_process_rich_inspector,
    _install_fake_hermes_plugin,
)
from tests.test_split_apk_bundle import FIXTURES, SPLIT_HASHES, verifier  # noqa: F401
from tests.test_split_double_hash import _sha, _zip

FEATURE_URL = "https://feature.example.test/v1/pay"
RN_URL = "https://api.example.test/v1/order"


def _bundle(url: str) -> bytes:
    return _build_hbc(version=90, strings=((url, True, False),))


def _multi_state(
    tmp_path: Path,
    splits: list[tuple[str, str, bytes | None]],
    *,
    tampered: frozenset[str] = frozenset(),
    mode: str = "required",
) -> tuple[Any, str, dict[str, str]]:
    """``splits`` rows are ``(split_id, member_path, member_bytes or None when registered but absent)``; returns state, container hash, split hashes."""
    base = _zip({"AndroidManifest.xml": b"<manifest/>"})
    apks = {
        sid: _zip({"AndroidManifest.xml": b"<manifest/>", **({path: data} if data is not None else {})})
        for sid, path, data in splits
    }
    container = tmp_path / "sample.xapk"
    container.write_bytes(_zip({"base.apk": base, **{f"split_{sid}.apk": raw for sid, raw in apks.items()}}))
    real = {sid: _sha(raw) for sid, raw in apks.items()}
    recorded = {sid: "0" * 63 + "1" if sid in tampered else digest for sid, digest in real.items()}
    file_sources: dict[str, Any] = {
        path: {"split_id": sid, "split_member_path": path, "split_sha256": recorded[sid]} for sid, path, _ in splits
    }
    file_sources["AndroidManifest.xml"] = {"split_id": "", "split_member_path": "AndroidManifest.xml", "split_sha256": _sha(base)}
    split_bundle = {
        "input_kind": "xapk",
        "file_sources": file_sources,
        "members": [{"split_id": "", "path": "base.apk", "sha256": _sha(base)},
                    *({"split_id": sid, "path": f"split_{sid}.apk", "sha256": recorded[sid]} for sid, _, _ in splits)],
    }
    container_sha = _sha(container.read_bytes())
    ctx = types.SimpleNamespace(apk_path="", sample_sha256=container_sha,
                                main_dex_report={"split_bundle": split_bundle}, _split_container_path=str(container))
    state = types.SimpleNamespace(config=AnalysisConfig(hermes=mode), platform="android", ctx=ctx,
                                  meta={}, endpoints=[], analyzer_status=[])
    return state, container_sha, recorded


def _install_spy(monkeypatch: pytest.MonkeyPatch) -> list[str | None]:
    real_plugin, rich = _in_process_rich_inspector(monkeypatch)
    seen: list[str | None] = []

    def _spy(path: Path, *, timeout: int = 30, expected_sha256: str | None = None) -> dict[str, Any]:
        seen.append(expected_sha256)
        return rich(path, timeout=timeout, expected_sha256=expected_sha256)

    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, _spy)
    return seen


def _two_splits() -> list[tuple[str, str, bytes]]:
    return [("feature", "assets/feature.hbc", _bundle(FEATURE_URL)), ("rn", RN_BUNDLE, _bundle(RN_URL))]


def _provenances_by_host(state: Any) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for endpoint in state.endpoints:
        for host in ("feature.example.test", "api.example.test"):
            if host in endpoint.value:
                out.setdefault(host, []).extend(ev.provenance for ev in endpoint.evidences if ev.source == "derived-hermes")
    return out


def test_every_hermes_split_is_scanned_with_its_own_member_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _install_spy(monkeypatch)
    state, container_sha, hashes = _multi_state(tmp_path, _two_splits())
    hermes_analysis.run_hermes_stage(state)

    receipt = state.meta["hermes_analysis"]
    assert seen == [hashes["feature"], hashes["rn"]]
    assert receipt["status"] == "ok"
    assert receipt["member_sha256"] == hashes["feature"]
    assert receipt["container_sha256"] == container_sha == state.ctx.sample_sha256
    (extra,) = receipt["additional_split_members"]
    assert extra["member_sha256"] == hashes["rn"] and extra["status"] == "ok"
    assert extra["container_sha256"] == container_sha and extra["split_member_path"] == "split_rn.apk"
    provs = _provenances_by_host(state)
    assert set(provs) == {"feature.example.test", "api.example.test"}
    expected = {"feature.example.test": hashes["feature"], "api.example.test": hashes["rn"]}
    for host, rows in provs.items():
        assert rows and all(
            p["member_sha256"] == expected[host] and p["container_sha256"] == p["apk_sha256"] == container_sha for p in rows
        )
    assert "split_hermes_members_not_scanned" not in receipt["coverage_gaps"]
    assert [row for row in state.analyzer_status if row["name"] == "hermes"] == [
        {"name": "hermes", "status": "ran", "reason": receipt["reason"]}
    ]


def test_one_bad_split_downgrades_the_receipt_and_keeps_the_good_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_spy(monkeypatch)
    state, _container_sha, hashes = _multi_state(tmp_path, _two_splits(), tampered=frozenset({"rn"}))
    hermes_analysis.run_hermes_stage(state)

    receipt = state.meta["hermes_analysis"]
    assert receipt["status"] == "partial"
    assert receipt["member_sha256"] == hashes["feature"]
    assert "split_member_sha256_mismatch" in receipt["coverage_gaps"]
    (extra,) = receipt["additional_split_members"]
    assert extra["status"] == "failed" and extra["reason"] == "split_member_sha256_mismatch"
    provs = _provenances_by_host(state)
    assert set(provs) == {"feature.example.test"}


@pytest.mark.parametrize("bad", ["feature", "rn"])
def test_a_bad_split_gives_the_same_outcome_whichever_position_it_is_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad: str,
) -> None:
    from fxapk.commands.hermes_bridge import build_decode_provenance

    _install_spy(monkeypatch)
    good = "rn" if bad == "feature" else "feature"
    state, container_sha, hashes = _multi_state(tmp_path, _two_splits(), tampered=frozenset({bad}), mode="auto")
    hermes_analysis.run_hermes_stage(state)

    receipt = state.meta["hermes_analysis"]
    assert receipt["status"] == "partial"
    assert receipt["member_sha256"] == hashes[good] and receipt["container_sha256"] == container_sha
    assert "split_member_sha256_mismatch" in receipt["coverage_gaps"]
    (extra,) = receipt["additional_split_members"]
    assert (extra["status"], extra["reason"], extra["member_sha256"]) == (
        "failed", "split_member_sha256_mismatch", hashes[bad],
    )
    assert set(_provenances_by_host(state)) == {{"feature": "feature.example.test", "rn": "api.example.test"}[good]}
    pointers = [row["json_pointer"] for row in state.meta["decode_provenance"]]
    assert pointers and all(pointer.startswith("/meta/hermes_analysis/inspected_members/") for pointer in pointers)
    assert [row["json_pointer"] for row in build_decode_provenance(state.meta) if row["framework"] == "hermes"] == pointers
    assert [row["status"] for row in state.analyzer_status if row["name"] == "hermes"] == ["error"]


def test_splits_beyond_the_cap_are_reported_not_scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _install_spy(monkeypatch)
    splits = [(f"s{i}", f"assets/s{i}.hbc", _bundle(f"https://s{i}.example.test/v1/pay")) for i in range(5)]
    state, _container_sha, _hashes = _multi_state(tmp_path, splits)
    hermes_analysis.run_hermes_stage(state)

    receipt = state.meta["hermes_analysis"]
    assert len(seen) == hermes_analysis.MAX_SPLIT_HERMES_MEMBERS == 4
    assert receipt["status"] == "partial"
    assert "split_hermes_members_not_scanned" in receipt["coverage_gaps"]
    assert len(receipt["additional_split_members"]) == 3
    assert [row["status"] for row in state.analyzer_status if row["name"] == "hermes"] == ["ran"]


def test_single_hermes_split_receipt_has_no_additional_members(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_spy(monkeypatch)
    state, _container_sha, hashes = _multi_state(tmp_path, _two_splits()[:1])
    hermes_analysis.run_hermes_stage(state)
    receipt = state.meta["hermes_analysis"]
    assert receipt["status"] == "ok" and receipt["member_sha256"] == hashes["feature"]
    assert "additional_split_members" not in receipt


def _resolve(root: Any, pointer: str) -> Any:
    node = root
    for part in pointer.strip("/").split("/"):
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def test_decode_provenance_points_into_additional_members(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_spy(monkeypatch)
    state, _container_sha, _hashes = _multi_state(tmp_path, _two_splits())
    hermes_analysis.run_hermes_stage(state)
    pointers = [row["json_pointer"] for row in state.meta["decode_provenance"]]
    prefix = "/meta/hermes_analysis/additional_split_members/0/inspected_members/"
    assert any(pointer.startswith(prefix) for pointer in pointers)
    assert all(_resolve({"meta": state.meta}, pointer) == "ok" for pointer in pointers)


def test_cli_decode_provenance_rebuild_keeps_additional_split_pointers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.commands.hermes_bridge import build_decode_provenance

    _install_spy(monkeypatch)
    state, _container_sha, _hashes = _multi_state(tmp_path, _two_splits())
    hermes_analysis.run_hermes_stage(state)
    rebuilt = [row["json_pointer"] for row in build_decode_provenance(state.meta) if row["framework"] == "hermes"]
    assert rebuilt == [row["json_pointer"] for row in state.meta["decode_provenance"] if row["framework"] == "hermes"]
    assert any(ptr.startswith("/meta/hermes_analysis/additional_split_members/0/inspected_members/") for ptr in rebuilt)
    state.meta["hermes_analysis"]["additional_split_members"][0]["status"] = "failed"
    assert not any("additional_split_members" in row["json_pointer"] for row in build_decode_provenance(state.meta))


def test_split_receipt_member_hashes_cover_every_scanned_split() -> None:
    receipt = {"member_sha256": "a" * 64, "additional_split_members": [{"member_sha256": "b" * 64}, {"member_sha256": "c" * 64}]}
    assert hermes_analysis.split_receipt_member_hashes(receipt) == ["a" * 64, "b" * 64, "c" * 64]
    broken = {"member_sha256": "a" * 64, "additional_split_members": [{"status": "ok"}, {"member_sha256": 7}]}
    assert hermes_analysis.split_receipt_member_hashes(broken) == ["a" * 64, "", ""]
    assert hermes_analysis.split_receipt_member_hashes({}) == [""]


def test_first_holder_without_hermes_content_is_listed_as_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_spy(monkeypatch)
    splits = [("aaa", "assets/empty.hbc", None), ("rn", RN_BUNDLE, _bundle(RN_URL))]
    state, container_sha, hashes = _multi_state(tmp_path, splits, mode="auto")
    hermes_analysis.run_hermes_stage(state)

    receipt = state.meta["hermes_analysis"]
    assert receipt["status"] == "ok"
    assert receipt["member_sha256"] == hashes["rn"]
    (extra,) = receipt["additional_split_members"]
    assert extra["status"] == "skipped" and extra["reason"] == "no_hermes_candidates"
    assert extra["member_sha256"] == hashes["aaa"] and extra["container_sha256"] == container_sha


@pytest.mark.parametrize(("extra_hash", "kept"), [
    (SPLIT_HASHES["assets.apk"], True),
    ("f" * 64, False),
])
def test_cli_rejects_a_receipt_whose_additional_member_is_not_a_verified_split(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verifier: None,  # noqa: F811
    extra_hash: str, kept: bool,
) -> None:
    from typer.testing import CliRunner

    from fxapk import cli

    def _fake_stage(state: Any) -> None:
        state.meta["hermes_analysis"] = hermes_analysis._base_metadata(status="ok", reason="synthetic") | {
            "container_sha256": state.ctx.sample_sha256,
            "member_sha256": SPLIT_HASHES["base.apk"],
            "additional_split_members": [{"status": "ok", "member_sha256": extra_hash}],
        }

    monkeypatch.setattr(hermes_analysis, "run_hermes_stage", _fake_stage)
    result = CliRunner().invoke(cli.app, [
        "analyze", str(FIXTURES / "fixture.xapk"), "--offline", "--flutter", "off", "--hermes", "auto",
        "--fmt", "json", "--out", str(tmp_path),
    ])
    assert result.exit_code == 0, (result.output, result.exception)
    receipt = json.loads((tmp_path / "fixture.json").read_text(encoding="utf-8"))["meta"]["hermes_analysis"]
    assert (receipt["status"] == "ok") is kept
    if not kept:
        assert receipt["reason"] == "sample_sha256_mismatch"
