"""Synthetic tests for bounded offline --hermes CLI bridge, default auto intake, and digest projection."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import importlib
import json
import stat
import sys
import types
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.commands import hermes_bridge
from fxapk.core.admission import evaluate_evidence
from fxapk.core._m1_static_features import hermes_present
from fxapk.core.models import (
    ADVICE_REVIEW,
    AnalysisConfig,
    Confidence,
    EnrichmentResult,
    Report,
    evidence_source_is_direct,
    has_case_evidence,
)
from fxapk.core.registry import BaseEnricher
from fxapk.report.digest import build_digest
from tests.conftest import FakeContext
from tests.test_hermes_plugin import (
    _REQUIRES_INSTALLED_HERMES,
    _build as _build_hbc,
)

runner = CliRunner()
RN_BUNDLE = "assets/index.android.bundle"
V89 = (Path(__file__).with_name("fixtures") / "hermes_multi" / "v89.hbc").read_bytes()


def _make_zip(path: Path, entries: Sequence[tuple[str, bytes, int | None]]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, ext_attr in entries:
            info = zipfile.ZipInfo(name)
            if ext_attr is not None:
                info.external_attr = ext_attr
            zf.writestr(info, data)
    return path


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _install_fake_hermes_plugin(
    monkeypatch: pytest.MonkeyPatch,
    inspector: Any,
    rich_inspector: Any | None = None,
) -> None:
    fake_mod = types.ModuleType("fxapk_hermes.plugin")
    fake_mod.inspect_local = inspector  # type: ignore[attr-defined]
    if rich_inspector is not None:
        fake_mod.inspect_local_rich = rich_inspector  # type: ignore[attr-defined]

    class _FakePlugin:
        name = "hermes"
        api_version = "1"

        def register_cli(self, parent: Any) -> None:
            del parent

    _FakePlugin.__module__ = "fxapk_hermes.plugin"
    monkeypatch.setitem(sys.modules, "fxapk_hermes.plugin", fake_mod)
    monkeypatch.setattr(
        hermes_bridge,
        "discover_plugins",
        lambda names=None: ([_FakePlugin()], [{"name": "hermes", "status": "ok", "reason": ""}]),
    )
    from fxapk.core import hermes_analysis

    monkeypatch.setattr(
        hermes_analysis,
        "discover_plugins",
        lambda names=None: ([_FakePlugin()], [{"name": "hermes", "status": "ok", "reason": ""}]),
    )


def test_hermes_bridge_no_hbc_members(tmp_path: Path) -> None:
    apk = _make_zip(tmp_path / "sample.apk", [("assets/readme.txt", b"hello", None)])
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))
    assert receipt["status"] == "skipped"
    assert receipt["reason"] == "no_hbc_members"
    assert receipt["provenance"] == "derived-hermes"
    assert receipt["host_only"] is True
    assert receipt["runtime_observed"] is False
    assert receipt["closure_evidence"] is False
    assert receipt["host_candidates"] == []


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
@pytest.mark.parametrize("fault", ["", "unsupported_version", "file_hash_mismatch"])
def test_rn_bundle_reaches_real_worker_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: int, fault: str,
) -> None:
    data = bytearray(V89)
    if fault == "unsupported_version":
        data[8:12] = (999).to_bytes(4, "little")
    elif fault == "file_hash_mismatch":
        data[-1] ^= 1
    apk = tmp_path / "bundle.apk"
    with zipfile.ZipFile(apk, "w", compression=method) as archive:
        archive.writestr(RN_BUNDLE, data)
    before = _sha256(apk)
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")
    read = hermes_bridge.BoundedApkZip.read
    reads: list[str] = []

    def _read(archive: Any, name: str, cap: int) -> bytes:
        reads.append(name)
        return read(archive, name, cap)

    monkeypatch.setattr(hermes_bridge.BoundedApkZip, "read", _read)
    _install_fake_hermes_plugin(monkeypatch, lambda path, **kw: worker.inspect_file(str(path)))
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=before)
    assert reads == [RN_BUNDLE] and _sha256(apk) == before
    assert receipt["member_count"] == 1
    assert receipt["inspected_members"][0]["member"] == RN_BUNDLE
    assert receipt["status"] == ("failed" if fault else "ok")
    assert receipt["reason"] == fault
    if fault:
        assert receipt["host_candidates"] == []
        assert hermes_bridge.build_decode_provenance({"hermes_analysis": receipt}) == []
        view = build_digest({"meta": {"hermes_analysis": receipt}})["hermes_analysis"]
        code = "hbc_unsupported_version" if fault == "unsupported_version" else "hermes_redacted_code"
        assert view["status"] == "failed" and view["reason"] == code
        assert view["coverage_gaps"] == [code] and view["host_candidate_count"] == 0
        assert view["runtime_observed"] is False and view["closure_evidence"] is False
        assert RN_BUNDLE not in repr(view) and receipt["reason"] == fault
    else:
        assert len(receipt["host_candidates"]) == 2
        assert "fixture.test" in receipt["host_candidates"]
        assert "/w0-b" not in repr(receipt)


@pytest.mark.parametrize(("name", "data"), [
    (RN_BUNDLE, b"var demo = 'plain JavaScript';" * 10),
    (RN_BUNDLE, b"prefix" + V89),
    (RN_BUNDLE, V89[:8][::-1] + V89[8:]),
    ("assets/Index.android.bundle", V89),
    ("assets/sub/index.android.bundle", V89),
    ("assets/custom.bundle", V89),
    ("index.android.bundle", V89),
])
def test_no_rn_bundle_name_or_header_guessing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, data: bytes,
) -> None:
    apk = _make_zip(tmp_path / "plain.apk", [(name, data, None)])
    monkeypatch.setattr(hermes_bridge, "discover_plugins", lambda *_: pytest.fail("plugin lookup"))
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))
    assert receipt["status"] == "skipped" and receipt["reason"] == "no_hbc_members"
    assert receipt["member_count"] == 0 and not receipt["coverage_gaps"]


@pytest.mark.parametrize("payload", [V89[:8], V89[:-1], V89 + b"trailing"])
def test_rn_invalid_header_never_inspected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, payload: bytes,
) -> None:
    apk = _make_zip(tmp_path / "bad.apk", [(RN_BUNDLE, payload, None)])
    monkeypatch.setattr(hermes_bridge, "discover_plugins", lambda *_: pytest.fail("plugin lookup"))
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))
    assert receipt["status"] == "failed" and receipt["reason"] == "hbc_bundle_invalid_header"
    assert receipt["inspected_members"] == [] and not receipt["host_candidates"]


@pytest.mark.parametrize(("fault", "reason"), [
    ("local_name", "archive_local_header_invalid"),
    ("crc", "apk_zip_crc_mismatch"),
    ("deflate", "archive_decode_failed"),
])
def test_damaged_rn_zip_never_reaches_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str, reason: str,
) -> None:
    apk = tmp_path / "damaged.apk"
    method = zipfile.ZIP_DEFLATED if fault == "deflate" else zipfile.ZIP_STORED
    with zipfile.ZipFile(apk, "w", compression=method) as archive:
        archive.writestr(RN_BUNDLE, V89)
    raw = bytearray(apk.read_bytes())
    start = 30 + len(RN_BUNDLE)
    if fault == "local_name":
        raw[30] ^= 1
    elif fault == "deflate":
        raw[start] |= 6  # Reserved deflate block type.
    else:
        raw[start] ^= 1
    apk.write_bytes(raw)
    monkeypatch.setattr(hermes_bridge, "discover_plugins", lambda *_: pytest.fail("plugin lookup"))
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))
    assert receipt["status"] == "failed" and receipt["reason"] == reason
    assert not receipt["inspected_members"] and not receipt["host_candidates"]


def test_plain_js_does_not_change_explicit_hbc_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = ("assets/z.hbc", V89, None)
    plain = (RN_BUNDLE, b"var sample = 5;", None)
    _install_fake_hermes_plugin(
        monkeypatch, lambda *a, **kw: {"status": "ok", "endpoint_candidates": []},
    )
    receipts = []
    for members in ([entry], [plain, entry]):
        apk = _make_zip(tmp_path / "mixed.apk", members)
        receipts.append(hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk)))
    assert receipts[0] == receipts[1] and receipts[0]["status"] == "ok"


@pytest.mark.parametrize(("limit", "cap", "reason"), [
    ("MAX_HBC_MEMBERS", 1, "hbc_member_limit_exceeded"),
    ("MAX_HBC_MEMBER_BYTES", len(V89) - 1, "hbc_member_oversize"),
    ("MAX_HBC_TOTAL_BYTES", len(V89), "hbc_total_budget_exceeded"),
])
def test_rn_bundle_shares_budget_without_displacing_hbc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, cap: int, reason: str,
) -> None:
    apk = _make_zip(tmp_path / "mix.apk", [
        (RN_BUNDLE, V89, None), ("assets/z.HBC", b"legacy", None),
    ])
    monkeypatch.setattr(hermes_bridge, limit, cap)
    read = hermes_bridge.BoundedApkZip.read

    def _read(archive: Any, name: str, cap: int) -> bytes:
        assert name == "assets/z.HBC"
        return read(archive, name, cap)

    monkeypatch.setattr(hermes_bridge.BoundedApkZip, "read", _read)
    _install_fake_hermes_plugin(monkeypatch, lambda *a, **kw: {"status": "ok", "endpoint_candidates": []})
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))
    assert receipt["status"] == "partial" and receipt["member_count"] == 2
    assert receipt["inspected_members"][0]["member"] == "assets/z.HBC"
    assert receipt["skipped_members"] == [RN_BUNDLE] and receipt["coverage_gaps"] == [reason]


def test_hermes_bridge_missing_plugin_is_safe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apk = _make_zip(tmp_path / "sample.apk", [("assets/index.android.hbc", b"\x00" * 32, None)])
    monkeypatch.setattr(hermes_bridge, "discover_plugins", lambda names=None: ([], []))
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))
    assert receipt["status"] == "unavailable"
    assert receipt["reason"] == "hermes_plugin_unavailable"
    assert receipt["member_count"] == 1
    assert receipt["host_candidates"] == []
    assert receipt["runtime_observed"] is False
    assert receipt["closure_evidence"] is False


def test_hermes_bridge_success_and_digest_projection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apk = _make_zip(
        tmp_path / "sample.apk",
        [("assets/index.android.hbc", b"synthetic-hbc-bytes", None)],
    )
    seen_paths: list[Path] = []

    def _fake_inspect(path: Path, *, timeout: int = 30) -> dict[str, Any]:
        del timeout
        seen_paths.append(path)
        assert path.is_file()
        assert path.parent != apk.parent
        return {
            "status": "ok",
            "coverage_gap": None,
            "endpoint_candidates": ["api.example.invalid", "192.0.2.10"],
        }

    _install_fake_hermes_plugin(monkeypatch, _fake_inspect)
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))

    assert receipt["status"] == "ok"
    assert receipt["provenance"] == "derived-hermes"
    assert receipt["host_only"] is True
    assert receipt["runtime_observed"] is False
    assert receipt["closure_evidence"] is False
    assert receipt["host_candidates"] == ["192.0.2.10", "api.example.invalid"]
    from fxapk.core.visibility import with_hermes_coverage

    assert with_hermes_coverage({}, receipt) == {
        "supplemental": {"hermes": {"visibility": "complete"}},
    }
    assert len(seen_paths) == 1
    assert not seen_paths[0].exists()  # temp scratch directory cleaned up

    digest = build_digest({
        "package_name": "com.example.synthetic",
        "meta": {"hermes_analysis": receipt},
        "endpoints": [],
        "leads": [],
        "findings": [],
    })
    assert digest["hermes_analysis"] == {
        "status": "ok",
        "reason": "",
        "provenance": "derived-hermes",
        "host_only": True,
        "runtime_observed": False,
        "closure_evidence": False,
        "member_count": 1,
        "inspected_count": 1,
        "skipped_count": 0,
        "host_candidate_count": 2,
        "coverage_gaps": [],
    }
    assert "host_candidates" not in digest["hermes_analysis"]
    assert "inspected_members" not in digest["hermes_analysis"]
    assert "skipped_members" not in digest["hermes_analysis"]


def test_hermes_bridge_sha256_mismatch_or_missing_never_invokes_inspector(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apk = _make_zip(
        tmp_path / "sample.apk",
        [("assets/index.android.hbc", b"synthetic-hbc-bytes", None)],
    )
    called = False

    def _fail_if_called(path: Path, *, timeout: int = 30) -> dict[str, Any]:
        nonlocal called
        del path, timeout
        called = True
        raise AssertionError("inspector must not be invoked on missing or mismatched sha256")

    _install_fake_hermes_plugin(monkeypatch, _fail_if_called)

    missing_receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=None)
    assert missing_receipt["status"] == "failed"
    assert missing_receipt["reason"] == "sample_sha256_missing_or_invalid"
    assert missing_receipt["coverage_gaps"] == ["sample_sha256_missing_or_invalid"]
    assert missing_receipt["host_candidates"] == []

    wrong_sha = "0" * 64 if _sha256(apk) != "0" * 64 else "f" * 64
    mismatch_receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=wrong_sha)
    assert mismatch_receipt["status"] == "failed"
    assert mismatch_receipt["reason"] == "sample_sha256_mismatch"
    assert mismatch_receipt["coverage_gaps"] == ["sample_sha256_mismatch"]
    assert mismatch_receipt["host_candidates"] == []
    assert called is False


@pytest.mark.parametrize(
    ("entries", "expected_reason"),
    [
        (
            [
                ("assets/index.hbc", b"a", None),
                ("assets/index.hbc", b"b", None),
            ],
            "apk_zip_duplicate_member",
        ),
        (
            [(RN_BUNDLE, V89, None), (RN_BUNDLE, b"plain", None)],
            "apk_zip_duplicate_member",
        ),
        (
            [(RN_BUNDLE, V89, None), ("assets/Index.android.bundle", V89, None)],
            "apk_zip_duplicate_member",
        ),
        (
            [(RN_BUNDLE, V89, None), (RN_BUNDLE + "/child", b"x", None)],
            "apk_zip_path_collision",
        ),
        (
            [("../escape.hbc", b"a", None)],
            "archive_member_path_invalid",
        ),
        (
            [("assets/link.hbc", b"target", (stat.S_IFLNK | 0o777) << 16)],
            "apk_zip_unsupported_member_type",
        ),
    ],
)
def test_hermes_bridge_rejects_unsafe_zip_members(
    tmp_path: Path,
    entries: list[tuple[str, bytes, int | None]],
    expected_reason: str,
) -> None:
    apk = _make_zip(tmp_path / "unsafe.apk", entries)
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))
    assert receipt["status"] == "failed"
    assert receipt["reason"] == expected_reason
    assert receipt["host_candidates"] == []


def test_hermes_bridge_bounds_member_count_and_size(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(hermes_bridge, "MAX_HBC_MEMBERS", 2)
    monkeypatch.setattr(hermes_bridge, "MAX_HBC_MEMBER_BYTES", 16)
    apk = _make_zip(
        tmp_path / "bounded.apk",
        [
            ("assets/a.hbc", b"0123456789", None),
            ("assets/b.hbc", b"0123456789abcdef0", None),  # oversize (>16)
            ("assets/c.hbc", b"0123456789", None),
            ("assets/d.hbc", b"0123456789", None),  # over member cap
        ],
    )

    def _fake_inspect(path: Path, *, timeout: int = 30) -> dict[str, Any]:
        del path, timeout
        return {
            "status": "ok",
            "coverage_gap": None,
            "endpoint_candidates": ["cdn.example.invalid"],
        }

    _install_fake_hermes_plugin(monkeypatch, _fake_inspect)
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))
    assert receipt["status"] == "partial"
    assert receipt["member_count"] == 4
    assert len(receipt["inspected_members"]) == 2
    assert "hbc_member_oversize" in receipt["coverage_gaps"]
    assert "hbc_member_limit_exceeded" in receipt["coverage_gaps"]
    assert receipt["host_candidates"] == ["cdn.example.invalid"]


def test_cli_hermes_allows_online_and_gates_explicit_dynamic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    apk = _make_zip(tmp_path / "sample.apk", [("assets/index.hbc", V89, None)])
    apk_sha256 = _sha256(apk)

    class _FakeCtx:
        package_name = "com.example.synthetic"
        sample_sha256 = apk_sha256
        main_dex_report: dict[str, Any] = {}
        extra_dex_report = None

    seen_cfgs: list[AnalysisConfig] = []
    from fxapk.core import pipeline

    monkeypatch.setattr(cli, "load_apk", lambda *args, **kwargs: _FakeCtx())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(
        pipeline,
        "run",
        lambda ctx, cfg: (
            seen_cfgs.append(cfg)
            or Report(
                package_name=ctx.package_name,
                meta={"stage_status": [{"name": "hermes", "status": "ran"}]},
                leads=[],
                endpoints=[],
                findings=[],
                analyzer_status=[],
            )
        ),
    )

    # Default --online + --hermes auto is allowed because worker is offline python -I.
    res_online = runner.invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--online",
            "--no-companion",
            "--fmt",
            "json",
            "--hermes",
            "auto",
            "--out",
            str(tmp_path / "out1"),
        ],
    )
    assert res_online.exit_code == 0, res_online.output
    assert seen_cfgs[-1].online is True and seen_cfgs[-1].hermes == "auto"

    # Explicit --hermes auto with --dynamic now preserves hermes="auto" for static phase.
    res_dynamic_explicit = runner.invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--offline",
            "--dynamic",
            "--no-companion",
            "--fmt",
            "json",
            "--hermes",
            "auto",
            "--out",
            str(tmp_path / "out2"),
        ],
    )
    assert res_dynamic_explicit.exit_code == 0, res_dynamic_explicit.output
    assert seen_cfgs[-1].hermes == "auto"

    # Simulate Typer 0.27 bundled Click where ParameterSource is a distinct enum class
    # (not external click.core.ParameterSource) and external click context is absent.
    from enum import Enum

    class _BundledSource(Enum):
        COMMANDLINE = 2

    class _BundledCtx:
        def get_parameter_source(self, name: str) -> Any:
            return _BundledSource.COMMANDLINE if name == "hermes" else None

    cli.analyze(
        apk=apk,
        online=False,
        out=str(tmp_path / "out_bundled"),
        fmt="json",
        extra_dex="",
        jadx_cache_root=None,
        jadx_baseline_index=None,
        dynamic=True,
        mode="passive",
        enrich_max_targets=50,
        enrich_static_ip_max_targets=20,
        enrichment_dry_run=False,
        deep_enrich=None,
        web_supplement=None,
        strict=False,
        flutter="auto",
        flutter_toolchain=None,
        flutter_timeout=300,
        hermes="auto",
        with_offline_artifacts=False,
        no_companion=True,
        typer_ctx=_BundledCtx(),  # type: ignore[arg-type]
    )
    assert seen_cfgs[-1].hermes == "auto"

    # --dynamic + --hermes required is accepted by CLI and enforces the required status gate (exit 4).
    with monkeypatch.context() as failed_hermes:
        failed_hermes.setattr(
            hermes_bridge,
            "run_offline_hermes_analysis",
            lambda *args, **kwargs: hermes_bridge._base_receipt(
                status="failed",
                reason="unsupported_version",
                coverage_gaps=["unsupported_version"],
            ),
        )
        res_dynamic_required = runner.invoke(
            cli.app,
            [
                "analyze",
                str(apk),
                "--offline",
                "--dynamic",
                "--no-companion",
                "--fmt",
                "json",
                "--hermes",
                "required",
                "--out",
                str(tmp_path / "out3"),
            ],
        )
    assert res_dynamic_required.exit_code == 4
    assert seen_cfgs[-1].hermes == "required"
    kept_reports = sorted((tmp_path / "out3").glob("*.json"))
    assert kept_reports
    kept_meta = json.loads(kept_reports[0].read_text(encoding="utf-8"))["meta"]
    assert kept_meta["hermes_analysis"]["status"] == "failed"

    # Implicit default --hermes with --dynamic preserves hermes="auto".
    res_dynamic_default = runner.invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--offline",
            "--dynamic",
            "--no-companion",
            "--fmt",
            "json",
            "--out",
            str(tmp_path / "out4"),
        ],
    )
    assert res_dynamic_default.exit_code == 0, res_dynamic_default.output
    assert seen_cfgs[-1].hermes == "auto"


@_REQUIRES_INSTALLED_HERMES
def test_cli_hermes_required_with_dynamic_passes_when_plugin_analysis_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    apk = _make_zip(tmp_path / "sample.apk", [("assets/index.hbc", V89, None)])
    apk_sha256 = _sha256(apk)

    class _FakeCtx:
        package_name = "com.example.synthetic"
        sample_sha256 = apk_sha256
        main_dex_report: dict[str, Any] = {}
        extra_dex_report = None

    seen_cfgs: list[AnalysisConfig] = []
    from fxapk.core import pipeline

    monkeypatch.setattr(cli, "load_apk", lambda *args, **kwargs: _FakeCtx())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(
        pipeline,
        "run",
        lambda ctx, cfg: (
            seen_cfgs.append(cfg)
            or Report(
                package_name=ctx.package_name,
                meta={"stage_status": [{"name": "hermes", "status": "ran"}]},
                leads=[],
                endpoints=[],
                findings=[],
                analyzer_status=[],
            )
        ),
    )

    res = runner.invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--offline",
            "--dynamic",
            "--no-companion",
            "--fmt",
            "json",
            "--hermes",
            "required",
            "--out",
            str(tmp_path / "out_ok"),
        ],
    )
    assert res.exit_code == 0, res.output
    assert seen_cfgs[-1].hermes == "required"
    reports = sorted((tmp_path / "out_ok").glob("*.json"))
    assert reports
    meta = json.loads(reports[0].read_text(encoding="utf-8"))["meta"]
    assert meta["hermes_analysis"]["status"] == "ok"


def test_cli_hermes_required_exits_4_and_retains_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apk = _make_zip(tmp_path / "sample.apk", [("assets/index.hbc", b"abc", None)])
    out_dir = tmp_path / "out"
    apk_sha256 = _sha256(apk)

    class _FakeCtx:
        package_name = "com.example.synthetic"
        sample_sha256 = apk_sha256
        main_dex_report: dict[str, Any] = {}
        extra_dex_report = None

    monkeypatch.setattr(cli, "load_apk", lambda *args, **kwargs: _FakeCtx())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)

    from fxapk.core import pipeline

    monkeypatch.setattr(
        pipeline,
        "run",
        lambda ctx, cfg: Report(
            package_name=ctx.package_name,
            meta={},
            leads=[],
            endpoints=[],
            findings=[],
            analyzer_status=[],
        ),
    )
    monkeypatch.setattr(hermes_bridge, "discover_plugins", lambda names=None: ([], []))

    result = runner.invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--offline",
            "--no-companion",
            "--fmt",
            "json",
            "--hermes",
            "required",
            "--out",
            str(out_dir),
        ],
    )
    assert result.exit_code == 4
    assert (out_dir / "sample.json").is_file()


def test_rn_version_diagnostic_rejects_unbound_mixed_and_spoofed_failures() -> None:
    code = "unsupported_version"
    row = {"member": RN_BUNDLE, "status": "failed", "coverage_gap": code, "candidate_count": 0}
    raw = hermes_bridge._base_receipt(
        status="failed", reason=code, member_count=1, inspected_members=[row], coverage_gaps=[code],
    )
    for change in (
        {"provenance": "unity_il2cpp"}, {"host_only": 1}, {"runtime_observed": 0},
        {"closure_evidence": 0}, {"status": "ok"}, {"status": "partial"},
        {"host_candidates": ["unknown"]}, {"skipped_members": [RN_BUNDLE]},
        {"member_count": True}, {"member_count": 2}, {"inspected_members": []},
        {"inspected_members": [row, row]}, {"coverage_gaps": [code, "custom"]},
        {"reason": "hbc_unsupported_version"}, {"reason": "unsupported_version_custom"},
        *({"inspected_members": [row | fields]} for fields in (
            {"member": "other.hbc"}, {"candidate_count": False}, {"candidate_count": 1},
            {"status": "ok"}, {"coverage_gap": "custom"}, {"version": 999},
        )),
    ):
        view = hermes_bridge.project_hermes_for_digest(raw | change)
        assert view is not None and view["reason"] == "hermes_redacted_code"
        assert view["coverage_gaps"] == ["hermes_redacted_code"]
    assert "hermes_analysis" not in build_digest({"meta": {"unity_il2cpp": raw}})


def test_hermes_digest_projection_excludes_spoofed_literals_and_bounds_counts() -> None:
    fake_domain = "spoofed.example.invalid"
    doc_ip = "198.51.100.42"
    spoofed_member = "assets/secret.example.invalid.hbc"

    projected = hermes_bridge.project_hermes_for_digest({
        "status": "partial",
        "reason": fake_domain,
        "member_count": hermes_bridge.MAX_APK_MEMBERS + 50,
        "inspected_members": [{"member": spoofed_member}] * (hermes_bridge.MAX_HBC_MEMBERS + 5),
        "skipped_members": [spoofed_member] * (hermes_bridge.MAX_SKIPPED_MEMBERS + 5),
        "host_candidates": [fake_domain, doc_ip] * (hermes_bridge.MAX_HOST_CANDIDATES + 5),
        "coverage_gaps": [
            fake_domain,
            doc_ip,
            "hbc_member_oversize",
            *(["unknown_custom_code"] * (hermes_bridge.MAX_COVERAGE_GAPS + 10)),
        ],
    })
    assert projected is not None
    assert projected["status"] == "partial"
    assert projected["reason"] == "hermes_redacted_code"
    assert projected["coverage_gaps"] == ["hermes_redacted_code", "hbc_member_oversize"]
    assert projected["member_count"] == hermes_bridge.MAX_APK_MEMBERS
    assert projected["inspected_count"] == hermes_bridge.MAX_HBC_MEMBERS
    assert projected["skipped_count"] == hermes_bridge.MAX_SKIPPED_MEMBERS
    assert projected["host_candidate_count"] == hermes_bridge.MAX_HOST_CANDIDATES

    rendered = repr(projected)
    assert fake_domain not in rendered
    assert doc_ip not in rendered
    assert spoofed_member not in rendered


@pytest.mark.parametrize("member", ["assets/name.example.invalid.hbc", RN_BUNDLE])
@pytest.mark.parametrize("mode", [None, "off", "auto", "required"])
def test_cli_decode_provenance_points_only_at_verified_receipts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str | None,
    member: str,
) -> None:
    apk = _make_zip(tmp_path / "sample.apk", [(member, V89, None)])
    out_dir = tmp_path / "out"
    apk_sha256 = _sha256(apk)
    inspected = []

    class _FakeCtx:
        package_name = "com.example.synthetic"
        sample_sha256 = apk_sha256
        main_dex_report: dict[str, Any] = {}
        extra_dex_report = None

    def _inspect(path: Path, *, timeout: int) -> dict[str, Any]:
        inspected.append(path)
        assert timeout > 0
        return {"status": "ok", "endpoint_candidates": ["name.example.invalid"]}

    monkeypatch.setattr(cli, "load_apk", lambda *args, **kwargs: _FakeCtx())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    from fxapk.core import pipeline

    monkeypatch.setattr(
        pipeline, "run",
        lambda ctx, cfg: Report(
            package_name=ctx.package_name,
            meta={"unity_il2cpp": {"basis": "derived_static", "status": "parsed", "literal_count": 1}},
            leads=[], endpoints=[], findings=[], analyzer_status=[],
        ),
    )
    _install_fake_hermes_plugin(monkeypatch, _inspect)
    args = ["analyze", str(apk), "--offline", "--no-companion", "--fmt", "json", "--out", str(out_dir)]
    if mode is not None:
        args.extend(["--hermes", mode])
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    report = json.loads((out_dir / "sample.json").read_text(encoding="utf-8"))
    meta = report["meta"]
    if mode == "off":
        assert not inspected
        assert "hermes_analysis" not in meta
        assert "decode_provenance" not in meta
        return

    assert len(inspected) == 1
    assert meta["hermes_analysis"]["inspected_members"][0]["member"] == member
    assert not report["endpoints"]
    provenance = meta["decode_provenance"]
    assert provenance == [
        {"framework": "hermes", "json_pointer": "/meta/hermes_analysis/inspected_members/0/status"},
        {"framework": "unity_il2cpp", "json_pointer": "/meta/unity_il2cpp/status"},
    ]
    for record, expected in zip(provenance, ("ok", "parsed"), strict=True):
        value = report
        for part in record["json_pointer"].split("/")[1:]:
            value = value[int(part)] if isinstance(value, list) else value[part]
        assert value == expected


def test_hermes_unhashable_status_yields_failure_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    apk = _make_zip(tmp_path / "sample.apk", [("assets/index.hbc", b"abc", None)])
    _install_fake_hermes_plugin(
        monkeypatch, lambda *args, **kwargs: {"status": [], "endpoint_candidates": []},
    )
    receipt = hermes_bridge.run_offline_hermes_analysis(apk, expected_sha256=_sha256(apk))
    assert receipt["status"] == "failed"
    assert receipt["reason"] == "inspector_unexpected_shape"
    assert hermes_bridge.build_decode_provenance({"hermes_analysis": receipt}) == []


@pytest.mark.parametrize(
    ("scenario", "exit_code", "hermes_status", "expected_frameworks"),
    [
        ("input_changed", 4, "failed", []),
        ("partial_auto", 0, "partial", ["hermes", "unity_il2cpp"]),
        ("partial_required", 4, "partial", ["hermes", "unity_il2cpp"]),
        ("unity_only", 0, "skipped", ["unity_il2cpp"]),
        ("fingerprint_error", 0, "failed", []),
        ("no_snapshot", 0, "ok", []),
    ],
)
def test_cli_decode_provenance_identity_and_partial_coverage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    exit_code: int,
    hermes_status: str,
    expected_frameworks: list[str],
) -> None:
    entries: list[tuple[str, bytes, int | None]] = [
        ("assets/plain.txt" if scenario == "unity_only" else "assets/a.hbc", b"a", None),
    ]
    if scenario.startswith("partial"):
        entries.append(("assets/b.hbc", b"b", None))
    apk = _make_zip(tmp_path / "sample.apk", entries)
    out_dir = tmp_path / "out"
    apk_sha256 = _sha256(apk)

    class _FakeCtx:
        package_name = "com.example.synthetic"
        sample_sha256 = "" if scenario == "no_snapshot" else apk_sha256
        main_dex_report: dict[str, Any] = {}
        extra_dex_report = None

    def _pipeline_run(ctx: _FakeCtx, cfg: Any) -> Report:
        del cfg
        if scenario == "input_changed":
            _make_zip(apk, [("assets/a.hbc", b"replacement", None)])
        return Report(
            package_name=ctx.package_name,
            meta={"unity_il2cpp": {"basis": "derived_static", "status": "parsed", "literal_count": 1}},
            leads=[], endpoints=[], findings=[], analyzer_status=[],
        )

    inspected: list[bytes] = []

    def _inspect(path: Path, *, timeout: int) -> dict[str, Any]:
        assert timeout > 0
        data = path.read_bytes()
        inspected.append(data)
        return {"status": "ok" if data == b"a" else "failed", "endpoint_candidates": []}

    from fxapk.core import integrity, pipeline

    def _broken_fingerprint(*args: Any, **kwargs: Any) -> Any:
        raise OSError("synthetic fingerprint read error")

    monkeypatch.setattr(cli, "load_apk", lambda *args, **kwargs: _FakeCtx())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", _pipeline_run)
    if scenario == "fingerprint_error":
        monkeypatch.setattr(integrity, "sample_fingerprint", _broken_fingerprint)
    _install_fake_hermes_plugin(monkeypatch, _inspect)

    mode = "required" if scenario == "partial_required" else "auto"
    result = runner.invoke(cli.app, [
        "analyze", str(apk), "--offline", "--no-companion", "--fmt", "json",
        "--out", str(out_dir), "--hermes", mode,
    ])
    assert result.exit_code == exit_code, result.output
    report = json.loads((out_dir / "sample.json").read_text(encoding="utf-8"))
    meta = report["meta"]
    assert meta["hermes_analysis"]["status"] == hermes_status
    assert not report["endpoints"]
    if not expected_frameworks:
        assert "decode_provenance" not in meta
        if scenario != "no_snapshot":
            assert not inspected
        return
    provenance = meta["decode_provenance"]
    assert [record["framework"] for record in provenance] == expected_frameworks
    if scenario.startswith("partial"):
        assert inspected == [b"a", b"b"]
        assert provenance[0]["json_pointer"] == "/meta/hermes_analysis/inspected_members/0/status"
    else:
        assert not inspected
        assert provenance[0]["json_pointer"] == "/meta/unity_il2cpp/status"


def _in_process_rich_inspector(monkeypatch: pytest.MonkeyPatch) -> Any:
    """In-process rich inspector validated through the real plugin payload validator (CI-safe)."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    real_plugin = importlib.import_module("fxapk_hermes.plugin")
    real_worker = importlib.import_module("fxapk_hermes.worker")

    def _inspect_rich(
        path: Path, *, timeout: int = 30, expected_sha256: str | None = None,
    ) -> dict[str, Any]:
        del timeout
        raw = real_worker.inspect_file_rich(str(path), expected_sha256=expected_sha256)
        return real_plugin._validate_rich_child_payload(json.dumps(raw))

    return real_plugin, _inspect_rich


def test_pipeline_default_hermes_auto_intake_and_online_suppression(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default --hermes auto ingests real HBC v90, never triggers live enrichment."""
    from fxapk.core import pipeline

    bundle_v90 = _build_hbc(
        version=90,
        strings=(
            ("https://api.example.test/v1/order?channel=app&q=中文#frag", True, False),
            ("wss://ws.example.test/push?token=syn_tok", False, False),
            ("CodePush", False, False),
            ("立即充值", True, False),
            ("钱包提现", True, False),
        ),
    )
    apk = _make_zip(
        tmp_path / "rn_v90.apk",
        [
            ("AndroidManifest.xml", b"<manifest package='com.example.rn'/>", None),
            (RN_BUNDLE, bundle_v90, None),
        ],
    )
    apk_sha = _sha256(apk)

    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)

    # Emit one extra host-only candidate alongside real parsed URLs so we also exercise
    # domain/ip Lead admission + online enrichment suppression end-to-end.
    def _rich_with_extra_host(path: Path, *, timeout: int = 30, expected_sha256: str | None = None) -> dict[str, Any]:
        result = in_proc_rich(path, timeout=timeout, expected_sha256=expected_sha256)
        assert result["status"] == "ok"
        updated_members = [
            {**row, "host_count": row["host_count"] + 2} if row["member"] == RN_BUNDLE else row
            for row in result["member_results"]
        ]
        return {
            **result,
            "member_results": updated_members,
            "endpoint_candidates": [*result["endpoint_candidates"], "host-only.example.test", "198.51.100.77"],
            "host_candidates": [
                *result["host_candidates"],
                {"host": "host-only.example.test", "member": RN_BUNDLE},
                {"host": "198.51.100.77", "member": RN_BUNDLE},
            ],
        }

    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, _rich_with_extra_host)

    enriched_values: list[str] = []

    class _SpyEnricher(BaseEnricher):
        name = "spy_enrich"
        applies_to = ["domain", "ip"]

        def enrich(self, endpoint: Any) -> EnrichmentResult:
            enriched_values.append(endpoint.value)
            return EnrichmentResult(provider=self.name, ok=True, data={"hit": True})

    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [_SpyEnricher()])

    ctx = FakeContext(
        package_name="com.example.rn",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.rn"><application/></manifest>',
        apk_path=str(apk),
    )
    ctx.sample_sha256 = apk_sha

    cfg = AnalysisConfig(online=True, out_dir=str(tmp_path / "out"))
    assert cfg.hermes == "auto"
    report = pipeline.run(ctx, cfg)

    # Zero live enrichment calls for derived-hermes endpoints!
    assert enriched_values == []

    hermes_meta = report.meta["hermes_analysis"]
    assert hermes_meta["status"] == "ok"
    assert hermes_meta["provenance"] == "derived-hermes"
    assert hermes_meta["host_only"] is True
    assert hermes_meta["endpoint_projection"] == "full_url"
    assert hermes_meta["query_stripped"] is False
    assert hermes_meta["runtime_observed"] is False
    assert hermes_meta["closure_evidence"] is False
    assert hermes_meta["bytecode_versions"] == [90]
    assert hermes_meta["url_candidate_count"] == 2
    assert hermes_meta["endpoint_candidate_count"] == 4
    assert {"CodePush", "立即充值", "钱包提现"} <= set(hermes_meta["feature_candidates"])
    assert hermes_present(hermes_meta) is True

    # Digest projection remains counts + allowlisted coverage_gaps only (never raw URLs/queries!)
    from fxapk.report import json as report_json

    digest = build_digest(report_json.to_dict(report))
    digest_hermes_json = json.dumps(digest["hermes_analysis"], ensure_ascii=False)
    assert "channel=app" not in digest_hermes_json
    assert "syn_tok" not in digest_hermes_json
    assert "api.example.test" not in digest_hermes_json

    # Coverage lattice join via visibility.with_hermes_coverage
    assert report.meta["visibility"]["supplemental"]["hermes"] == {"visibility": "complete"}

    # Decode provenance points to verified Hermes member receipt
    assert {
        "framework": "hermes",
        "json_pointer": "/meta/hermes_analysis/inspected_members/0/status",
    } in report.meta["decode_provenance"]

    # Endpoints emitted with full URL + companion domain/ip non-direct derived-hermes evidence
    by_val = {ep.value: ep for ep in report.endpoints}
    assert "https://api.example.test/v1/order?channel=app&q=中文" in by_val
    assert "wss://ws.example.test/push?token=syn_tok" in by_val
    assert "api.example.test" in by_val and by_val["api.example.test"].kind == "domain"
    assert "ws.example.test" in by_val and by_val["ws.example.test"].kind == "domain"
    assert "host-only.example.test" in by_val
    assert "198.51.100.77" in by_val

    for val in (
        "https://api.example.test/v1/order?channel=app&q=中文",
        "api.example.test",
        "ws.example.test",
        "host-only.example.test",
        "198.51.100.77",
    ):
        ep = by_val[val]
        ev = ep.evidences[0]
        assert ev.source == "derived-hermes"
        assert ev.reachability == "unknown"
        assert ev.provenance["runtime_observed"] is False
        assert ev.provenance["apk_sha256"] == apk_sha
        assert evidence_source_is_direct(ev.source) is False
        assert has_case_evidence(ep.evidences) is False
        assert evaluate_evidence(ev, "passive_enrichment").state == "review"
        assert evaluate_evidence(ev, "closure_candidate").state == "review"
        assert evaluate_evidence(ev, "lead_priority").state == "review"

    # Companion & host-only Domain/IP leads derived solely from derived-hermes stay review/LOW/non-C2
    for val in ("api.example.test", "ws.example.test", "host-only.example.test", "198.51.100.77"):
        lead = next(item for item in report.leads if item.value == val)
        assert lead.advice == ADVICE_REVIEW
        assert lead.confidence is Confidence.LOW
        assert lead.is_c2 is False
        assert lead.is_runtime_seen is False
        assert lead.is_runtime_contact is False

    # Analyzer status records ran
    assert any(row["name"] == "hermes" and row["status"] == "ran" for row in report.analyzer_status)


def test_pipeline_default_hermes_auto_zero_diff_on_non_hermes_apk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core import pipeline

    apk = _make_zip(
        tmp_path / "plain_js.apk",
        [
            ("AndroidManifest.xml", b"<manifest package='com.example.plain'/>", None),
            (RN_BUNDLE, b"var plainBundle = 'not hermes';", None),
        ],
    )
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())
    ctx = FakeContext(
        package_name="com.example.plain",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.plain"><application/></manifest>',
        apk_path=str(apk),
    )
    ctx.sample_sha256 = _sha256(apk)

    report = pipeline.run(ctx, AnalysisConfig(online=False, out_dir=str(tmp_path / "out")))
    assert "hermes_analysis" not in report.meta
    assert "decode_provenance" not in report.meta
    assert "supplemental" not in report.meta["visibility"]
    assert all(row["name"] != "hermes" for row in report.analyzer_status)


def test_pipeline_hermes_off_and_required_failure_semantics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core import pipeline
    from fxapk.report import json as report_json

    bundle_v100 = _build_hbc(version=100)
    apk = _make_zip(tmp_path / "v100.apk", [(RN_BUNDLE, bundle_v100, None)])
    apk_sha = _sha256(apk)
    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, in_proc_rich)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    ctx = FakeContext(
        package_name="com.example.v100",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.v100"><application/></manifest>',
        apk_path=str(apk),
    )
    ctx.sample_sha256 = apk_sha

    off_report = pipeline.run(ctx, AnalysisConfig(online=False, hermes="off", out_dir=str(tmp_path / "off")))
    assert "hermes_analysis" not in off_report.meta
    assert all(row["name"] != "hermes" for row in off_report.analyzer_status)

    req_report = pipeline.run(ctx, AnalysisConfig(online=False, hermes="required", out_dir=str(tmp_path / "req")))
    assert req_report.meta["hermes_analysis"]["status"] == "failed"
    assert req_report.meta["hermes_analysis"]["reason"] == "unsupported_version"
    assert req_report.meta["hermes_analysis"]["member_count"] == 1
    assert req_report.meta["hermes_analysis"]["inspected_members"][0]["member"] == RN_BUNDLE
    assert req_report.meta["visibility"]["supplemental"]["hermes"] == {"visibility": "failed"}
    assert any(row["name"] == "hermes" and row["status"] == "error" for row in req_report.analyzer_status)

    # Finding 12: fxapk-hermes/2 unsupported-version failure must project to hbc_unsupported_version in digest!
    digest = build_digest(report_json.to_dict(req_report))
    assert digest["hermes_analysis"]["reason"] == "hbc_unsupported_version"
    assert digest["hermes_analysis"]["coverage_gaps"] == ["hbc_unsupported_version"]

    # Tampered v2 receipt (e.g. boolean count or extra key) must stay redacted!
    bad_v2 = dict(req_report.meta["hermes_analysis"])
    bad_v2["url_candidate_count"] = False
    projected_bad = hermes_bridge.project_hermes_for_digest(bad_v2)
    assert projected_bad is not None and projected_bad["reason"] == "hermes_redacted_code"


@_REQUIRES_INSTALLED_HERMES
def test_pipeline_default_hermes_auto_real_isolated_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core import pipeline

    bundle_v90 = _build_hbc(
        version=90,
        strings=(("https://api.example.test/v1/live", False, False), ("CodePush", False, False)),
    )
    apk = _make_zip(tmp_path / "rn_live.apk", [(RN_BUNDLE, bundle_v90, None)])
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    real_plugin = importlib.import_module("fxapk_hermes.plugin")
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, real_plugin.inspect_local_rich)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    ctx = FakeContext(
        package_name="com.example.rnlive",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.rnlive"><application/></manifest>',
        apk_path=str(apk),
    )
    ctx.sample_sha256 = _sha256(apk)
    report = pipeline.run(ctx, AnalysisConfig(online=False, out_dir=str(tmp_path / "out")))
    assert report.meta["hermes_analysis"]["status"] == "ok"
    assert any(ep.value == "https://api.example.test/v1/live" for ep in report.endpoints)


@pytest.mark.parametrize(
    ("key", "value"),
    [("hermes", "bad"), ("hermes", []), ("hermes_timeout", True), ("hermes_timeout", 0), ("hermes_timeout", 301)],
)
def test_parser_bridge_validates_hermes_config(key: str, value: Any) -> None:
    from fxapk.core.parser_worker import _config_from_request

    config = asdict(AnalysisConfig())
    assert _config_from_request(config).hermes == "auto"
    config[key] = value
    with pytest.raises(ValueError, match="parser_invalid_request"):
        _config_from_request(config)


@pytest.mark.parametrize("member_name", [RN_BUNDLE, "assets/extra.hbc"])
def test_apk_has_hermes_member_encrypted_zip_and_runtime_error_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    member_name: str,
) -> None:
    from fxapk.core.hermes_analysis import apk_has_hermes_member

    enc_apk = tmp_path / "encrypted.apk"
    with zipfile.ZipFile(enc_apk, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(member_name, V89)
    raw = bytearray(enc_apk.read_bytes())
    raw[6] |= 0x01
    cd_pos = raw.index(b"PK\x01\x02")
    raw[cd_pos + 8] |= 0x01
    enc_apk.write_bytes(bytes(raw))

    assert apk_has_hermes_member(enc_apk) is False

    normal_apk = _make_zip(tmp_path / "normal.apk", [(RN_BUNDLE, V89, None)])

    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("simulated encrypted member error")

    monkeypatch.setattr(
        "fxapk.core.hermes_analysis._peek_member_magic_bounded", _boom
    )
    assert apk_has_hermes_member(normal_apk) is False


def test_hermes_precheck_bounds_directory_before_zipfile_and_skips_when_plugin_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 3: precheck enforces EOCD directory budget BEFORE constructing ZipFile."""
    from fxapk.core import hermes_analysis

    apk = _make_zip(
        tmp_path / "many.apk",
        [
            ("assets/a.txt", b"1", None),
            ("assets/b.txt", b"2", None),
            ("assets/c.txt", b"3", None),
        ],
    )
    monkeypatch.setattr(hermes_analysis, "MAX_APK_MEMBERS", 1)

    def _forbid_zipfile(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("ZipFile must not be constructed before directory budget preflight")

    monkeypatch.setattr(hermes_analysis.zipfile, "ZipFile", _forbid_zipfile)
    assert hermes_analysis.apk_has_hermes_member(apk) is False

    # In mode == "auto", when plugin is not installed, run_hermes_stage must not inspect the APK.
    monkeypatch.setattr(hermes_analysis, "discover_plugins", lambda names=None: ([], []))
    called = False

    def _forbid_precheck(path: Path) -> bool:
        nonlocal called
        called = True
        return True

    monkeypatch.setattr(hermes_analysis, "apk_has_hermes_member", _forbid_precheck)
    state = types.SimpleNamespace(
        config=AnalysisConfig(hermes="auto"),
        platform="android",
        ctx=types.SimpleNamespace(apk_path=str(apk), sample_sha256=_sha256(apk), main_dex_report={}),
        meta={},
        endpoints=[],
        analyzer_status=[],
    )
    hermes_analysis.run_hermes_stage(state)
    assert called is False
    assert "hermes_analysis" not in state.meta


def test_pipeline_hermes_host_attribution_after_url_cap_and_empty_member_zero_count(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 5: hosts beyond 256-URL cap cite their actual member; empty member has 0 count."""
    from fxapk.core import pipeline

    empty_hbc = _build_hbc(version=90, strings=(("CodePush", False, False),))
    many_urls = tuple((f"https://h{i:03d}.example.test/api", False, False) for i in range(260))
    busy_hbc = _build_hbc(version=97, strings=many_urls)
    apk = _make_zip(
        tmp_path / "two_members.apk",
        [
            ("assets/01_empty.hbc", empty_hbc, None),
            ("assets/02_busy.hbc", busy_hbc, None),
        ],
    )
    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, in_proc_rich)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    ctx = FakeContext(
        package_name="com.example.twomembers",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.twomembers"><application/></manifest>',
        apk_path=str(apk),
    )
    ctx.sample_sha256 = _sha256(apk)
    report = pipeline.run(ctx, AnalysisConfig(online=False, out_dir=str(tmp_path / "out")))

    meta = report.meta["hermes_analysis"]
    assert meta["status"] == "partial"
    assert "url_candidates_truncated" in meta["coverage_gaps"]
    by_member = {row["member"]: row for row in meta["inspected_members"]}
    assert by_member["assets/01_empty.hbc"]["candidate_count"] == 0
    assert by_member["assets/01_empty.hbc"]["url_count"] == 0
    assert by_member["assets/02_busy.hbc"]["candidate_count"] == 260
    assert by_member["assets/02_busy.hbc"]["url_count"] == 256

    by_val = {ep.value: ep for ep in report.endpoints}
    for idx in range(256, 260):
        host = f"h{idx:03d}.example.test"
        assert host in by_val
        assert by_val[host].evidences[0].location == "hermes:assets/02_busy.hbc"


def test_cli_retains_framework_provenance_and_reconciles_visibility_on_identity_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Findings 7 & 10: real-pipeline non-Hermes provenance + identity-change visibility downgrade."""
    from fxapk.core import pipeline

    # Case 1 (Finding 7): real pipeline records stage_status [{"name": "hermes", "status": "ran"}]
    # on a non-Hermes APK containing Unity + hybrid receipts.
    plain_apk = _make_zip(tmp_path / "plain_unity.apk", [("assets/plain.txt", b"hello", None)])
    plain_sha = _sha256(plain_apk)

    class _PlainCtx:
        package_name = "com.example.unityhybrid"
        sample_sha256 = plain_sha
        main_dex_report: dict[str, Any] = {}
        extra_dex_report = None

    def _run_plain(ctx: Any, cfg: Any) -> Report:
        del cfg
        return Report(
            package_name=ctx.package_name,
            meta={
                "stage_status": [{"name": "hermes", "status": "ran"}],
                "visibility": {"sources": {}},
                "unity_il2cpp": {
                    "basis": "derived_static",
                    "status": "parsed",
                    "literal_count": 2,
                },
                "hybrid_container": {
                    "basis": "derived_static",
                    "observations": [
                        {
                            "framework": "capacitor",
                            "marker": "capacitor_config",
                            "status": "parsed",
                        }
                    ],
                },
            },
            leads=[],
            endpoints=[],
            findings=[],
            analyzer_status=[],
        )

    monkeypatch.setattr(cli, "load_apk", lambda *args, **kwargs: _PlainCtx())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", _run_plain)

    # Implicit default auto: no hermes_analysis, but Unity + hybrid decode_provenance retained!
    out_default = tmp_path / "out_default"
    res_def = runner.invoke(
        cli.app,
        ["analyze", str(plain_apk), "--offline", "--no-companion", "--fmt", "json", "--out", str(out_default)],
    )
    assert res_def.exit_code == 0, res_def.output
    rep_def = json.loads((out_default / "plain_unity.json").read_text(encoding="utf-8"))
    assert "hermes_analysis" not in rep_def["meta"]
    assert {r["framework"] for r in rep_def["meta"]["decode_provenance"]} >= {"unity_il2cpp", "capacitor"}

    # Explicit --hermes auto: preserves skipped receipt AND Unity + hybrid provenance!
    out_explicit = tmp_path / "out_explicit"
    res_exp = runner.invoke(
        cli.app,
        [
            "analyze", str(plain_apk), "--offline", "--no-companion", "--fmt", "json",
            "--hermes", "auto", "--out", str(out_explicit),
        ],
    )
    assert res_exp.exit_code == 0, res_exp.output
    rep_exp = json.loads((out_explicit / "plain_unity.json").read_text(encoding="utf-8"))
    assert rep_exp["meta"]["hermes_analysis"]["status"] == "skipped"
    assert rep_exp["meta"]["hermes_analysis"]["reason"] == "no_hbc_members"
    assert {r["framework"] for r in rep_exp["meta"]["decode_provenance"]} >= {"unity_il2cpp", "capacitor"}

    # Case 2 (Finding 10): APK mutates after pipeline marks hermes visibility complete.
    rn_apk = _make_zip(tmp_path / "mutated_rn.apk", [(RN_BUNDLE, V89, None)])
    rn_sha = _sha256(rn_apk)

    class _RnCtx:
        package_name = "com.example.mutated"
        sample_sha256 = rn_sha
        main_dex_report: dict[str, Any] = {}
        extra_dex_report = None

    def _run_and_mutate(ctx: Any, cfg: Any) -> Report:
        from fxapk.analyzers.classify import _LEAD_VALUE_PREFIX
        from fxapk.core.models import Endpoint, Evidence, Lead, LeadCategory

        del cfg
        _make_zip(rn_apk, [(RN_BUNDLE, b"tampered-after-parse", None)])
        return Report(
            package_name=ctx.package_name,
            meta={
                "stage_status": [{"name": "hermes", "status": "ran"}],
                "hermes_analysis": hermes_bridge._base_receipt(
                    status="ok",
                    reason="",
                    member_count=1,
                    inspected_members=[{
                        "member": RN_BUNDLE,
                        "status": "ok",
                        "coverage_gap": None,
                        "candidate_count": 1,
                    }],
                ),
                "app_classification": {"type": "赌博", "score": 3.5, "signals": []},
                "visibility": {"supplemental": {"hermes": {"visibility": "complete"}}},
                "decode_provenance": [
                    {"framework": "hermes", "json_pointer": "/meta/hermes_analysis/inspected_members/0/status"}
                ],
            },
            leads=[
                Lead(
                    category=LeadCategory.DOMAIN,
                    value="stale-hermes.example.test",
                    source_refs=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
                ),
                Lead(
                    category=LeadCategory.CONFIG_KEY,
                    value=f"{_LEAD_VALUE_PREFIX}：赌博",
                    source_refs=[Evidence(source="derived-hermes", location="app_classification")],
                ),
            ],
            endpoints=[
                Endpoint(
                    value="https://stale-hermes.example.test/bet/draw",
                    kind="url",
                    evidences=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
                ),
                Endpoint(
                    value="https://direct-survives.example.test/ping",
                    kind="url",
                    evidences=[
                        Evidence(source="dex", location="Lcom/example/Net;"),
                        Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}"),
                    ],
                ),
            ],
            findings=[],
            analyzer_status=[{"name": "hermes", "status": "ran", "reason": ""}],
        )

    monkeypatch.setattr(cli, "load_apk", lambda *args, **kwargs: _RnCtx())
    monkeypatch.setattr(pipeline, "run", _run_and_mutate)
    out_mut = tmp_path / "out_mut"
    res_mut = runner.invoke(
        cli.app,
        ["analyze", str(rn_apk), "--offline", "--no-companion", "--fmt", "json", "--out", str(out_mut)],
    )
    assert res_mut.exit_code == 4, res_mut.output
    rep_mut = json.loads((out_mut / "mutated_rn.json").read_text(encoding="utf-8"))
    assert rep_mut["meta"]["hermes_analysis"]["status"] == "failed"
    assert rep_mut["meta"]["hermes_analysis"]["reason"] == "sample_sha256_mismatch"
    assert "decode_provenance" not in rep_mut["meta"]
    assert rep_mut["meta"]["visibility"]["supplemental"]["hermes"] == {"visibility": "failed"}
    # Finding 9: stale derived-hermes endpoints, leads, analyzer status, and classification reconciled!
    ep_values = {ep["value"]: ep for ep in rep_mut["endpoints"]}
    assert "https://stale-hermes.example.test/bet/draw" not in ep_values
    assert "https://direct-survives.example.test/ping" in ep_values
    assert all(
        ev["source"] != "derived-hermes"
        for ev in ep_values["https://direct-survives.example.test/ping"]["evidences"]
    )
    assert all(lead["value"] != "stale-hermes.example.test" for lead in rep_mut["leads"])
    assert rep_mut["meta"]["app_classification"]["type"] == "未定"
    hermes_status = next(row for row in rep_mut["analyzer_status"] if row["name"] == "hermes")
    assert hermes_status == {"name": "hermes", "status": "error", "reason": "sample_sha256_mismatch"}


def test_native_handoff_keeps_gap_when_only_derived_hermes_or_native_endpoints_exist() -> None:
    """Finding 11: unverified derived-hermes/derived-native URLs never close native_hash_endpoint_gap."""
    from fxapk.core.models import Endpoint, Evidence
    from fxapk.core.native_handoff import project_native_handoff
    from fxapk.report import json as report_json

    for derived_src in ("derived-hermes", "derived-native"):
        report = Report(
            package_name="com.example.nativegap",
            meta={"native_lib_hashes": [{"sha256": "a" * 64}]},
            leads=[],
            endpoints=[
                Endpoint(
                    value="https://api.example.test/v1/config",
                    kind="url",
                    evidences=[Evidence(source=derived_src, location="static", snippet="derived")],
                )
            ],
            findings=[],
            analyzer_status=[],
        )
        handoff = project_native_handoff(report_json.to_dict(report))
        assert handoff is not None
        assert "native_hash_endpoint_gap" in handoff["reasons"]


def test_hermes_vendor_boilerplate_domains_pass_strict_leakscan_with_line_exemptions() -> None:
    """PR #392 Finding 8: worker.py vendor boilerplate rules pass strict leakscan via specific per-line exemptions."""
    from fxapk.core import leakscan

    repo_root = Path(__file__).resolve().parents[1]
    worker_file = repo_root / "plugins/fxapk-hermes/src/fxapk_hermes/worker.py"
    worker_findings = leakscan.scan_paths([worker_file])
    assert not leakscan.blocking(worker_findings, strict=True), worker_findings
    assert not any(f.rule == "bulk_exemption" for f in worker_findings), worker_findings
    worker_lines = worker_file.read_text(encoding="utf-8").splitlines()
    exempt_lines = [line for line in worker_lines if leakscan._EXEMPT_RE.search(line)]
    assert len(exempt_lines) >= 6


@pytest.mark.parametrize("source_kind", ["hermes", "flutter"])
def test_classify_app_quarantines_unverified_derived_only_classification_lead(
    source_kind: str,
) -> None:
    from fxapk.analyzers.classify import _LEAD_VALUE_PREFIX, classify_app
    from fxapk.core.evidence_scope import project_serialized_leads
    from fxapk.core.leads import quarantine_reference_only_leads
    from fxapk.core.models import (
        ADVICE_INVESTIGATE,
        DOWNGRADE_EVIDENCE_SCOPE,
        Endpoint,
        Evidence,
        LeadCategory,
        advice_is_consistent,
    )
    from fxapk.report import json as report_json

    if source_kind == "hermes":
        report = Report(
            package_name="com.example.benign.hermes",
            meta={
                "hermes_analysis": {
                    "status": "ok",
                    "feature_candidates": ["彩票下注"],
                }
            },
            leads=[],
            endpoints=[
                Endpoint(
                    value="https://api.benign-game.test/bet/draw",
                    kind="url",
                    evidences=[
                        Evidence(
                            source="derived-hermes",
                            location="hermes:assets/index.android.bundle",
                            snippet="hermes bytecode static candidate (runtime_observed=false)",
                        )
                    ],
                )
            ],
            findings=[],
            analyzer_status=[],
        )
        expected_source = "derived-hermes"
    else:
        report = Report(
            package_name="com.example.benign.flutter",
            meta={
                "flutter_analysis": {
                    "status": "partial",
                    "business_terms": ["个人借款额度"],
                }
            },
            leads=[],
            endpoints=[
                Endpoint(
                    value="https://api.benign-bank.test/loan/apply",
                    kind="url",
                    evidences=[
                        Evidence(
                            source="derived-native",
                            location="lib/arm64-v8a/libapp.so",
                            snippet="dart aot static string pool candidate (runtime_observed=false)",
                        )
                    ],
                )
            ],
            findings=[],
            analyzer_status=[],
        )
        expected_source = "derived-native"

    classify_app(report)
    quarantine_reference_only_leads(report.leads, report.endpoints)

    escalated = [
        lead
        for lead in report.leads
        if lead.advice == ADVICE_INVESTIGATE and has_case_evidence(lead.source_refs)
    ]
    assert not escalated

    cls_leads = [
        lead
        for lead in report.leads
        if lead.category == LeadCategory.CONFIG_KEY and _LEAD_VALUE_PREFIX in (lead.value or "")
    ]
    assert len(cls_leads) == 1
    lead = cls_leads[0]
    assert lead.advice == ADVICE_REVIEW
    assert lead.base_advice == ADVICE_REVIEW
    assert lead.confidence is Confidence.LOW
    assert DOWNGRADE_EVIDENCE_SCOPE in lead.downgrades
    assert advice_is_consistent(lead) is True
    assert has_case_evidence(lead.source_refs) is False
    assert all(ref.source == expected_source for ref in lead.source_refs)
    assert all(ref.location == "app_classification" for ref in lead.source_refs)

    projected = project_serialized_leads(report_json.to_dict(report))
    assert len(projected) == 1
    assert projected[0]["advice"] == ADVICE_REVIEW
    assert projected[0]["is_c2"] is False
    assert projected[0]["source_refs"] == []


def test_classify_app_ignores_failed_hermes_and_preserves_direct_evidence_positive_control() -> None:
    from fxapk.analyzers.classify import _LEAD_VALUE_PREFIX, classify_app
    from fxapk.core.models import (
        ADVICE_INVESTIGATE,
        Endpoint,
        Evidence,
        Finding,
        LeadCategory,
        Severity,
    )

    # Failed hermes_analysis must never feed feature_candidates into classification corpus.
    failed_report = Report(
        package_name="com.example.failed.hermes",
        meta={
            "hermes_analysis": {
                "status": "failed",
                "feature_candidates": ["彩票下注"],
            }
        },
        leads=[],
        endpoints=[
            Endpoint(
                value="https://api.benign-game.test/bet/draw",
                kind="url",
                evidences=[
                    Evidence(
                        source="derived-hermes",
                        location="hermes:assets/index.android.bundle",
                        snippet="hermes bytecode static candidate (runtime_observed=false)",
                    )
                ],
            )
        ],
        findings=[],
        analyzer_status=[],
    )
    classify_app(failed_report)
    assert failed_report.meta["app_classification"]["type"] == "未定"
    assert failed_report.leads == []

    # Positive control: when direct case evidence alone meets threshold, keep ADVICE_INVESTIGATE.
    direct_report = Report(
        package_name="com.example.direct.loan",
        meta={
            "permissions": [
                "android.permission.READ_CONTACTS",
                "android.permission.READ_SMS",
            ],
            "dangerous_matched": ["READ_CONTACTS", "READ_SMS"],
            "hermes_analysis": {
                "status": "ok",
                "feature_candidates": ["借款额度"],
            },
        },
        leads=[],
        endpoints=[
            Endpoint(
                value="https://api.direct-loan.test/loan/apply",
                kind="url",
                evidences=[Evidence(source="dex", location="Lcom/example/Api;", snippet="/loan/apply")],
            ),
            Endpoint(
                value="https://api.hermes-extra.test/ping",
                kind="url",
                evidences=[Evidence(source="derived-hermes", location="hermes:assets/index.android.bundle", snippet="static")],
            ),
        ],
        findings=[
            Finding(
                id="T1",
                title="借款页面",
                severity=Severity.INFO,
                category="text",
                description="申请放款额度",
            )
        ],
        analyzer_status=[],
    )
    classify_app(direct_report)
    cls_lead = next(
        lead
        for lead in direct_report.leads
        if lead.category == LeadCategory.CONFIG_KEY and _LEAD_VALUE_PREFIX in (lead.value or "")
    )
    assert cls_lead.advice == ADVICE_INVESTIGATE
    assert has_case_evidence(cls_lead.source_refs) is True
    assert all(ref.source == "analysis-derived" for ref in cls_lead.source_refs)


def test_unpack_reanalyze_defaults_hermes_auto(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 4: package-name probing keeps Hermes off; unpack reanalysis defaults Hermes to auto."""
    from fxapk.core import apk as apk_mod
    from fxapk.core import pipeline
    from fxapk.dynamic import unpack
    from fxapk.report import html as html_report
    from fxapk.report import json as json_report

    seen_load_cfgs: list[AnalysisConfig] = []
    seen_pipe_cfgs: list[AnalysisConfig] = []

    def _fake_load(path: str, cfg: AnalysisConfig, extra_dex: Any = None) -> Any:
        del path, extra_dex
        seen_load_cfgs.append(cfg)
        return FakeContext(package_name="com.example.unpacked", manifest_xml="<manifest/>")

    def _fake_run(ctx: Any, cfg: AnalysisConfig) -> Report:
        seen_pipe_cfgs.append(cfg)
        return Report(
            package_name=ctx.package_name, meta={}, leads=[], endpoints=[], findings=[], analyzer_status=[],
        )

    monkeypatch.setattr(apk_mod, "load_apk", _fake_load)
    monkeypatch.setattr(pipeline, "run", _fake_run)
    monkeypatch.setattr(json_report, "dump", lambda *a, **kw: None)
    monkeypatch.setattr(html_report, "render", lambda *a, **kw: None)

    sample = tmp_path / "packed.apk"
    sample.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    assert unpack._resolve_package_name(str(sample)) == "com.example.unpacked"
    assert seen_load_cfgs[-1].hermes == "off"

    unpack._reanalyze(str(sample), [str(tmp_path / "dumped.dex")], str(tmp_path / "out"))
    assert seen_load_cfgs[-1].hermes == "auto"
    assert seen_pipe_cfgs[-1].hermes == "auto"
    assert seen_pipe_cfgs[-1].online is False


def test_pipeline_hermes_dedup_provenance_oversize_ipv6_and_strict_validator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Findings 6, 7, 8, 11: multi-member URL provenance, validator binding, >64MiB oversize, IPv6 private."""
    from fxapk.core import hermes_analysis, pipeline

    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, in_proc_rich)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    # Finding 6 + 11: duplicate URLs across 2 members retain both evidences, and private IPv6 gets is_private=True.
    bundle_ipv6 = _build_hbc(
        version=90,
        strings=(
            ("https://shared.example.test/v1/sync", False, False),
            ("https://[fd00::2]/hello", False, False),
            ("https://[fe80::1]/ping", False, False),
            ("https://[::ffff:10.0.0.5]/local", False, False),
        ),
    )
    apk_multi = _make_zip(
        tmp_path / "multi_ipv6.apk",
        [
            ("assets/01_a.hbc", bundle_ipv6, None),
            ("assets/02_b.hbc", bundle_ipv6, None),
        ],
    )
    ctx_multi = FakeContext(
        package_name="com.example.multi",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.multi"><application/></manifest>',
        apk_path=str(apk_multi),
    )
    ctx_multi.sample_sha256 = _sha256(apk_multi)
    rep_multi = pipeline.run(ctx_multi, AnalysisConfig(online=False, out_dir=str(tmp_path / "out_m")))
    by_val = {ep.value: ep for ep in rep_multi.endpoints}
    shared_locs = {ev.location for ev in by_val["https://shared.example.test/v1/sync"].evidences}
    assert shared_locs == {"hermes:assets/01_a.hbc", "hermes:assets/02_b.hbc"}
    assert by_val["https://shared.example.test/v1/sync"].is_private is False
    for priv_url in ("https://[fd00::2]/hello", "https://[fe80::1]/ping", "https://[::ffff:10.0.0.5]/local"):
        assert priv_url in by_val
        assert by_val[priv_url].is_private is True
    for priv_ip in ("fd00::2", "fe80::1", "::ffff:10.0.0.5"):
        assert priv_ip in by_val
        assert by_val[priv_ip].kind == "ip"
        assert by_val[priv_ip].is_private is True
    assert hermes_analysis._is_private_host("fd00::2") is True
    assert hermes_analysis._is_private_host("fe80::1") is True
    assert hermes_analysis._is_private_host("::1") is True
    assert hermes_analysis._is_private_host("::ffff:10.0.0.1") is True
    assert hermes_analysis._is_private_host("shared.example.test") is False

    # Finding 8: deflated >64 MiB HBC assets/index.android.bundle is detected by precheck and emits explicit oversize receipt.
    oversize_apk = tmp_path / "oversize_hbc.apk"
    oversize_bytes = hermes_analysis._HBC_MAGIC + b"\x00" * (hermes_analysis.MAX_HBC_MEMBER_BYTES + 1024)
    with zipfile.ZipFile(oversize_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(RN_BUNDLE, oversize_bytes)
    assert hermes_analysis.apk_has_hermes_member(oversize_apk) is True
    ctx_over = FakeContext(
        package_name="com.example.oversize",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.oversize"><application/></manifest>',
        apk_path=str(oversize_apk),
    )
    ctx_over.sample_sha256 = _sha256(oversize_apk)
    rep_over = pipeline.run(ctx_over, AnalysisConfig(online=False, out_dir=str(tmp_path / "out_o")))
    assert rep_over.meta["hermes_analysis"]["status"] == "failed"
    assert rep_over.meta["hermes_analysis"]["reason"] == "hbc_member_oversize"
    assert rep_over.meta["hermes_analysis"]["skipped_members"] == [RN_BUNDLE]
    assert rep_over.meta["visibility"]["supplemental"]["hermes"] == {"visibility": "failed"}

    # Finding 7 + PR-R2: hermes_analysis._validate_rich_result accepts full query/Unicode URLs,
    # and rejects phantom members, fragments, control/bidi/surrogate/whitespace chars, userinfo, and count mismatches.
    valid_payload = {
        "status": "ok",
        "coverage_gap": None,
        "coverage_gaps": [],
        "bytecode_versions": [90],
        "member_count": 1,
        "inspected_members": [RN_BUNDLE],
        "member_results": [{
            "member": RN_BUNDLE,
            "status": "ok",
            "bytecode_version": 90,
            "coverage_gap": None,
            "url_count": 1,
            "host_count": 1,
            "feature_count": 0,
        }],
        "skipped_members": [],
        "endpoint_candidates": ["api.example.test"],
        "host_candidates": [{"host": "api.example.test", "member": RN_BUNDLE}],
        "url_candidates": [{"url": "https://api.example.test/v1?q=中文&k=1", "host": "api.example.test", "member": RN_BUNDLE}],
        "feature_candidates": [],
    }
    assert hermes_analysis._validate_rich_result(valid_payload) is not None
    for spoof in (
        {"url_candidates": [{"url": "https://api.example.test/v1", "host": "api.example.test", "member": "assets/ghost.hbc"}]},
        {"host_candidates": [{"host": "api.example.test", "member": "assets/ghost.hbc"}]},
        {"url_candidates": [{"url": "https://api.example.test/v1#frag", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://api.example.test/v1?q=bad\x81ctrl", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://api.example.test/v1?q=bad\u202eexe", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://api.example.test/v1?q=\ud800", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://api.example.test/v1?q=has space", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://u:p@api.example.test/v1", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://other.example.test/v1", "host": "api.example.test", "member": RN_BUNDLE}]},
        # PR-R2 Red-Team Finding 1: core vs plugin validator parity (host, uppercase scheme, forbidden URL chars, feature cues)
        {"url_candidates": [{"url": "HTTP://api.example.test/v1", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "WS://api.example.test/v1", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://api.example.test/v1?a=1|b=2", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://api.example.test/v1\\evil", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://api.example.test/v1/<tag>", "host": "api.example.test", "member": RN_BUNDLE}]},
        {"url_candidates": [{"url": "https://api.example.test/v1/{id}", "host": "api.example.test", "member": RN_BUNDLE}]},
        {
            "endpoint_candidates": ["bad host!"],
            "host_candidates": [{"host": "bad host!", "member": RN_BUNDLE}],
            "url_candidates": [],
            "member_results": [{**valid_payload["member_results"][0], "url_count": 0}],
        },
        {
            "endpoint_candidates": ["API.EXAMPLE.TEST"],
            "host_candidates": [{"host": "API.EXAMPLE.TEST", "member": RN_BUNDLE}],
            "url_candidates": [],
            "member_results": [{**valid_payload["member_results"][0], "url_count": 0}],
        },
        {
            "endpoint_candidates": ["127.0x1"],
            "host_candidates": [{"host": "127.0x1", "member": RN_BUNDLE}],
            "url_candidates": [],
            "member_results": [{**valid_payload["member_results"][0], "url_count": 0}],
        },
        {"feature_candidates": ["<script>alert(1)</script>"]},
        {"feature_candidates": ["a"]},
        {"feature_candidates": ["  CodePush  "]},
        {"member_results": [{**valid_payload["member_results"][0], "url_count": 0}]},
        {"coverage_gaps": ["url_candidates_truncated"]},
    ):
        assert hermes_analysis._validate_rich_result(valid_payload | spoof) is None
    assert hermes_analysis._is_private_host("home.arpa") is True
    assert hermes_analysis._is_private_host("gw.home.arpa") is True


def test_dynamic_auto_static_enables_hermes_and_adopt_strips_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 3: auto static phase uses Hermes auto; web/repackage probes stay off; adopt excludes unverified derived-hermes."""
    from fxapk.core import apk as apk_mod
    from fxapk.core import pipeline
    from fxapk.core.models import Endpoint, Evidence, Lead, LeadCategory
    from fxapk.dynamic import auto as dynamic_auto
    from fxapk.dynamic import repackage as dynamic_repackage

    seen_cfgs: list[AnalysisConfig] = []

    def _fake_load(path: str, cfg: AnalysisConfig, **_kwargs: Any) -> Any:
        del path
        seen_cfgs.append(cfg)
        return FakeContext(package_name="com.example.auto", manifest_xml="<manifest/>")

    def _fake_run(ctx: Any, cfg: AnalysisConfig) -> Report:
        seen_cfgs.append(cfg)
        return Report(
            package_name=ctx.package_name, meta={}, leads=[], endpoints=[], findings=[], analyzer_status=[],
        )

    monkeypatch.setattr(apk_mod, "load_apk", _fake_load)
    monkeypatch.setattr(pipeline, "run", _fake_run)
    monkeypatch.setattr(dynamic_auto, "_write_reports", lambda *a, **kw: [])

    sample = tmp_path / "auto_sample.apk"
    sample.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    dynamic_auto._run_static(
        str(sample), out_dir=str(tmp_path / "out"), online=False, formats=["json"], on_progress=None,
    )
    assert seen_cfgs and all(cfg.hermes == "auto" for cfg in seen_cfgs)
    assert dynamic_auto._web_config(str(tmp_path / "out"), None, None).hermes == "off"

    seen_cfgs.clear()
    assert dynamic_repackage._resolve_package_name(str(sample)) == "com.example.auto"
    assert seen_cfgs and seen_cfgs[-1].hermes == "off"

    # _adopt_unpacked_report never carries unrequested derived-hermes endpoints/leads into dynamic reports.
    static_rep = Report(
        package_name="com.example.auto",
        meta={"online": False},
        leads=[
            Lead(
                category=LeadCategory.DOMAIN,
                value="hermes-only.example.test",
                source_refs=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
            ),
            Lead(
                category=LeadCategory.DOMAIN,
                value="direct-kept.example.test",
                source_refs=[Evidence(source="dex", location="Lcom/example/A;")],
            ),
        ],
        endpoints=[
            Endpoint(
                value="https://hermes-only.example.test/v1",
                kind="url",
                evidences=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
            ),
            Endpoint(
                value="https://direct-kept.example.test/v1",
                kind="url",
                evidences=[
                    Evidence(source="dex", location="Lcom/example/A;"),
                    Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}"),
                ],
            ),
        ],
        findings=[],
        analyzer_status=[],
    )
    unpacked_rep = Report(
        package_name="com.example.auto", meta={"unpacked": True}, leads=[], endpoints=[], findings=[], analyzer_status=[],
    )
    adopted = dynamic_auto._adopt_unpacked_report(static_rep, unpacked_rep, apk_path=str(sample))
    ep_map = {ep.value: ep for ep in adopted.endpoints}
    assert "https://hermes-only.example.test/v1" not in ep_map
    assert "https://direct-kept.example.test/v1" in ep_map
    assert all(ev.source != "derived-hermes" for ev in ep_map["https://direct-kept.example.test/v1"].evidences)
    lead_vals = {lead.value for lead in adopted.leads}
    assert "hermes-only.example.test" not in lead_vals
    assert "direct-kept.example.test" in lead_vals


def test_cli_identity_mismatch_reconciles_asset_scores_probe_plan_and_visibility_actions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 4: post-analysis APK identity mismatch drops stale Hermes hosts from asset_scores, config_probe_plan, and visibility."""
    from fxapk.core import pipeline, visibility
    from fxapk.core.models import Endpoint, Evidence

    rn_apk = _make_zip(tmp_path / "probe_mut.apk", [(RN_BUNDLE, V89, None)])
    rn_sha = _sha256(rn_apk)

    class _MutCtx:
        package_name = "com.example.probemut"
        sample_sha256 = rn_sha
        main_dex_report: dict[str, Any] = {}
        extra_dex_report = None

    def _run_and_mutate(ctx: Any, cfg: Any) -> Report:
        del cfg
        _make_zip(rn_apk, [(RN_BUNDLE, b"mutated", None)])
        meta: dict[str, Any] = {
            "stage_status": [{"name": "hermes", "status": "ran"}],
            "api_surface": {"config_endpoints": ["/api/v1/config"]},
            "asset_scores": [
                {"value": "stale-hermes.example.test", "kind": "domain", "score": 5.0, "reasons": ["hermes"]}
            ],
            "config_probe_plan": {
                "schema_version": "1.0",
                "candidates": [
                    {
                        "url": "https://stale-hermes.example.test/api/v1/config",
                        "host": "stale-hermes.example.test",
                        "path": "/api/v1/config",
                        "host_score": 5.0,
                    }
                ],
                "hosts_used": 1,
                "paths_used": 1,
                "paths_available": 1,
                "truncated": 0,
                "note": "synthetic",
            },
            "network_attribution": {"schema_version": "1", "nodes": [{"value": "stale-hermes.example.test"}]},
            "hermes_analysis": hermes_bridge._base_receipt(
                status="ok",
                reason="",
                member_count=1,
                inspected_members=[{
                    "member": RN_BUNDLE,
                    "status": "ok",
                    "coverage_gap": None,
                    "candidate_count": 1,
                }],
            ),
        }
        meta["visibility"] = visibility.assess({"meta": meta})
        assert any("meta.config_probe_plan" in act for act in meta["visibility"]["next_actions"])
        return Report(
            package_name=ctx.package_name,
            meta=meta,
            leads=[],
            endpoints=[
                Endpoint(
                    value="stale-hermes.example.test",
                    kind="domain",
                    evidences=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
                )
            ],
            findings=[],
            analyzer_status=[{"name": "hermes", "status": "ran", "reason": ""}],
        )

    monkeypatch.setattr(cli, "load_apk", lambda *args, **kwargs: _MutCtx())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", _run_and_mutate)

    out_dir = tmp_path / "out_probe_mut"
    res = runner.invoke(
        cli.app,
        ["analyze", str(rn_apk), "--offline", "--no-companion", "--fmt", "json", "--out", str(out_dir)],
    )
    assert res.exit_code == 4, res.output
    saved = json.loads((out_dir / "probe_mut.json").read_text(encoding="utf-8"))
    assert "asset_scores" not in saved["meta"]
    assert "config_probe_plan" not in saved["meta"]
    assert "network_attribution" not in saved["meta"]
    assert not any("meta.config_probe_plan" in act for act in saved["meta"]["visibility"]["next_actions"])
    assert saved["meta"]["visibility"]["supplemental"]["hermes"] == {"visibility": "failed"}


def test_cli_explicit_hermes_auto_reports_unavailable_on_nested_bundle_when_plugin_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 10: explicit --hermes auto never reports no_hbc_members when nested bundle exists and plugin is missing."""
    from fxapk.core import hermes_analysis, pipeline

    nested_apk = _make_zip(tmp_path / "nested_rn.apk", [("assets/sub/secondary.bundle", V89, None)])
    nested_sha = _sha256(nested_apk)

    class _NestedCtx:
        package_name = "com.example.nested"
        sample_sha256 = nested_sha
        main_dex_report: dict[str, Any] = {}
        extra_dex_report = None

    monkeypatch.setattr(cli, "load_apk", lambda *args, **kwargs: _NestedCtx())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(
        pipeline,
        "run",
        lambda ctx, cfg: Report(
            package_name=ctx.package_name,
            meta={"stage_status": [{"name": "hermes", "status": "ran"}], "visibility": {"sources": {}}},
            leads=[], endpoints=[], findings=[], analyzer_status=[],
        ),
    )
    monkeypatch.setattr(hermes_bridge, "discover_plugins", lambda names=None: ([], []))
    monkeypatch.setattr(hermes_analysis, "discover_plugins", lambda names=None: ([], []))

    out_dir = tmp_path / "out_nested"
    res = runner.invoke(
        cli.app,
        [
            "analyze", str(nested_apk), "--offline", "--no-companion",
            "--fmt", "json", "--hermes", "auto", "--out", str(out_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    saved = json.loads((out_dir / "nested_rn.json").read_text(encoding="utf-8"))
    hermes_meta = saved["meta"]["hermes_analysis"]
    assert hermes_meta["status"] == "unavailable"
    assert hermes_meta["reason"] == "hermes_plugin_unavailable"
    assert hermes_meta["member_count"] == 1
    assert hermes_meta["skipped_members"] == ["assets/sub/secondary.bundle"]
    assert saved["meta"]["visibility"]["supplemental"]["hermes"] == {"visibility": "unavailable"}


def test_hermes_sdk_constant_not_promoted_and_identity_mismatch_rebuilds_leads_and_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-4: Hermes evidence never promotes an SDK constant IP to C2, and identity mismatch rebuilds leads & admission."""
    from fxapk.core import pipeline
    from fxapk.core.admission import evaluate_usage
    from fxapk.core.leads import build_endpoint_leads
    from fxapk.core.models import ADVICE_INVESTIGATE, Evidence, LeadCategory
    from tests.test_vendor_sdk_noise import _SDK_IPS, _sdk_sample

    sdk_ip = _SDK_IPS[0]
    sdk_eps = _sdk_sample()
    baseline_leads = build_endpoint_leads(sdk_eps, online=False)
    baseline_ip = next(ld for ld in baseline_leads if ld.category == LeadCategory.IP and ld.value == sdk_ip)
    assert baseline_ip.advice == ADVICE_REVIEW
    assert baseline_ip.is_c2 is False

    # Add 256 distinct Hermes URL paths followed by a URL referencing sdk_ip so sdk_ip is emitted as a post-cap host.
    hbc_strings = tuple((f"https://p{i:03d}.example.test/api", False, False) for i in range(256)) + (
        (f"https://{sdk_ip}/sdk-ping", False, False),
    )
    apk = _make_zip(tmp_path / "sdk_hermes.apk", [(RN_BUNDLE, _build_hbc(version=90, strings=hbc_strings), None)])
    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)
    rich_out = in_proc_rich(apk, expected_sha256=_sha256(apk))
    assert sdk_ip in rich_out["endpoint_candidates"]

    # Merge derived-hermes evidence onto the SDK IP endpoint (simulating pipeline dedup after run_hermes_stage).
    mixed_eps = _sdk_sample()
    target_ep = next(ep for ep in mixed_eps if ep.kind == "ip" and ep.value == sdk_ip)
    target_ep.evidences.append(
        Evidence(
            source="derived-hermes",
            location=f"hermes:{RN_BUNDLE}",
            snippet="hermes bytecode static candidate (runtime_observed=false)",
        )
    )
    target_ep.enrichment["evidence_admission"] = {
        "passive_enrichment": evaluate_usage(target_ep.evidences, "passive_enrichment")
    }
    assert target_ep.enrichment["evidence_admission"]["passive_enrichment"]["occurrence_counts"]["review"] == 1

    # After Hermes intake, SDK IP MUST remain ADVICE_REVIEW / is_c2=False!
    after_hermes_leads = build_endpoint_leads(mixed_eps, online=False)
    after_ip = next(ld for ld in after_hermes_leads if ld.category == LeadCategory.IP and ld.value == sdk_ip)
    assert after_ip.advice == ADVICE_REVIEW
    assert after_ip.is_c2 is False

    # Also verify identity-mismatch invalidation rebuilds leads & refreshes mixed-endpoint admission counts
    # even if a lead had previously been elevated!
    stale_promoted = next(ld for ld in after_hermes_leads if ld.category == LeadCategory.IP and ld.value == sdk_ip)
    stale_promoted.advice = ADVICE_INVESTIGATE
    stale_promoted.base_advice = ADVICE_INVESTIGATE
    assert stale_promoted.is_c2 is True

    rep = Report(
        package_name="com.example.sdkhermes",
        meta={"online": False, "hermes_analysis": {"status": "failed", "reason": "sample_sha256_mismatch"}},
        leads=after_hermes_leads,
        endpoints=mixed_eps,
        findings=[],
        analyzer_status=[{"name": "hermes", "status": "ran", "reason": ""}],
    )
    cli._invalidate_hermes_after_identity_change(rep)

    reconciled_ep = next(ep for ep in rep.endpoints if ep.kind == "ip" and ep.value == sdk_ip)
    assert all(ev.source != "derived-hermes" for ev in reconciled_ep.evidences)
    assert reconciled_ep.enrichment["evidence_admission"]["passive_enrichment"]["occurrence_counts"]["review"] == 0
    reconciled_lead = next(ld for ld in rep.leads if ld.category == LeadCategory.IP and ld.value == sdk_ip)
    assert reconciled_lead.advice == ADVICE_REVIEW
    assert reconciled_lead.base_advice == ADVICE_REVIEW
    assert reconciled_lead.is_c2 is False
    assert all(ref.source != "derived-hermes" for ref in reconciled_lead.source_refs)
    assert pipeline.reconcile_hermes_identity_mismatch is not None


def test_reconcile_hermes_identity_mismatch_is_self_contained_and_cleans_derived_views() -> None:
    """直接调用 reconcile_hermes_identity_mismatch 须自包含剥离 derived-hermes 端点/线索并刷新下游视图。"""
    from fxapk.analyzers.classify import _LEAD_VALUE_PREFIX
    from fxapk.core import pipeline
    from fxapk.core.models import ADVICE_INVESTIGATE, Endpoint, Evidence, Lead, LeadCategory

    hermes_ep = Endpoint(
        value="hermes-only.example.test",
        kind="domain",
        evidences=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
        enrichment={"attribution": {"ips": []}},
    )
    direct_ep = Endpoint(
        value="direct.example.test",
        kind="domain",
        evidences=[
            Evidence(source="dex", location="Lcom/example/Net;"),
            Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}"),
        ],
    )
    rc_lead = Lead(
        category=LeadCategory.REMOTE_CONFIG,
        value="https://cfg.example.test/app.json",
        advice=ADVICE_INVESTIGATE,
        base_advice=ADVICE_INVESTIGATE,
        source_refs=[Evidence(source="dex", location="Lcom/example/Cfg;")],
    )
    mixed_cls_lead = Lead(
        category=LeadCategory.CONFIG_KEY,
        value=f"{_LEAD_VALUE_PREFIX}：远程配置",
        notes="命中信号：Hermes 字节码特征",
        source_refs=[
            Evidence(source="dex", location="Lcom/example/Net;", snippet="直接信号"),
            Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}", snippet="Hermes 字节码特征"),
        ],
    )
    rep = Report(
        package_name="com.example.directreconcile",
        meta={
            "online": True,
            "hermes_analysis": {
                "status": "ok",
                "reason": "",
                "host_candidates": ["hermes-only.example.test"],
                "feature_candidates": ["HermesOnlyFeature"],
            },
            "repack_identity": {"verdict": "repack_suspected"},
            "overseas_targets": [{"host": "hermes-only.example.test"}],
            "control_chains": [{"source": "stale"}],
            "asset_scores": [{"value": "hermes-only.example.test", "kind": "domain", "score": 90, "reasons": []}],
            "config_probe_plan": {"candidates": ["https://hermes-only.example.test/cfg"]},
            "network_attribution": {"nodes": [{"id": "hermes-only.example.test"}]},
            "decode_provenance": [
                {"framework": "hermes", "json_pointer": "/meta/hermes_analysis/inspected_members/0/status"},
                {"framework": "unity_il2cpp", "json_pointer": "/meta/unity_il2cpp/status"},
            ],
            "visibility": {
                "overall": "complete",
                "sources": {},
                "supplemental": {"hermes": {"visibility": "complete"}},
            },
        },
        leads=[
            Lead(
                category=LeadCategory.DOMAIN,
                value="hermes-only.example.test",
                source_refs=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
            ),
            Lead(
                category=LeadCategory.DOMAIN,
                value="stale-unbacked.example.test",
                source_refs=[Evidence(source="dex", location="Lcom/example/Old;")],
            ),
            rc_lead,
            mixed_cls_lead,
        ],
        endpoints=[hermes_ep, direct_ep],
        findings=[],
        analyzer_status=[{"name": "hermes", "status": "ran", "reason": ""}],
    )

    pipeline.reconcile_hermes_identity_mismatch(rep)

    assert rep.meta["hermes_analysis"]["status"] == "failed"
    assert rep.meta["hermes_analysis"]["reason"] == "sample_sha256_mismatch"
    assert [ep.value for ep in rep.endpoints] == ["direct.example.test"]
    assert all(ev.source != "derived-hermes" for ev in rep.endpoints[0].evidences)
    lead_domains = {ld.value for ld in rep.leads if ld.category == LeadCategory.DOMAIN}
    assert lead_domains == {"direct.example.test"}
    assert all(
        ref.source != "derived-hermes"
        for ld in rep.leads
        for ref in (ld.source_refs or [])
    )
    assert all("Hermes 字节码特征" not in (ld.notes or "") for ld in rep.leads)
    assert rep.analyzer_status[0]["status"] == "error"
    assert rep.analyzer_status[0]["reason"] == "sample_sha256_mismatch"
    assert rep.meta["overseas_targets"] == []
    assert "control_chains" not in rep.meta
    assert all(row["value"] != "hermes-only.example.test" for row in rep.meta.get("asset_scores", []))
    assert rep.meta["decode_provenance"] == [
        {"framework": "unity_il2cpp", "json_pointer": "/meta/unity_il2cpp/status"}
    ]
    assert rep.meta["visibility"]["supplemental"]["hermes"]["visibility"] != "complete"
    assert "https://cfg.example.test/app.json" in rep.meta["repack_quarantine"]["values"]
    # 再次调用保持幂等（含已隔离 REMOTE_CONFIG 的 repack_quarantine 审计块不丢失）。
    before_dp = list(rep.meta["decode_provenance"])
    before_rq = dict(rep.meta["repack_quarantine"])
    pipeline.reconcile_hermes_identity_mismatch(rep)
    assert rep.meta["decode_provenance"] == before_dp
    assert rep.meta["repack_quarantine"] == before_rq
    assert {ld.value for ld in rep.leads if ld.category == LeadCategory.DOMAIN} == {"direct.example.test"}


def test_hermes_identity_guards_cover_unpack_adopt_missing_receipt_and_opt_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """身份失配四类边界：脱壳重分析快照哈希、跨样本继承、缺失回执补建与显式 off 透传。"""
    from fxapk.core import apk as apk_mod
    from fxapk.core import pipeline
    from fxapk.core.models import Endpoint, Evidence, Lead, LeadCategory
    from fxapk.dynamic import auto as dynamic_auto
    from fxapk.dynamic import unpack
    from fxapk.report import html as html_report
    from fxapk.report import json as json_report

    snapshot_sha = "a" * 64
    sample = tmp_path / "toctou.apk"
    sample.write_bytes(b"PK\x05\x06" + b"\x01" * 18)
    assert _sha256(sample) != snapshot_sha

    def _hermes_report(sha: str | None) -> Report:
        meta: dict[str, Any] = {"hermes_analysis": {"status": "ok", "reason": ""}}
        if sha is not None:
            meta["sample_sha256"] = sha
        return Report(
            package_name="com.example.guard",
            meta=meta,
            leads=[
                Lead(
                    category=LeadCategory.DOMAIN,
                    value="hermes-guard.example.test",
                    source_refs=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
                ),
            ],
            endpoints=[
                Endpoint(
                    value="https://hermes-guard.example.test/v1",
                    kind="url",
                    evidences=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
                ),
            ],
            findings=[],
            analyzer_status=[{"name": "hermes", "status": "ran", "reason": ""}],
        )

    # 1) 脱壳重分析：检材字节在解析后变化时保留快照哈希并回收 derived-hermes。
    class _SnapCtx:
        package_name = "com.example.guard"
        sample_sha256 = snapshot_sha

    seen_cfgs: list[AnalysisConfig] = []
    monkeypatch.setattr(apk_mod, "load_apk", lambda *a, **k: _SnapCtx())
    monkeypatch.setattr(
        pipeline, "run", lambda ctx, cfg: seen_cfgs.append(cfg) or _hermes_report(None)
    )
    monkeypatch.setattr(json_report, "dump", lambda *a, **kw: None)
    monkeypatch.setattr(html_report, "render", lambda *a, **kw: None)
    _paths, reanalyzed = unpack._reanalyze(str(sample), [], str(tmp_path / "out_unpack"))
    assert isinstance(reanalyzed, Report)
    assert reanalyzed.meta["sample_sha256"] == snapshot_sha
    assert reanalyzed.meta["evidence_manifest"]["status"] == "input_changed"
    assert reanalyzed.meta["evidence_manifest"]["post_analysis_sha256"] == _sha256(sample)
    assert reanalyzed.analysis_status == "failed"
    assert reanalyzed.endpoints == []
    assert all(ld.value != "hermes-guard.example.test" for ld in reanalyzed.leads)
    assert reanalyzed.meta["hermes_analysis"]["reason"] == "sample_sha256_mismatch"

    # 1b) auto 静态阶段：解析后检材字节变化时置失败并回收 Hermes 派生投影。
    real_snapshot = hashlib.sha256(b"snapshot-bytes").hexdigest()

    class _RealSnapCtx:
        package_name = "com.example.guard"
        sample_sha256 = real_snapshot

    monkeypatch.setattr(apk_mod, "load_apk", lambda *a, **k: _RealSnapCtx())
    monkeypatch.setattr(dynamic_auto, "_write_reports", lambda *a, **kw: [])
    monkeypatch.setattr(
        dynamic_auto, "_apk_sha256", lambda _p: hashlib.sha256(b"changed-bytes").hexdigest()
    )
    _step, static_out, *_rest = dynamic_auto._run_static(
        str(sample), out_dir=str(tmp_path / "out_static"), online=False, formats=["json"],
        on_progress=None,
    )
    assert isinstance(static_out, Report)
    assert seen_cfgs[-1].hermes == "auto"
    assert static_out.analysis_status == "failed"
    assert static_out.meta["hermes_analysis"]["reason"] == "sample_sha256_mismatch"
    assert static_out.endpoints == []

    # 2) 跨样本继承：两份报告哈希不同即使回执均为 ok 也不得继承 derived-hermes。
    static_rep = _hermes_report("b" * 64)
    unpacked_rep = Report(
        package_name="com.example.guard",
        meta={"unpacked": True, "sample_sha256": "c" * 64, "hermes_analysis": {"status": "ok"}},
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )
    adopted = dynamic_auto._adopt_unpacked_report(static_rep, unpacked_rep, apk_path=str(sample))
    assert all(ep.value != "https://hermes-guard.example.test/v1" for ep in adopted.endpoints)
    assert all(ld.value != "hermes-guard.example.test" for ld in adopted.leads)

    # 2b) 同一样本且两侧回执均为 ok 时保留 derived-hermes 继承。
    same_sha = hashlib.sha256(b"x").hexdigest()
    same_static = _hermes_report(same_sha)
    same_unpacked = Report(
        package_name="com.example.guard",
        meta={"unpacked": True, "sample_sha256": same_sha, "hermes_analysis": {"status": "ok"}},
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )
    kept = dynamic_auto._adopt_unpacked_report(same_static, same_unpacked, apk_path=str(sample))
    assert any(ep.value == "https://hermes-guard.example.test/v1" for ep in kept.endpoints)

    # 3) 缺失回执但存在 Hermes 残留：补建失配失败回执并下调 Hermes 可见性。
    no_receipt = _hermes_report(None)
    no_receipt.meta.pop("hermes_analysis")
    no_receipt.meta["visibility"] = {
        "overall": "complete",
        "sources": {},
        "supplemental": {"hermes": {"visibility": "complete"}},
    }
    pipeline.reconcile_hermes_identity_mismatch(no_receipt)
    assert no_receipt.meta["hermes_analysis"]["status"] == "failed"
    assert no_receipt.meta["hermes_analysis"]["reason"] == "sample_sha256_mismatch"
    assert no_receipt.meta["visibility"]["supplemental"]["hermes"]["visibility"] != "complete"

    # 4) 显式 --hermes off 在 --dynamic 脱壳回灌中保持关闭，默认仍为 auto。
    seen_hermes: list[str] = []
    monkeypatch.setattr(unpack, "_check_capabilities", lambda *a, **k: None)
    monkeypatch.setattr(unpack, "_resolve_package_name", lambda *a, **k: "com.example.guard")
    monkeypatch.setattr(unpack, "_dexdump", lambda *a, **k: [tmp_path / "x.dex"])
    monkeypatch.setattr(
        unpack,
        "_reanalyze",
        lambda a, e, o: seen_hermes.append(unpack._ACTIVE_HERMES.get()) or ([], object()),
    )
    unpack.run(str(sample), out_dir=str(tmp_path / "o_off"), hermes="off")
    unpack.run(str(sample), out_dir=str(tmp_path / "o_auto"))
    assert seen_hermes == ["off", "auto"]
    assert unpack._ACTIVE_HERMES.get() == "auto"

    run_kwargs: list[dict[str, Any]] = []
    monkeypatch.setattr(
        unpack, "run", lambda *a, **k: run_kwargs.append(k) or {"status": "skipped", "reason": ""}
    )
    cli._run_dynamic_after_static(
        str(sample), "", str(tmp_path / "o_cli"), _hermes_report(None), ["json"], "demo",
        hermes="off",
    )
    assert run_kwargs and run_kwargs[-1].get("hermes") == "off"


def test_adopt_unpacked_report_strips_hermes_on_unavailable_and_cleans_mixed_classification_notes(
    tmp_path: Path,
) -> None:
    """P2-3: _adopt_unpacked_report strips Hermes when unpacked status is unavailable and cleans mixed classification notes."""
    from fxapk.analyzers.classify import _LEAD_VALUE_PREFIX
    from fxapk.core.models import ADVICE_INVESTIGATE, Endpoint, Evidence, EvidenceScope, Lead, LeadCategory
    from fxapk.dynamic import auto as dynamic_auto

    sample = tmp_path / "adopt.apk"
    sample.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    static_rep = Report(
        package_name="com.example.adopt",
        meta={"online": False},
        leads=[
            Lead(
                category=LeadCategory.CONFIG_KEY,
                value=f"{_LEAD_VALUE_PREFIX}：贷款盘",
                advice=ADVICE_INVESTIGATE,
                notes="原始说明（命中信号：通讯录与短信权限、Hermes彩票词）",
                source_refs=[
                    Evidence(source="analysis-derived", location="permissions", snippet="通讯录与短信权限"),
                    Evidence(source="derived-hermes", location="app_classification", snippet="Hermes彩票词"),
                ],
            ),
            Lead(
                category=LeadCategory.CONFIG_KEY,
                value=f"{_LEAD_VALUE_PREFIX}：赌博",
                advice=ADVICE_REVIEW,
                notes="命中信号：低分直接词、Hermes下注",
                source_refs=[
                    Evidence(
                        source="analysis-derived",
                        location="findings/leads",
                        snippet="低分直接词",
                        scope=EvidenceScope.BATCH_REFERENCE,
                    ),
                    Evidence(source="derived-hermes", location="app_classification", snippet="Hermes下注"),
                ],
            ),
        ],
        endpoints=[
            Endpoint(
                value="https://hermes-only.example.test/v1",
                kind="url",
                evidences=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
            ),
        ],
        findings=[],
        analyzer_status=[],
    )
    # Unpacked report has hermes_analysis.status == "unavailable" (NOT ok/partial).
    unpacked_rep = Report(
        package_name="com.example.adopt",
        meta={"unpacked": True, "hermes_analysis": {"status": "unavailable", "reason": "hermes_plugin_unavailable"}},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    adopted = dynamic_auto._adopt_unpacked_report(static_rep, unpacked_rep, apk_path=str(sample))
    assert not any(ep.value == "https://hermes-only.example.test/v1" for ep in adopted.endpoints)
    cls_leads = [ld for ld in adopted.leads if ld.category == LeadCategory.CONFIG_KEY]
    # Derived-only 赌博 classification lead dropped; directly supported 贷款盘 kept with Hermes cue removed from notes!
    assert len(cls_leads) == 1
    assert cls_leads[0].value == f"{_LEAD_VALUE_PREFIX}：贷款盘"
    assert "Hermes彩票词" not in (cls_leads[0].notes or "")
    assert "通讯录与短信权限" in (cls_leads[0].notes or "")
    assert all(ref.source != "derived-hermes" for ref in cls_leads[0].source_refs)


def test_cli_fallback_unavailable_counts_mixed_and_nested_bundles_and_blocks_toctou_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P2-4 & P2-5: accurate unavailable member_count for mixed/5-nested bundles and TOCTOU swap rejection."""
    from fxapk.core import hermes_analysis, pipeline

    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(hermes_bridge, "discover_plugins", lambda names=None: ([], []))
    monkeypatch.setattr(hermes_analysis, "discover_plugins", lambda names=None: ([], []))

    def _run_stub(ctx: Any, cfg: Any) -> Report:
        del cfg
        return Report(
            package_name=ctx.package_name,
            meta={"stage_status": [{"name": "hermes", "status": "ran"}], "visibility": {"sources": {}}},
            leads=[], endpoints=[], findings=[], analyzer_status=[],
        )

    monkeypatch.setattr(pipeline, "run", _run_stub)

    # P2-4a: assets/first.hbc + assets/sub/secondary.bundle -> unavailable with member_count=2 and both in skipped_members.
    mixed_apk = _make_zip(
        tmp_path / "mixed_unavail.apk",
        [("assets/first.hbc", V89, None), ("assets/sub/secondary.bundle", V89, None)],
    )
    mixed_sha = _sha256(mixed_apk)
    monkeypatch.setattr(
        cli,
        "load_apk",
        lambda *a, **kw: types.SimpleNamespace(
            package_name="com.example.mixed", sample_sha256=mixed_sha, main_dex_report={}, extra_dex_report=None
        ),
    )
    out_mixed = tmp_path / "out_mixed"
    res_mixed = runner.invoke(
        cli.app,
        ["analyze", str(mixed_apk), "--offline", "--no-companion", "--fmt", "json", "--hermes", "auto", "--out", str(out_mixed)],
    )
    assert res_mixed.exit_code == 0, res_mixed.output
    rep_mixed = json.loads((out_mixed / "mixed_unavail.json").read_text(encoding="utf-8"))
    assert rep_mixed["meta"]["hermes_analysis"]["status"] == "unavailable"
    assert rep_mixed["meta"]["hermes_analysis"]["member_count"] == 2
    assert rep_mixed["meta"]["hermes_analysis"]["skipped_members"] == [
        "assets/first.hbc",
        "assets/sub/secondary.bundle",
    ]

    # P2-4b: 5 nested HBC bundles -> unavailable with member_count=5 (not capped at 4) and 4 bounded skipped_members.
    five_apk = _make_zip(
        tmp_path / "five_nested.apk",
        [(f"assets/sub/b{i}.bundle", V89, None) for i in range(1, 6)],
    )
    five_sha = _sha256(five_apk)
    monkeypatch.setattr(
        cli,
        "load_apk",
        lambda *a, **kw: types.SimpleNamespace(
            package_name="com.example.five", sample_sha256=five_sha, main_dex_report={}, extra_dex_report=None
        ),
    )
    out_five = tmp_path / "out_five"
    res_five = runner.invoke(
        cli.app,
        ["analyze", str(five_apk), "--offline", "--no-companion", "--fmt", "json", "--hermes", "auto", "--out", str(out_five)],
    )
    assert res_five.exit_code == 0, res_five.output
    rep_five = json.loads((out_five / "five_nested.json").read_text(encoding="utf-8"))
    assert rep_five["meta"]["hermes_analysis"]["status"] == "unavailable"
    assert rep_five["meta"]["hermes_analysis"]["member_count"] == 5
    assert len(rep_five["meta"]["hermes_analysis"]["skipped_members"]) == 4

    # P2-5: TOCTOU swap between run_offline_hermes_analysis (Sample A) and verified candidate scan (Sample B).
    sample_a = _make_zip(tmp_path / "swap.apk", [("assets/plain.txt", b"A" * 64, None)])
    sample_a_sha = _sha256(sample_a)
    sample_b_bytes = _make_zip(
        tmp_path / "sample_b.apk", [("assets/sub/injected_b.bundle", V89, None)]
    ).read_bytes()

    orig_run_offline = hermes_bridge.run_offline_hermes_analysis

    def _swap_after_legacy(apk_path: Path, **kwargs: Any) -> dict[str, Any]:
        res = orig_run_offline(apk_path, **kwargs)
        # Swap APK on disk to Sample B right after legacy bridge verified Sample A's hash!
        apk_path.write_bytes(sample_b_bytes)
        return res

    monkeypatch.setattr(hermes_bridge, "run_offline_hermes_analysis", _swap_after_legacy)
    monkeypatch.setattr(
        cli,
        "load_apk",
        lambda *a, **kw: types.SimpleNamespace(
            package_name="com.example.swap", sample_sha256=sample_a_sha, main_dex_report={}, extra_dex_report=None
        ),
    )
    out_swap = tmp_path / "out_swap"
    res_swap = runner.invoke(
        cli.app,
        ["analyze", str(sample_a), "--offline", "--no-companion", "--fmt", "json", "--hermes", "auto", "--out", str(out_swap)],
    )
    assert res_swap.exit_code == 0, res_swap.output
    rep_swap = json.loads((out_swap / "swap.json").read_text(encoding="utf-8"))
    assert rep_swap["meta"]["hermes_analysis"]["status"] == "failed"
    assert rep_swap["meta"]["hermes_analysis"]["reason"] == "sample_sha256_mismatch"
    assert rep_swap["analysis_status"] == "failed"
    assert rep_swap["completeness"] == 0.0
    assert "injected_b.bundle" not in json.dumps(rep_swap)


def test_round5_identity_mismatch_recomputes_enrichment_plan_admission_counts() -> None:
    """Round-5 Partial P1-4: identity mismatch drops Hermes-only endpoints and refreshes enrichment_plan admission counts."""
    from fxapk.core import pipeline
    from fxapk.core.models import AnalysisConfig, Endpoint, Evidence

    hermes_ep = Endpoint(
        value="hermes-only.example.test",
        kind="domain",
        evidences=[Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}")],
    )
    direct_ep = Endpoint(
        value="direct-app.example.test",
        kind="domain",
        evidences=[Evidence(source="dex", location="classes.dex")],
    )
    state = types.SimpleNamespace(
        config=AnalysisConfig(online=False),
        meta={},
        endpoints=[hermes_ep, direct_ep],
        enricher_status=[],
    )
    pipeline._stage_enrich(state)
    assert state.meta["enrichment_plan"]["admission_excluded"] == 1
    hermes_ep.enrichment["source_status"] = {
        "whois": {"status": "skipped", "reason": "evidence_admission"}
    }
    state.meta["enrichment_execution"] = {
        "status": "not_run",
        "reason": "dry_run",
        "skipped_by_reason": {"evidence_admission": 1},
        "provider_deferred": {},
    }
    state.meta["online"] = False
    state.meta["hermes_analysis"] = {"status": "failed", "reason": "sample_sha256_mismatch"}

    rep = Report(
        package_name="com.example.enrichmentplan",
        meta=state.meta,
        leads=[],
        endpoints=[hermes_ep, direct_ep],
        findings=[],
        analyzer_status=[{"name": "hermes", "status": "ran", "reason": ""}],
    )
    cli._invalidate_hermes_after_identity_change(rep)

    assert [ep.value for ep in rep.endpoints] == ["direct-app.example.test"]
    assert rep.meta["enrichment_plan"]["admission_excluded"] == 0
    assert rep.meta["enrichment_execution"]["skipped_by_reason"] == {}


def test_round5_adopt_unpacked_report_refreshes_mixed_endpoint_admission_counts(
    tmp_path: Path,
) -> None:
    """Round-5 Partial P2-3: stripping derived-hermes from mixed endpoints refreshes evidence_admission occurrence_counts."""
    from fxapk.core.admission import evaluate_usage
    from fxapk.core.models import Endpoint, Evidence
    from fxapk.dynamic import auto as dynamic_auto

    sample = tmp_path / "adopt_mixed.apk"
    sample.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    mixed_ep = Endpoint(
        value="mixed-api.example.test",
        kind="domain",
        evidences=[
            Evidence(source="dex", location="classes.dex"),
            Evidence(source="derived-hermes", location=f"hermes:{RN_BUNDLE}"),
        ],
    )
    mixed_ep.enrichment["evidence_admission"] = {
        "passive_enrichment": evaluate_usage(mixed_ep.evidences, "passive_enrichment")
    }
    assert mixed_ep.enrichment["evidence_admission"]["passive_enrichment"]["occurrence_counts"]["review"] == 1

    static_rep = Report(
        package_name="com.example.adoptmixed",
        meta={"online": False},
        leads=[],
        endpoints=[mixed_ep],
        findings=[],
        analyzer_status=[],
    )
    unpacked_rep = Report(
        package_name="com.example.adoptmixed",
        meta={"unpacked": True, "hermes_analysis": {"status": "unavailable", "reason": "hermes_plugin_unavailable"}},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    adopted = dynamic_auto._adopt_unpacked_report(static_rep, unpacked_rep, apk_path=str(sample))
    carried = next(ep for ep in adopted.endpoints if ep.value == "mixed-api.example.test")
    assert all(ev.source != "derived-hermes" for ev in carried.evidences)
    counts = carried.enrichment["evidence_admission"]["passive_enrichment"]["occurrence_counts"]
    assert counts["review"] == 0
    assert counts["allowed"] == 1


def test_round5_cli_fallback_preserves_non_hash_archive_scan_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round-5 Partial P2-4: non-hash scan errors surface an explicit failed receipt instead of skipped/no_hbc_members."""
    import struct

    from fxapk.core import hermes_analysis, pipeline

    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(hermes_bridge, "discover_plugins", lambda names=None: ([], []))
    monkeypatch.setattr(hermes_analysis, "discover_plugins", lambda names=None: ([], []))

    def _run_stub(ctx: Any, cfg: Any) -> Report:
        del cfg
        return Report(
            package_name=ctx.package_name,
            meta={"stage_status": [{"name": "hermes", "status": "ran"}], "visibility": {"sources": {}}},
            leads=[], endpoints=[], findings=[], analyzer_status=[],
        )

    monkeypatch.setattr(pipeline, "run", _run_stub)

    apk = _make_zip(tmp_path / "scan_err.apk", [("assets/plain.txt", b"hello", None)])
    apk_sha = _sha256(apk)
    monkeypatch.setattr(
        cli,
        "load_apk",
        lambda *a, **kw: types.SimpleNamespace(
            package_name="com.example.scanerr", sample_sha256=apk_sha, main_dex_report={}, extra_dex_report=None
        ),
    )
    monkeypatch.setattr(
        hermes_analysis,
        "scan_hermes_candidates_verified",
        lambda *a, **kw: (None, "archive_directory_budget"),
    )

    out_dir = tmp_path / "out_scan_err"
    res = runner.invoke(
        cli.app,
        ["analyze", str(apk), "--offline", "--no-companion", "--fmt", "json", "--hermes", "auto", "--out", str(out_dir)],
    )
    assert res.exit_code == 0, res.output
    rep = json.loads((out_dir / "scan_err.json").read_text(encoding="utf-8"))
    hermes_meta = rep["meta"]["hermes_analysis"]
    assert hermes_meta["status"] == "failed"
    assert hermes_meta["reason"] == "archive_directory_budget"
    assert "archive_directory_budget" in hermes_meta["coverage_gaps"]

    # Also verify a real APK with a corrupt DEFLATE nested bundle surfaces archive_decode_failed without mocking!
    monkeypatch.undo()
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(hermes_bridge, "discover_plugins", lambda names=None: ([], []))
    monkeypatch.setattr(hermes_analysis, "discover_plugins", lambda names=None: ([], []))
    monkeypatch.setattr(pipeline, "run", _run_stub)

    bad_bundle_name = b"assets/sub/corrupt.bundle"
    bad_deflate = b"\xff\xff\xff\xff\xff\xff\xff\xff"
    loc = (
        struct.pack(
            "<4s5H3L2H", b"PK\x03\x04", 20, 0, zipfile.ZIP_DEFLATED, 0, 0, 0, len(bad_deflate), 64, len(bad_bundle_name), 0
        )
        + bad_bundle_name
        + bad_deflate
    )
    cd = (
        struct.pack(
            "<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, zipfile.ZIP_DEFLATED, 0, 0, 0, len(bad_deflate), 64, len(bad_bundle_name), 0, 0, 0, 0, 0, 0
        )
        + bad_bundle_name
    )
    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), len(loc), 0)
    corrupt_apk = tmp_path / "corrupt_bundle.apk"
    corrupt_apk.write_bytes(loc + cd + eocd)
    corrupt_sha = _sha256(corrupt_apk)
    monkeypatch.setattr(
        cli,
        "load_apk",
        lambda *a, **kw: types.SimpleNamespace(
            package_name="com.example.corrupt", sample_sha256=corrupt_sha, main_dex_report={}, extra_dex_report=None
        ),
    )
    out_corrupt = tmp_path / "out_corrupt"
    res_corrupt = runner.invoke(
        cli.app,
        ["analyze", str(corrupt_apk), "--offline", "--no-companion", "--fmt", "json", "--hermes", "auto", "--out", str(out_corrupt)],
    )
    assert res_corrupt.exit_code == 0, res_corrupt.output
    rep_corrupt = json.loads((out_corrupt / "corrupt_bundle.json").read_text(encoding="utf-8"))
    assert rep_corrupt["meta"]["hermes_analysis"]["status"] == "failed"
    assert rep_corrupt["meta"]["hermes_analysis"]["reason"] == "archive_decode_failed"
    assert "archive_decode_failed" in rep_corrupt["meta"]["hermes_analysis"]["coverage_gaps"]


def test_pr392_cli_analyze_required_legacy_inspect_local_only_plugin_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR #392 Finding 1: real CLI analyze --offline --hermes required works with legacy inspect_local-only plugin."""
    from fxapk.core import pipeline

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-hermes/src"))
    worker = importlib.import_module("fxapk_hermes.worker")

    apk = _make_zip(tmp_path / "legacy_v89.apk", [(RN_BUNDLE, V89, None)])
    apk_sha = _sha256(apk)

    # Register a legacy plugin that exposes ONLY inspect_local (no inspect_local_rich).
    _install_fake_hermes_plugin(
        monkeypatch,
        lambda path, **kw: worker.inspect_file(str(path)),
        rich_inspector=None,
    )
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    def _fake_load_apk(path: str, *args: Any, **kwargs: Any) -> FakeContext:
        del args, kwargs
        ctx = FakeContext(
            package_name="com.example.legacyhermes",
            manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.legacyhermes"><application/></manifest>',
            apk_path=path,
        )
        ctx.sample_sha256 = apk_sha
        return ctx

    monkeypatch.setattr(cli, "load_apk", _fake_load_apk)

    out_dir = tmp_path / "out_legacy"
    res = runner.invoke(
        cli.app,
        [
            "analyze", str(apk), "--offline", "--no-companion", "--fmt", "json",
            "--hermes", "required", "--out", str(out_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    rep = json.loads((out_dir / "legacy_v89.json").read_text(encoding="utf-8"))
    hermes_meta = rep["meta"]["hermes_analysis"]
    assert hermes_meta["status"] == "ok"
    assert hermes_meta["host_only"] is True
    assert hermes_meta["endpoint_projection"] == "host_only"
    assert hermes_meta["rich_extraction_covered"] is False
    assert "fixture.test" in hermes_meta["host_candidates"]
    assert "legacy_plugin_host_only" in hermes_meta["coverage_gaps"]
    # Must NOT falsely claim covered-empty URL/feature extraction.
    assert "url_candidate_count" not in hermes_meta
    assert "feature_candidates" not in hermes_meta
    # Legacy host-only contract: no derived-hermes URLs injected into endpoints.
    assert not any(
        ev.get("source") == "derived-hermes"
        for ep in rep["endpoints"]
        for ev in ep.get("evidences", [])
    )
    # Visibility reflects partial coverage (URL/feature extraction not covered by legacy plugin).
    assert rep["meta"]["visibility"]["supplemental"]["hermes"] == {"visibility": "partial"}
    # Digest preserves explicit legacy_plugin_host_only gap instead of redacting.
    digest = build_digest(rep)
    assert digest["hermes_analysis"]["status"] == "ok"
    assert "legacy_plugin_host_only" in digest["hermes_analysis"]["coverage_gaps"]


def test_pr392_pipeline_preserves_standalone_trailing_path_punctuation_and_peels_embedded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR #392 Finding 2: standalone RFC 3986 trailing path punctuation stays verbatim; embedded delimiters peel cleanly."""
    from fxapk.core import pipeline

    bundle = _build_hbc(
        version=90,
        strings=(
            ("https://api.example.test/v1/files/report.", False, False),
            ("https://api.example.test/v1/files/report;v=1!", False, False),
            ("https://api.example.test/v1/search?q=1!", False, False),
            ("(https://api.example.test/v1/info)", False, False),
            ("See (https://api.example.test/v1/nested).", False, False),
            ("See (https://api.example.test/v1/query?k=1).", False, False),
            ("<https://api.example.test/v1/angle>", False, False),
            ("<https://api.example.test/v1/angle?k=2>", False, False),
            ("Visit https://api.example.test/v1/prose. Next", False, False),
            ("Visit https://api.example.test/v1/prose?k=3. Next", False, False),
        ),
    )
    apk = _make_zip(tmp_path / "punct.apk", [(RN_BUNDLE, bundle, None)])
    apk_sha = _sha256(apk)
    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, in_proc_rich)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    ctx = FakeContext(
        package_name="com.example.punct",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.punct"><application/></manifest>',
        apk_path=str(apk),
    )
    ctx.sample_sha256 = apk_sha
    report = pipeline.run(ctx, AnalysisConfig(online=False, out_dir=str(tmp_path / "out")))
    url_values = {ep.value for ep in report.endpoints if ep.kind == "url"}
    assert "https://api.example.test/v1/files/report." in url_values
    assert "https://api.example.test/v1/files/report" not in url_values
    assert "https://api.example.test/v1/files/report;v=1!" in url_values
    assert "https://api.example.test/v1/search?q=1!" in url_values
    assert "https://api.example.test/v1/info" in url_values
    assert "https://api.example.test/v1/nested" in url_values
    assert "https://api.example.test/v1/query?k=1" in url_values
    assert "https://api.example.test/v1/angle" in url_values
    assert "https://api.example.test/v1/angle?k=2" in url_values
    assert "https://api.example.test/v1/prose" in url_values
    assert "https://api.example.test/v1/prose?k=3" in url_values


def test_pr392_pipeline_splits_query_before_template_and_ascii_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR-R2: full ?query with Unicode/%XX is preserved (stripping only #frag); templates/printf in path or query are rejected."""
    from fxapk.core import pipeline

    bundle = _build_hbc(
        version=90,
        strings=(
            ("https://api.example.test/v1/callback?code=${code}", False, False),
            ("https://api.example.test/v1/printf?id=%08x&n=%02d&s=%1$s", False, False),
            ("https://api.example.test/v1/search?q=中文#frag", True, False),
            ("https://api.example.test/v1/pct?q=%E4%B8%AD%E6%96%87&msg=hello%20a#top", False, False),
            ("https://api.example.test/v1/${ver}/cb", False, False),
            ("https://${host}.example.test/v1/cb", False, False),
        ),
    )
    apk = _make_zip(tmp_path / "query_tmpl.apk", [(RN_BUNDLE, bundle, None)])
    apk_sha = _sha256(apk)
    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, in_proc_rich)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    ctx = FakeContext(
        package_name="com.example.qtmpl",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.qtmpl"><application/></manifest>',
        apk_path=str(apk),
    )
    ctx.sample_sha256 = apk_sha
    report = pipeline.run(ctx, AnalysisConfig(online=False, out_dir=str(tmp_path / "out")))
    url_values = {ep.value for ep in report.endpoints if ep.kind == "url"}
    assert url_values == {
        "https://api.example.test/v1/search?q=中文",
        "https://api.example.test/v1/pct?q=%E4%B8%AD%E6%96%87&msg=hello%20a",
    }
    assert any(ep.kind == "domain" and ep.value == "api.example.test" for ep in report.endpoints)
    assert any(lead.value == "api.example.test" and lead.advice == ADVICE_REVIEW for lead in report.leads)


def test_pr392_pipeline_unconditionally_redacts_short_credential_path_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR-R2: static HBC business paths stay verbatim in local report.json while digest stays redacted."""
    from fxapk.core import pipeline
    from fxapk.report import json as report_json

    bundle = _build_hbc(
        version=90,
        strings=(
            ("https://api.example.test/v1/password/abc12", False, False),
            ("https://api.example.test/v1/token/x9?tenant=alpha", False, False),
            ("https://api.example.test/v1/secret/a/profile", False, False),
            ("https://api.example.test/v1/users/profile", False, False),
        ),
    )
    apk = _make_zip(tmp_path / "short_cred.apk", [(RN_BUNDLE, bundle, None)])
    apk_sha = _sha256(apk)
    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, in_proc_rich)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    ctx = FakeContext(
        package_name="com.example.shortcred",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.shortcred"><application/></manifest>',
        apk_path=str(apk),
    )
    ctx.sample_sha256 = apk_sha
    report = pipeline.run(ctx, AnalysisConfig(online=False, out_dir=str(tmp_path / "out")))
    url_values = {ep.value for ep in report.endpoints if ep.kind == "url"}
    assert url_values == {
        "https://api.example.test/v1/password/abc12",
        "https://api.example.test/v1/token/x9?tenant=alpha",
        "https://api.example.test/v1/secret/a/profile",
        "https://api.example.test/v1/users/profile",
    }
    assert "[redacted]" not in json.dumps(sorted(url_values))
    assert report.meta["hermes_analysis"]["endpoint_projection"] == "full_url"
    assert report.meta["hermes_analysis"]["query_stripped"] is False
    assert report.meta["hermes_analysis"]["host_only"] is True
    # Digest projection never leaks raw URLs or query parameters.
    digest = build_digest(report_json.to_dict(report))
    digest_hermes = json.dumps(digest["hermes_analysis"], ensure_ascii=False)
    assert "abc12" not in digest_hermes
    assert "tenant=alpha" not in digest_hermes
    assert "api.example.test" not in digest_hermes


def test_pr392_default_auto_precheck_corrupt_bundle_oversize_and_timeout_write_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR #392 Finding 6: default --hermes auto does not swallow precheck corrupt/oversize/timeout failures."""
    import struct

    from fxapk.core import hermes_analysis, pipeline

    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, in_proc_rich)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)

    # (a) Corrupt DEFLATE assets/index.android.bundle via real CLI with DEFAULT --hermes auto (no --hermes flag!).
    bundle_name = RN_BUNDLE.encode("utf-8")
    bad_deflate = b"\xff\xff\xff\xff\xff\xff\xff\xff"
    loc = (
        struct.pack(
            "<4s5H3L2H", b"PK\x03\x04", 20, 0, zipfile.ZIP_DEFLATED, 0, 0, 0, len(bad_deflate), 64, len(bundle_name), 0
        )
        + bundle_name
        + bad_deflate
    )
    cd = (
        struct.pack(
            "<4s6H3L5H2L", b"PK\x01\x02", 20, 20, 0, zipfile.ZIP_DEFLATED, 0, 0, 0, len(bad_deflate), 64, len(bundle_name), 0, 0, 0, 0, 0, 0
        )
        + bundle_name
    )
    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), len(loc), 0)
    corrupt_apk = tmp_path / "corrupt_default_auto.apk"
    corrupt_apk.write_bytes(loc + cd + eocd)
    corrupt_sha = _sha256(corrupt_apk)

    def _load_corrupt(path: str, *args: Any, **kwargs: Any) -> FakeContext:
        del args, kwargs
        ctx = FakeContext(
            package_name="com.example.corruptauto",
            manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.corruptauto"><application/></manifest>',
            apk_path=path,
        )
        ctx.sample_sha256 = corrupt_sha
        return ctx

    monkeypatch.setattr(cli, "load_apk", _load_corrupt)
    out_dir = tmp_path / "out_corrupt_auto"
    res = runner.invoke(
        cli.app,
        ["analyze", str(corrupt_apk), "--offline", "--no-companion", "--fmt", "json", "--strict", "--out", str(out_dir)],
    )
    assert res.exit_code != 0, res.output
    rep = json.loads((out_dir / "corrupt_default_auto.json").read_text(encoding="utf-8"))
    assert rep["meta"]["hermes_analysis"]["status"] == "failed"
    assert rep["meta"]["hermes_analysis"]["reason"] == "archive_decode_failed"
    assert any(row["name"] == "hermes" and row["status"] == "error" for row in rep["analyzer_status"])
    assert rep["analysis_status"] == "partial"

    # (b) Oversized APK (> MAX_APK_BYTES) writes explicit budget-gap receipt in default auto mode.
    normal_apk = _make_zip(tmp_path / "oversize_auto.apk", [("assets/plain.txt", b"x" * 128, None)])
    ctx_big = FakeContext(
        package_name="com.example.oversizeauto",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.oversizeauto"><application/></manifest>',
        apk_path=str(normal_apk),
    )
    ctx_big.sample_sha256 = _sha256(normal_apk)
    monkeypatch.setattr(hermes_analysis, "MAX_APK_BYTES", 32)
    rep_big = pipeline.run(ctx_big, AnalysisConfig(online=False, out_dir=str(tmp_path / "out_big")))
    assert rep_big.meta["hermes_analysis"]["status"] == "failed"
    assert rep_big.meta["hermes_analysis"]["reason"] == "apk_size_limit_exceeded"
    assert "apk_size_limit_exceeded" in rep_big.meta["hermes_analysis"]["coverage_gaps"]

    # (c) Precheck timeout (archive_time_budget) writes explicit failure receipt and analyzer_status="error".
    monkeypatch.setattr(hermes_analysis, "MAX_APK_BYTES", 256 * 1024 * 1024)
    monkeypatch.setattr(hermes_analysis, "_PRECHECK_DEADLINE_SECONDS", -1.0)
    rep_to = pipeline.run(ctx_big, AnalysisConfig(online=False, out_dir=str(tmp_path / "out_to")))
    assert rep_to.meta["hermes_analysis"]["status"] == "failed"
    assert rep_to.meta["hermes_analysis"]["reason"] == "archive_time_budget"
    assert any(row["name"] == "hermes" and row["status"] == "error" for row in rep_to.analyzer_status)
    assert rep_to.analysis_status == "partial"


def test_pr392_auto_mode_execution_failures_propagate_to_analyzer_error_and_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR #392 Finding 7: worker timeout and partial member decode failures mark hermes analyzer error in auto mode."""
    from fxapk.core import pipeline

    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)

    # (a) Worker timeout in default auto mode -> analyzer_status="error", analysis_status="partial", --strict fails!
    apk_timeout = _make_zip(tmp_path / "timeout_auto.apk", [(RN_BUNDLE, V89, None)])
    timeout_sha = _sha256(apk_timeout)
    real_plugin, in_proc_rich = _in_process_rich_inspector(monkeypatch)
    _install_fake_hermes_plugin(
        monkeypatch,
        real_plugin.inspect_local,
        lambda *a, **kw: real_plugin._fail_rich_payload("worker_timeout"),
    )

    def _load_timeout(path: str, *args: Any, **kwargs: Any) -> FakeContext:
        del args, kwargs
        ctx = FakeContext(
            package_name="com.example.timeoutauto",
            manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.timeoutauto"><application/></manifest>',
            apk_path=path,
        )
        ctx.sample_sha256 = timeout_sha
        return ctx

    monkeypatch.setattr(cli, "load_apk", _load_timeout)
    out_timeout = tmp_path / "out_timeout"
    res_to = runner.invoke(
        cli.app,
        ["analyze", str(apk_timeout), "--offline", "--no-companion", "--fmt", "json", "--strict", "--out", str(out_timeout)],
    )
    assert res_to.exit_code != 0, res_to.output
    rep_to = json.loads((out_timeout / "timeout_auto.json").read_text(encoding="utf-8"))
    assert rep_to["meta"]["hermes_analysis"]["status"] == "failed"
    assert rep_to["meta"]["hermes_analysis"]["reason"] == "worker_timeout"
    assert any(row["name"] == "hermes" and row["status"] == "error" for row in rep_to["analyzer_status"])
    assert rep_to["analysis_status"] == "partial"

    # (b) Multi-member APK: 1 valid HBC + 1 corrupt HBC (tampered SHA-1 -> file_hash_mismatch).
    # Valid leads & per-member receipts must be preserved AND analyzer_status="error" / analysis_status="partial"!
    good_hbc = _build_hbc(version=90, strings=(("https://surviving.example.test/v1/ok", False, False),))
    bad_hbc = bytearray(_build_hbc(version=90, strings=(("https://bad.example.test/v1", False, False),)))
    bad_hbc[-1] ^= 0xFF  # Corrupt trailing SHA-1
    apk_partial = _make_zip(
        tmp_path / "partial_decode.apk",
        [("assets/01_ok.hbc", good_hbc, None), ("assets/02_bad.hbc", bytes(bad_hbc), None)],
    )
    partial_sha = _sha256(apk_partial)
    _install_fake_hermes_plugin(monkeypatch, real_plugin.inspect_local, in_proc_rich)

    ctx_partial = FakeContext(
        package_name="com.example.partialauto",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.partialauto"><application/></manifest>',
        apk_path=str(apk_partial),
    )
    ctx_partial.sample_sha256 = partial_sha
    rep_partial = pipeline.run(ctx_partial, AnalysisConfig(online=False, out_dir=str(tmp_path / "out_partial")))
    assert rep_partial.meta["hermes_analysis"]["status"] == "partial"
    assert any(ep.value == "https://surviving.example.test/v1/ok" for ep in rep_partial.endpoints)
    members_by_name = {
        row["member"]: row for row in rep_partial.meta["hermes_analysis"]["inspected_members"]
    }
    assert members_by_name["assets/01_ok.hbc"]["status"] == "ok"
    assert members_by_name["assets/02_bad.hbc"]["status"] == "failed"
    assert members_by_name["assets/02_bad.hbc"]["coverage_gap"] == "file_hash_mismatch"
    assert any(row["name"] == "hermes" and row["status"] == "error" for row in rep_partial.analyzer_status)
    assert rep_partial.analysis_status == "partial"

    # (c) Contrast: 1 valid v90 + 1 clean unsupported_version v100 -> coverage gap, NOT execution error!
    v100_hbc = _build_hbc(version=100)
    apk_unsup = _make_zip(
        tmp_path / "partial_unsup.apk",
        [("assets/01_ok.hbc", good_hbc, None), ("assets/02_v100.hbc", v100_hbc, None)],
    )
    ctx_unsup = FakeContext(
        package_name="com.example.partialunsup",
        manifest_xml='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.partialunsup"><application/></manifest>',
        apk_path=str(apk_unsup),
    )
    ctx_unsup.sample_sha256 = _sha256(apk_unsup)
    rep_unsup = pipeline.run(ctx_unsup, AnalysisConfig(online=False, out_dir=str(tmp_path / "out_unsup")))
    assert rep_unsup.meta["hermes_analysis"]["status"] == "partial"
    assert any(row["name"] == "hermes" and row["status"] == "ran" for row in rep_unsup.analyzer_status)
    assert rep_unsup.analysis_status == "complete"
