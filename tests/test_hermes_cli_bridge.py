"""Synthetic tests for bounded offline --hermes CLI bridge and digest projection."""

from __future__ import annotations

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
from fxapk.core.models import Report
from fxapk.report.digest import build_digest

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
) -> None:
    fake_mod = types.ModuleType("fxapk_hermes.plugin")
    fake_mod.inspect_local = inspector  # type: ignore[attr-defined]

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


def test_cli_hermes_flag_rejects_online_and_dynamic(tmp_path: Path) -> None:
    apk = _make_zip(tmp_path / "sample.apk", [("assets/index.hbc", b"abc", None)])
    res_online = runner.invoke(
        cli.app,
        ["analyze", str(apk), "--online", "--hermes", "auto", "--out", str(tmp_path / "out1")],
    )
    assert res_online.exit_code == 2

    res_dynamic = runner.invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--offline",
            "--dynamic",
            "--hermes",
            "auto",
            "--out",
            str(tmp_path / "out2"),
        ],
    )
    assert res_dynamic.exit_code == 2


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
    if mode in (None, "off"):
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
