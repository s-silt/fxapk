"""JADX producer diagnostics and separately bound, bounded instruction listings."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from fxapk.analyzers import jadx
from fxapk.core import proctree, visibility
from tests.test_jadx import _ctx, _owned

_URL = "https://instructions.example.com/path"
_PRIMARY = """package demo;
public class Vault {
    String before = "https://before.example.com/path";
    /*  JADX ERROR: JadxOverflowException in pass: RegionMakerVisitor
        synthetic-sensitive-diagnostic
     */
    public java.lang.String read(int r1) {
        throw new UnsupportedOperationException("Method not decompiled: demo.Vault.read(int):java.lang.String");
    }
}
"""
_METHOD = """    public java.lang.String read(int r1) {
        java.lang.String r3 = "https://instructions.example.com/path"
        return r3
    }
"""
_LISTING = "package demo;\npublic class Vault {\n" + _METHOD + "}\n"


@pytest.fixture(autouse=True)
def _synthetic_jadx(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jadx.tools, "resolve_jadx", lambda: (["jadx"], {}))


def _run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, primary: str = _PRIMARY,
    listing: str | None = _LISTING, first: proctree.OwnedRun | None = None,
    second: proctree.OwnedRun | None = None, change_input: bool = False,
    aliases: tuple[str, str] | None = None,
):
    ctx = _ctx(tmp_path)
    staged: list[bytes] = []
    calls: list[dict] = []

    def producer(cmd: list[str], *, timeout: float, env=None, **limits: int) -> proctree.OwnedRun:
        calls.append({"cmd": cmd, "timeout": timeout, "limits": limits})
        staged.append(Path(cmd[-1]).read_bytes())
        listing_mode = "--decompilation-mode" in cmd
        out = Path(cmd[cmd.index("-d") + 1]) / "sources" / "demo"
        out.mkdir(parents=True)
        text = listing if listing_mode else primary
        if text is not None:
            (out / "Vault.java").write_text(text, encoding="utf-8")
        if aliases:
            prefix = "C1234Arg" if listing_mode else "C1235Arg"
            source = aliases[int(listing_mode)]
            (out / f"{prefix}.java").write_text(
                f"package demo;\n/* JADX INFO: renamed from: demo.{source} */\npublic class {prefix} {{\n}}\n",
                encoding="utf-8",
            )
        if listing_mode:
            return second or _owned()
        if change_input:
            Path(ctx.apk_path).write_bytes(b"PK\x03\x04new synthetic fixture")
        return first or _owned(
            1, stdout="INFO  - progress\rERROR - finished with errors, count: 98\n",
            stderr="synthetic-sensitive-diagnostic",
        )

    monkeypatch.setattr(jadx.proctree, "run_owned", producer)
    result = jadx.JadxAnalyzer().analyze(ctx)
    assert result.error is None
    assert result.meta["jadx_receipt"]["cleanup"]["complete"] is True
    assert "https://before.example.com/path" in {item.value for item in result.endpoints}
    assert all(not Path(call["cmd"][call["cmd"].index("-d") + 1]).exists() for call in calls)
    assert all(payload == staged[0] for payload in staged)
    return result, calls


def test_target_budget_counts_the_remaining_file_and_later_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setattr(jadx, "_INSTRUCTION_MAX_TARGETS", 1)
    gaps = jadx._JavaGaps()
    gaps.collect(_PRIMARY * 3, "demo/Vault.java")
    gaps.collect(_PRIMARY, "demo/Second.java")
    assert len(gaps.targets) == 1 and gaps.stubs == 4
    assert gaps.receipt()["target_limit_omitted"] == 3
    result, _ = _run(monkeypatch, tmp_path, primary=_PRIMARY * 3)
    receipt = result.meta["jadx_receipt"]
    assert receipt["scan"]["decompilation_diagnostics"]["target_limit_omitted"] == 2
    sub = receipt["supplement"]
    assert sub["scan_limit_hit"] and sub["status"] == "partial"
    assert sub["matched_methods"] == 1 and sub["unresolved_methods"] == 2
    assert receipt["status"] == "partial" and not receipt["complete"]


def test_nonzero_and_exact_method_bind_preserve_both_evidence_windows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    result, calls = _run(monkeypatch, tmp_path)
    assert len(calls) == 2
    first, second = (call["cmd"] for call in calls)
    assert "--decompilation-mode" not in first
    assert second[second.index("--decompilation-mode") + 1] == "fallback"
    assert calls[1]["timeout"] == 120 and calls[1]["timeout"] < calls[0]["timeout"]
    assert calls[1]["limits"] == {"max_stdout_bytes": 1_048_576, "max_stderr_bytes": 1_048_576}
    assert all("-Pdex-input.verify-checksum=no" not in cmd and "--show-bad-code" not in cmd for cmd in (first, second))
    receipt = result.meta["jadx_receipt"]
    assert result.meta["jadx_status"] == "partial" and receipt["complete"] is False
    assert receipt["reason_codes"] == ["producer_partial"]
    assert len(receipt["runs"]) == 1 and receipt["runs"][0]["returncode"] == 1
    assert receipt["runs"][0]["producer_error_count"] == 98
    assert receipt["scan"]["files_processed"] == 1 and result.meta["jadx_java_files"] == 1
    assert receipt["scan"]["decompilation_diagnostics"] == {
        "error_markers": 1, "error_files": 1, "method_stubs": 1, "affected_files": 1,
        "passes": {"region_maker": 1},
    }
    sub = receipt["supplement"]
    assert sub["mode"] == "fallback" and sub["returncode"] == 0
    assert sub["run"]["options_digest"] != receipt["options_digest"]
    assert sub["status"] == "ok" and sub["reason_codes"] == []
    assert sub["matched_methods"] == sub["target_methods"] == 1
    assert sub["unresolved_methods"] == 0 and sub["instruction_lines"] == 2
    assert sub["files_total"] == sub["files_scanned"] == 1
    assert sub["bytes_scanned"] == sub["bytes_total"] > 0 and not sub["scan_limit_hit"]
    assert _URL in {item.value for item in result.endpoints}
    assert visibility.assess({"meta": result.meta})["sources"]["java"]["visibility"] == "partial"
    rendered = json.dumps(receipt)
    assert all(value not in rendered for value in ("synthetic-sensitive-diagnostic", _URL, "Vault.java", "demo.Vault"))


@pytest.mark.parametrize("listing", [
    _LISTING.replace("int r1", "long r1"),
    _LISTING.replace("class Vault", "class Other"),
    _LISTING.replace("read(", "different("),
    _LISTING.replace("public java.lang.String read", "public java.lang.Object read"),
    _LISTING.replace(_METHOD, _METHOD * 2),
    _LISTING.replace(_METHOD, _METHOD.splitlines()[0] + "\n    }\n"),
    _LISTING.replace("return r3", 'throw new UnsupportedOperationException("Method not decompiled: demo.Vault.read(int):java.lang.String");'),
    _LISTING.replace("    }\n}\n", ""),
])
def test_non_matching_ambiguous_empty_or_unclosed_body_never_supplies_findings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, listing: str,
) -> None:
    result, calls = _run(monkeypatch, tmp_path, listing=listing)
    assert len(calls) == 2 and _URL not in {item.value for item in result.endpoints}
    sub = result.meta["jadx_receipt"]["supplement"]
    assert sub["status"] == "partial" and sub["matched_methods"] == 0 and sub["unresolved_methods"] == 1
    assert "unresolved_methods" in sub["reason_codes"]


@pytest.mark.parametrize(("alias", "expected"), [("Input", 1), ("Different", 0)])
def test_renumbered_parameter_requires_verified_original_type_on_both_sides(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, alias: str, expected: int,
) -> None:
    first = _PRIMARY.replace("int r1", "demo.C1235Arg r1").replace("read(int)", "read(demo.C1235Arg)")
    second = _LISTING.replace("int r1", "demo.C1234Arg r1")
    result, _ = _run(monkeypatch, tmp_path, primary=first, listing=second, aliases=("Input", alias))
    sub = result.meta["jadx_receipt"]["supplement"]
    assert sub["matched_methods"] == expected and sub["unresolved_methods"] == 1 - expected
    assert (_URL in {item.value for item in result.endpoints}) is bool(expected)


@pytest.mark.parametrize("second", [
    _owned(2), _owned(timed_out=True), _owned(reasons=("output_read_failed",)),
    _owned(reasons=("output_limit",)), _owned(reasons=("tree_state_unverified",)),
    _owned(stdout="ERROR - finished with errors, count: 1"),
])
def test_supplement_process_failure_never_turns_into_success_or_second_retry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, second: proctree.OwnedRun,
) -> None:
    result, calls = _run(monkeypatch, tmp_path, second=second)
    assert len(calls) == 2
    receipt = result.meta["jadx_receipt"]
    assert receipt["runs"][0]["returncode"] == 1 and receipt["complete"] is False
    sub = receipt["supplement"]
    assert sub["status"] in ("timeout", "partial")
    assert sub["returncode"] == second.returncode and "supplement_process_incomplete" in sub["reason_codes"]
    assert sub["files_scanned"] == 0 and sub["unresolved_methods"] == 1
    assert _URL not in {item.value for item in result.endpoints}


def test_clean_primary_success_runs_once(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    primary = 'class C { String before = "https://before.example.com/path"; }'
    result, calls = _run(monkeypatch, tmp_path, first=_owned(), primary=primary)
    receipt = result.meta["jadx_receipt"]
    assert len(calls) == 1 and receipt["complete"] is True
    assert "supplement" not in receipt and "decompilation_diagnostics" not in receipt["scan"]


def test_zero_exit_empty_listing_remains_unresolved(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result, calls = _run(monkeypatch, tmp_path, listing=None)
    sub = result.meta["jadx_receipt"]["supplement"]
    assert len(calls) == 2 and sub["returncode"] == 0 and sub["files_total"] == 0
    assert sub["status"] == "partial" and sub["unresolved_methods"] == 1
    assert "supplement_output_empty" in sub["reason_codes"]


def test_known_producer_gap_blocks_unverified_repair(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    first = _owned(1, stderr="ERROR - Failed to read zip entry: fixture.apk:classes2.dex")
    result, calls = _run(monkeypatch, tmp_path, first=first)
    assert len(calls) == 1
    receipt = result.meta["jadx_receipt"]
    assert "producer_dex_input_read_error" in receipt["reason_codes"]
    assert receipt["supplement"]["status"] == "skipped"
    assert receipt["supplement"]["unresolved_methods"] == 1


def test_changed_input_cannot_be_attached_to_the_first_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    result, calls = _run(monkeypatch, tmp_path, change_input=True)
    assert len(calls) == 1
    sub = result.meta["jadx_receipt"]["supplement"]
    assert sub["status"] == "failed" and "input_identity_mismatch" in sub["reason_codes"]
    assert sub["unresolved_methods"] == 1 and sub["matched_methods"] == 0


def test_supplement_has_separate_bounded_bytes_and_rejects_partial_body(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setattr(jadx, "_INSTRUCTION_MAX_BYTES", 100)
    result, _ = _run(monkeypatch, tmp_path)
    receipt = result.meta["jadx_receipt"]
    sub = receipt["supplement"]
    assert receipt["scan"]["truncated_files"] == 0
    assert sub["truncated_files"] == 1 and sub["bytes_total"] > sub["bytes_scanned"] == 100
    assert sub["status"] == "partial" and sub["unresolved_methods"] == 1
    assert _URL not in {item.value for item in result.endpoints}


def test_extra_dex_preserves_verify_checksum_no_in_fallback_and_options_digest(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    extra_dex = tmp_path / "dumped.dex"
    extra_dex.write_bytes(b"dex\n037\0" + b"\x00" * 104)
    ctx.extra_dex_paths = [str(extra_dex)]
    calls: list[list[str]] = []

    def producer(cmd: list[str], *, timeout: float, env=None, **limits: int) -> proctree.OwnedRun:
        calls.append(cmd)
        listing_mode = "--decompilation-mode" in cmd
        out = Path(cmd[cmd.index("-d") + 1]) / "sources" / "demo"
        out.mkdir(parents=True)
        (out / "Vault.java").write_text(_LISTING if listing_mode else _PRIMARY, encoding="utf-8")
        if listing_mode:
            return _owned()
        return _owned(1, stdout="ERROR - finished with errors, count: 1\n")

    monkeypatch.setattr(jadx.proctree, "run_owned", producer)
    result = jadx.JadxAnalyzer().analyze(ctx)
    assert len(calls) == 2
    assert "-Pdex-input.verify-checksum=no" in calls[0]
    assert "-Pdex-input.verify-checksum=no" in calls[1]
    assert calls[1][calls[1].index("--decompilation-mode") + 1] == "fallback"
    receipt = result.meta["jadx_receipt"]
    sub = receipt["supplement"]
    assert sub["status"] == "ok"
    assert sub["run"]["options_digest"] != receipt["options_digest"]
    assert _URL in {item.value for item in result.endpoints}
