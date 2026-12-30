"""Synthetic cross-checks for the original, DEX and two focused JADX scopes."""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from fxapk.analyzers import jadx_focused as focus
from fxapk.core.models import Report
from fxapk.core.proctree import OwnedRun
from fxapk.core.visibility import java_recovery_summary
from fxapk.report.digest import build_digest
from fxapk.report.html import render_to_string
from tests.test_upload_java_recovery import _meta


def _proof():
    m = _meta()
    x = m["jadx_receipt"]["supplement"]
    records = [
        {
            "target_index": i, "method_descriptor_sha256": hashlib.sha256(f"m{i}".encode()).hexdigest(),
            "dex_ordinal": 0, "dex_sha256": "f" * 64, "instruction_count": 2,
            "insns_sha256": "d" * 64, "code_item_offset": 128 + 32 * i,
            "insns_offset": 144 + 32 * i, "insns_bytes": 6, "also_in_fallback": i == 0,
        }
        for i in range(4)
    ]
    x.update(
        dex_review={
            "status": "ok", "reason_codes": [], "targets": 4, "bytes_scanned": 512, "dex_files": 1,
            "records": records, "verified_methods": 4, "overlap_methods": 1, "instruction_count": 8,
        }, dex_matched_methods=3, dex_instruction_count=6, remaining_unverified_methods=0,
    )
    bodies = [
        {
            **{k: row[k] for k in ("target_index", "code_item_offset", "method_descriptor_sha256")},
            "body_sha256": "a" * 64, "body_bytes": 111, "lines": 5, "warnings": 0, "jumps": 1,
        }
        for row in records
    ]
    clean = {
        "target_count": 4, "ownership_complete": True, "termination_complete": True,
        "timed_out": False, "forced_tree_kill": False, "mode": "simple", "status": "ok",
        "returncode": 0, "records": bodies, "scanned": 4, "producer_errors": 0, "reason_codes": [],
    }
    bad = {
        **clean, "mode": "restructure", "returncode": 3, "records": [], "producer_errors": 1,
        "scanned": 0, "reason_codes": ["producer_incomplete", "missing_method_body"], "status": "partial",
    }
    x["method_review"] = {
        "scope": "dex_bound_jadx_api/1", "target_count": 4,
        "status": "partial", "reason_codes": ["focused_pass_incomplete"], "runs": [clean, bad],
    }
    return m


def test_method_overlap_is_deduplicated_and_failed_pass_does_not_promote_source():
    meta = _proof()
    summary = java_recovery_summary(meta)
    assert summary and summary["status"] == "partial" and summary["first_returncode"] == 1
    assert summary["remaining_unverified_methods"] == 0 and summary["dex_additional"] == 3
    assert summary["simple"]["scanned"] == 4 and summary["restructure"]["scanned"] == 0
    assert build_digest({"meta": meta})["visibility"]["java_recovery"] == summary
    html = render_to_string(Report("org.example.test", meta, [], [], [], []))
    assert "其中 1 个方法与前一步重合" in html and "结构化尝试退出码为 3" in html


@pytest.mark.parametrize("which,key,value", [
    ("raw", "dex_instruction_count", 8), ("raw", "remaining_unverified_methods", True),
    ("raw", "dex_matched_methods", 4), ("dex", "overlap_methods", 0), ("dex", "verified_methods", 5),
    ("dex", "status", "skipped"), ("dex", "instruction_count", 5), ("dex", "bytes_scanned", 150),
    ("method", "target_index", 1), ("method", "insns_bytes", 3), ("method", "insns_offset", 128),
    ("method", "code_item_offset", 125), ("method", "also_in_fallback", 1),
    ("method", "dex_sha256", "9" * 64), ("method", "insns_sha256", "bogus"),
    ("simple", "returncode", False), ("simple", "forced_tree_kill", True),
    ("simple", "producer_errors", 1), ("simple", "mode", "restructure"),
    ("simple", "scanned", 3), ("body", "target_index", 1), ("body", "body_sha256", "bad"),
    ("body", "method_descriptor_sha256", "0" * 64), ("body", "warnings", 1),
    ("body", "code_item_offset", 400), ("body", "lines", 0), ("body", "body_bytes", 0),
    ("restructure", "scanned", 1), ("restructure", "returncode", 0),
])
def test_cross_scope_inconsistencies_are_not_accepted(which, key, value):
    m = _proof()
    x = m["jadx_receipt"]["supplement"]
    dex = x["dex_review"]
    s, r = x["method_review"]["runs"]
    obj = {"raw": x, "dex": dex, "method": dex["records"][0], "simple": s,
           "body": s["records"][0], "restructure": r}[which]
    obj[key] = value
    assert java_recovery_summary(m) == {"status": "unverified"}


def test_unavailable_api_is_visible_without_dropping_dex_evidence():
    m = _proof()
    methods = m["jadx_receipt"]["supplement"]["method_review"]
    methods.update(status="skipped", runs=[], reason_codes=["matching_jadx_jar_or_jdk_unavailable"])
    y = java_recovery_summary(m)
    assert y and y["focused_status"] == "skipped" and "simple" not in y
    assert y["status"] == "partial" and y["remaining_unverified_methods"] == 0


def _write_output(folder, body=b"int example() { return 1; }", *, errors=0):
    (folder / "0.body").write_bytes(body)
    (folder / "index.txt").write_text(
        f"SIMPLE {errors}\n0 {'a' * 64} 128 {hashlib.sha256(body).hexdigest()}\n", encoding="ascii",
    )
    return [{"method_descriptor_sha256": "a" * 64, "code_item_offset": 128, "target_index": 7}]


@pytest.mark.parametrize("change", ["body", "index", "duplicate", "descriptor", "offset", "errors", "oversized"])
def test_only_verified_output_is_consumed(tmp_path: Path, change):
    items = _write_output(tmp_path)
    idx = tmp_path / "index.txt"
    if change == "body":
        (tmp_path / "0.body").write_bytes(b"changed")
    elif change == "index":
        idx.write_text("SIMPLE 0\n", encoding="ascii")
    elif change == "duplicate":
        idx.write_text(idx.read_text() * 2, encoding="ascii")
    elif change == "descriptor":
        items[0]["method_descriptor_sha256"] = "b" * 64
    elif change == "offset":
        items[0]["code_item_offset"] = 144
    elif change == "errors":
        _write_output(tmp_path, errors=1)
    else:
        _write_output(tmp_path, b"a" * 131073)
    with pytest.raises(ValueError):
        focus._decode(tmp_path, "SIMPLE", items, 0)


@pytest.mark.parametrize("body", [b"", b"void m() {}", b"int x(){ /* JADX ERROR */ }",
                                  b"void x(){ /* Method not decompiled: */ }"])
def test_empty_or_stub_body_does_not_count(tmp_path, body):
    items = _write_output(tmp_path, body)
    assert focus._decode(tmp_path, "SIMPLE", items, 0) == (0, [])


@pytest.mark.parametrize("invalid", ["exit", "timeout", "tree", "staging", "changed", "overflow", "scan", "clean"])
def test_process_and_stage_checks_precede_consumption(monkeypatch, tmp_path, invalid):
    calls = []
    scanned = []
    expected = [{"method_descriptor_sha256": "a" * 64, "code_item_offset": 128, "target_index": 7}]

    def run(cmd, **kwargs):
        calls.append(cmd)
        assert kwargs["max_stdout_bytes"] == kwargs["max_stderr_bytes"] == 262144
        _write_output(tmp_path / "SIMPLE", errors=int(invalid == "exit"))
        return OwnedRun(
            returncode=3 if invalid == "exit" else 0, stdout="", stderr="", timed_out=invalid == "timeout",
            ownership_complete=True, termination_complete=invalid != "tree", forced_tree_kill=False,
            reason_codes=("output_limit",) if invalid == "overflow" else (),
        )

    def consume(text, rel):
        scanned.append(rel)
        return int(invalid == "scan")

    monkeypatch.setattr(focus.proctree, "run_owned", run)
    row = focus._one(
        tmp_path, "SIMPLE", ["java"], {}, ["app.apk"], expected,
        lambda: invalid != "staging" and not (invalid == "changed" and calls), consume,
    )
    assert len(calls) == int(invalid != "staging")
    assert len(scanned) == int(invalid in ("scan", "clean"))
    assert row["scanned"] == int(invalid == "clean")
    assert (row["status"] == "ok") == (invalid == "clean")


@pytest.mark.parametrize("same_hash,same_offset", [(True, True), (True, False), (False, True)])
def test_dex_content_identity_is_not_its_ordinal(same_hash, same_offset):
    meta = _proof()
    extra = meta["jadx_receipt"]["supplement"]
    proof = extra["dex_review"]
    proof["dex_files"] = 2
    record = proof["records"][1]
    record["dex_ordinal"] = 1
    if not same_hash:
        record["dex_sha256"] = "b" * 64
    if same_offset:
        record.update(code_item_offset=128, insns_offset=144)
        extra["method_review"]["runs"][0]["records"][1]["code_item_offset"] = 128
    summary = java_recovery_summary(meta)
    if same_hash:
        assert summary == {"status": "unverified"}
    else:
        assert summary and summary["dex_verified_methods"] == 4


@pytest.mark.parametrize("errors", [0, 42, False, "0"])
def test_zero_fallback_matches_still_require_a_clean_process(errors):
    meta = _proof()
    extra = meta["jadx_receipt"]["supplement"]
    extra.update(matched_methods=0, unresolved_methods=8, remaining_unverified_methods=4,
                 dex_matched_methods=4, dex_instruction_count=8, instruction_lines=0)
    extra["dex_review"]["records"][0]["also_in_fallback"] = False
    extra["dex_review"]["overlap_methods"] = 0
    extra["run"]["producer_error_count"] = errors
    if type(errors) is int and not errors:
        summary = java_recovery_summary(meta)
        assert summary and summary["remaining_unverified_methods"] == 4
        extra["run"]["reason_codes"] = ["process_incomplete"]
    assert java_recovery_summary(meta) == {"status": "unverified"}


@pytest.mark.parametrize("body", [
    b"void example(){ /* unavailable */ }",
    b"void example(){ // explanation \r\n /* } */ ; }",
    b"void example(){ // closing brace is also a comment }",
    b'@Example(names={"url"}) void example(){ /**/ }',
    b"void example(){ /*" + b"*" * 120000 + b"}",
    b'void example(){ String a = "unterminated; }',
], ids=["comment", "mixed", "line", "annotation", "long_block", "unclosed_quote"])
def test_comment_only_or_unclosed_method_is_not_consumed(tmp_path, body):
    items = _write_output(tmp_path, body)
    assert focus._decode(tmp_path, "SIMPLE", items, 0) == (0, [])


@pytest.mark.parametrize("body", [
    b'String m() { return "https://example.org/a/*test*/"; }',
    b'String m() { return "\\"{//}"; /* omit */ }',
    b"char m() { return '}'; }",
    b'String m() { return """\nhttps://example.org/ // } /*\n"""; }',
    b'@Example(names={"{", "}"}) void m(){ // ignore\n run(); }',
    b'void m() { /* note */ if (ready()) { run(); } }',
], ids=["url", "escaped_quote", "char", "text_block", "annotation", "nested"])
def test_literal_markers_do_not_change_original_body(tmp_path, body):
    items = _write_output(tmp_path, body)
    errors, rows = focus._decode(tmp_path, "SIMPLE", items, 0)
    assert errors == 0 and len(rows) == 1 and rows[0][1].encode("utf-8") == body


def test_jadx_method_review_disables_checksum_verification_only_for_extra_dex() -> None:
    import re

    driver = (Path(__file__).resolve().parents[1] / "fxapk" / "analyzers" / "JadxMethodReview.java").read_text("utf-8")
    code = re.sub(r"/\*[\s\S]*?\*/|//[^\n]*", "", driver)
    expected = 'if (!derived && inputs.size() > 1) options.getPluginOptions().put("dex-input.verify-checksum", "no");'
    set_inputs = "options.setInputFiles(inputs);"
    assert expected in code
    assert code.index(expected) < code.index(set_inputs)


def test_jadx_method_review_loads_extra_dex_with_stale_checksum_when_runtime_available(
    tmp_path: Path,
) -> None:
    from fxapk.analyzers import jadx, jadx_method_proof as proof
    from fxapk.core import tools
    from tests.test_jadx_method_proof import _apk, _single_method_dex

    resolved = tools.resolve_jadx()
    if not resolved or not focus._runtime(resolved):
        pytest.skip("matching jadx jar or JDK not installed locally")
    apk_dex = _single_method_dex(b"Ldemo/Shell;", b"noop", b"I", b"I", b"II", full_layout=True)
    extra_dex = _single_method_dex(
        b"Ldemo/Vault;", b"read", b"I", b"Ljava/lang/String;", b"LI", zero_checksum=True, full_layout=True,
    )
    assert extra_dex[8:12] == bytes(4)
    assert int.from_bytes(extra_dex[52:56], "little") > 0
    apk, _ = _apk(tmp_path, apk_dex)
    extra = tmp_path / "dumped.dex"
    extra.write_bytes(extra_dex)
    identity = jadx._staged_identity(apk, [str(extra)])
    key = ("demo.Vault", "read", ("int",), "java.lang.String")
    descriptors: dict[int, str] = {}
    verified = proof.verify_code(apk, [str(extra)], identity, {0: key}, emit=descriptors.__setitem__)
    assert verified["status"] == "ok" and verified["records"]
    tmp_dirs: list[str] = []
    consumed: list[tuple[str, str]] = []
    review = focus.review(
        apk,
        [str(extra)],
        identity,
        resolved,
        tmp_dirs,
        descriptors,
        verified["records"],
        lambda body, loc: consumed.append((body, loc)) or 0,
    )
    assert review["status"] == "ok"
    assert len(review["runs"]) == 2
    assert all(run["status"] == "ok" and run["scanned"] == 1 for run in review["runs"])
    assert consumed
    assert len(consumed) == 2 and all("read(" in body for body, _ in consumed)

    apk, _ = _apk(tmp_path, _single_method_dex(b"Ldemo/Shell;", b"noop", b"I", b"I", b"II"))
    extra.write_bytes(_single_method_dex(
        b"Ldemo/Vault;", b"read", b"I", b"Ljava/lang/String;", b"LI", zero_checksum=True,
    ))
    identity = jadx._staged_identity(apk, [str(extra)])
    descriptors.clear()
    verified = proof.verify_code(apk, [str(extra)], identity, {0: key}, emit=descriptors.__setitem__)
    assert verified["status"] == "ok" and verified["records"]
    consumed.clear()
    incomplete = focus.review(
        apk, [str(extra)], identity, resolved, tmp_dirs, descriptors, verified["records"],
        lambda body, loc: consumed.append((body, loc)) or 0,
    )
    assert incomplete["status"] == "partial"
    assert len(incomplete["runs"]) == 2
    assert all("missing_method_body" in run["reason_codes"] for run in incomplete["runs"])
    assert not consumed


def test_first_method_without_blank_line_uses_its_own_body(tmp_path: Path) -> None:
    import subprocess
    from zipfile import ZipFile

    from fxapk.analyzers import jadx, jadx_method_proof as proof
    from fxapk.core import tools
    from tests.test_jadx_method_proof import _apk

    resolved = tools.resolve_jadx()
    runtime = focus._runtime(resolved)
    if not runtime:
        pytest.skip("matching jadx jar or JDK not installed locally")
    java, jar, env = runtime
    with ZipFile(jar) as bundle:
        if "com/android/tools/r8/D8.class" not in bundle.namelist():
            pytest.skip("JADX distribution lacks D8 for the synthetic APK")
    javac = java.resolve().with_name("javac" + java.suffix)
    source = tmp_path / "Sample.java"
    source.write_text(
        'package demo; public final class Sample { public String target(int item) { '
        'if (item == 1) return "https://api.example.org/entry"; return "https://offline.example.org/test"; } }',
        encoding="utf-8",
    )
    subprocess.run([javac, "--release", "8", "-d", tmp_path, source], env=env, check=True, timeout=60)
    subprocess.run(
        [java, "-cp", jar, "com.android.tools.r8.D8", "--output", tmp_path, "--min-api", "23",
         tmp_path / "demo" / "Sample.class"],
        env=env, check=True, timeout=60,
    )
    apk, identity = _apk(tmp_path, (tmp_path / "classes.dex").read_bytes())
    key = ("demo.Sample", "target", ("int",), "java.lang.String")
    descriptors: dict[int, str] = {}
    verified = proof.verify_code(apk, [], identity, {0: key}, emit=descriptors.__setitem__)
    assert verified["status"] == "ok" and len(verified["records"]) == 1
    assert descriptors == {0: "Ldemo/Sample;->target(I)Ljava/lang/String;"}
    assert identity == jadx._staged_identity(apk, [])
    consumed: dict[str, str] = {}
    review = focus.review(
        apk, [], identity, resolved, [], descriptors, verified["records"],
        lambda body, loc: consumed.__setitem__(loc, body) or 0,
    )
    assert review["status"] == "ok"
    assert set(consumed) == {"jadx-simple/method-0.java", "jadx-restructure/method-0.java"}
    for loc, body in consumed.items():
        assert "target(" in body and "api.example.org/entry" in body and "class Sample" not in body
        run = next(r for r in review["runs"] if loc.startswith("jadx-" + r["mode"] + "/"))
        assert run["records"][0]["body_sha256"] == hashlib.sha256(body.encode()).hexdigest()
        assert run["records"][0]["code_item_offset"] == verified["records"][0]["code_item_offset"]
