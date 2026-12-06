from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import threading
from types import SimpleNamespace

import typer
from typer.testing import CliRunner

from fxapk import cli
from fxapk.commands._shared import (
    _OFFLINE_PUBLISH_LOCK_NAME,
    _publish_letter_drafts,
    _write_reports,
)
from fxapk.core import atomic as core_atomic
from fxapk.core import pipeline
from fxapk.core.models import (
    ANALYSIS_MODE_PASSIVE,
    Confidence,
    Endpoint,
    Evidence,
    EvidenceScope,
    Lead,
    LeadCategory,
    Report,
)
from fxapk.report import html as report_html
from fxapk.report import json as report_json
from fxapk.report import pdf as report_pdf
from fxapk.report.digest import build_digest
from fxapk.report.letters import build_letters


def test_offline_analyze_publishes_redacted_digest_without_replacing_files(tmp_path, monkeypatch):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    out_online = tmp_path / "reports-online"
    out = tmp_path / "reports-offline"
    ctx = SimpleNamespace(package_name="test.sample")
    report = Report(package_name=ctx.package_name, meta={}, leads=[], endpoints=[],
                    findings=[], analyzer_status=[])
    monkeypatch.setattr(cli, "load_apk", lambda *a, **kw: ctx)
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *a: report)
    runner = CliRunner()
    assert runner.invoke(
        cli.app, ["analyze", str(apk), "--fmt", "json", "--out", str(out_online)]
    ).exit_code == 0
    online_canonical = json.loads((out_online / "sample.json").read_text(encoding="utf-8"))
    assert json.loads((out_online / "digest.json").read_text(encoding="utf-8")) == build_digest(
        online_canonical, redact=True
    )

    args = [
        "analyze",
        str(apk),
        "--fmt",
        "json",
        "--out",
        str(out),
        "--offline",
        "--with-offline-artifacts",
    ]
    digest = out / "digest.json"
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, result.exception
    canonical = json.loads((out / "sample.json").read_text(encoding="utf-8"))
    assert json.loads(digest.read_text(encoding="utf-8")) == build_digest(canonical, redact=True)
    digest.write_bytes(b"unrelated file")
    repeat = runner.invoke(cli.app, args)
    assert repeat.exit_code == 2
    assert digest.read_bytes() == b"unrelated file"


def test_offline_analyze_publishes_provider_plan_and_eligible_letters_without_overwrite(
    tmp_path, monkeypatch
):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    out_online = tmp_path / "reports-online"
    out = tmp_path / "reports-offline"
    ctx = SimpleNamespace(package_name="test.sample")
    direct_ev = Evidence(
        source="dex",
        location="Lcom/example/Api;->BASE_URL",
        snippet="https://api.example.test/v1",
        scope=EvidenceScope.CASE_EVIDENCE,
    )
    report = Report(
        package_name=ctx.package_name,
        meta={},
        endpoints=[
            Endpoint(
                kind="domain",
                value="api.example.test",
                evidences=[direct_ev],
            )
        ],
        leads=[
            Lead(
                category=LeadCategory.DOMAIN,
                value="api.example.test",
                confidence=Confidence.HIGH,
                advice="建议调证",
                where_to_request="某云服务商",
                evidence_to_obtain=["租户实名信息与登录日志"],
                source_refs=[direct_ev],
            )
        ],
        findings=[],
        analyzer_status=[],
    )
    monkeypatch.setattr(cli, "load_apk", lambda *a, **kw: ctx)
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *a: report)

    runner = CliRunner()
    assert runner.invoke(
        cli.app, ["analyze", str(apk), "--fmt", "json", "--out", str(out_online)]
    ).exit_code == 0
    assert (out_online / "provider-plan.json").is_file()
    assert (out_online / "letters" / "DOMAIN_api.example.test.md").is_file()
    assert (out_online / "letters" / "index.md").is_file()

    args = [
        "analyze",
        str(apk),
        "--fmt",
        "json",
        "--out",
        str(out),
        "--offline",
        "--with-offline-artifacts",
    ]
    plan_path = out / "provider-plan.json"
    letters_dir = out / "letters"

    result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, result.exception

    canonical_bytes = (out / "sample.json").read_bytes()
    canonical = json.loads(canonical_bytes.decode("utf-8"))

    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    assert plan["evidence_values"] == "omit"
    assert plan["network_requests"] == 0
    assert plan["operator_identity_asserted"] is False
    assert plan["source_report_sha256"] == hashlib.sha256(canonical_bytes).hexdigest()
    assert "api.example.test" not in plan_path.read_text(encoding="utf-8")

    expected_letters = build_letters(canonical)
    assert len(expected_letters) == 1
    draft_path = letters_dir / "DOMAIN_api.example.test.md"
    index_path = letters_dir / "index.md"
    assert draft_path.read_text(encoding="utf-8") == expected_letters[0]["body_md"]
    assert "DOMAIN_api.example.test.md" in index_path.read_text(encoding="utf-8")

    plan_path.write_bytes(b"unrelated plan")
    draft_path.write_bytes(b"unrelated draft")
    index_path.write_bytes(b"unrelated index")
    repeat = runner.invoke(cli.app, args)
    assert repeat.exit_code == 2
    assert plan_path.read_bytes() == b"unrelated plan"
    assert draft_path.read_bytes() == b"unrelated draft"
    assert index_path.read_bytes() == b"unrelated index"


def test_offline_analyze_emits_no_letters_for_ineligible_evidence(tmp_path, monkeypatch):
    apk = tmp_path / "ineligible.apk"
    apk.write_bytes(b"synthetic input")
    out = tmp_path / "reports"
    ctx = SimpleNamespace(package_name="test.ineligible")
    batch_only_ev = Evidence(
        source="corpus",
        location="batch_ref:1",
        snippet="ref.example.test",
        scope=EvidenceScope.BATCH_REFERENCE,
    )
    direct_ev = Evidence(
        source="dex",
        location="Lcom/example/Crypto;->KEY",
        snippet="aes-key",
        scope=EvidenceScope.CASE_EVIDENCE,
    )
    report = Report(
        package_name=ctx.package_name,
        meta={},
        endpoints=[],
        leads=[
            Lead(
                category=LeadCategory.DOMAIN,
                value="ref.example.test",
                confidence=Confidence.HIGH,
                advice="建议调证",
                where_to_request="某云服务商",
                evidence_to_obtain=["租户实名信息"],
                source_refs=[batch_only_ev],
            ),
            Lead(
                category=LeadCategory.DOMAIN,
                value="unverified.example.test",
                confidence=Confidence.LOW,
                advice="待核实",
                where_to_request="某云服务商",
                evidence_to_obtain=["租户实名信息"],
                source_refs=[direct_ev],
            ),
            Lead(
                category=LeadCategory.CRYPTO_RECIPE,
                value="AES/CBC/PKCS5Padding",
                confidence=Confidence.HIGH,
                advice="建议调证",
                where_to_request="（解密配方，非调证对象）",
                evidence_to_obtain=["解密配方"],
                source_refs=[direct_ev],
            ),
        ],
        findings=[],
        analyzer_status=[],
    )
    monkeypatch.setattr(cli, "load_apk", lambda *a, **kw: ctx)
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *a: report)

    args = [
        "analyze",
        str(apk),
        "--fmt",
        "json",
        "--out",
        str(out),
        "--offline",
        "--with-offline-artifacts",
    ]
    result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == 0, result.exception
    assert (out / "digest.json").is_file()
    assert (out / "provider-plan.json").is_file()
    assert not (out / "letters").exists()


def test_offline_analyze_omits_provider_plan_without_json_and_blocks_stale_letter_index(
    tmp_path, monkeypatch
):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    out = tmp_path / "reports"
    letters_dir = out / "letters"
    letters_dir.mkdir(parents=True)
    stale_draft = letters_dir / "DOMAIN_api.example.test.md"
    stale_draft.write_bytes(b"stale draft")

    ctx = SimpleNamespace(package_name="test.sample")
    direct_ev = Evidence(
        source="dex",
        location="Lcom/example/Api;->BASE_URL",
        snippet="https://api.example.test/v1",
        scope=EvidenceScope.CASE_EVIDENCE,
    )
    report = Report(
        package_name=ctx.package_name,
        meta={},
        endpoints=[
            Endpoint(
                kind="domain",
                value="api.example.test",
                evidences=[direct_ev],
            )
        ],
        leads=[
            Lead(
                category=LeadCategory.DOMAIN,
                value="api.example.test",
                confidence=Confidence.HIGH,
                advice="建议调证",
                where_to_request="某云服务商",
                evidence_to_obtain=["租户实名信息与登录日志"],
                source_refs=[direct_ev],
            )
        ],
        findings=[],
        analyzer_status=[],
    )
    monkeypatch.setattr(cli, "load_apk", lambda *a, **kw: ctx)
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *a: report)

    result = CliRunner().invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--fmt",
            "html",
            "--out",
            str(out),
            "--offline",
            "--with-offline-artifacts",
        ],
    )
    assert result.exit_code == 2
    assert not (out / "digest.json").exists()
    assert not (out / "provider-plan.json").exists()
    assert stale_draft.read_bytes() == b"stale draft"
    assert not (letters_dir / "index.md").exists()

    clean_out = tmp_path / "reports-clean-html"
    clean_result = CliRunner().invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--fmt",
            "html",
            "--out",
            str(clean_out),
            "--offline",
            "--with-offline-artifacts",
        ],
    )
    assert clean_result.exit_code == 0, clean_result.exception
    assert (clean_out / "digest.json").is_file()
    assert not (clean_out / "provider-plan.json").exists()
    assert (clean_out / "letters" / "index.md").is_file()


def _synthetic_report(package_name: str, domain: str) -> Report:
    ev = Evidence(
        source="dex",
        location="Lcom/example/Api;->HOST",
        snippet=f"https://{domain}/api",
        scope=EvidenceScope.CASE_EVIDENCE,
    )
    return Report(
        package_name=package_name,
        meta={},
        endpoints=[Endpoint(kind="domain", value=domain, evidences=[ev])],
        leads=[
            Lead(
                category=LeadCategory.DOMAIN,
                value=domain,
                confidence=Confidence.HIGH,
                advice="建议调证",
                where_to_request="某云服务商",
                evidence_to_obtain=["租户实名信息与登录日志"],
                source_refs=[ev],
            )
        ],
        findings=[],
        analyzer_status=[],
    )


def test_successive_different_offline_analyses_refuse_same_dir_and_succeed_separately(
    tmp_path, monkeypatch
):
    alpha_apk = tmp_path / "alpha.apk"
    beta_apk = tmp_path / "beta.apk"
    alpha_apk.write_bytes(b"synthetic alpha")
    beta_apk.write_bytes(b"synthetic beta")

    reports_by_pkg = {
        "test.alpha": _synthetic_report("test.alpha", "alpha.example.test"),
        "test.beta": _synthetic_report("test.beta", "beta.example.test"),
    }

    def fake_load_apk(path, *_args, **_kwargs):
        pkg = "test.alpha" if path.endswith("alpha.apk") else "test.beta"
        return SimpleNamespace(package_name=pkg)

    monkeypatch.setattr(cli, "load_apk", fake_load_apk)
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda ctx, *_a: reports_by_pkg[ctx.package_name])

    runner = CliRunner()
    shared_out = tmp_path / "shared-out"

    first = runner.invoke(
        cli.app,
        [
            "analyze",
            str(alpha_apk),
            "--fmt",
            "json",
            "--out",
            str(shared_out),
            "--offline",
            "--with-offline-artifacts",
        ],
    )
    assert first.exit_code == 0, first.exception
    alpha_json_bytes = (shared_out / "alpha.json").read_bytes()
    alpha_digest_bytes = (shared_out / "digest.json").read_bytes()
    alpha_plan_bytes = (shared_out / "provider-plan.json").read_bytes()
    alpha_index_bytes = (shared_out / "letters" / "index.md").read_bytes()

    second_same_dir = runner.invoke(
        cli.app,
        [
            "analyze",
            str(beta_apk),
            "--fmt",
            "json",
            "--out",
            str(shared_out),
            "--offline",
            "--with-offline-artifacts",
        ],
    )
    assert second_same_dir.exit_code == 2
    assert not (shared_out / "beta.json").exists()
    assert (shared_out / "alpha.json").read_bytes() == alpha_json_bytes
    assert (shared_out / "digest.json").read_bytes() == alpha_digest_bytes
    assert (shared_out / "provider-plan.json").read_bytes() == alpha_plan_bytes
    assert (shared_out / "letters" / "index.md").read_bytes() == alpha_index_bytes

    beta_out = tmp_path / "beta-out"
    second_separate_dir = runner.invoke(
        cli.app,
        [
            "analyze",
            str(beta_apk),
            "--fmt",
            "json",
            "--out",
            str(beta_out),
            "--offline",
            "--with-offline-artifacts",
        ],
    )
    assert second_separate_dir.exit_code == 0, second_separate_dir.exception
    beta_json_bytes = (beta_out / "beta.json").read_bytes()
    beta_plan = json.loads((beta_out / "provider-plan.json").read_text(encoding="utf-8"))
    alpha_plan = json.loads(alpha_plan_bytes.decode("utf-8"))
    assert beta_plan["source_report_sha256"] == hashlib.sha256(beta_json_bytes).hexdigest()
    assert alpha_plan["source_report_sha256"] == hashlib.sha256(alpha_json_bytes).hexdigest()
    assert beta_plan["source_report_sha256"] != alpha_plan["source_report_sha256"]
    assert "beta.example.test" not in (beta_out / "provider-plan.json").read_text(encoding="utf-8")
    assert (beta_out / "letters" / "DOMAIN_beta.example.test.md").is_file()
    assert "DOMAIN_beta.example.test.md" in (beta_out / "letters" / "index.md").read_text(
        encoding="utf-8"
    )


def test_partial_letter_draft_failure_omits_index_and_returns_false(tmp_path, monkeypatch):
    letters_dir = tmp_path / "letters"
    drafts = [
        {
            "category": "DOMAIN",
            "target": "first.example.test",
            "recipient": "某云服务商",
            "body_md": "# first\n",
        },
        {
            "category": "DOMAIN",
            "target": "second.example.test",
            "recipient": "某云服务商",
            "body_md": "# second\n",
        },
    ]
    real_create = core_atomic.atomic_create_bytes
    calls = 0

    def fail_second(path, data):
        nonlocal calls
        calls += 1
        if calls == 2:
            return False
        return real_create(path, data)

    monkeypatch.setattr(core_atomic, "atomic_create_bytes", fail_second)
    assert _publish_letter_drafts(drafts, letters_dir) is False
    assert (letters_dir / "DOMAIN_first.example.test.md").is_file()
    assert not (letters_dir / "DOMAIN_second.example.test.md").exists()
    assert not (letters_dir / "index.md").exists()


def test_exclusive_html_and_pdf_parallel_runs_preserve_single_complete_output(
    tmp_path, monkeypatch
):
    out_dir = tmp_path / "parallel-out"
    out_dir.mkdir()
    alpha_report = _synthetic_report("test.alpha", "alpha.example.test")
    beta_report = _synthetic_report("test.beta", "beta.example.test")

    html_barrier = threading.Barrier(2)
    pdf_barrier = threading.Barrier(2)
    html_render_targets: list[Path] = []
    pdf_render_targets: list[Path] = []

    def fake_html_render(report: Report, out_path: str) -> None:
        target = Path(out_path)
        html_render_targets.append(target)
        html_barrier.wait(timeout=5)
        target.write_text(f"<html><body>{report.package_name}</body></html>", encoding="utf-8")

    def fake_pdf_render(report: Report, out_path: str, *, html_source: str | None = None) -> bool:
        target = Path(out_path)
        pdf_render_targets.append(target)
        pdf_barrier.wait(timeout=5)
        target.write_bytes(f"%PDF-1.4\n%{report.package_name}\n".encode("utf-8"))
        return True

    monkeypatch.setattr(report_html, "render", fake_html_render)
    monkeypatch.setattr(report_pdf, "render", fake_pdf_render)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(
                _write_reports,
                report,
                out_dir,
                ["html", "pdf"],
                "sample",
                exclusive=True,
            )
            for report in (alpha_report, beta_report)
        ]
        deliveries = [future.result() for future in futures]

    final_html = out_dir / "sample.html"
    final_pdf = out_dir / "sample.pdf"
    assert all(target != final_html for target in html_render_targets)
    assert all(target != final_pdf for target in pdf_render_targets)

    assert sum("html" in d.written for d in deliveries) == 1
    assert sum("html" in d.failed for d in deliveries) == 1
    assert sum("pdf" in d.written for d in deliveries) == 1
    assert sum("pdf" in d.skipped for d in deliveries) == 1

    assert final_html.read_text(encoding="utf-8") in {
        "<html><body>test.alpha</body></html>",
        "<html><body>test.beta</body></html>",
    }
    assert final_pdf.read_bytes() in {
        b"%PDF-1.4\n%test.alpha\n",
        b"%PDF-1.4\n%test.beta\n",
    }
    assert not list(out_dir.glob("*.tmp"))


def test_non_exclusive_html_and_pdf_write_behavior_unchanged(tmp_path, monkeypatch):
    out_dir = tmp_path / "non-exclusive-out"
    out_dir.mkdir()
    alpha_report = _synthetic_report("test.alpha", "alpha.example.test")
    beta_report = _synthetic_report("test.beta", "beta.example.test")

    def fake_html_render(report: Report, out_path: str) -> None:
        Path(out_path).write_text(f"<html>{report.package_name}</html>", encoding="utf-8")

    def fake_pdf_render(report: Report, out_path: str, *, html_source: str | None = None) -> bool:
        Path(out_path).write_bytes(f"%PDF-{report.package_name}".encode("utf-8"))
        return True

    monkeypatch.setattr(report_html, "render", fake_html_render)
    monkeypatch.setattr(report_pdf, "render", fake_pdf_render)

    first = _write_reports(alpha_report, out_dir, ["html", "pdf"], "sample")
    second = _write_reports(beta_report, out_dir, ["html", "pdf"], "sample")

    assert first.written == ("html", "pdf")
    assert second.written == ("html", "pdf")
    assert (out_dir / "sample.html").read_text(encoding="utf-8") == "<html>test.beta</html>"
    assert (out_dir / "sample.pdf").read_bytes() == b"%PDF-test.beta"


def _invoke_offline_analyze_direct(
    apk: Path, out_dir: Path, fmt: str, *, with_offline_artifacts: bool = True
) -> int:
    try:
        cli.analyze(
            apk=apk,
            online=False,
            out=str(out_dir),
            fmt=fmt,
            extra_dex="",
            jadx_cache_root=None,
            jadx_baseline_index=None,
            dynamic=False,
            mode=ANALYSIS_MODE_PASSIVE,
            enrich_max_targets=50,
            enrich_static_ip_max_targets=20,
            enrichment_dry_run=False,
            web_supplement=None,
            strict=False,
            flutter="off",
            flutter_toolchain=None,
            flutter_timeout=300,
            with_offline_artifacts=with_offline_artifacts,
        )
    except typer.Exit as exc:
        return exc.exit_code
    return 0


def test_simultaneous_offline_analyze_publishes_single_winning_report_across_formats(
    tmp_path, monkeypatch
):
    alpha_apk = tmp_path / "alpha.apk"
    beta_apk = tmp_path / "beta.apk"
    alpha_apk.write_bytes(b"synthetic alpha")
    beta_apk.write_bytes(b"synthetic beta")

    shared_out = tmp_path / "shared-out"
    shared_out.mkdir()
    unrelated = shared_out / "keep.txt"
    unrelated.write_bytes(b"unrelated")

    reports_by_pkg = {
        "test.alpha": _synthetic_report("test.alpha", "alpha.example.test"),
        "test.beta": _synthetic_report("test.beta", "beta.example.test"),
    }

    def fake_load_apk(path: str, *_args, **_kwargs):
        pkg = "test.alpha" if path.endswith("alpha.apk") else "test.beta"
        return SimpleNamespace(package_name=pkg)

    winner_entered_write = threading.Event()
    loser_finished = threading.Event()

    def fake_html_render(report: Report, out_path: str) -> None:
        winner_entered_write.set()
        assert loser_finished.wait(timeout=5)
        Path(out_path).write_text(f"<html><body>{report.package_name}</body></html>", encoding="utf-8")

    def fake_pdf_render(report: Report, out_path: str, *, html_source: str | None = None) -> bool:
        Path(out_path).write_bytes(f"%PDF-1.4\n%{report.package_name}\n".encode("utf-8"))
        return True

    monkeypatch.setattr(cli, "load_apk", fake_load_apk)
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda ctx, *_a: reports_by_pkg[ctx.package_name])
    monkeypatch.setattr(report_html, "render", fake_html_render)
    monkeypatch.setattr(report_pdf, "render", fake_pdf_render)

    def run_loser() -> int:
        try:
            assert winner_entered_write.wait(timeout=5)
            return _invoke_offline_analyze_direct(beta_apk, shared_out, "html,pdf")
        finally:
            loser_finished.set()

    with ThreadPoolExecutor(max_workers=2) as pool:
        winner_future = pool.submit(
            _invoke_offline_analyze_direct, alpha_apk, shared_out, "json,html,pdf"
        )
        loser_future = pool.submit(run_loser)
        winner_code = winner_future.result()
        loser_code = loser_future.result()

    assert winner_code == 0
    assert loser_code == 2
    assert not (shared_out / _OFFLINE_PUBLISH_LOCK_NAME).exists()
    assert unrelated.read_bytes() == b"unrelated"

    assert not list(shared_out.glob("beta.*"))
    alpha_json_bytes = (shared_out / "alpha.json").read_bytes()
    alpha_json = json.loads(alpha_json_bytes.decode("utf-8"))
    assert alpha_json["package_name"] == "test.alpha"
    assert (shared_out / "alpha.html").read_text(encoding="utf-8") == (
        "<html><body>test.alpha</body></html>"
    )
    assert (shared_out / "alpha.pdf").read_bytes() == b"%PDF-1.4\n%test.alpha\n"
    assert (shared_out / "alpha.sha256").is_file()
    assert json.loads((shared_out / "digest.json").read_text(encoding="utf-8")) == build_digest(
        alpha_json, redact=True
    )
    plan = json.loads((shared_out / "provider-plan.json").read_text(encoding="utf-8"))
    assert plan["source_report_sha256"] == hashlib.sha256(alpha_json_bytes).hexdigest()
    assert (shared_out / "letters" / "DOMAIN_alpha.example.test.md").is_file()
    assert (shared_out / "letters" / "index.md").is_file()


def test_offline_analyze_releases_output_lock_on_ordinary_failure(tmp_path, monkeypatch):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    out_dir = tmp_path / "fail-then-succeed"
    report = _synthetic_report("test.sample", "sample.example.test")

    monkeypatch.setattr(cli, "load_apk", lambda *_a, **_kw: SimpleNamespace(package_name="test.sample"))
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *_a: report)

    real_to_dict = report_json.to_dict
    should_fail = [True]

    def flaky_to_dict(rep: Report):
        if should_fail[0]:
            raise RuntimeError("synthetic serialization failure")
        return real_to_dict(rep)

    monkeypatch.setattr(report_json, "to_dict", flaky_to_dict)

    failed_code = _invoke_offline_analyze_direct(apk, out_dir, "json")
    assert failed_code == 1
    assert not (out_dir / _OFFLINE_PUBLISH_LOCK_NAME).exists()
    assert not (out_dir / "sample.json").exists()
    assert not (out_dir / "digest.json").exists()

    should_fail[0] = False
    retry_code = _invoke_offline_analyze_direct(apk, out_dir, "json")
    assert retry_code == 0
    assert not (out_dir / _OFFLINE_PUBLISH_LOCK_NAME).exists()
    assert (out_dir / "sample.json").is_file()
    assert (out_dir / "digest.json").is_file()


def test_no_companion_offline_analyze_emits_single_json_and_allows_overwrite(
    tmp_path, monkeypatch
):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    out_dir = tmp_path / "legacy-offline"
    report = _synthetic_report("test.sample", "sample.invalid")

    monkeypatch.setattr(cli, "load_apk", lambda *_a, **_kw: SimpleNamespace(package_name="test.sample"))
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *_a: report)

    runner = CliRunner()
    args = [
        "analyze",
        str(apk),
        "--fmt",
        "json",
        "--out",
        str(out_dir),
        "--offline",
        "--no-companion",
    ]
    first = runner.invoke(cli.app, args)
    assert first.exit_code == 0, first.exception
    assert [p.name for p in sorted(out_dir.glob("*.json"))] == ["sample.json"]
    assert not (out_dir / "digest.json").exists()
    assert not (out_dir / "provider-plan.json").exists()
    assert not (out_dir / "letters").exists()
    assert not (out_dir / _OFFLINE_PUBLISH_LOCK_NAME).exists()

    (out_dir / "sample.json").write_bytes(b"stale")
    repeat = runner.invoke(cli.app, args)
    assert repeat.exit_code == 0, repeat.exception
    assert [p.name for p in sorted(out_dir.glob("*.json"))] == ["sample.json"]
    assert json.loads((out_dir / "sample.json").read_text(encoding="utf-8"))["package_name"] == (
        "test.sample"
    )

    direct_out = tmp_path / "legacy-direct"
    cli.analyze(
        apk=apk,
        online=False,
        out=str(direct_out),
        fmt="json",
        extra_dex="",
        jadx_cache_root=None,
        jadx_baseline_index=None,
        dynamic=False,
        mode=ANALYSIS_MODE_PASSIVE,
        enrich_max_targets=50,
        enrich_static_ip_max_targets=20,
        enrichment_dry_run=False,
        web_supplement=None,
        strict=False,
        flutter="off",
        flutter_toolchain=None,
        flutter_timeout=300,
        no_companion=True,
    )
    assert [p.name for p in sorted(direct_out.glob("*.json"))] == ["sample.json"]
    assert not (direct_out / "digest.json").exists()
    assert not (direct_out / "provider-plan.json").exists()
    assert not (direct_out / "letters").exists()


def test_default_offline_static_analyze_publishes_companions_without_overwrite(
    tmp_path, monkeypatch
):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    out_dir = tmp_path / "default-offline"
    report = _synthetic_report("test.sample", "api.invalid")

    monkeypatch.setattr(cli, "load_apk", lambda *_a, **_kw: SimpleNamespace(package_name="test.sample"))
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *_a: report)

    runner = CliRunner()
    args = ["analyze", str(apk), "--fmt", "json", "--out", str(out_dir), "--offline"]
    first = runner.invoke(cli.app, args)
    assert first.exit_code == 0, first.exception
    canonical_bytes = (out_dir / "sample.json").read_bytes()
    canonical = json.loads(canonical_bytes.decode("utf-8"))
    assert json.loads((out_dir / "digest.json").read_text(encoding="utf-8")) == build_digest(
        canonical, redact=True
    )
    plan = json.loads((out_dir / "provider-plan.json").read_text(encoding="utf-8"))
    assert plan["source_report_sha256"] == hashlib.sha256(canonical_bytes).hexdigest()
    assert plan["network_requests"] == 0
    assert (out_dir / "letters" / "DOMAIN_api.invalid.md").is_file()
    assert (out_dir / "letters" / "index.md").is_file()
    assert not (out_dir / _OFFLINE_PUBLISH_LOCK_NAME).exists()

    (out_dir / "digest.json").write_bytes(b"protected")
    repeat = runner.invoke(cli.app, args)
    assert repeat.exit_code == 2
    assert (out_dir / "digest.json").read_bytes() == b"protected"


def test_default_online_static_analyze_publishes_companions_without_overwrite(
    tmp_path, monkeypatch
):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    out_dir = tmp_path / "default-online"
    report = _synthetic_report("test.sample", "api.invalid")

    monkeypatch.setattr(cli, "load_apk", lambda *_a, **_kw: SimpleNamespace(package_name="test.sample"))
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *_a: report)

    runner = CliRunner()
    args = ["analyze", str(apk), "--fmt", "json", "--out", str(out_dir)]
    first = runner.invoke(cli.app, args)
    assert first.exit_code == 0, first.exception
    canonical_bytes = (out_dir / "sample.json").read_bytes()
    canonical = json.loads(canonical_bytes.decode("utf-8"))
    assert json.loads((out_dir / "digest.json").read_text(encoding="utf-8")) == build_digest(
        canonical, redact=True
    )
    plan = json.loads((out_dir / "provider-plan.json").read_text(encoding="utf-8"))
    assert plan["source_report_sha256"] == hashlib.sha256(canonical_bytes).hexdigest()
    assert plan["network_requests"] == 0
    assert (out_dir / "letters" / "DOMAIN_api.invalid.md").is_file()
    assert (out_dir / "letters" / "index.md").is_file()
    assert not (out_dir / _OFFLINE_PUBLISH_LOCK_NAME).exists()

    (out_dir / "digest.json").write_bytes(b"protected")
    repeat = runner.invoke(cli.app, args)
    assert repeat.exit_code == 2
    assert (out_dir / "digest.json").read_bytes() == b"protected"

    opt_out_dir = tmp_path / "default-online-no-companion"
    opt_out = runner.invoke(cli.app, [*args[:-1], str(opt_out_dir), "--no-companion"])
    assert opt_out.exit_code == 0, opt_out.exception
    assert (opt_out_dir / "sample.json").is_file()
    assert not (opt_out_dir / "digest.json").exists()
    assert not (opt_out_dir / "provider-plan.json").exists()
    assert not (opt_out_dir / "letters").exists()


def test_default_companion_skipped_for_non_json_active_and_dynamic_runs(
    tmp_path, monkeypatch
):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    report = _synthetic_report("test.sample", "api.invalid")

    monkeypatch.setattr(cli, "load_apk", lambda *_a, **_kw: SimpleNamespace(package_name="test.sample"))
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *_a: report)

    runner = CliRunner()
    cases = [
        ("html-only", ["--fmt", "html", "--offline"]),
        ("active-mode", ["--fmt", "json", "--offline", "--mode", "authorized-active"]),
        ("dynamic-mode", ["--fmt", "json", "--offline", "--dynamic"]),
    ]
    for name, extra in cases:
        out_dir = tmp_path / name
        res = runner.invoke(cli.app, ["analyze", str(apk), "--out", str(out_dir), *extra])
        assert res.exit_code == 0, (name, res.exception)
        assert not (out_dir / "digest.json").exists(), name
        assert not (out_dir / "provider-plan.json").exists(), name
        assert not (out_dir / "letters").exists(), name


def test_with_offline_artifacts_rejects_online_or_dynamic_before_analysis(tmp_path, monkeypatch):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    out_dir = tmp_path / "rejected"
    touched: list[str] = []

    monkeypatch.setattr(cli, "load_apk", lambda *_a, **_kw: touched.append("load_apk"))
    monkeypatch.setattr(cli.device, "has_device", lambda: touched.append("has_device") or False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: touched.append("adb_owned") or None)
    monkeypatch.setattr(pipeline, "run", lambda *_a, **_kw: touched.append("pipeline"))

    runner = CliRunner()
    online_res = runner.invoke(
        cli.app,
        ["analyze", str(apk), "--out", str(out_dir), "--online", "--with-offline-artifacts"],
    )
    assert online_res.exit_code == 2
    assert touched == []
    assert not out_dir.exists()

    dynamic_res = runner.invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--out",
            str(out_dir),
            "--offline",
            "--dynamic",
            "--with-offline-artifacts",
        ],
    )
    assert dynamic_res.exit_code == 2
    assert touched == []
    assert not out_dir.exists()

    mutual_res = runner.invoke(
        cli.app,
        [
            "analyze",
            str(apk),
            "--out",
            str(out_dir),
            "--offline",
            "--with-offline-artifacts",
            "--no-companion",
        ],
    )
    assert mutual_res.exit_code == 2
    assert touched == []
    assert not out_dir.exists()


def test_default_offline_primary_json_oserror_exits_one_without_companions(
    tmp_path, monkeypatch
):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"synthetic input")
    out_dir = tmp_path / "primary-oserror"
    report = _synthetic_report("test.sample", "api.invalid")

    monkeypatch.setattr(cli, "load_apk", lambda *_a, **_kw: SimpleNamespace(package_name="test.sample"))
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: None)
    monkeypatch.setattr(pipeline, "run", lambda *_a: report)

    real_create = core_atomic.atomic_create_bytes

    def fail_primary_json(path, data):
        if Path(path).name == "sample.json":
            raise OSError("synthetic-primary-write-error")
        return real_create(path, data)

    monkeypatch.setattr(core_atomic, "atomic_create_bytes", fail_primary_json)

    res = CliRunner().invoke(
        cli.app,
        ["analyze", str(apk), "--fmt", "json", "--out", str(out_dir), "--offline"],
    )
    assert res.exit_code == 1
    assert not (out_dir / "sample.json").exists()
    assert not (out_dir / "digest.json").exists()
    assert not (out_dir / "provider-plan.json").exists()
    assert not (out_dir / "letters").exists()
    assert not (out_dir / _OFFLINE_PUBLISH_LOCK_NAME).exists()
