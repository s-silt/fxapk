"""fxapk.report.pdf 测试：全程 mock 浏览器与 proctree.run_owned，不真起 Chrome。"""

from __future__ import annotations

from pathlib import Path

from fxapk.core.proctree import OwnedRun
from fxapk.report import pdf


def _src_html(tmp_path: Path) -> Path:
    p = tmp_path / "report.html"
    p.write_text("<html><body>报告</body></html>", encoding="utf-8")
    return p


def _owned_ok(stdout: str = "", stderr: str = "") -> OwnedRun:
    return OwnedRun(
        returncode=0,
        stdout=stdout,
        stderr=stderr,
        timed_out=False,
        ownership_complete=True,
        termination_complete=True,
        forced_tree_kill=False,
        reason_codes=(),
    )


def _run_writes_pdf(cmd, **kwargs):  # noqa: ANN001
    """替身 proctree.run_owned：把 --print-to-pdf= 目标写成一个假 PDF。"""
    pdf_arg = next(a for a in cmd if a.startswith("--print-to-pdf="))
    out = Path(pdf_arg.split("=", 1)[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(b"%PDF-1.4\nfake pdf content\n%%EOF")
    return _owned_ok()


def _run_no_output(cmd, **kwargs):  # noqa: ANN001
    """替身：浏览器非零退出且不产出 PDF。"""
    return OwnedRun(
        returncode=1,
        stdout="",
        stderr="boom",
        timed_out=False,
        ownership_complete=True,
        termination_complete=True,
        forced_tree_kill=False,
        reason_codes=(),
    )


def test_no_browser_returns_false(monkeypatch, tmp_path):
    monkeypatch.setattr(pdf, "find_browser", lambda: None)
    src = _src_html(tmp_path)
    ok = pdf.html_to_pdf(str(src), str(tmp_path / "out.pdf"))
    assert ok is False
    assert not (tmp_path / "out.pdf").exists()


def test_html_to_pdf_success(monkeypatch, tmp_path):
    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    monkeypatch.setattr(pdf.proctree, "run_owned", _run_writes_pdf)
    src = _src_html(tmp_path)
    out = tmp_path / "out.pdf"
    ok = pdf.html_to_pdf(str(src), str(out))
    assert ok is True
    assert out.is_file() and out.stat().st_size > 0


def test_html_to_pdf_uses_proctree_run_owned_with_timeout_and_cleans_udd(monkeypatch, tmp_path):
    """A37：html_to_pdf 必须经 proctree.run_owned 执行整树管控，并在结束后清理临时 user-data-dir。"""
    captured: dict = {}

    def _spy_run_owned(cmd, **kwargs):  # noqa: ANN001
        captured["cmd"] = list(cmd)
        captured.update(kwargs)
        udd_arg = next(a for a in cmd if a.startswith("--user-data-dir="))
        captured["udd"] = Path(udd_arg.split("=", 1)[1])
        assert captured["udd"].is_dir()
        return _run_writes_pdf(cmd, **kwargs)

    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    monkeypatch.setattr(pdf.proctree, "run_owned", _spy_run_owned)
    assert pdf.html_to_pdf(str(_src_html(tmp_path)), str(tmp_path / "out.pdf"), timeout=45.0) is True
    assert captured.get("timeout") == 45.0
    assert not captured["udd"].exists()


def test_html_to_pdf_browser_no_output(monkeypatch, tmp_path):
    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    monkeypatch.setattr(pdf.proctree, "run_owned", _run_no_output)
    src = _src_html(tmp_path)
    ok = pdf.html_to_pdf(str(src), str(tmp_path / "out.pdf"))
    assert ok is False


def test_html_to_pdf_timeout_and_spawn_failed(monkeypatch, tmp_path):
    def _timed_out(cmd, **kwargs):  # noqa: ANN001
        return OwnedRun(
            returncode=None,
            stdout="",
            stderr="",
            timed_out=True,
            ownership_complete=True,
            termination_complete=True,
            forced_tree_kill=True,
            reason_codes=("timeout",),
        )

    def _spawn_failed(cmd, **kwargs):  # noqa: ANN001
        return OwnedRun(
            returncode=None,
            stdout="",
            stderr="FileNotFoundError",
            timed_out=False,
            ownership_complete=False,
            termination_complete=True,
            forced_tree_kill=False,
            reason_codes=("spawn_failed",),
        )

    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    monkeypatch.setattr(pdf.proctree, "run_owned", _timed_out)
    src = _src_html(tmp_path)
    assert pdf.html_to_pdf(str(src), str(tmp_path / "out.pdf")) is False

    monkeypatch.setattr(pdf.proctree, "run_owned", _spawn_failed)
    assert pdf.html_to_pdf(str(src), str(tmp_path / "out2.pdf")) is False


def test_missing_source_html(monkeypatch, tmp_path):
    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    ok = pdf.html_to_pdf(str(tmp_path / "nope.html"), str(tmp_path / "out.pdf"))
    assert ok is False


def test_render_reuses_existing_html(monkeypatch, tmp_path):
    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    monkeypatch.setattr(pdf.proctree, "run_owned", _run_writes_pdf)
    src = _src_html(tmp_path)
    out = tmp_path / "out.pdf"
    ok = pdf.render(report=None, pdf_path=str(out), html_source=str(src))  # type: ignore[arg-type]
    assert ok is True
    assert out.is_file()


def test_render_falls_back_to_temp_html(monkeypatch, tmp_path):
    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    monkeypatch.setattr(pdf.proctree, "run_owned", _run_writes_pdf)

    import fxapk.report.html as report_html

    def _fake_render(report, path):  # noqa: ANN001
        Path(path).write_text("<html>tmp</html>", encoding="utf-8")

    monkeypatch.setattr(report_html, "render", _fake_render)
    out = tmp_path / "out.pdf"
    ok = pdf.render(report=object(), pdf_path=str(out), html_source=None)  # type: ignore[arg-type]
    assert ok is True
    assert out.is_file()


def test_needs_no_sandbox_env_and_root(monkeypatch):
    """★回归（codex 审计 P2）：默认非 root POSIX 启用浏览器沙箱；root / env 覆盖 才加 --no-sandbox。"""
    monkeypatch.setattr(pdf.sys, "platform", "linux")
    monkeypatch.delenv("FXAPK_PDF_NO_SANDBOX", raising=False)
    monkeypatch.setattr(pdf.os, "geteuid", lambda: 1000, raising=False)
    assert pdf._needs_no_sandbox() is False
    monkeypatch.setattr(pdf.os, "geteuid", lambda: 0, raising=False)
    assert pdf._needs_no_sandbox() is True
    monkeypatch.setattr(pdf.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setenv("FXAPK_PDF_NO_SANDBOX", "1")
    assert pdf._needs_no_sandbox() is True


def test_html_to_pdf_omits_no_sandbox_for_nonroot_posix(monkeypatch, tmp_path):
    """非 root POSIX：导出命令不含 --no-sandbox（启用沙箱，纵深防御）。"""
    captured: dict = {}

    def _capture(cmd, **kwargs):  # noqa: ANN001
        captured["cmd"] = list(cmd)
        return _run_writes_pdf(cmd, **kwargs)

    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    monkeypatch.setattr(pdf, "_needs_no_sandbox", lambda: False)
    monkeypatch.setattr(pdf.proctree, "run_owned", _capture)
    assert pdf.html_to_pdf(str(_src_html(tmp_path)), str(tmp_path / "out.pdf")) is True
    assert "--no-sandbox" not in captured["cmd"]


def test_html_to_pdf_includes_no_sandbox_when_needed(monkeypatch, tmp_path):
    """root / Windows / env：导出命令含 --no-sandbox。"""
    captured: dict = {}

    def _capture(cmd, **kwargs):  # noqa: ANN001
        captured["cmd"] = list(cmd)
        return _run_writes_pdf(cmd, **kwargs)

    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    monkeypatch.setattr(pdf, "_needs_no_sandbox", lambda: True)
    monkeypatch.setattr(pdf.proctree, "run_owned", _capture)
    assert pdf.html_to_pdf(str(_src_html(tmp_path)), str(tmp_path / "out.pdf")) is True
    assert "--no-sandbox" in captured["cmd"]


def test_html_to_pdf_rejects_stale_or_truncated_pdf_and_nonzero_exit(monkeypatch, tmp_path):
    """A37 对抗回归：旧文件不能在浏览器非零退出时被误判成功，截断残缺 PDF（缺 %%EOF）或非零退出码一律返回 False。"""
    src = _src_html(tmp_path)
    out = tmp_path / "out.pdf"
    stale_bytes = b"%PDF-1.4\nstale old report\n%%EOF"
    out.write_bytes(stale_bytes)

    monkeypatch.setattr(pdf, "find_browser", lambda: "fake-chrome")
    monkeypatch.setattr(pdf.proctree, "run_owned", _run_no_output)
    assert pdf.html_to_pdf(str(src), str(out)) is False
    assert out.read_bytes() == stale_bytes

    def _run_writes_truncated(cmd, **kwargs):  # noqa: ANN001
        pdf_arg = next(a for a in cmd if a.startswith("--print-to-pdf="))
        Path(pdf_arg.split("=", 1)[1]).write_bytes(b"%PDF-1.4\ntruncated without trailer")
        return _owned_ok()

    monkeypatch.setattr(pdf.proctree, "run_owned", _run_writes_truncated)
    assert pdf.html_to_pdf(str(src), str(tmp_path / "truncated.pdf")) is False
    assert not (tmp_path / "truncated.pdf").exists()

    def _run_writes_valid_but_crashes(cmd, **kwargs):  # noqa: ANN001
        _run_writes_pdf(cmd, **kwargs)
        return OwnedRun(
            returncode=1,
            stdout="",
            stderr="renderer crashed",
            timed_out=False,
            ownership_complete=True,
            termination_complete=True,
            forced_tree_kill=False,
            reason_codes=(),
        )

    monkeypatch.setattr(pdf.proctree, "run_owned", _run_writes_valid_but_crashes)
    assert pdf.html_to_pdf(str(src), str(tmp_path / "crashed.pdf")) is False
    assert not (tmp_path / "crashed.pdf").exists()
