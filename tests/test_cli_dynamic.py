"""fxapk.cli 集成单元的单测：doctor 命令 + analyze --dynamic 运行时端点并回。

策略：全程不碰真机/真子进程/真流量。
- doctor 命令：用 typer.testing.CliRunner 调 ``app``，monkeypatch ``doctor.run``
  返回结构化结果，断言逐项打印 / fix_cmd 缩进 / ok=False → 退出码 1 / 模块缺失优雅退出。
- analyze --dynamic 的运行时并入：直接测 ``_run_dynamic_after_static`` /
  ``_merge_runtime_into_report``（惰性 import 的 unpack/capture/merge 在其源模块处
  monkeypatch），断言 capture done → 调 merge、skipped/error → 不调 merge、
  merge 异常不破坏静态报告、并入用的是 runtime_report.json 路径、新签名传 report+formats。

铁律呼应：cli 是唯一可 typer.echo 的薄包装；核心逻辑（doctor/merge）只返回结构化数据，
本测试锁定 cli 仅做打印 + 退出码 + 调度，不重复核心逻辑。
"""

from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.core.models import Report
from fxapk.dynamic import STATUS_DEGRADED, STATUS_DONE, STATUS_ERROR, STATUS_SKIPPED


@pytest.fixture(autouse=True)
def _isolate_adb(monkeypatch: pytest.MonkeyPatch) -> None:
    # P0-5：默认起手无 adb server（本次自起、归我们收）——让 cleanup 的 kill 断言不依赖跑测
    # 机器上是否恰好有 adb server 在 5037 监听；需测"外部已存在不杀"的用例在自身内覆写为 True。
    from fxapk.core import tools

    monkeypatch.setattr(tools, "adb_server_running", lambda *a, **k: False)

runner = CliRunner()


def test_behavior_modification_help_uses_real_cli_syntax() -> None:
    """授权说明不得虚构选项、提前断定 variant，且要披露旁路执行的全部门。"""
    capture_help = inspect.signature(cli.capture).parameters["allow_behavior_modification"].default.help
    auto_help = inspect.signature(cli.auto).parameters["allow_behavior_modification"].default.help
    repackage_help = inspect.signature(cli.auto).parameters["repackage"].default.help

    assert "--authorized-active" not in capture_help
    assert "不改变抓包 --mode" in capture_help
    assert "--mode authorized-active" in auto_help
    assert "旁路轮注入行为修改 shim" in auto_help
    assert "证据为 modified-runtime" not in auto_help
    assert "去壳重打包" in repackage_help
    assert "--no-repackage" in repackage_help


def test_analysis_mode_help_discloses_third_party_and_dns_visibility() -> None:
    """三个联网入口的 passive 帮助都要披露第三方提交与 DNS 可观察边界。"""
    helps = [
        inspect.signature(command).parameters["mode"].default.help
        for command in (cli.analyze, cli.auto, cli.batch)
    ]

    assert len(set(helps)) == 1
    for help_text in helps:
        assert "静态富化/在线核验网络模式" in help_text
        assert "这些步骤不直连目标业务服务" in help_text
        assert "目标标识提交给第三方数据源" in help_text
        assert "DNS 查询可能被解析服务或权威 DNS 观察" in help_text
        assert "APK 自身的网络流量不受它阻断" in help_text
        assert "对目标零流量" not in help_text


def test_digest_help_requires_canonical_report_review() -> None:
    """digest 只能作为分流定位摘要，命令帮助不得再把它描述成可直接决策的报告。"""
    help_text = inspect.getdoc(cli.digest) or ""

    assert "摘要分流" in help_text
    assert "回查定位" in help_text
    assert "canonical report" in help_text
    assert "原始 evidence" in help_text
    assert "可直接使用" not in help_text


def _make_report(package_name: str = "com.x") -> Report:
    """构造字段齐全的最小 Report（Report 所有字段必填）。"""
    return Report(
        package_name=package_name,
        meta={},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )


# ---------------------------------------------------------------------------
# doctor 命令（薄包装 doctor.run）
# ---------------------------------------------------------------------------


def _patch_doctor_run(monkeypatch: pytest.MonkeyPatch, result: dict[str, Any]) -> dict[str, Any]:
    """monkeypatch doctor.run 返回固定结构化结果，返回调用记录。"""
    from fxapk.dynamic import doctor

    calls: dict[str, Any] = {"called": False, "kwargs": None}

    def _fake_run(**kwargs: Any) -> dict[str, Any]:
        calls["called"] = True
        calls["kwargs"] = kwargs
        # 触发 on_progress 一次，确认 cli 传入的回调可被安全调用（GUI-ready 呼应）。
        cb = kwargs.get("on_progress")
        if cb is not None:
            cb("探测中")
        return result

    monkeypatch.setattr(doctor, "run", _fake_run)
    return calls


def test_doctor_command_invokes_doctor_run(monkeypatch):
    result = {
        "ok": True,
        "items": [{"name": "在线设备", "ok": True, "detail": "在线设备：emulator-5554", "fix_cmd": []}],
    }
    calls = _patch_doctor_run(monkeypatch, result)

    res = runner.invoke(cli.app, ["doctor", "--serial", "emulator-5554", "--no-fix"])

    assert res.exit_code == 0
    assert calls["called"] is True
    # 新签名透传 serial / auto_fix / on_progress。
    assert calls["kwargs"]["serial"] == "emulator-5554"
    assert calls["kwargs"]["auto_fix"] is False
    assert callable(calls["kwargs"]["on_progress"])


def test_doctor_command_prints_items_and_fix_cmd(monkeypatch):
    result = {
        "ok": False,
        "items": [
            {"name": "在线设备", "ok": True, "detail": "在线设备：x", "fix_cmd": []},
            {
                "name": "mitmproxy 已安装",
                "ok": False,
                "detail": "mitmproxy 不在 PATH",
                "fix_cmd": ["pip install mitmproxy"],
            },
        ],
    }
    _patch_doctor_run(monkeypatch, result)

    res = runner.invoke(cli.app, ["doctor"])

    out = res.output
    assert "[OK]" in out
    assert "[FAIL]" in out
    assert "在线设备" in out
    assert "mitmproxy 已安装" in out
    # fix_cmd 应缩进列出。
    assert "pip install mitmproxy" in out


def test_doctor_command_exit_1_when_not_ok(monkeypatch):
    result = {
        "ok": False,
        "items": [{"name": "在线设备", "ok": False, "detail": "无设备", "fix_cmd": ["adb devices"]}],
    }
    _patch_doctor_run(monkeypatch, result)

    res = runner.invoke(cli.app, ["doctor"])
    assert res.exit_code == 1


def test_doctor_command_exit_0_when_ok(monkeypatch):
    result = {"ok": True, "items": [{"name": "在线设备", "ok": True, "detail": "x", "fix_cmd": []}]}
    _patch_doctor_run(monkeypatch, result)

    res = runner.invoke(cli.app, ["doctor"])
    assert res.exit_code == 0


def test_doctor_cleans_adb_on_exit(monkeypatch):
    """问题 1：doctor 命令退出时 finally 收掉自起的 adb server（含体检失败 rc=1 路径）。"""
    from fxapk.core import tools

    calls = {"n": 0}
    monkeypatch.setattr(tools, "kill_adb_server", lambda: calls.__setitem__("n", calls["n"] + 1))
    # 体检失败（ok=False → rc=1），断言即便 raise typer.Exit(1) 仍穿过 finally 收 adb。
    _patch_doctor_run(
        monkeypatch,
        {"ok": False, "items": [{"name": "在线设备", "ok": False, "detail": "无", "fix_cmd": []}]},
    )

    res = runner.invoke(cli.app, ["doctor"])
    assert res.exit_code == 1
    assert calls["n"] == 1  # finally 收了一次（rc=1 也收）


def test_raise_exit_degraded_is_code_3():
    """★ 复审#5：status=degraded → 退出码 3（脚本调用方区分"降级无产出"，不当成功）；done 不抛。"""
    import typer

    with pytest.raises(typer.Exit) as ei:
        cli._raise_exit_for_status(STATUS_DEGRADED)
    assert ei.value.exit_code == 3
    cli._raise_exit_for_status(STATUS_DONE)  # done 不抛（正常返回 0）


def test_cleanup_adb_quiet_skips_kill_when_not_owned(monkeypatch):
    """★ P0-5：owned=False（起手时已有外部/先前 server）→ 收尾【绝不】调 kill_adb_server。"""
    from fxapk.core import tools

    calls = {"n": 0}
    monkeypatch.setattr(tools, "kill_adb_server", lambda: calls.__setitem__("n", calls["n"] + 1))
    cli._cleanup_adb_quiet(owned=False)
    assert calls["n"] == 0  # 不归我们、不杀
    cli._cleanup_adb_quiet(owned=True)
    assert calls["n"] == 1  # 归我们、收一次


def test_command_does_not_kill_preexisting_external_adb(monkeypatch):
    """★ P0-5：命令起手时已有外部 adb server（adb_server_running=True）→ 退出收尾不杀，
    避免误杀外部或仍在 pull 落盘 floor.pcap 的 adb。"""
    from fxapk.core import tools

    monkeypatch.setattr(tools, "adb_server_running", lambda *a, **k: True)  # 外部已在跑
    calls = {"n": 0}
    monkeypatch.setattr(tools, "kill_adb_server", lambda: calls.__setitem__("n", calls["n"] + 1))
    _patch_doctor_run(
        monkeypatch,
        {"ok": True, "items": [{"name": "在线设备", "ok": True, "detail": "x", "fix_cmd": []}]},
    )
    res = runner.invoke(cli.app, ["doctor"])
    assert res.exit_code == 0
    assert calls["n"] == 0  # 外部 server 未被杀


def test_doctor_killserver_repair_cmd_unchanged(monkeypatch):
    """问题 1：doctor 给用户的 "adb kill-server && adb start-server" 修复命令字符串语义未破坏。

    cleanup 收的是程序自起的 server（kill_adb_server），不触碰 doctor 结构化结果里的
    fix_cmd 字符串——它仍是给用户复制的命令。这里断言该修复命令仍能原样打印。
    """
    from fxapk.core import tools

    monkeypatch.setattr(tools, "kill_adb_server", lambda: True)
    _patch_doctor_run(
        monkeypatch,
        {
            "ok": False,
            "items": [
                {
                    "name": "在线设备",
                    "ok": False,
                    "detail": "未检测到在线设备",
                    "fix_cmd": ["adb devices", "adb kill-server && adb start-server"],
                }
            ],
        },
    )
    res = runner.invoke(cli.app, ["doctor"])
    assert "adb kill-server && adb start-server" in res.output


def test_analyze_cleans_adb_on_exit(monkeypatch):
    """问题 1：analyze（纯静态）退出时也无条件收 adb（device.has_device 每次都会起 server）。"""
    from fxapk.core import tools

    calls = {"n": 0}
    monkeypatch.setattr(tools, "kill_adb_server", lambda: calls.__setitem__("n", calls["n"] + 1))
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr("fxapk.core.pipeline.run", lambda ctx, config: _make_report("com.x"))
    monkeypatch.setattr(cli, "load_apk", lambda *a, **k: _FakeCtx())
    monkeypatch.setattr(cli, "_write_reports", lambda *a, **k: None)

    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as fh:
        apk = fh.name

    res = runner.invoke(cli.app, ["analyze", apk, "--offline", "--no-companion"])
    assert res.exit_code == 0
    assert calls["n"] == 1  # 纯静态 analyze 也收（has_device 探测已可能起过 server）


# ---------------------------------------------------------------------------
# 取证完整性：analyze 写 evidence_manifest + sample_sha256 + <base>.sha256 旁文件
# ---------------------------------------------------------------------------


def _stub_analyze_static(monkeypatch: pytest.MonkeyPatch, report: Report) -> None:
    """把 analyze 的设备/加载/流水线打桩成纯静态、无设备、不收 adb 真动作。"""
    from fxapk.core import tools

    monkeypatch.setattr(tools, "kill_adb_server", lambda: None)
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr("fxapk.core.pipeline.run", lambda ctx, config: report)
    monkeypatch.setattr(cli, "load_apk", lambda *a, **k: _FakeCtx())


def test_analyze_writes_evidence_manifest_and_sample_sha256(monkeypatch, tmp_path):
    """analyze 跑完，report.meta 含 evidence_manifest（含真实 sha256）与顶层 sample_sha256。"""
    import hashlib

    report = _make_report("com.x")
    _stub_analyze_static(monkeypatch, report)

    captured: dict[str, Any] = {}
    real_write = cli._write_reports

    def _spy_write(rep, out_dir, formats, base):
        captured["report"] = rep
        return real_write(rep, out_dir, formats, base)

    monkeypatch.setattr(cli, "_write_reports", _spy_write)

    apk = tmp_path / "evil.apk"
    apk.write_bytes(b"PK\x03\x04 fake apk bytes for fingerprint")
    expected_sha = hashlib.sha256(apk.read_bytes()).hexdigest()

    res = runner.invoke(
        cli.app, ["analyze", str(apk), "--offline", "--no-companion", "--out", str(tmp_path / "out")]
    )
    assert res.exit_code == 0

    rep = captured["report"]
    manifest = rep.meta["evidence_manifest"]
    assert manifest["sha256"] == expected_sha
    assert manifest["tool_version"]  # 工具版本已写入
    assert rep.meta["sample_sha256"] == expected_sha  # 顶层快捷键


def test_analyze_writes_sha256_sidecar(monkeypatch, tmp_path):
    """<base>.sha256 旁文件生成：每行 ``<sha256>  <文件名>``（对标 sha256sum）。"""
    import hashlib

    report = _make_report("com.x")
    _stub_analyze_static(monkeypatch, report)

    out_dir = tmp_path / "out"
    apk = tmp_path / "evil.apk"
    apk.write_bytes(b"PK\x03\x04 fake apk bytes")

    res = runner.invoke(
        cli.app, ["analyze", str(apk), "--offline", "--fmt", "json", "--out", str(out_dir)]
    )
    assert res.exit_code == 0

    # base = apk 名去后缀 = "evil"
    json_path = out_dir / "evil.json"
    sidecar = out_dir / "evil.sha256"
    assert json_path.is_file()
    assert sidecar.is_file()

    line = sidecar.read_text(encoding="utf-8").strip()
    expected = hashlib.sha256(json_path.read_bytes()).hexdigest()
    # 行内含产物 sha256 与文件名（sha256sum 风格：哈希 + 双空格 + 名）
    assert expected in line
    assert "evil.json" in line
    assert f"{expected}  evil.json" in line


def test_doctor_command_module_missing_graceful_exit(monkeypatch):
    """惰性 import doctor 失败 → 打印"该功能未安装" + 退出码 1，不崩。"""
    import builtins
    import sys

    # 让 `from fxapk.dynamic import doctor` 触发真正的 ImportError：
    # 先把已缓存的 doctor 子模块逐出 sys.modules（含父包属性），再在 __import__ 层拦截。
    monkeypatch.delitem(sys.modules, "fxapk.dynamic.doctor", raising=False)
    import fxapk.dynamic as _dyn

    monkeypatch.delattr(_dyn, "doctor", raising=False)

    real_import = builtins.__import__

    def _fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        fromlist = args[2] if len(args) >= 3 else kwargs.get("fromlist")
        if name == "fxapk.dynamic.doctor" or (
            name == "fxapk.dynamic" and fromlist and "doctor" in fromlist
        ):
            raise ImportError("simulated missing doctor")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _fake_import)

    res = runner.invoke(cli.app, ["doctor"])
    assert res.exit_code == 1
    assert "该功能未安装" in res.output


# ---------------------------------------------------------------------------
# analyze --dynamic：运行时端点并回（直接测内部函数，惰性 import 在源模块处打桩）
# ---------------------------------------------------------------------------


def _patch_unpack(monkeypatch: pytest.MonkeyPatch) -> None:
    """脱壳桩：返回 done，不做实事（让 _run_dynamic_after_static 走到 capture 段）。"""
    from fxapk.dynamic import unpack

    monkeypatch.setattr(
        unpack,
        "run",
        lambda *a, **k: {
            "status": STATUS_DONE,
            "reason": "",
            "artifacts": [],
            "playbook": [],
            "report_paths": [],
        },
    )


def _patch_capture(monkeypatch: pytest.MonkeyPatch, result: dict[str, Any]) -> dict[str, Any]:
    """抓包桩：返回给定 DynamicResult，记录被调。"""
    from fxapk.dynamic import capture

    calls: dict[str, Any] = {"called": False}

    def _fake_run(package: str, *a: Any, **k: Any) -> dict[str, Any]:
        calls["called"] = True
        calls["package"] = package
        return result

    monkeypatch.setattr(capture, "run", _fake_run)
    return calls


def _patch_merge(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """merge 桩：记录 merge_and_rerender 的入参。"""
    from fxapk.dynamic import merge

    calls: dict[str, Any] = {
        "rerender_called": False,
        "rerender_args": None,
    }

    def _fake_rerender(
        report: Report,
        endpoints: list | None,
        out_dir: str,
        base: str = "report",
        *,
        formats: Any = None,
        on_progress: Any = None,
        runtime_report_path: str | None = None,
    ) -> dict[str, Any]:
        calls["rerender_called"] = True
        calls["rerender_args"] = {
            "report": report,
            "endpoints": endpoints,
            "out_dir": out_dir,
            "base": base,
            "formats": formats,
            "runtime_report_path": runtime_report_path,
        }
        if on_progress is not None:
            on_progress("并入运行时端点 ...")
        return {"merged": 2, "new_leads": 1, "total_endpoints": 5, "report_paths": [f"{out_dir}/{base}.json"]}

    monkeypatch.setattr(merge, "merge_and_rerender", _fake_rerender)
    return calls


def _done_result(report_paths: list[str] | None = None) -> dict[str, Any]:
    return {
        "status": STATUS_DONE,
        "reason": "抓包完成",
        "artifacts": [],
        "playbook": [],
        "report_paths": report_paths or [],
    }


def test_analyze_dynamic_no_device_skips(monkeypatch):
    """无设备时 analyze --dynamic 不进入动态段、不调 capture/merge。"""
    from fxapk.dynamic import capture

    cap_calls = _patch_capture(monkeypatch, _done_result())
    merge_calls = _patch_merge(monkeypatch)
    _patch_unpack(monkeypatch)

    monkeypatch.delenv("FXAPK_NO_DEVICE_PROBE", raising=False)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: False)
    # device.has_device 在 cli 中决定是否进入动态段。
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    # pipeline.run 用轻量桩，避免真跑分析器。
    monkeypatch.setattr(
        "fxapk.core.pipeline.run", lambda ctx, config: _make_report("com.x")
    )
    monkeypatch.setattr(cli, "load_apk", lambda *a, **k: _FakeCtx())
    monkeypatch.setattr(cli, "_write_reports", lambda *a, **k: None)

    # 用一个临时存在的文件冒充 apk（analyze 的 Argument exists=True）。
    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as fh:
        apk = fh.name

    res = runner.invoke(cli.app, ["analyze", apk, "--dynamic", "--offline"])
    assert res.exit_code == 0
    assert "未检测到在线设备" in res.output
    assert "已禁用设备探测" not in res.output
    assert cap_calls["called"] is False
    assert merge_calls["rerender_called"] is False
    _ = capture  # silence unused


def test_analyze_dynamic_calls_merge_after_capture_done(monkeypatch):
    _patch_unpack(monkeypatch)
    _patch_capture(monkeypatch, _done_result(["outdir/runtime_report.json"]))
    merge_calls = _patch_merge(monkeypatch)

    report = _make_report("com.x")
    cli._run_dynamic_after_static("a.apk", "com.x", "outdir", report, ["html", "json"], "demo")

    assert merge_calls["rerender_called"] is True
    args = merge_calls["rerender_args"]
    assert args["report"] is report  # 同一 report 就地补全
    assert args["out_dir"] == "outdir"
    assert args["base"] == "demo"  # base 透传给重渲（与静态写出同 base，避免两套报告）
    assert args["formats"] == ["html", "json"]
    assert args["endpoints"] is None  # merge 在缓存作用域内自动加载


def test_analyze_dynamic_merges_degraded_single_round_capture(monkeypatch):
    _patch_unpack(monkeypatch)
    _patch_capture(monkeypatch, {**_done_result(["outdir/runtime_report.json"]), "status": STATUS_DEGRADED})
    merge_calls = _patch_merge(monkeypatch)

    cli._run_dynamic_after_static("a.apk", "com.x", "outdir", _make_report("com.x"), ["json"], "demo")

    assert merge_calls["rerender_called"] is True
    assert merge_calls["rerender_args"]["runtime_report_path"] == "outdir/runtime_report.json"


def test_analyze_dynamic_merge_uses_runtime_report_json(monkeypatch):
    """capture report_paths 含 runtime_report.json 时，优先用它作为并入来源路径。"""
    _patch_unpack(monkeypatch)
    _patch_capture(monkeypatch, _done_result(report_paths=["outdir/runtime_report.json"]))
    merge_calls = _patch_merge(monkeypatch)

    cli._run_dynamic_after_static("a.apk", "com.x", "outdir", _make_report("com.x"), ["json"], "demo")

    assert merge_calls["rerender_args"]["runtime_report_path"] == "outdir/runtime_report.json"
    assert merge_calls["rerender_args"]["endpoints"] is None


def test_analyze_dynamic_does_not_merge_stale_runtime_report(monkeypatch, tmp_path: Path):
    """capture 没列出本次写出的 runtime_report.json → 不并入；目录里的旧文件（别的样本）保持原样。"""
    out = tmp_path / "out"
    out.mkdir()
    stale = out / "runtime_report.json"
    stale_bytes = b'{"package_name": "com.previous.sample", "endpoints": []}'
    stale.write_bytes(stale_bytes)
    _patch_unpack(monkeypatch)
    _patch_capture(monkeypatch, {**_done_result(report_paths=[]), "status": STATUS_DEGRADED})
    merge_calls = _patch_merge(monkeypatch)

    cli._run_dynamic_after_static("a.apk", "com.x", str(out), _make_report("com.x"), ["json"], "demo")

    assert merge_calls["rerender_called"] is False
    assert stale.read_bytes() == stale_bytes


def _directory_folds_case(directory: Path) -> bool:
    """测试侧独立探测：该目录是否把仅大小写不同的名字当成同一个文件。"""
    probe = directory / "case-probe-fixture"
    probe.write_bytes(b"")
    try:
        return (directory / "CASE-PROBE-FIXTURE").exists()
    finally:
        probe.unlink()


def test_analyze_dynamic_refuses_capture_when_report_name_equals_raw_artifact(
    monkeypatch, tmp_path: Path, capsys,
):
    """<base>.json 与 runtime_report.json 完全同名：抓包会覆盖静态报告、重渲会覆盖原始产物 → 不抓不并。"""
    out = tmp_path / "out"
    out.mkdir()
    existing = out / "runtime_report.json"
    existing.write_bytes(b'{"synthetic": "static"}')
    _patch_unpack(monkeypatch)
    cap_calls = _patch_capture(monkeypatch, _done_result([str(existing)]))
    merge_calls = _patch_merge(monkeypatch)

    cli._run_dynamic_after_static("a.apk", "com.x", str(out), _make_report("com.x"), ["json"], "runtime_report")

    assert cap_calls["called"] is False
    assert merge_calls["rerender_called"] is False
    assert existing.read_bytes() == b'{"synthetic": "static"}'
    message = capsys.readouterr().out
    assert "--out" in message and "改成别的文件名" in message


def test_mixed_case_report_name_conflicts_only_when_output_root_folds_case(
    monkeypatch, tmp_path: Path,
):
    """Runtime_Report.json：不区分大小写的目录里与 runtime_report.json 是同一文件 → 拒绝；
    区分大小写的目录里是两个文件 → 正常抓包，原始产物不被改动。"""
    out = tmp_path / "out"
    out.mkdir()
    folds = _directory_folds_case(out)
    existing = out / "runtime_report.json"
    existing.write_bytes(b'{"synthetic": "static"}')
    _patch_unpack(monkeypatch)
    cap_calls = _patch_capture(monkeypatch, _done_result([str(existing)]))
    merge_calls = _patch_merge(monkeypatch)

    cli._run_dynamic_after_static("a.apk", "com.x", str(out), _make_report("com.x"), ["json"], "Runtime_Report")

    assert cap_calls["called"] is (not folds)
    assert merge_calls["rerender_called"] is (not folds)
    assert existing.read_bytes() == b'{"synthetic": "static"}'


def test_mixed_case_alias_check_probes_root_when_neither_file_exists(tmp_path: Path) -> None:
    """两个名字都还不存在时按输出目录的实际大小写语义判定，探测文件用完即删。"""
    out = tmp_path / "out"
    out.mkdir()
    folds = _directory_folds_case(out)

    assert cli._report_aliases_runtime_artifact(str(out), ["json"], "Runtime_Report") is folds
    assert cli._report_aliases_runtime_artifact(str(out), ["json"], "runtime_report") is True
    assert cli._report_aliases_runtime_artifact(str(out), ["json"], "demo") is False
    assert list(out.iterdir()) == []


def test_report_hard_linked_to_raw_artifact_is_refused(tmp_path: Path) -> None:
    """名字不同但是同一个文件（硬链接）仍算冲突：按文件身份判定，不只看名字。"""
    import os

    out = tmp_path / "out"
    out.mkdir()
    raw = out / "runtime_report.json"
    raw.write_bytes(b'{"synthetic": "raw"}')
    try:
        os.link(raw, out / "evidence.json")
    except (OSError, NotImplementedError):
        pytest.skip("output root does not support hard links")

    assert cli._report_aliases_runtime_artifact(str(out), ["json"], "evidence") is True
    assert cli._report_aliases_runtime_artifact(str(out), ["html"], "evidence") is False


def test_merge_rerender_refreshes_sha256_sidecar_and_keeps_raw(monkeypatch, tmp_path: Path):
    """重渲覆盖 <base>.json 后，旁文件哈希必须对应最终文件；原始 runtime_report.json 不被改动。"""
    import hashlib

    from fxapk.core.report_delivery import ReportDelivery
    from fxapk.dynamic import merge

    out = tmp_path / "out"
    out.mkdir()
    rendered = out / "demo.json"
    rendered.write_bytes(b'{"synthetic": "static"}')
    cli._write_sha256_sidecar(out, "demo", [rendered])
    raw = out / "runtime_report.json"
    raw_bytes = b'{"package_name": "com.x", "endpoints": []}'
    raw.write_bytes(raw_bytes)

    merged_bytes = b'{"synthetic": "merged"}'

    def _fake_rerender(report, endpoints, out_dir, base, **kwargs):
        assert kwargs["runtime_report_path"] == str(raw)
        target = Path(out_dir) / f"{base}.json"
        target.write_bytes(merged_bytes)
        return {"report_paths": [str(target)], "report_delivery": ReportDelivery(("json",), ("json",), (), ())}

    monkeypatch.setattr(merge, "merge_and_rerender", _fake_rerender)
    sink: list[object] = [ReportDelivery(("json",), ("json",), (), ())]

    cli._merge_runtime_into_report(
        _done_result([str(raw)]), str(out), _make_report("com.x"), ["json"], "demo", delivery_sink=sink,
    )

    sidecar = (out / "demo.sha256").read_text(encoding="utf-8")
    assert f"{hashlib.sha256(merged_bytes).hexdigest()}  demo.json" in sidecar
    assert hashlib.sha256(b'{"synthetic": "static"}').hexdigest() not in sidecar
    assert raw.read_bytes() == raw_bytes
    assert len(sink) == 2


def test_merge_html_partial_write_then_io_error_keeps_complete_html_and_its_checksum(
    monkeypatch, tmp_path: Path,
):
    """重渲 HTML 写出一半后 I/O 失败：上一次完整的 HTML 原样保留，旁文件哈希对应它，
    暂存文件清掉，回执仍记 html 失败；JSON 照常更新。"""
    import hashlib
    import json as _json

    from fxapk.core.report_delivery import ReportDelivery, combine_deliveries
    from fxapk.report import html as report_html

    out = tmp_path / "out"
    out.mkdir()
    html = out / "demo.html"
    html_bytes = b"<html><body>static synthetic report</body></html>\n"
    html.write_bytes(html_bytes)
    rendered = out / "demo.json"
    rendered.write_bytes(b'{"synthetic": "static"}')
    raw = out / "runtime_report.json"
    raw_bytes = b'{"package_name": "com.x", "endpoints": []}'
    raw.write_bytes(raw_bytes)

    def _partial_then_fail(report, path):
        Path(path).write_text("<html><body>half written", encoding="utf-8")
        raise OSError("synthetic-disk-full")

    monkeypatch.setattr(report_html, "render", _partial_then_fail)
    sink: list[object] = [ReportDelivery(("json", "html"), ("json", "html"), (), ())]

    cli._merge_runtime_into_report(
        _done_result([str(raw)]), str(out), _make_report("com.x"), ["html", "json"], "demo", delivery_sink=sink,
    )

    assert html.read_bytes() == html_bytes
    assert not list(out.glob(".demo.html.*.tmp"))
    assert raw.read_bytes() == raw_bytes
    delivery = combine_deliveries(sink)
    assert delivery is not None and delivery.blocks_success()
    assert "html" in delivery.failed
    merged = _json.loads(rendered.read_text(encoding="utf-8"))
    assert merged["meta"]["runtime_report_input"]["status"] == "accepted"
    sidecar = (out / "demo.sha256").read_text(encoding="utf-8")
    assert f"{hashlib.sha256(html_bytes).hexdigest()}  demo.html" in sidecar
    assert f"{hashlib.sha256(rendered.read_bytes()).hexdigest()}  demo.json" in sidecar


@pytest.mark.parametrize("status", [STATUS_DONE, STATUS_DEGRADED])
def test_analyze_dynamic_unlisted_runtime_report_persists_unavailable_input(
    monkeypatch, tmp_path: Path, status: str,
):
    """抓包 done/degraded 却没列出 runtime_report.json：主报告落「运行时输入不可用」回执并刷新可见性，
    不读目录里的旧文件、不伪造端点或采集质量。"""
    import hashlib
    import json as _json

    from fxapk.core.report_delivery import ReportDelivery

    out = tmp_path / "out"
    out.mkdir()
    stale = out / "runtime_report.json"
    stale_bytes = b'{"package_name": "com.previous.sample", "endpoints": [{"value": "stale.example"}]}'
    stale.write_bytes(stale_bytes)
    _patch_unpack(monkeypatch)
    _patch_capture(monkeypatch, {**_done_result(report_paths=[]), "status": status})
    merge_calls = _patch_merge(monkeypatch)
    report = _make_report("com.x")
    sink: list[object] = []

    cli._run_dynamic_after_static("a.apk", "com.x", str(out), report, ["json"], "demo", delivery_sink=sink)

    assert merge_calls["rerender_called"] is False
    receipt = {"status": "unavailable", "reason": "runtime_report_not_listed", "scope": "json_ingestion_only"}
    assert report.meta["runtime_report_input"] == receipt
    runtime = report.meta["visibility"]["sources"]["runtime"]
    assert runtime["visibility"] == "partial"
    assert not any("纯静态" in why for why in runtime["why"])
    for absent in ("runtime_merged", "runtime_variant", "capture_quality"):
        assert absent not in report.meta
    assert report.endpoints == []
    assert stale.read_bytes() == stale_bytes
    persisted = _json.loads((out / "demo.json").read_text(encoding="utf-8"))["meta"]
    assert persisted["runtime_report_input"] == receipt
    assert persisted["visibility"]["sources"]["runtime"]["visibility"] == "partial"
    assert sink == [ReportDelivery(("json",), ("json",), (), ())]
    digest = hashlib.sha256((out / "demo.json").read_bytes()).hexdigest()
    assert f"{digest}  demo.json" in (out / "demo.sha256").read_text(encoding="utf-8")


@pytest.mark.parametrize("status", [STATUS_SKIPPED, STATUS_ERROR])
def test_analyze_dynamic_capture_skipped_does_not_call_merge(monkeypatch, status):
    _patch_unpack(monkeypatch)
    _patch_capture(
        monkeypatch,
        {
            "status": status,
            "reason": "缺前置",
            "artifacts": [],
            "playbook": [],
            "report_paths": [],
        },
    )
    merge_calls = _patch_merge(monkeypatch)

    cli._run_dynamic_after_static("a.apk", "com.x", "outdir", _make_report("com.x"), ["json"], "demo")

    assert merge_calls["rerender_called"] is False


def test_analyze_dynamic_merge_exception_does_not_break_static_report(monkeypatch):
    """merge 抛异常时被 cli 兜住，不向上冒泡（已产出静态报告不受影响）。"""
    from fxapk.dynamic import merge

    _patch_unpack(monkeypatch)
    _patch_capture(monkeypatch, _done_result(["outdir/runtime_report.json"]))

    def _boom_rerender(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("merge rerender exploded")

    monkeypatch.setattr(merge, "merge_and_rerender", _boom_rerender)

    # 不应抛出。
    cli._run_dynamic_after_static("a.apk", "com.x", "outdir", _make_report("com.x"), ["json"], "demo")


def test_analyze_dynamic_capture_exception_does_not_call_merge(monkeypatch):
    """capture.run 抛异常时 cli 兜住并 return，不调 merge。"""
    from fxapk.dynamic import capture

    _patch_unpack(monkeypatch)
    merge_calls = _patch_merge(monkeypatch)

    def _boom_run(*a: Any, **k: Any) -> dict[str, Any]:
        raise RuntimeError("capture exploded")

    monkeypatch.setattr(capture, "run", _boom_run)

    cli._run_dynamic_after_static("a.apk", "com.x", "outdir", _make_report("com.x"), ["json"], "demo")
    assert merge_calls["rerender_called"] is False


def test_analyze_dynamic_no_package_skips_capture_and_merge(monkeypatch):
    """包名为空 → 跳过抓包（capture 需包名），自然不调 merge。"""
    _patch_unpack(monkeypatch)
    cap_calls = _patch_capture(monkeypatch, _done_result())
    merge_calls = _patch_merge(monkeypatch)

    cli._run_dynamic_after_static("a.apk", "", "outdir", _make_report("com.x"), ["json"], "demo")

    assert cap_calls["called"] is False
    assert merge_calls["rerender_called"] is False


def test_resolve_out_defaults_to_apk_dir(tmp_path: Path) -> None:
    """未给 --out → 默认落到 APK 同目录下的 out/；显式 --out 原样（相对/绝对都不动）。"""
    apk = tmp_path / "sub" / "sample.apk"
    apk.parent.mkdir(parents=True)
    apk.write_bytes(b"x")
    assert cli._resolve_out(None, apk) == str(apk.resolve().parent / "out")
    assert cli._resolve_out("myout", apk) == "myout"
    assert cli._resolve_out("/abs/out", apk) == "/abs/out"


def test_run_dynamic_after_static_new_signature_passes_report_and_formats(monkeypatch):
    """新签名 _run_dynamic_after_static(apk, package, out, report, formats, base) 把
    report+formats+base 透传给 merge_and_rerender。"""
    _patch_unpack(monkeypatch)
    _patch_capture(monkeypatch, _done_result(["od/runtime_report.json"]))
    merge_calls = _patch_merge(monkeypatch)

    report = _make_report("com.sig")
    formats = ["html", "json", "pdf"]
    cli._run_dynamic_after_static("a.apk", "com.sig", "od", report, formats, "myapk")

    args = merge_calls["rerender_args"]
    assert args["report"] is report
    assert args["formats"] == formats
    assert args["base"] == "myapk"  # base 透传，merge 重渲用同 base


# ---------------------------------------------------------------------------
# capture-plan：--json 输出结构化决策（供引擎 / Codex 机器可读消费）
# ---------------------------------------------------------------------------


def test_capture_plan_json_emits_structured_decision(tmp_path: Path) -> None:
    """capture-plan --json 输出纯 JSON 结构化决策（floor_first/预算/秒退阈值/信号）。"""
    import json as _json

    rep = tmp_path / "report.json"
    rep.write_text(
        _json.dumps({"meta": {"crypto_recipe": {"algo": "AES", "key": "x"}}}), encoding="utf-8"
    )
    result = runner.invoke(cli.app, ["capture-plan", str(rep), "--json"])
    assert result.exit_code == 0
    payload = _json.loads(result.stdout)  # 纯 JSON，无人读表头
    assert payload["floor_first"] is True
    assert payload["prefer_offline_decrypt"] is True
    assert payload["total_budget_sec"] == 3600
    assert payload["frida_retreat_threshold"] == 3  # 非加固 → 默认阈值
    assert payload["signals"]["has_crypto_recipe"] is True
    assert payload["reasons"]
    assert "离线" in result.stdout  # 中文未转义 → ensure_ascii=False 契约（机器/人读均友好）


def test_capture_plan_json_packed_lowers_threshold(tmp_path: Path) -> None:
    """--json 端到端锁住『秒退阈值随信号变化』：加固样本 → frida_retreat_threshold=2。"""
    import json as _json

    rep = tmp_path / "report.json"
    rep.write_text(
        _json.dumps({"findings": [{"id": "PACK-DETECTED", "category": "packing"}]}),
        encoding="utf-8",
    )
    result = runner.invoke(cli.app, ["capture-plan", str(rep), "--json"])
    assert result.exit_code == 0
    payload = _json.loads(result.stdout)
    assert payload["frida_retreat_threshold"] == 2
    assert payload["signals"]["packed"] is True
    assert payload["expect_native_protocol"] is False  # 缺端点数据不能判断实现层


def test_capture_plan_default_still_prints_text_steps(tmp_path: Path) -> None:
    """默认（无 --json）仍打印人读文本打法——向后兼容不破坏。"""
    import json as _json

    rep = tmp_path / "report.json"
    rep.write_text(_json.dumps({}), encoding="utf-8")
    result = runner.invoke(cli.app, ["capture-plan", str(rep)])
    assert result.exit_code == 0
    assert "抓包打法" in result.stdout


# ---------------------------------------------------------------------------
# 测试替身
# ---------------------------------------------------------------------------


class _FakeCtx:
    """load_apk 返回值的最小替身（analyze 用到 package_name / platform）。"""

    package_name = "com.x"
    platform = "android"


# ---------------------------------------------------------------------------
# 组 A · 修复 1：capture/unpack/repackage 业务失败返回非零 exit code
#   STATUS_ERROR → 1；STATUS_SKIPPED → 2（缺 frida/mitmproxy/root，零产出高发）；正常 → 0。
# ---------------------------------------------------------------------------


def _patch_capture_cmd(monkeypatch: pytest.MonkeyPatch, status: str) -> None:
    """给 `fxapk capture` 命令桩：capture.run 返回给定 status 的 DynamicResult。"""
    from fxapk.core import tools
    from fxapk.dynamic import capture

    monkeypatch.setattr(tools, "kill_adb_server", lambda: None)
    monkeypatch.setattr(
        capture,
        "run",
        lambda *a, **k: {
            "status": status,
            "reason": "桩",
            "artifacts": [],
            "playbook": [],
            "report_paths": [],
        },
    )


@pytest.mark.parametrize(
    "status,expected",
    [(STATUS_DONE, 0), (STATUS_ERROR, 1), (STATUS_SKIPPED, 2)],
)
def test_capture_cmd_exit_code_by_status(monkeypatch, status, expected):
    _patch_capture_cmd(monkeypatch, status)
    res = runner.invoke(cli.app, ["capture", "com.x", "--out", "out", "--duration", "10"])
    assert res.exit_code == expected


@pytest.mark.parametrize(
    "status,expected",
    [(STATUS_DONE, 0), (STATUS_ERROR, 1), (STATUS_SKIPPED, 2)],
)
def test_unpack_cmd_exit_code_by_status(monkeypatch, tmp_path, status, expected):
    from fxapk.dynamic import unpack

    monkeypatch.setattr(
        unpack,
        "run",
        lambda *a, **k: {
            "status": status,
            "reason": "桩",
            "artifacts": [],
            "playbook": [],
            "report_paths": [],
        },
    )
    apk = tmp_path / "s.apk"
    apk.write_bytes(b"PK\x03\x04")
    res = runner.invoke(cli.app, ["unpack", str(apk), "--out", str(tmp_path / "o")])
    assert res.exit_code == expected


@pytest.mark.parametrize(
    "status,expected",
    [(STATUS_DONE, 0), (STATUS_ERROR, 1), (STATUS_SKIPPED, 2)],
)
def test_repackage_cmd_exit_code_by_status(monkeypatch, tmp_path, status, expected):
    from fxapk.dynamic import repackage

    monkeypatch.setattr(
        repackage,
        "run",
        lambda *a, **k: {
            "status": status,
            "reason": "桩",
            "artifacts": [],
            "playbook": [],
            "report_paths": [],
        },
    )
    apk = tmp_path / "s.apk"
    apk.write_bytes(b"PK\x03\x04")
    res = runner.invoke(cli.app, ["repackage", str(apk), "--out", str(tmp_path / "o")])
    assert res.exit_code == expected


def test_capture_cmd_still_cleans_adb_on_nonzero(monkeypatch):
    """业务失败（skipped→rc=2）仍穿过 finally 收 adb server。"""
    from fxapk.core import tools
    from fxapk.dynamic import capture

    calls = {"n": 0}
    monkeypatch.setattr(tools, "kill_adb_server", lambda: calls.__setitem__("n", calls["n"] + 1))
    monkeypatch.setattr(
        capture,
        "run",
        lambda *a, **k: {
            "status": STATUS_SKIPPED,
            "reason": "缺 frida",
            "artifacts": [],
            "playbook": [],
            "report_paths": [],
        },
    )
    res = runner.invoke(cli.app, ["capture", "com.x"])
    assert res.exit_code == 2
    assert calls["n"] == 1  # rc=2 也收 adb


# ---------------------------------------------------------------------------
# 组 A · 修复 2：capture --out 默认口径与 analyze/unpack 一致（不再是相对 cwd 的裸 "out"）
# ---------------------------------------------------------------------------


def test_capture_out_default_resolves_absolute(monkeypatch):
    """不传 --out 时 capture 把 out 解析成绝对路径（与 analyze/unpack 的确定性口径一致），
    而非相对 cwd 的裸字符串 "out"。"""
    from fxapk.core import tools
    from fxapk.dynamic import capture

    monkeypatch.setattr(tools, "kill_adb_server", lambda: None)
    seen: dict[str, Any] = {}

    def _fake_run(package: str, *, out: str, duration: int, serial=None, mode="both", **_kw) -> dict[str, Any]:
        seen["out"] = out
        return _done_result()

    monkeypatch.setattr(capture, "run", _fake_run)
    res = runner.invoke(cli.app, ["capture", "com.x"])
    assert res.exit_code == 0
    assert Path(seen["out"]).is_absolute()  # 已绝对化，口径确定（不再相对 cwd 的裸 "out"）
    assert Path(seen["out"]).name == "out"


def test_cli_capture_rejects_native_antidetect(monkeypatch):
    """★CLI fail-closed：--antidetect native 在调用动态模块前以 exit 2 拒绝。"""
    from fxapk.core import tools

    monkeypatch.setattr(tools, "kill_adb_server", lambda: None)
    res = runner.invoke(cli.app, ["capture", "com.x", "--antidetect", "native"])
    assert res.exit_code == 2


def test_cli_capture_threads_behavior_flags(monkeypatch):
    """★CLI 接线锁：--allow-behavior-modification --antidetect java 透传给 capture.run。

    _fake_run 用显式参数（非 **kw 吞掉）——CLI 不透传则默认 False/off，seen 不匹配即红。
    """
    from fxapk.core import tools
    from fxapk.dynamic import capture

    monkeypatch.setattr(tools, "kill_adb_server", lambda: None)
    seen: dict[str, Any] = {}

    def _fake_run(
        package: str,
        *,
        out: str,
        duration: int,
        serial=None,
        mode="both",
        allow_behavior_modification=False,
        antidetect="off",
        android_ui=True,
        mirror=True,
    ) -> dict[str, Any]:
        seen["allow"] = allow_behavior_modification
        seen["antidetect"] = antidetect
        seen["android_ui"] = android_ui
        seen["mirror"] = mirror
        return _done_result()

    monkeypatch.setattr(capture, "run", _fake_run)
    res = runner.invoke(
        cli.app, ["capture", "com.x", "--allow-behavior-modification", "--antidetect", "java"]
    )
    assert res.exit_code == 0
    assert seen == {"allow": True, "antidetect": "java", "android_ui": True, "mirror": True}


def test_resolve_out_cwd_absolutizes(tmp_path: Path, monkeypatch) -> None:
    """capture 无样本文件 → 用 cwd 基准把裸 out 解析成绝对路径；显式路径原样绝对化。"""
    monkeypatch.chdir(tmp_path)
    assert cli._resolve_out_cwd(None) == str((tmp_path / "out").resolve())
    assert cli._resolve_out_cwd("myout") == str((tmp_path / "myout").resolve())


# ---------------------------------------------------------------------------
# 组 A · 修复 3：--duration 下限 min=1，<1 直接报错（不产出 0-endpoint 空报告）
# ---------------------------------------------------------------------------


def test_capture_duration_zero_rejected(monkeypatch):
    """--duration 0 → typer 参数校验拒绝（非零退出），不进入 capture.run。"""
    from fxapk.core import tools
    from fxapk.dynamic import capture

    monkeypatch.setattr(tools, "kill_adb_server", lambda: None)
    called = {"n": 0}
    monkeypatch.setattr(capture, "run", lambda *a, **k: called.__setitem__("n", called["n"] + 1) or _done_result())

    res = runner.invoke(cli.app, ["capture", "com.x", "--duration", "0"])
    assert res.exit_code != 0
    assert called["n"] == 0  # 参数校验先拦，未触达 capture.run


def test_capture_duration_one_accepted(monkeypatch):
    """--duration 1 是下限，仍合法。"""
    _patch_capture_cmd(monkeypatch, STATUS_DONE)
    res = runner.invoke(cli.app, ["capture", "com.x", "--duration", "1"])
    assert res.exit_code == 0


# ---------------------------------------------------------------------------
# 组 A · 修复 4：probe-leads / pcap-leads --into 后若同目录有 report.html 则重渲
# ---------------------------------------------------------------------------


def _write_min_report_json(
    path: Path,
    leads: list[dict[str, Any]],
    *,
    meta: dict[str, Any] | None = None,
) -> None:
    """写一份最小 report.json（字段与 report/json.py 序列化同构，供 --into 合并 + 重渲）。"""
    import json as _json

    payload = {
        "package_name": "com.x",
        "meta": dict(meta or {}),
        "leads": leads,
        "endpoints": [],
        "findings": [],
        "analyzer_status": [],
        "enricher_status": [],
    }
    path.write_text(_json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def test_probe_leads_into_warns_before_mutating_old_report(tmp_path: Path) -> None:
    """探针回灌会按当前判据改报告；旧修订必须先告警，但不得阻断真实合并。"""
    import json as _json

    rp = tmp_path / "report.json"
    _write_min_report_json(
        rp, leads=[], meta={"tool_version": "0.0.0-old", "sample_sha256": "0" * 64}
    )
    log = tmp_path / "probe.log"
    log.write_text(
        "[http][LEAD] GET https://backend.example.test/api",
        encoding="utf-8",
    )

    res = runner.invoke(
        cli.app,
        ["probe-leads", str(log), "--into", str(rp), "--sample-sha", "0" * 64],
    )

    assert res.exit_code == 0
    assert "分析修订与当前 fxapk 不一致" in res.stderr
    assert _json.loads(rp.read_text(encoding="utf-8"))["meta"]["runtime_merged"] is True


def test_pcap_leads_into_warns_before_mutating_old_report(
    monkeypatch, tmp_path: Path
) -> None:
    """PCAP 解析可替换，报告合并保持真实，验证告警与写入能同时发生。"""
    import json as _json

    from fxapk.dynamic import pcap_ingest

    rp = tmp_path / "report.json"
    _write_min_report_json(rp, leads=[], meta={"tool_version": "0.0.0-old"})
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\x00")
    summary = pcap_ingest.PcapSummary(dns_queries={"backend.example.test"})
    monkeypatch.setattr(pcap_ingest, "parse_pcap", lambda _path: summary)

    res = runner.invoke(cli.app, ["pcap-leads", str(pcap), "--into", str(rp)])

    assert res.exit_code == 0
    assert "分析修订与当前 fxapk 不一致" in res.stderr
    assert _json.loads(rp.read_text(encoding="utf-8"))["meta"]["runtime_merged"] is True


def _flow_pair(ip: str, port: int = 30110):
    """一条有双向载荷的 TCP 流，足以产出 IP Lead。"""
    from fxapk.dynamic import pcap_ingest

    return [
        pcap_ingest.Flow(
            proto="tcp", src_ip="10.0.0.2", src_port=50000, dst_ip=ip, dst_port=port,
            packets=8, bytes_=800, payload_bytes=400, first_ts=1.0, last_ts=2.0,
            flags={"syn", "ack", "psh"},
        ),
        pcap_ingest.Flow(
            proto="tcp", src_ip=ip, src_port=port, dst_ip="10.0.0.2", dst_port=50000,
            packets=8, bytes_=900, payload_bytes=500, first_ts=1.1, last_ts=2.1,
            flags={"synack", "ack", "psh"},
        ),
    ]


def test_pcap_leads_ledger_agrees_with_report_on_attribution(
    monkeypatch, tmp_path: Path
) -> None:
    """★ 一条命令的三份产物必须用同一份归因结论。

    此前只有 --into 传了 app_attr：报告里已判"不属目标应用"的节点，
    Markdown 台账仍把它列在调证锚点下、JSON 台账没有任何归因字段——
    同一次执行产出互相冲突的材料，台账会继续把背景流量当案件线索。
    """
    import json as _json

    from fxapk.dynamic import pcap_ingest, socket_attr

    ip = "100.64.9.30"
    rp, pcap = tmp_path / "report.json", tmp_path / "cap.pcap"
    md, js, snap = tmp_path / "ledger.md", tmp_path / "ledger.json", tmp_path / "uid_sockets.txt"
    _write_min_report_json(rp, leads=[])
    pcap.write_bytes(b"\x00")
    snap.write_text("fake", encoding="utf-8")
    monkeypatch.setattr(
        pcap_ingest, "parse_pcap", lambda _path: pcap_ingest.PcapSummary(flows=_flow_pair(ip))
    )
    monkeypatch.setattr(
        socket_attr, "load_socket_tables",
        lambda _paths: (type("T", (), {"target_uid": 10271})(), ["uid_sockets.txt"]),
    )
    monkeypatch.setattr(
        socket_attr, "attribute_remote_endpoints",
        lambda _res, _table: {
            f"tcp/{ip}:30110": {
                "attribution": "unattributed", "is_target_app": False, "score": 0.0,
            }
        },
    )

    res = runner.invoke(cli.app, [
        "pcap-leads", str(pcap), "--uid-sockets", str(snap),
        "--md", str(md), "--json", str(js), "--into", str(rp),
    ])
    assert res.exit_code == 0, res.output

    report = _json.loads(rp.read_text(encoding="utf-8"))
    report_sources = {
        ev.get("source")
        for lead in report["leads"] if ip in str(lead.get("value"))
        for ev in lead.get("source_refs") or []
    }
    assert report_sources == {"runtime-derived"}, "前置：报告侧应已降档"

    ledger_md = md.read_text(encoding="utf-8")
    assert "不属目标应用" in ledger_md, f"Markdown 台账未标注归因结论：\n{ledger_md}"

    ledger = _json.loads(js.read_text(encoding="utf-8"))
    assert ledger["uid_attributed"] is True
    [entry] = [e for e in ledger["endpoints"] if ip in str(e.get("value"))]
    assert entry["source"] == "runtime-derived"
    assert entry["runtime_contact"] is False
    [remote] = [e for e in ledger["remote_endpoints"] if e.get("ip") == ip]
    assert remote["target_attributed"] is False


def test_pcap_leads_ledger_marks_unattributed_run(monkeypatch, tmp_path: Path) -> None:
    """没做 UID 归因时，台账要明说"未归因"，不得让人误读成"已确认属本样本"。"""
    import json as _json

    from fxapk.dynamic import pcap_ingest

    ip = "100.64.9.31"
    pcap, md, js = tmp_path / "cap.pcap", tmp_path / "ledger.md", tmp_path / "ledger.json"
    pcap.write_bytes(b"\x00")
    monkeypatch.setattr(
        pcap_ingest, "parse_pcap", lambda _path: pcap_ingest.PcapSummary(flows=_flow_pair(ip))
    )

    res = runner.invoke(cli.app, [
        "pcap-leads", str(pcap), "--no-uid-sockets", "--md", str(md), "--json", str(js),
    ])
    assert res.exit_code == 0, res.output

    assert "本次未做 UID 归因" in md.read_text(encoding="utf-8")
    ledger = _json.loads(js.read_text(encoding="utf-8"))
    assert ledger["uid_attributed"] is False
    [remote] = [e for e in ledger["remote_endpoints"] if e.get("ip") == ip]
    assert "target_attributed" not in remote, "没做归因不得写 target_attributed（缺失≠否定）"


def _fake_socket_table(monkeypatch, attr: dict) -> None:
    """把 UID 归因替换成给定结果，免去构造真实 socket 快照。"""
    from fxapk.dynamic import socket_attr

    monkeypatch.setattr(
        socket_attr, "load_socket_tables",
        lambda _paths: (type("T", (), {"target_uid": 10271})(), ["uid_sockets.txt"]),
    )
    monkeypatch.setattr(socket_attr, "attribute_remote_endpoints", lambda _res, _table: attr)


def test_pcap_leads_dns_only_domain_is_not_counted_as_denied(
    monkeypatch, tmp_path: Path
) -> None:
    """纯 DNS 域名没有承载连接，不得被算进"经归因判定不属于目标应用"。

    ★这是**回归锁**，不是差异锁：实测当前纯 DNS 域名的 lead 同样带 `runtime-pcap` 证据，
    所以 `not is_runtime_contact` 与 `is_attribution_denied` 在这条路径上得数相同，
    把 CLI 改回宽判据本用例也不会红。留着是为了钉住"DNS 查询名不是否定证据"这个语义——
    若哪天 DNS 域名 lead 的来源标签变了（比如改钉一个非 observed-contact 来源），
    终端与台账会立刻开始把"查过这个名字"报成"归因判否"，本用例会在那时变红。
    """
    from fxapk.dynamic import pcap_ingest

    ip = "100.64.9.32"
    pcap, md, snap = tmp_path / "cap.pcap", tmp_path / "l.md", tmp_path / "uid_sockets.txt"
    pcap.write_bytes(b"\x00")
    snap.write_text("fake", encoding="utf-8")
    monkeypatch.setattr(
        pcap_ingest, "parse_pcap",
        lambda _p: pcap_ingest.PcapSummary(
            flows=_flow_pair(ip), dns_queries={"queried.example.test"}
        ),
    )
    # 唯一的接入节点确属目标；DNS 域名没有承载连接
    _fake_socket_table(monkeypatch, {
        f"tcp/{ip}:30110": {"attribution": "confirmed", "is_target_app": True, "score": 0.95}
    })

    res = runner.invoke(cli.app, [
        "pcap-leads", str(pcap), "--uid-sockets", str(snap), "--md", str(md),
    ])
    assert res.exit_code == 0, res.output
    assert "不属于目标应用" not in res.output, f"终端误计了纯 DNS 域名：{res.output}"
    assert "不属目标应用" not in md.read_text(encoding="utf-8")


def test_pcap_leads_empty_attribution_is_not_reported_as_unattributed_run(
    monkeypatch, tmp_path: Path
) -> None:
    """★「做了归因但没有可归因远端」≠「没做归因」。

    纯 DNS 采集 + 有效 socket 快照时，归因表是空 dict。若把它塌成假值，
    终端会先说"UID 归因……0 个接入节点"，台账却写"本次未做 UID 归因"——自相矛盾。
    """
    import json as _json

    from fxapk.dynamic import pcap_ingest

    pcap, md, js = tmp_path / "cap.pcap", tmp_path / "l.md", tmp_path / "l.json"
    snap = tmp_path / "uid_sockets.txt"
    pcap.write_bytes(b"\x00")
    snap.write_text("fake", encoding="utf-8")
    monkeypatch.setattr(
        pcap_ingest, "parse_pcap",
        lambda _p: pcap_ingest.PcapSummary(dns_queries={"only.example.test"}),
    )
    _fake_socket_table(monkeypatch, {})  # 做了归因，但没有远端可归

    res = runner.invoke(cli.app, [
        "pcap-leads", str(pcap), "--uid-sockets", str(snap), "--md", str(md), "--json", str(js),
    ])
    assert res.exit_code == 0, res.output
    assert "本次未做 UID 归因" not in md.read_text(encoding="utf-8"), "空归因表被当成了未归因"
    assert _json.loads(js.read_text(encoding="utf-8"))["uid_attributed"] is True


def test_rerender_html_from_report_json_rebuilds_leads(tmp_path: Path) -> None:
    """_rerender_html_if_present 从改后的 report.json 重建 Report 并覆盖写 report.html，
    新 lead 值出现在 html 里。"""
    rp = tmp_path / "report.json"
    hp = tmp_path / "report.html"
    _write_min_report_json(rp, leads=[])
    hp.write_text("<html>OLD</html>", encoding="utf-8")

    # 模拟 --into 已把新线索写进 report.json。
    _write_min_report_json(
        rp,
        leads=[
            {
                "category": "DOMAIN",
                "value": "evil-c2.example.com",
                "subject": None,
                "where_to_request": "注册商",
                "evidence_to_obtain": [],
                "confidence": "HIGH",
                "source_refs": [
                    {"source": "runtime", "location": "probe", "snippet": "", "observed_at": None}
                ],
                "notes": "",
                "advice": "建议调证",
            }
        ],
    )

    out = cli._rerender_html_if_present(str(rp))
    assert out == str(hp)
    html = hp.read_text(encoding="utf-8")
    assert "OLD" not in html  # 已重渲覆盖
    assert "evil-c2.example.com" in html  # 新线索进了 html


def test_rerender_html_noop_when_no_html(tmp_path: Path) -> None:
    """同目录无 report.html → 不重渲、不新建（返回空串）。"""
    rp = tmp_path / "report.json"
    _write_min_report_json(rp, leads=[])
    out = cli._rerender_html_if_present(str(rp))
    assert out == ""
    assert not (tmp_path / "report.html").exists()


def test_probe_leads_into_rerenders_html(monkeypatch, tmp_path: Path):
    """probe-leads --into 改了 report.json 后，若同目录有 report.html 则重渲（内容随之更新）。"""
    from fxapk.dynamic import probe_ingest

    rp = tmp_path / "report.json"
    # 身份门要求 --into 目标先存在且带 sample_sha256；_fake_merge 随后会整体覆写它。
    _write_min_report_json(rp, leads=[], meta={"sample_sha256": "0" * 64})
    hp = tmp_path / "report.html"
    hp.write_text("<html>STALE</html>", encoding="utf-8")

    def _fake_merge(report_json_path: str, leads: list) -> int:
        # 模拟合并：把一条新线索写进 report.json。
        _write_min_report_json(
            Path(report_json_path),
            leads=[
                {
                    "category": "IP",
                    "value": "203.0.113.9",
                    "subject": None,
                    "where_to_request": "IDC",
                    "evidence_to_obtain": [],
                    "confidence": "HIGH",
                    "source_refs": [
                        {"source": "runtime", "location": "probe", "snippet": "", "observed_at": None}
                    ],
                    "notes": "",
                    "advice": "建议调证",
                }
            ],
        )
        return 1

    monkeypatch.setattr(probe_ingest, "parse_probe_log", lambda text: [])
    monkeypatch.setattr(probe_ingest, "dedup", lambda leads: leads)
    monkeypatch.setattr(probe_ingest, "build_ledger_md", lambda leads: "台账")
    monkeypatch.setattr(probe_ingest, "merge_into_report_json", _fake_merge)

    log = tmp_path / "probe.log"
    log.write_text("[LEAD] x", encoding="utf-8")

    res = runner.invoke(
        cli.app,
        ["probe-leads", str(log), "--into", str(rp), "--sample-sha", "0" * 64],
    )
    assert res.exit_code == 0
    html = hp.read_text(encoding="utf-8")
    assert "STALE" not in html
    assert "203.0.113.9" in html


def test_pcap_leads_into_rerenders_html(monkeypatch, tmp_path: Path):
    """pcap-leads --into 改了 report.json 后，若同目录有 report.html 则重渲（内容随之更新）。"""
    from fxapk.dynamic import pcap_ingest

    rp = tmp_path / "report.json"
    hp = tmp_path / "report.html"
    hp.write_text("<html>STALE</html>", encoding="utf-8")

    class _FakeSummary:
        flows = ["f"]
        dns_queries = []

    # 第三个位置参数是 UID 归因表（可选）——替身要跟着签名走，否则 CLI 一传就 TypeError，
    # 而这条测试断的是 exit_code，报出来像是 CLI 坏了。
    def _fake_merge(report_json_path: str, summary: object, app_attr: object = None) -> int:
        _write_min_report_json(
            Path(report_json_path),
            leads=[
                {
                    "category": "DOMAIN",
                    "value": "pcap-sni.example.net",
                    "subject": None,
                    "where_to_request": "注册商",
                    "evidence_to_obtain": [],
                    "confidence": "MEDIUM",
                    "source_refs": [
                        {"source": "runtime", "location": "pcap", "snippet": "", "observed_at": None}
                    ],
                    "notes": "",
                    "advice": "建议调证",
                }
            ],
        )
        return 1

    monkeypatch.setattr(pcap_ingest, "parse_pcap", lambda p: _FakeSummary())
    monkeypatch.setattr(pcap_ingest, "to_report_leads", lambda *a, **k: [])
    monkeypatch.setattr(pcap_ingest, "build_ledger_md", lambda *a, **k: "台账")
    monkeypatch.setattr(pcap_ingest, "merge_into_report_json", _fake_merge)

    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\x00")

    res = runner.invoke(cli.app, ["pcap-leads", str(pcap), "--into", str(rp)])
    assert res.exit_code == 0
    html = hp.read_text(encoding="utf-8")
    assert "STALE" not in html
    assert "pcap-sni.example.net" in html


# ---------------------------------------------------------------------------
# W2-A · 修复 1：analyze 的 runtime_report.json 覆盖守卫在第一次写报告前生效
# ---------------------------------------------------------------------------


def _analyze_dynamic_env(
    monkeypatch: pytest.MonkeyPatch,
) -> dict[str, Any]:
    """analyze --dynamic 端到端桩环境：静态流水线/设备/capture 全 mock，
    `_write_reports` 走真实现（写 tiny JSON 报告）。返回 capture 调用记录。"""
    from fxapk.core import tools

    monkeypatch.setattr(tools, "kill_adb_server", lambda: None)
    monkeypatch.setattr(cli.device, "has_device", lambda: True)
    monkeypatch.setattr("fxapk.core.pipeline.run", lambda ctx, config: _make_report("com.x"))
    monkeypatch.setattr(cli, "load_apk", lambda *a, **k: _FakeCtx())
    _patch_unpack(monkeypatch)
    cap_calls = _patch_capture(monkeypatch, _done_result())
    _patch_merge(monkeypatch)
    return cap_calls


@pytest.mark.parametrize("prior_raw", [True, False])
def test_analyze_dynamic_guard_precedes_first_write_exact_name(
    monkeypatch, tmp_path: Path, prior_raw: bool,
) -> None:
    """<base>.json 与 runtime_report.json 同名：第一次写报告前就 exit 2——既有原始字节
    不被替换；原本空的输出目录也不新增任何产物；capture 不运行。"""
    out = tmp_path / "out"
    out.mkdir()
    preexisting = out / "runtime_report.json"
    raw_bytes = b'{"synthetic": "prior raw capture"}'
    if prior_raw:
        preexisting.write_bytes(raw_bytes)
    cap_calls = _analyze_dynamic_env(monkeypatch)

    apk = tmp_path / "runtime_report.apk"
    apk.write_bytes(b"PK\x03\x04 synthetic")
    res = runner.invoke(
        cli.app, ["analyze", str(apk), "--dynamic", "--offline", "--out", str(out)]
    )

    assert res.exit_code == 2
    assert cap_calls["called"] is False
    assert "--out" in res.output and "改成别的文件名" in res.output
    if prior_raw:
        assert sorted(p.name for p in out.iterdir()) == ["runtime_report.json"]
        assert preexisting.read_bytes() == raw_bytes
    else:
        assert list(out.iterdir()) == []


def test_analyze_dynamic_noncolliding_name_writes_reports_and_runs_capture(
    monkeypatch, tmp_path: Path,
) -> None:
    """不撞名（demo.json ≠ runtime_report.json）：照常以 <base> 命名写报告并进入动态段，
    目录里既有的原始产物原样保留。"""
    import json as _json

    out = tmp_path / "out"
    out.mkdir()
    preexisting = out / "runtime_report.json"
    raw_bytes = b'{"synthetic": "prior raw capture"}'
    preexisting.write_bytes(raw_bytes)
    cap_calls = _analyze_dynamic_env(monkeypatch)

    apk = tmp_path / "demo.apk"
    apk.write_bytes(b"PK\x03\x04 synthetic")
    res = runner.invoke(
        cli.app, ["analyze", str(apk), "--dynamic", "--offline", "--out", str(out)]
    )

    assert res.exit_code == 0, res.output
    assert cap_calls["called"] is True
    assert preexisting.read_bytes() == raw_bytes
    assert (out / "demo.html").is_file()
    persisted = _json.loads((out / "demo.json").read_text(encoding="utf-8"))
    assert persisted["meta"]["runtime_report_input"]["status"] == "unavailable"


def test_analyze_dynamic_guard_precedes_first_write_mixed_case(
    monkeypatch, tmp_path: Path,
) -> None:
    """Runtime_Report.json：不区分大小写的输出目录里与 runtime_report.json 同文件 →
    第一次写报告前即拒绝；区分大小写 → 正常进入动态段。"""
    out = tmp_path / "out"
    out.mkdir()
    folds = _directory_folds_case(out)
    preexisting = out / "runtime_report.json"
    raw_bytes = b'{"synthetic": "prior raw capture"}'
    preexisting.write_bytes(raw_bytes)
    cap_calls = _analyze_dynamic_env(monkeypatch)

    apk = tmp_path / "Runtime_Report.apk"
    apk.write_bytes(b"PK\x03\x04 synthetic")
    res = runner.invoke(
        cli.app, ["analyze", str(apk), "--dynamic", "--offline", "--out", str(out)]
    )

    assert res.exit_code == (0 if not folds else 2)
    assert cap_calls["called"] is (not folds)
    assert preexisting.read_bytes() == raw_bytes
    names = sorted(p.name for p in out.iterdir())
    if folds:
        assert names == ["runtime_report.json"]
    else:
        assert {"Runtime_Report.json", "Runtime_Report.html"} <= set(names)


def test_analyze_dynamic_guard_precedes_first_write_hard_link(
    monkeypatch, tmp_path: Path,
) -> None:
    """名字不同但 <base>.json 是 runtime_report.json 的硬链接（同一文件身份）→
    静态写出若先落盘就已顶掉原始字节，守卫必须在写之前拒。"""
    import os

    out = tmp_path / "out"
    out.mkdir()
    raw = out / "runtime_report.json"
    raw_bytes = b'{"synthetic": "prior raw capture"}'
    raw.write_bytes(raw_bytes)
    try:
        os.link(raw, out / "evidence.json")
    except (OSError, NotImplementedError):
        pytest.skip("output root does not support hard links")
    cap_calls = _analyze_dynamic_env(monkeypatch)

    apk = tmp_path / "evidence.apk"
    apk.write_bytes(b"PK\x03\x04 synthetic")
    res = runner.invoke(
        cli.app, ["analyze", str(apk), "--dynamic", "--offline", "--out", str(out)]
    )

    assert res.exit_code == 2
    assert cap_calls["called"] is False
    assert raw.read_bytes() == raw_bytes
    # 同一 inode 内容必须仍是原始字节（静态 JSON 没把它顶掉）。
    assert (out / "evidence.json").read_bytes() == raw_bytes
    assert sorted(p.name for p in out.iterdir()) == ["evidence.json", "runtime_report.json"]


def test_analyze_static_only_unaffected_by_preexisting_raw(
    monkeypatch, tmp_path: Path,
) -> None:
    """纯静态（无 --dynamic）：即便 base 撞名 runtime_report.json 也照常覆盖写——
    没有 capture 要跑，不存在互相覆盖，静态行为保持不变。"""
    out = tmp_path / "out"
    out.mkdir()
    preexisting = out / "runtime_report.json"
    preexisting.write_bytes(b'{"synthetic": "prior raw capture"}')
    _stub_analyze_static(monkeypatch, _make_report("com.x"))

    apk = tmp_path / "runtime_report.apk"
    apk.write_bytes(b"PK\x03\x04 synthetic")
    res = runner.invoke(
        cli.app, ["analyze", str(apk), "--offline", "--no-companion", "--out", str(out)]
    )

    assert res.exit_code == 0
    # 静态写出覆盖同名文件是既有契约：内容已替换为静态 JSON 报告。
    assert b"prior raw capture" not in preexisting.read_bytes()
    assert (out / "runtime_report.html").is_file()


# ---------------------------------------------------------------------------
# W2-A · 修复 2：publish_html_report 短名私有暂存
# ---------------------------------------------------------------------------


def test_publish_html_long_final_name_uses_short_private_staging(tmp_path: Path) -> None:
    """长合法最终文件名（235 字符组件）：暂存名与最终名独立（短名），完整 HTML 发布、无暂存残留。
    旧实现的 ``.<最终名>.<随机>.tmp`` 会超出 255 字符的组件上限。"""
    import os

    from fxapk.dynamic import merge as merge_mod

    stem_len = 230  # + ".html" = 235 字符
    if os.name == "nt":
        # 未开长路径的 Windows 整条路径上限 259 字符：组件按 tmp_path 剩余预算截短。
        stem_len = min(stem_len, 259 - len(str(tmp_path)) - 1 - len(".html"))
        if stem_len < 1:
            pytest.skip("tmp_path too long for a MAX_PATH-bounded file name")
    target = tmp_path / f"{'a' * stem_len}.html"

    merge_mod.publish_html_report(_make_report("com.x"), target)

    content = target.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content and content.rstrip().endswith("</html>")
    assert [p.name for p in tmp_path.iterdir()] == [target.name]


def test_publish_html_posix_replaces_prior_private_target_intact(tmp_path: Path) -> None:
    """POSIX：替换既有私有 target 后最终文件是完整新 HTML 且仍 0o600；替换的是目录项，
    旧 inode 的硬链接别名保留原字节，不被原地改写。"""
    import os

    if os.name == "nt":
        pytest.skip("POSIX permission bits not applicable on Windows")
    from fxapk.dynamic import merge as merge_mod

    target = tmp_path / "r.html"
    prior = b"<html><body>prior private synthetic report</body></html>\n"
    target.write_bytes(prior)
    target.chmod(0o600)
    alias = tmp_path / "a.html"
    try:
        os.link(target, alias)
    except (OSError, NotImplementedError):
        pytest.skip("output root does not support hard links")

    merge_mod.publish_html_report(_make_report("com.x"), target)

    content = target.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content and content.rstrip().endswith("</html>")
    assert target.stat().st_mode & 0o777 == 0o600
    assert not target.samefile(alias)
    assert alias.read_bytes() == prior
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.html", "r.html"]


def test_publish_html_failure_cleans_only_own_staging(
    monkeypatch, tmp_path: Path,
) -> None:
    """渲染中途失败：只删本次创建的暂存文件，旁观者 .tmp 与既有 target 原样保留。"""
    from fxapk.dynamic import merge as merge_mod
    from fxapk.report import html as report_html

    target = tmp_path / "demo.html"
    previous = "<html><body>previous complete synthetic report</body></html>\n"
    target.write_text(previous, encoding="utf-8")
    bystander = tmp_path / ".demo.html.unrelated.tmp"
    bystander.write_text("not ours", encoding="utf-8")

    def _partial_then_fail(report: Report, path: str) -> None:
        Path(path).write_text("<html><body>partial", encoding="utf-8")
        raise OSError("synthetic-disk-full")

    monkeypatch.setattr(report_html, "render", _partial_then_fail)

    with pytest.raises(OSError):
        merge_mod.publish_html_report(_make_report("com.x"), target)

    assert target.read_text(encoding="utf-8") == previous
    survivors = sorted(p.name for p in tmp_path.iterdir())
    assert survivors == sorted([target.name, bystander.name])
