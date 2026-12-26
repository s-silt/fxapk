"""PB-2f：命令实现搬到 ``fxapk/commands/*_cmd.py`` 后运行期经 ``fxapk.cli`` 取可打桩函数（早绑定变异 F3/F4/F7）。"""

from __future__ import annotations

from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from fxapk import cli
from fxapk.dynamic import batch as dynamic_batch


def test_batch_brackets_adb_ownership_through_the_cli_facade(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    token = object()
    cleaned: list[object] = []
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: token)
    monkeypatch.setattr(cli, "_cleanup_adb_quiet", cleaned.append)

    def boom(*_a: object, **_k: object) -> object:
        raise RuntimeError("stop after setup")

    monkeypatch.setattr(dynamic_batch, "run_folder", boom)
    result = CliRunner().invoke(cli.app, ["batch", str(tmp_path)])
    assert isinstance(result.exception, RuntimeError)
    assert cleaned == [token]


def test_single_apk_gate_reads_split_detection_through_the_cli_facade(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_split_input", lambda _apk: True)
    with pytest.raises(typer.BadParameter):
        cli._require_single_apk(Path("sample.apk"))
