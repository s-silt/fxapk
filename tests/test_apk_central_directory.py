"""load 路径每档案只读一次中央目录：两道前置拒绝闸与 read_file 声明大小闸共用同一次 infolist。"""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

import pytest

from fxapk.core import apk as apk_mod
from fxapk.core.models import AnalysisConfig

_MIB = 1024 * 1024


class _NoDexApk:
    def __init__(self, _path: str) -> None:
        pass

    def is_valid_APK(self) -> bool:  # noqa: N802 - androguard API spelling
        return True

    def get_all_dex(self):  # noqa: ANN201 - mirrors androguard generator
        return iter(())


class _MustNotParseApk:
    def __init__(self, _path: str) -> None:
        raise AssertionError("前置闸必须在 androguard 解析前拒绝")


def _spy_zip_opens(monkeypatch: pytest.MonkeyPatch, sample: Path) -> list[str]:
    opened: list[str] = []
    real = zipfile.ZipFile
    targets = {str(sample), str(sample.resolve())}

    class _Spy(real):  # type: ignore[misc, valid-type]
        def __init__(self, file, *args, **kwargs):  # type: ignore[no-untyped-def]
            if isinstance(file, (str, os.PathLike)) and os.fspath(file) in targets:
                opened.append(os.fspath(file))
            super().__init__(file, *args, **kwargs)

    monkeypatch.setattr(apk_mod.zipfile, "ZipFile", _Spy)
    return opened


def _write_with_declared_sizes(sample: Path, names: list[str], declared: dict[str, int]) -> None:
    """写真实小 zip，再只改中央目录的「声明解压后大小」字段（不占实际磁盘）。"""
    with zipfile.ZipFile(sample, "w") as archive:
        for name in names:
            archive.writestr(name, b"x")
    raw = bytearray(sample.read_bytes())
    cursor = patched = 0
    while (cursor := raw.find(b"PK\x01\x02", cursor)) >= 0:
        name_len = int.from_bytes(raw[cursor + 28:cursor + 30], "little")
        name = raw[cursor + 46:cursor + 46 + name_len].decode()
        if name in declared:
            raw[cursor + 24:cursor + 28] = declared[name].to_bytes(4, "little")
            patched += 1
        cursor += 4
    assert patched == len(declared)
    sample.write_bytes(bytes(raw))


def test_load_reuses_single_central_directory_read_for_read_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import androguard.core.apk as androguard_apk

    sample = tmp_path / "synthetic.apk"
    with zipfile.ZipFile(sample, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("classes.dex", b"x" * 16)
        archive.writestr("assets/config.json", b'{"k":1}')
    opened = _spy_zip_opens(monkeypatch, sample)
    monkeypatch.setattr(androguard_apk, "APK", _NoDexApk)

    ctx = apk_mod._load_apk_inprocess(str(sample), AnalysisConfig(online=False))

    assert ctx.declared_size("assets/config.json") == 7
    assert ctx.declared_size("classes.dex") == 16
    assert ctx.declared_size("missing.bin") is None
    assert len(opened) == 1


@pytest.mark.parametrize(
    ("names", "declared", "message"),
    [
        (
            ["AndroidManifest.xml", "classes.dex"],
            {"AndroidManifest.xml": 600 * _MIB},
            "核心条目 AndroidManifest.xml",
        ),
        (
            ["classes.dex"] + [f"classes{i}.dex" for i in range(2, 6)],
            {"classes.dex": 256 * _MIB, **{f"classes{i}.dex": 256 * _MIB for i in range(2, 6)}},
            "聚合预算",
        ),
    ],
    ids=["core_entry_declared_bomb", "dex_aggregate_budget"],
)
def test_shared_central_directory_keeps_both_reject_gates_before_androguard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    names: list[str],
    declared: dict[str, int],
    message: str,
) -> None:
    import androguard.core.apk as androguard_apk

    sample = tmp_path / "bomb.apk"
    _write_with_declared_sizes(sample, names, declared)
    opened = _spy_zip_opens(monkeypatch, sample)
    monkeypatch.setattr(androguard_apk, "APK", _MustNotParseApk)

    with pytest.raises(apk_mod.ApkParseError, match=message):
        apk_mod._load_apk_inprocess(str(sample), AnalysisConfig(online=False))
    assert len(opened) == 1


def test_failed_initial_central_directory_read_still_retries_dex_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """首次中央目录读失败（罕见）时 DEX 聚合预算须独立再试读，重试成功仍按拒绝策略拦截。"""
    import androguard.core.apk as androguard_apk

    infos = [zipfile.ZipInfo(n) for n in ["classes.dex"] + [f"classes{i}.dex" for i in range(2, 6)]]
    for info in infos:
        info.file_size = 256 * _MIB
    reads: list[bool] = []

    def _flaky_read(_path: str, *, log_failure: bool) -> list[zipfile.ZipInfo] | None:
        reads.append(log_failure)
        return None if len(reads) == 1 else infos

    monkeypatch.setattr(apk_mod, "_read_central_directory", _flaky_read)
    monkeypatch.setattr(androguard_apk, "APK", _MustNotParseApk)

    with pytest.raises(apk_mod.ApkParseError, match="聚合预算"):
        apk_mod._load_apk_inprocess("/synthetic/retry.apk", AnalysisConfig(online=False))
    assert reads == [True, False]  # 首读失败 → DEX 闸独立重试一次
