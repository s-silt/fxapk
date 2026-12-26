"""PB-2a：拆出模块运行期经门面 ``fxapk.core.apk`` 取上限与可打桩函数（变异 F4 / F8 原先存活）。"""

from __future__ import annotations

import zipfile

import pytest

from fxapk.core import apk


def _dex_infos(*sizes: int) -> list[zipfile.ZipInfo]:
    infos = []
    for index, size in enumerate(sizes):
        info = zipfile.ZipInfo("classes.dex" if index == 0 else f"classes{index + 1}.dex")
        info.file_size = size
        infos.append(info)
    return infos


def test_dex_budget_precheck_reads_the_facade_limit_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    infos = _dex_infos(10, 10)
    apk._reject_if_dex_budget_exceeded("sample.apk", infos)  # 默认 1 GiB 聚合预算内
    monkeypatch.setattr(apk, "_DEX_TOTAL_LIMIT_BYTES", 15)
    with pytest.raises(apk.ApkParseError, match="15 字节聚合预算"):
        apk._reject_if_dex_budget_exceeded("sample.apk", infos)


def test_zip_extract_shim_installs_the_facade_function(monkeypatch: pytest.MonkeyPatch) -> None:
    headers = pytest.importorskip("apkInspector.headers")
    extract = pytest.importorskip("apkInspector.extract")

    def sentinel(*_args: object, **_kwargs: object) -> bytes:
        return b""

    # 先登记原值，用例结束时 monkeypatch 恢复两处模块属性与安装标志。
    monkeypatch.setattr(headers, "extract_file_based_on_header_info", headers.extract_file_based_on_header_info)
    monkeypatch.setattr(extract, "extract_file_based_on_header_info", extract.extract_file_based_on_header_info)
    monkeypatch.setattr(apk, "_ZIP_EXTRACT_PATCHED", False)
    monkeypatch.setattr(apk, "_bounded_extract_file_based_on_header_info", sentinel)
    apk._install_bounded_zip_extract_shim()
    assert headers.extract_file_based_on_header_info is sentinel
    assert extract.extract_file_based_on_header_info is sentinel
    assert apk._ZIP_EXTRACT_PATCHED is True
