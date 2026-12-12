"""Bounded native labels through the real offline CLI and parser worker."""
from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from typing import cast
import zipfile

import pytest

from fxapk.analyzers.classify import classify_app
from fxapk.analyzers.manifest import ManifestAnalyzer
from fxapk.core._rd6_classifier import extract_signal_features
from fxapk.core.apk import (
    ApkContext, _active_resource_budget, _analyzer_file_read_scope, _axml_package_from_bytes, load_apk,
)
from fxapk.core.context import AnalysisContext
from fxapk.core.meta_contract import META_KEY_REGISTRY
from fxapk.core.models import AnalysisConfig
from fxapk.core.parser_limits import ParserLimits
from fxapk.core.parser_worker import snapshot_from_dict, snapshot_to_dict
from fxapk.core.snapshot import build_snapshot
from fxapk.core.app_label_table import _locale, decode_application_labels, direct_application_labels
from fxapk.core.report_io import report_from_dict


_PACKAGE = "org.example.dummy"


def _res_chunk(kind: int, head: bytes, data: bytes) -> bytes:
    """Binary ResourceTypes.h chunk with separate fixed header body."""
    header_size = 8 + len(head)
    return struct.pack("<HHI", kind, header_size, header_size + len(data)) + head + data


def _utf8_pool(strings: tuple[str, ...]) -> bytes:
    body = bytearray()
    offsets: list[int] = []
    for text in strings:
        value = text.encode("utf-8")
        assert len(value) < 128
        offsets.append(len(body))
        body.extend(bytes((len(text.encode("utf-16le")) // 2, len(value))) + value + b"\x00")
    body.extend(b"\x00" * (-len(body) % 4))
    packed_offsets = b"".join(struct.pack("<I", offset) for offset in offsets)
    return _res_chunk(
        1, struct.pack("<IIIII", len(strings), 0, 0x100, 28 + len(packed_offsets), 0),
        packed_offsets + body,
    )


def _mapped_manifest(prefix: bytes) -> bytes:
    # Unused attribute names occupy the leading resource-ID slots, as in AAPT2.
    null = 0xFFFFFFFF
    pool = _utf8_pool(("label", "name", "manifest", "package", _PACKAGE))
    node = struct.pack("<II", 1, null)
    root = struct.pack("<IIHHHHHH", null, 2, 20, 20, 1, 0, 0, 0)
    attr = struct.pack("<IIIHBBI", null, 3, 4, 8, 0, 3, 4)
    start = _res_chunk(0x0102, node, root + attr)
    end = _res_chunk(0x0103, node, struct.pack("<II", null, 2))
    return _res_chunk(3, b"", pool + prefix + start + end)


@pytest.mark.parametrize("ids", [(), (0x01010001,), (0x01010001, 0x01010003)])
def test_fallback_accepts_short_resource_maps(ids: tuple[int, ...]) -> None:
    chunk = _res_chunk(0x0180, b"", b"".join(struct.pack("<I", i) for i in ids))
    assert _axml_package_from_bytes(_mapped_manifest(chunk)) == _PACKAGE


@pytest.mark.parametrize("prefix", [
    _res_chunk(0x0100, b"", bytes(4)),  # a short non-map is still not a node
    _res_chunk(0x0180, bytes(4), b""),  # not an 8-byte map header
    _res_chunk(0x0180, b"", bytes(2)),  # partial ID
    _res_chunk(0x0180, b"", bytes(10)),  # partial ID even in a larger map
    _res_chunk(0x0180, b"", bytes(24)),  # six IDs for five strings
    _res_chunk(0x0180, b"", b"") * 2,  # not a single leading map
    struct.pack("<HHI", 0x0180, 8, 4),
    struct.pack("<HHI", 0x0180, 8, 1024),
])
def test_fallback_rejects_bad_map_framing(prefix: bytes) -> None:
    assert _axml_package_from_bytes(_mapped_manifest(prefix)) == ""


def _toy_manifest(package: str) -> bytes:
    null = 0xFFFFFFFF
    uri = "http://schemas.android.com/apk/res/android"
    symbols = ("manifest", "package", package, uri, "android", "application", "label")
    node = struct.pack("<II", 1, null)

    def start(tag: int, attr: bytes) -> bytes:
        element = struct.pack("<IIHHHHHH", null, tag, 20, 20, 1, 0, 0, 0)
        return _res_chunk(0x0102, node, element + attr)

    def end(tag: int) -> bytes:
        return _res_chunk(0x0103, node, struct.pack("<II", null, tag))

    namespace = struct.pack("<II", 4, 3)
    manifest_attr = struct.pack("<IIIHBBI", null, 1, 2, 8, 0, 3, 2)
    label_attr = struct.pack("<IIIHBBI", 3, 6, null, 8, 0, 1, 0x7F010000)
    children = (
        _utf8_pool(symbols) + _res_chunk(0x0100, node, namespace)
        + start(0, manifest_attr) + start(5, label_attr) + end(5) + end(0)
        + _res_chunk(0x0101, node, namespace)
    )
    return _res_chunk(3, b"", children)


def _toy_arsc(package: str) -> bytes:
    entries = ("Synthetic Cedar", "合成商城", "customer service", "live support")
    global_pool = _utf8_pool(entries)
    type_pool = _utf8_pool(("string",))
    key_pool = _utf8_pool(("app_name", "ui_contact", "ui_support"))
    package_header_len = 288
    name = package.encode("utf-16le").ljust(256, b"\x00")
    pkg_header = struct.pack("<I", 0x7F) + name + struct.pack(
        "<IIIII", package_header_len, 1, package_header_len + len(type_pool), 3, 0,
    )
    type_spec = _res_chunk(
        0x0202, struct.pack("<BBHI", 1, 0, 0, 3), struct.pack("<III", 4, 0, 0),
    )

    def config_type(language: bytes, indices: tuple[int, ...]) -> bytes:
        config_bytes = struct.pack("<II", 28, 0) + language + b"\x00" * 18
        count = len(indices)
        type_head = struct.pack("<BBHII", 1, 0, 0, count, 48 + 4 * count) + config_bytes
        offsets = struct.pack("<" + "I" * count, *(16 * i for i in range(count)))
        resources = b"".join(
            struct.pack("<HHIHBBI", 8, 0, key, 8, 0, 3, str_id)
            for key, str_id in enumerate(indices)
        )
        return _res_chunk(0x0201, type_head, offsets + resources)

    languages = config_type(b"\x00\x00", (0, 2, 3)) + config_type(b"zh", (1,))
    package_chunk = _res_chunk(0x0200, pkg_header, type_pool + key_pool + type_spec + languages)
    return _res_chunk(2, struct.pack("<I", 1), global_pool + package_chunk)


def test_large_table_target_lookup_is_bounded_and_requires_same_package() -> None:
    data = _toy_arsc(_PACKAGE)
    target = "@0x7f010000"
    expected = {"default": "Synthetic Cedar", "zh": "\u5408\u6210\u5546\u57ce"}
    assert direct_application_labels(data, target, _PACKAGE) == expected
    assert direct_application_labels(data, target, _PACKAGE + ".other") == {}
    assert direct_application_labels(data, "@0x7f010003", _PACKAGE) == {}
    assert direct_application_labels(data[:-2], target, _PACKAGE) == {}



@pytest.mark.parametrize("script,expected", [(b"Hans", "zh-Hans-rCN"), (b"Hant", "zh-Hant-rCN"), (b"Latn", None)])
def test_chinese_script_region_preserved_no_country_collision(script: bytes, expected: str | None) -> None:
    data = bytearray(84)
    struct.pack_into("<I", data, 20, 64)
    data[28:32] = b"zhCN"
    data[56:60] = script
    assert _locale(bytes(data), 0, len(data)) == expected


def _round_trip(tmp_path: Path, apk: Path, *, locale: str = "zh") -> None:
    out = tmp_path / "out"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", FXAPK_NO_DEVICE_PROBE="1", FXAPK_NO_PARALLEL="1")
    for key in ("FXAPK_PARSER_TIMEOUT_SEC", "FXAPK_PARSER_MEMORY_MB", "FXAPK_PARSER_OUTPUT_MB"):
        env.pop(key, None)
    subprocess.run([sys.executable, "-B", "-m", "fxapk.cli", "analyze", str(apk), "--offline", "--fmt", "json",
                    "--no-companion", "--flutter", "off", "--out", str(out)],
                   cwd=Path(__file__).resolve().parents[1], check=True, env=env,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
    files = list(out.glob("*.json"))
    reports = [j for f in files if isinstance((j := json.loads(f.read_bytes())).get("meta"), dict)]
    assert len(reports) == 1
    m = reports[0]["meta"]
    assert m["app_name"] == "Synthetic Cedar"
    assert m["app_labels"] == {"default": "Synthetic Cedar", locale: "\u5408\u6210\u5546\u57ce"}
    report = report_from_dict(reports[0])
    assert "app_display_signals" not in m
    without_labels = deepcopy(report)
    without_labels.meta.pop("app_name")
    without_labels.meta.pop("app_labels")
    changed_labels = deepcopy(report)
    changed_labels.meta["app_name"] = "\u865a\u5047\u6295\u8d44\u5237\u5355\u53cd\u5229"
    changed_labels.meta["app_labels"] = {"default": changed_labels.meta["app_name"]}
    assert extract_signal_features(without_labels) == extract_signal_features(changed_labels)
    classify_app(without_labels)
    classify_app(changed_labels)
    assert without_labels.meta["app_classification"] == changed_labels.meta["app_classification"]
    assert without_labels.meta["app_classification"] == m["app_classification"]


def test_offline_cli_label_metadata_on_large_compiled_table(tmp_path: Path) -> None:
    # Benign unknown resource-table chunk, exercising the targeted >2 MiB path
    # without making an all-strings parser walk a large table.
    data = bytearray(_toy_arsc(_PACKAGE))
    size = (2 << 20) + 8
    data += struct.pack("<HHI", 0x7000, 8, size) + bytes(size - 8)
    struct.pack_into("<I", data, 4, len(data))
    apk = tmp_path / "inert.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", _toy_manifest(_PACKAGE))
        z.writestr("resources.arsc", data)
    _round_trip(tmp_path, apk)


@pytest.mark.skipif(not os.environ.get("FXAPK_AAPT2"), reason="local AAPT2 toolchain opt-in")
def test_aapt2_offline_cli_resolves_localized_app_label(tmp_path: Path) -> None:
    aapt = os.environ["FXAPK_AAPT2"]

    def build(name: str, res: dict[str, str], manifest: str, extra: tuple[str, ...]) -> Path:
        folder = tmp_path / name
        entries = []
        for key, body in res.items():
            doc = folder / "res" / key / "values.xml"
            doc.parent.mkdir(parents=True)
            doc.write_text("<resources>" + body + "</resources>", encoding="utf8")
            subprocess.run([aapt, "compile", str(doc), "-o", str(folder)], check=True, capture_output=True)
            entries.append(str(folder / (key + "_values.arsc.flat")))
        m = folder / "AndroidManifest.xml"
        m.write_text(manifest, encoding="utf8")
        archive = folder / (name + ".apk")
        subprocess.run([aapt, "link", "--manifest", str(m), "--no-compile-sdk-metadata", *extra,
                        "-o", str(archive), *entries], check=True, capture_output=True)
        return archive

    framework = build("framework", {"values": '<attr name="label" format="reference|string"/>'
                      '<public type="attr" name="label" id="0x01010001"/>'}, '<manifest package="android"/>', ("-x",))
    archive = build("toy", {"values": '<string name="app_name">Synthetic Cedar</string>',
                           "values-zh-rCN": '<string name="app_name">\u5408\u6210\u5546\u57ce</string>'},
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="' + _PACKAGE
                    + '"><application android:label="@string/app_name"/></manifest>', ("-I", str(framework)))
    with zipfile.ZipFile(archive) as z:
        raw = z.read("AndroidManifest.xml")
    map_start = 8 + struct.unpack_from("<I", raw, 12)[0]
    assert struct.unpack_from("<HHII", raw, map_start) == (0x0180, 8, 12, 0x01010001)
    assert _axml_package_from_bytes(raw) == _PACKAGE
    _round_trip(tmp_path, archive, locale="zh-rCN")


def _local_fixture(tmp_path: Path) -> Path:
    apk = tmp_path / "label.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", _toy_manifest(_PACKAGE))
        z.writestr("resources.arsc", _toy_arsc(_PACKAGE))
    return apk


def test_standard_parser_snapshot_contains_only_bounded_label_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in ("FXAPK_PARSER_TIMEOUT_SEC", "FXAPK_PARSER_MEMORY_MB", "FXAPK_PARSER_OUTPUT_MB"):
        monkeypatch.delenv(key, raising=False)
    ctx = load_apk(str(_local_fixture(tmp_path)), AnalysisConfig(online=False))
    assert isinstance(ctx, ApkContext)
    # Match the worker pre-snapshot parser and original declaration receipts.
    setattr(ctx, "parser_limits", ParserLimits(timeout_sec=45, memory_bytes=768 << 20).to_dict())
    setattr(ctx, "declared_sizes", dict(ctx._declared_sizes))
    setattr(ctx, "hiddenapi_relaxation", {})
    wire = snapshot_to_dict(build_snapshot(ctx))
    assert wire["application_labels"] == {
        "declaration": "@0x7f010000", "labels": {"default": "Synthetic Cedar", "zh": "\u5408\u6210\u5546\u57ce"},
    }
    assert "app_display_signals" not in wire
    result = ManifestAnalyzer().analyze(snapshot_from_dict(wire))
    assert result.meta["app_name"] == "Synthetic Cedar"
    assert result.meta["app_labels"] == wire["application_labels"]["labels"]

    unknown = deepcopy(wire)
    unknown.pop("application_labels")
    assert "app_name" not in ManifestAnalyzer().analyze(snapshot_from_dict(unknown)).meta

    for decl in ("", "Unrelated", "@0x7f010008"):
        mismatched = deepcopy(wire)
        mismatched["manifest_xml"] = (
            f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{_PACKAGE}">'
            f'<application android:label="{decl}"/></manifest>'
        )
        assert "app_name" not in ManifestAnalyzer().analyze(snapshot_from_dict(mismatched)).meta

    mismatched = deepcopy(wire)
    mismatched["application_labels"] = {"declaration": "Claimed", "labels": {"manifest": "Claimed"}}
    assert "app_name" not in ManifestAnalyzer().analyze(snapshot_from_dict(mismatched)).meta
    valid_literal = (
        f'<manifest xmlns:j="http://schemas.android.com/apk/res/android" package="{_PACKAGE}">'
        '<application j:label="Claimed"/></manifest>'
    )
    mismatched["manifest_xml"] = valid_literal
    assert ManifestAnalyzer().analyze(snapshot_from_dict(mismatched)).meta["app_name"] == "Claimed"
    for xml in (valid_literal.replace("http://schemas.android.com/apk/res/android", "urn:untrusted"),
                valid_literal.replace("j:label=", "label="),
                valid_literal.replace("</manifest>", "<application/></manifest>"),
                valid_literal.replace(_PACKAGE, "org.example.other")):
        mismatched["manifest_xml"] = xml
        assert "app_name" not in ManifestAnalyzer().analyze(snapshot_from_dict(mismatched)).meta
    for decl, vals in (("@0x7f010000", {"manifest": "Unsafe"}), ("Claimed", {"manifest": "Other"})):
        mismatched["application_labels"] = {"declaration": decl, "labels": vals}
        with pytest.raises(ValueError, match="application_labels"):
            snapshot_from_dict(mismatched)

    forged = deepcopy(wire)
    forged["application_labels"] = {"en": "Not a wire locale"}
    with pytest.raises(ValueError, match="application_labels"):
        snapshot_from_dict(forged)


@pytest.mark.parametrize("member", ["resources.arsc", "AndroidManifest.xml", "nested/../resources.arsc"])
def test_standard_labels_never_use_ambiguous_target_members(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, member: str,
) -> None:
    for key in ("FXAPK_PARSER_TIMEOUT_SEC", "FXAPK_PARSER_MEMORY_MB", "FXAPK_PARSER_OUTPUT_MB"):
        monkeypatch.delenv(key, raising=False)
    apk = _local_fixture(tmp_path)
    with zipfile.ZipFile(apk, "a") as z:
        data = _toy_manifest(_PACKAGE) if member == "AndroidManifest.xml" else _toy_arsc(_PACKAGE)
        if member.startswith("nested/"):
            z.writestr(member, data)
        else:
            with pytest.warns(UserWarning, match="Duplicate name"):
                z.writestr(member, data)
    ctx = load_apk(str(apk), AnalysisConfig(online=False))
    result = ManifestAnalyzer().analyze(cast(AnalysisContext, ctx))
    assert "app_name" not in result.meta
    assert "app_labels" not in result.meta


def test_standard_label_lookup_respects_outer_read_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in ("FXAPK_PARSER_TIMEOUT_SEC", "FXAPK_PARSER_MEMORY_MB", "FXAPK_PARSER_OUTPUT_MB"):
        monkeypatch.delenv(key, raising=False)
    ctx = load_apk(str(_local_fixture(tmp_path)), AnalysisConfig(online=False))
    assert isinstance(ctx, ApkContext)
    with _analyzer_file_read_scope():
        budget = _active_resource_budget("resources.arsc")
        assert budget is not None
        assert not budget.admit(None, 0, denied=True)
        assert ctx.application_label_record is None


def test_manifest_label_meta_ownership() -> None:
    for key in ("app_name", "app_labels"):
        assert META_KEY_REGISTRY[key].owners == {"manifest"}
        assert META_KEY_REGISTRY[key].category == "record"
    with pytest.raises(ValueError, match="application_labels"):
        decode_application_labels({"default": "x" * 97})
