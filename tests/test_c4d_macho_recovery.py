"""C4d：iOS Mach-O 单成员抽取、主程序指纹绑定与 Ghidra 结构门控（不跑引擎）。"""

from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from pathlib import Path

import pytest

from fxapk.core import pipeline
from fxapk.core.ios_loader import load_ios_sample
from fxapk.core.models import AnalysisConfig
from tests.test_ios_loader import APP, _ipa  # pyright: ignore[reportPrivateUsage]
from tests.test_rea_native import native  # noqa: F401  (pytest fixture)

EXE = APP + "Demo"


def _thin(cpu: int = 0x0100000C) -> bytes:
    blob = bytearray(64)
    blob[0:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I", blob, 4, cpu)
    return bytes(blob)


def _fat(*cpus: int) -> bytes:
    head_len = 8 + 20 * len(cpus)
    head = struct.pack(">II", 0xCAFEBABE, len(cpus))
    body = b""
    for i, cpu in enumerate(cpus):
        head += struct.pack(">IIIII", cpu, 0, head_len + 64 * i, 64, 0)
        body += _thin(cpu)
    return head + body


def _ipa_with(tmp_path: Path, members: dict[str, bytes]) -> Path:
    path = tmp_path / "app.ipa"
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def _report(path: Path, ipa: Path, member: str, blob: bytes) -> Path:
    path.write_text(json.dumps({"meta": {
        "sample_sha256": hashlib.sha256(ipa.read_bytes()).hexdigest(),
        "ios_bundle": {"main_executable": {"member": member, "sha256": hashlib.sha256(blob).hexdigest(),
                                           "size": len(blob)}},
    }}), encoding="utf-8")
    return path


@pytest.mark.parametrize(("blob", "arch", "slices"), [
    (_thin(), "arm64", None),
    (_thin(0x01000007), "x86_64", None),
    (_fat(12, 0x0100000C), "universal", ["arm", "arm64"]),
])
def test_classify_macho(native, blob: bytes, arch: str, slices: list[str] | None) -> None:  # noqa: F811
    header = native.classify_binary(blob)
    assert header["format"] == "macho" and header["architecture"] == arch
    assert header.get("slices") == slices


def test_java_class_magic_is_not_universal_macho(native) -> None:  # noqa: F811
    java = b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\0" * 4096  # major version 52 → nfat_arch 0x34
    with pytest.raises(native.NativeError, match="unsupported_target"):
        native.classify_binary(java)


@pytest.mark.parametrize(("platform", "blob", "reason"), [
    ("linux", _thin(), None),
    ("darwin", _fat(12, 0x0100000C), None),
    ("win32", _thin(), "unsupported_on_this_host"),
    ("linux", _thin(12), "target_format_unsupported"),
])
def test_macho_target_gate(native, monkeypatch, platform: str, blob: bytes, reason: str | None) -> None:  # noqa: F811
    monkeypatch.setattr(native.sys, "platform", platform)
    assert native._target_gate(native.classify_binary(blob), "ghidra") == reason  # pyright: ignore[reportPrivateUsage]


def test_extract_ipa_main_executable_bound_to_report(native, tmp_path: Path) -> None:  # noqa: F811
    blob = _thin()
    ipa = _ipa_with(tmp_path, {EXE: blob, APP + "Frameworks/Lib.framework/Lib": _thin()})
    report = _report(tmp_path / "report.json", ipa, EXE, blob)
    summary = native.extract_native(ipa, EXE, tmp_path / "ok", report)
    assert summary["format"] == "macho" and summary["abi"] is None
    assert (tmp_path / "ok" / "binary.bin").read_bytes() == blob
    # 主程序指纹与报告不符 / 报告未登记的框架：拒绝绑定，不落盘。
    _report(report, ipa, EXE, blob[:-1] + b"x")  # 同大小、不同指纹
    with pytest.raises(native.NativeError, match="sample_binding_mismatch"):
        native.extract_native(ipa, EXE, tmp_path / "tampered", report)
    _report(report, ipa, EXE, blob)
    with pytest.raises(native.NativeError, match="sample_binding_mismatch"):
        native.extract_native(ipa, APP + "Frameworks/Lib.framework/Lib", tmp_path / "fw", report)
    assert not (tmp_path / "tampered").exists() and not (tmp_path / "fw").exists()
    # 不带报告时框架主体可抽（未绑定），非 Mach-O 拒绝。
    assert native.extract_native(ipa, APP + "Frameworks/Lib.framework/Lib", tmp_path / "fw2")["format"] == "macho"


@pytest.mark.parametrize("member", [
    APP + "Info.plist", "Payload/../Demo", APP + "Frameworks/../Demo", "Demo.app/Demo",
])
def test_extract_ipa_rejects_non_macho_and_bad_members(native, tmp_path: Path, member: str) -> None:  # noqa: F811
    ipa = _ipa_with(tmp_path, {member: b"<plist/>"} if member.startswith(APP) else {EXE: _thin()})
    with pytest.raises(native.NativeError, match="unsupported_target|invalid_member"):
        native.extract_native(ipa, member, tmp_path / "out")


def test_extract_ipa_member_must_be_macho_not_elf(native, tmp_path: Path) -> None:  # noqa: F811
    from tests.test_rea_native import _elf  # pyright: ignore[reportPrivateUsage]

    member = APP + "helper"
    ipa = _ipa_with(tmp_path, {member: _elf()})
    with pytest.raises(native.NativeError, match="unsupported_target|invalid_member"):
        native.extract_native(ipa, member, tmp_path / "out")


def test_ios_report_records_main_executable_for_attach_binding(native, tmp_path: Path) -> None:  # noqa: F811
    ipa = _ipa(tmp_path)
    exe_bytes = zipfile.ZipFile(ipa).read(EXE)
    rep = pipeline.run(load_ios_sample(ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    exe = rep.meta["ios_bundle"]["main_executable"]
    assert exe == {"member": EXE, "sha256": hashlib.sha256(exe_bytes).hexdigest(), "size": len(exe_bytes)}
    meta = json.loads(json.dumps(rep.meta, default=str))
    assert native._bind({"meta": meta}, exe["sha256"]) == "ios_main_executable"  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(native.NativeError, match="sample_binding_mismatch"):
        native._bind({"meta": meta}, "0" * 64)  # pyright: ignore[reportPrivateUsage]


# ---- 结转项：ASAR 与 .app/ 内无扩展名文本按内容准入 ----

EXTLESS_CFG = b"endpoint=https://extless.synthetic.test/api\n"


def test_asar_extensionless_text_admitted_and_binary_silently_skipped() -> None:
    from fxapk.core.asar_pyinstaller import parse_asar
    from tests.test_asar_pyinstaller import Payload, build_asar

    p = Payload()
    header = {"files": {
        "config": p.add(EXTLESS_CFG),
        ".npmrc": p.add(b"registry=https://npm.synthetic.test/\n"),
        "helper": p.add(b"\xcf\xfa\xed\xfe" + b"\x07\x00\x00\x01" + b"\0" * 32),
        "blob.js": p.add(b"\x00\x01binary-with-js-suffix"),
    }}
    res = parse_asar(build_asar(header, p))
    assert res.files == {"asar/config": EXTLESS_CFG, "asar/.npmrc": b"registry=https://npm.synthetic.test/\n"}
    # 只有带文本后缀却是二进制的 blob.js 计入缺口；无扩展名的 Mach-O 不算。
    assert "asar_binary_text_skipped=1" in res.warnings


def _ipa_members(extra: dict[str, bytes]) -> dict[str, bytes]:
    from tests.test_ios_loader import _members  # pyright: ignore[reportPrivateUsage]

    return {**_members(), **extra}


EXTRA = {
    APP + "config": EXTLESS_CFG,
    APP + "Frameworks/Lib.framework/Lib": b"https://framework.synthetic.test/x\n",
    APP + "_CodeSignature/CodeResources": b"<plist>https://sig.synthetic.test/</plist>",
    APP + "blobfile": b"\x00\x01https://binary.synthetic.test/\x00",
}


def _hosts(ctx: object) -> set[str]:
    rep = pipeline.run(ctx, AnalysisConfig(online=False))  # type: ignore[arg-type]
    # 未收进快照的无扩展名成员（主程序、框架、二进制）不是文本目标，不得记成读失败缺口。
    assert rep.meta["resource_files_read_failed"] == 0
    return {e.value for e in rep.endpoints}


def _assert_extless(hosts: set[str]) -> None:
    assert "extless.synthetic.test" in hosts
    # 框架主体、签名目录与含 NUL 的二进制不按文本收。
    assert not hosts & {"framework.synthetic.test", "sig.synthetic.test", "binary.synthetic.test"}


def test_ipa_extensionless_text_admitted_by_content(tmp_path: Path) -> None:
    ipa = _ipa(tmp_path, _ipa_members(EXTRA))
    _assert_extless(_hosts(load_ios_sample(ipa, AnalysisConfig(online=False), "ios_ipa")))


def test_app_directory_extensionless_text_admitted_by_content(tmp_path: Path) -> None:
    root = tmp_path / "Demo.app"
    for name, data in _ipa_members(EXTRA).items():
        dest = root / name[len(APP):]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    _assert_extless(_hosts(load_ios_sample(root, AnalysisConfig(online=False), "ios_dir")))


def test_attach_ios_main_executable_binding_is_repeatable(native, monkeypatch, tmp_path: Path) -> None:  # noqa: F811
    from tests.test_rea_native import _hidden_file, _inspect_bundle, _report as _rea_report  # pyright: ignore[reportPrivateUsage]

    body, recipe = _hidden_file()
    bundle = _inspect_bundle(native, monkeypatch, tmp_path, body)
    recipe["evidence_sha256"] = hashlib.sha256((bundle / "execution" / "stdout.bin").read_bytes()).hexdigest()
    recipe_path = tmp_path / "recipe.json"
    recipe_path.write_text(json.dumps(recipe), encoding="utf-8")
    recovery = tmp_path / "recovery"
    native.recover(bundle, recipe_path, recovery)
    report = _rea_report("0" * 64)
    report["meta"]["native_lib_hashes"] = []
    report["meta"]["ios_bundle"] = {"main_executable": {
        "member": EXE, "sha256": hashlib.sha256(body).hexdigest(), "size": len(body)}}
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    native.attach(recovery, report_path, tmp_path / "first")
    # 再次 attach（以首次产物为输入）须复核同一 iOS 主程序绑定，不得因历史白名单拒绝。
    native.attach(recovery, tmp_path / "first" / "report.json", tmp_path / "second")
    second = json.loads((tmp_path / "second" / "report.json").read_text(encoding="utf-8"))
    assert len(second["meta"]["native_recovery"]) == 1


def test_extract_ipa_executable_name_with_space(native, tmp_path: Path) -> None:  # noqa: F811
    member = "Payload/My App.app/My App"
    blob = _thin()
    ipa = _ipa_with(tmp_path, {member: blob})
    report = _report(tmp_path / "report.json", ipa, member, blob)
    assert native.extract_native(ipa, member, tmp_path / "ok", report)["member"] == member


@pytest.mark.parametrize("head", [b"MZ-no-nul-pe-like", b"\x7fELF-no-nul", b"bplist00-no-nul"])
def test_ipa_extensionless_binary_magic_without_nul_rejected(tmp_path: Path, head: bytes) -> None:
    ipa = _ipa(tmp_path, _ipa_members({APP + "blob": head + b" https://magic.synthetic.test/x\n"}))
    rep = pipeline.run(load_ios_sample(ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    assert "magic.synthetic.test" not in {e.value for e in rep.endpoints}


@pytest.mark.parametrize("order", [("a.js", "helper"), ("helper", "a.js")])
def test_asar_shared_slice_counts_only_suffixed_binary(order: tuple[str, str]) -> None:
    from fxapk.core.asar_pyinstaller import parse_asar
    from tests.test_asar_pyinstaller import Payload, build_asar

    p = Payload()
    span = p.add(b"\xcf\xfa\xed\xfe\x07\x00\x00\x01" + b"\0" * 32)
    res = parse_asar(build_asar({"files": {name: dict(span) for name in order}}, p))
    assert res.files == {} and "asar_binary_text_skipped=1" in res.warnings


def test_fetch_config_decode_uses_only_apk_reports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.core import fetch_intake
    from tests.test_fetch_intake import fake_fetch

    data = b"synthetic original package"
    sha = hashlib.sha256(data).hexdigest()
    packages = [{"kind": "package", "package_kind": kind, "path": f"attachments/original.{kind}", "size": len(data),
                 "sha256": sha, "complete": True, "validation": {"status": "passed"}} for kind in ("ipa",)]
    archive, _ = fake_fetch(tmp_path, monkeypatch, packages=packages)
    seen: list[list[str]] = []
    real = fetch_intake.decode_same_archive_configs

    def spy(source, source_hash, manifest, analyzed, **kw):
        seen.append(sorted(analyzed))
        return real(source, source_hash, manifest, analyzed, **kw)

    monkeypatch.setattr(fetch_intake, "decode_same_archive_configs", spy)
    result = fetch_intake.run(archive, tmp_path / "out")
    stage = next(row for row in result["stages"] if row["id"] == "package-001")
    # IPA 已分析成功，但不进入同包配置解码的报告集。
    assert stage["state"] == "ok" and stage["package_kind"] == "ipa" and seen == [[]]


def test_extract_ipa_chinese_executable_name(native, tmp_path: Path) -> None:  # noqa: F811
    member = "Payload/示例.app/示例"
    blob = _thin()
    ipa = _ipa_with(tmp_path, {member: blob})
    assert native.extract_native(ipa, member, tmp_path / "ok", _report(tmp_path / "r.json", ipa, member, blob))["member"] == member
    (tmp_path / "d").mkdir()
    dotted = _ipa_with(tmp_path / "d", {"Payload/示例.app/..": blob})
    with pytest.raises(native.NativeError, match="invalid_member"):
        native.extract_native(dotted, "Payload/示例.app/..", tmp_path / "dot")


@pytest.mark.parametrize("mutate", ["out_of_bounds", "cpu_mismatch", "not_thin"])
def test_fat_slices_must_be_in_bounds_and_consistent(native, mutate: str) -> None:  # noqa: F811
    blob = bytearray(_fat(0x0100000C))
    if mutate == "out_of_bounds":
        struct.pack_into(">I", blob, 8 + 12, 4096)  # size 越界
    elif mutate == "cpu_mismatch":
        struct.pack_into("<I", blob, 28 + 4, 0x01000007)  # 切片头 CPU 与 FAT 表不符
    else:
        blob[28:32] = b"\0\0\0\0"
    with pytest.raises(native.NativeError, match="unsupported_target"):
        native.classify_binary(bytes(blob))


def test_ipa_extensionless_binary_does_not_consume_text_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.core import ios_loader

    # 预算刚好容纳文本；无扩展名二进制若被整段读取就会挤掉排在其后的 config.json。
    monkeypatch.setattr(ios_loader, "MAX_TOTAL_DECOMPRESSED", 3 * 1024 * 1024)
    from tests.test_rea_native import _elf  # pyright: ignore[reportPrivateUsage]

    members = _ipa_members({APP + "aaa_helper": _elf() + b"\0" * (3 * 1024 * 1024 - 96 * 1024)})
    ipa = _ipa(tmp_path, members)
    rep = pipeline.run(load_ios_sample(ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    assert "cfg.synthetic.test" in {e.value for e in rep.endpoints}


def test_fat_arch_count_is_bounded(native) -> None:  # noqa: F811
    assert native.classify_binary(_fat(*[0x0100000C] * 16))["architecture"] == "universal"
    with pytest.raises(native.NativeError, match="unsupported_target"):
        native.classify_binary(_fat(*[0x0100000C] * 17))
