"""Static split-set acceptance and rejection. No device or network use."""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import sys
import time
import zipfile
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from fxapk.core import apk
from fxapk.core.models import AnalysisConfig

FIXTURES = Path(__file__).parent / "fixtures" / "split_apk"
SIGNER = "c6e9bf41e02fea3edea4670e6c59884c742286c779500b5e262f067ef1d31d26"
OUTER_HASHES = {
    "fixture.apks": "6ee134993519a9bcd8850ff44e785dd65111115ced9889f61b75ab5caf043e0c",
    "fixture.xapk": "232fc654cc59cbabd40ab20970e80e86677ebf04fb1f1d93aae1fd98fc85cfc6",
}
SPLIT_HASHES = {
    "base.apk": "e4a6a73beddb997532280da859e6dc8e61892d57ca87e1bd440bbc6c6ceb6cbe",
    "assets.apk": "8f448e67b959d0c71377f1b7b35fc3225edc5c4bae0cf35654987dfdf88d94bf",
    "config.arm64_v8a.apk": "0ee5a8f50b468c6960a41ec17cf6ad4fcc3742f0353fdb0cd6e00f0786cbf748",
    "config.en.apk": "e463ea786e01d6d20de87389bffeb2d7c77f39eb8947fab8ff233dfaec792e90",
}
DIRECTORY_SUPPORTED = apk._anchored_split_dirs_supported()
DIRECTORY_CASE = pytest.param(
    True, marks=pytest.mark.skipif(not DIRECTORY_SUPPORTED, reason="secure directory handles unavailable"),
)


@pytest.fixture(autouse=True)
def legacy_parser(monkeypatch):
    for name in ("TIMEOUT_SEC", "MEMORY_MB", "OUTPUT_MB"):
        monkeypatch.delenv(f"FXAPK_PARSER_{name}", raising=False)


@pytest.fixture
def members():
    with zipfile.ZipFile(FIXTURES / "fixture.xapk") as archive:
        return {name: archive.read(name) for name in SPLIT_HASHES}


@pytest.fixture
def verifier(monkeypatch):
    """Fake only the external process boundary; approve exact fixture bytes."""
    monkeypatch.setattr(apk.tools, "resolve_apksigner", lambda: (["fake-apksigner"], {}))

    def run(args, **kwargs):
        assert args[1] == "verify"
        assert kwargs["timeout"] <= 15
        assert kwargs["max_stdout_bytes"] == kwargs["max_stderr_bytes"] == 64 * 1024
        valid = hashlib.sha256(Path(args[-1]).read_bytes()).hexdigest() in SPLIT_HASHES.values()
        v3 = "--max-sdk-version" not in args
        stdout = (
            "Verified using v2 scheme (APK Signature Scheme v2): true\n"
            f"Verified using v3 scheme (APK Signature Scheme v3): {str(v3).lower()}\n"
            f"Number of signers: 1\nSigner #1 certificate SHA-256 digest: {SIGNER}\n"
        )
        return apk.proctree.OwnedRun(0 if valid else 1, stdout, "", False, True, True, False, ())

    monkeypatch.setattr(apk.proctree, "run_owned", run)


def _load(path: Path):
    return apk.load_apk(str(path), AnalysisConfig(online=False))


def _wrap(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def _directory(path: Path, members: dict[str, bytes]) -> Path:
    path.mkdir()
    for name, data in members.items():
        (path / name).write_bytes(data)
    return path


def _worker_request(source: Path):
    from dataclasses import asdict

    from fxapk.core.parser_limits import ParserLimits
    from fxapk.core.parser_worker import IPC_VERSION, _handle_request

    limits = ParserLimits(timeout_sec=20, memory_bytes=256 * 1024**2)
    return _handle_request({
        "version": IPC_VERSION, "operation": "load", "path": str(source),
        "config": asdict(AnalysisConfig(online=False)), "extra_dex": [], "parser_limits": limits.to_dict(),
    })


def test_pinned_fixtures_and_deterministic_static_view(tmp_path, members, verifier):
    directory = tmp_path / "split-dir"
    directory.mkdir()
    for name, data in reversed(list(members.items())):
        assert hashlib.sha256(data).hexdigest() == SPLIT_HASHES[name]
        (directory / name).write_bytes(data)
    contexts = [_load(FIXTURES / name) for name in OUTER_HASHES]
    if DIRECTORY_SUPPORTED:
        contexts.append(_load(directory))
    contexts.append(_load(_wrap(tmp_path / "reverse.xapk", dict(reversed(list(members.items()))))))
    for ctx in contexts:
        ref = contexts[0]
        assert ctx.apk_path == ""
        assert ctx.package_name == "test.wavezero.fixture"
        assert ctx.manifest_xml == ref.manifest_xml
        assert ctx.list_files() == ref.list_files()
        assert {name: ctx.read_file(name) for name in ctx.list_files()} == {
            name: ref.read_file(name) for name in ref.list_files()
        }
        assert ctx.native_libs() == ["lib/arm64-v8a/libwavezero.so"]
        assert ctx.read_file("assets/fixture.txt")
        assert ctx.read_file("__fxapk_splits__/config.en/resources.arsc")
        assert ctx.read_file("__fxapk_splits__/config.en/resources.arsc") != ctx.read_file("resources.arsc")
        assert ctx.read_file_bounded("assets/fixture.txt", 1) == (None, "declared_over_cap")
        assert ctx.certificates()[0].sha256 == SIGNER
        receipt = ctx.main_dex_report["split_bundle"]
        assert receipt["verified_signer_sha256"] == SIGNER
        assert [row["sha256"] for row in receipt["members"]] == list(SPLIT_HASHES.values())
        sources = receipt["file_sources"]
        assert set(sources) == set(ctx.list_files())
        by_id = {row["split_id"]: row["sha256"] for row in receipt["members"]}
        split_bytes = {SPLIT_HASHES[name]: raw for name, raw in members.items()}
        for path, source in sources.items():
            assert source["split_sha256"] == by_id[source["split_id"]]
            with zipfile.ZipFile(io.BytesIO(split_bytes[source["split_sha256"]])) as original:
                assert original.read(source["split_member_path"]) == ctx.read_file(path)
        assert sources["lib/arm64-v8a/libwavezero.so"]["split_sha256"] == SPLIT_HASHES["config.arm64_v8a.apk"]
        assert sources["__fxapk_splits__/config.en/resources.arsc"]["split_member_path"] == "resources.arsc"
    assert [ctx.sample_sha256 for ctx in contexts[:2]] == list(OUTER_HASHES.values())
    if DIRECTORY_SUPPORTED:
        assert _load(directory).sample_sha256 == contexts[2].sample_sha256


@pytest.mark.parametrize("filename", [*OUTER_HASHES, pytest.param(
    "split-directory", marks=pytest.mark.skipif(not DIRECTORY_SUPPORTED, reason="secure directory handles unavailable"),
)])
def test_cli_entrypoint_writes_split_identity(tmp_path, monkeypatch, filename, verifier, members):
    from fxapk import cli

    def unexpected(*args, **kwargs):
        pytest.fail("static split analysis reached adb")

    monkeypatch.setattr(cli, "_adb_owned_at_start", unexpected)
    monkeypatch.setattr(cli, "device", SimpleNamespace(has_device=unexpected))
    monkeypatch.setattr(cli, "_cleanup_adb_quiet", unexpected)
    directory = filename == "split-directory"
    source = _directory(tmp_path / filename, members) if directory else FIXTURES / filename
    result = CliRunner().invoke(cli.app, [
        "analyze", str(source), "--offline", "--flutter", "off",
        "--fmt", "json", "--out", str(tmp_path),
    ])
    assert result.exit_code == 0, (result.output, result.exception)
    report = json.loads((tmp_path / f"{source.stem}.json").read_text(encoding="utf-8"))
    if directory:
        manifest = report["meta"]["evidence_manifest"]
        assert manifest["sha256_scope"] == "fxapk-split-directory-v1"
        assert {"sha1", "md5", "size"}.isdisjoint(manifest)
        assert report["meta"]["sample_sha256"] == manifest["sha256"] == _load(source).sample_sha256
    else:
        assert report["meta"]["sample_sha256"] == OUTER_HASHES[filename]
    receipt = report["meta"]["main_dex_visibility"]["split_bundle"]
    assert receipt["verified_signer_sha256"] == SIGNER
    assert {row["sha256"] for row in receipt["members"]} == set(SPLIT_HASHES.values())
    assert receipt["file_sources"]["assets/fixture.txt"]["split_sha256"] == SPLIT_HASHES["assets.apk"]


@pytest.mark.parametrize("directory", [False, DIRECTORY_CASE])
def test_diff_uses_captured_split_identity(tmp_path, monkeypatch, members, verifier, directory):
    from fxapk import cli
    from fxapk.core import pipeline

    if directory:
        source = _directory(tmp_path / "split.json", members)
        changed = source / "assets.apk"
        expected = _load(source).sample_sha256
    else:
        source = tmp_path / "fixture.apks"
        source.write_bytes((FIXTURES / source.name).read_bytes())
        changed = source
        expected = OUTER_HASHES[source.name]
    original_run = pipeline.run

    def replace_source(ctx, config):
        changed.write_bytes(b"replacement, not the parsed bytes")
        return original_run(ctx, config)

    monkeypatch.setattr(pipeline, "run", replace_source)
    report = cli._report_dict_for(source, online=False)
    assert report["meta"]["sample_sha256"] == expected
    receipt = report["meta"]["main_dex_visibility"]["split_bundle"]
    if directory:
        expected_members = SPLIT_HASHES
    else:
        # Archive receipts retain the container's actual names, not XAPK aliases.
        with zipfile.ZipFile(FIXTURES / "fixture.apks") as archive:
            expected_members = {
                name: hashlib.sha256(archive.read(name)).hexdigest()
                for name in archive.namelist() if name.endswith(".apk")
            }
    assert {row["path"]: row["sha256"] for row in receipt["members"]} == expected_members


def test_real_verifier_when_available(tmp_path, members, monkeypatch):
    if apk.tools.resolve_apksigner() is None:
        pytest.skip("apksigner not on PATH")
    for name in OUTER_HASHES:
        ctx = _load(FIXTURES / name)
        assert ctx.certificates()[0].sha256 == SIGNER
    if sys.platform == "win32":
        assert DIRECTORY_SUPPORTED, "Windows must exercise the genuine directory, not an archive fallback"
    source = _directory(tmp_path / "splits", members) if DIRECTORY_SUPPORTED else FIXTURES / "fixture.apks"
    direct = _load(source)
    for name, value in {"TIMEOUT_SEC": "90", "MEMORY_MB": "2048", "OUTPUT_MB": "16"}.items():
        monkeypatch.setenv(f"FXAPK_PARSER_{name}", value)
    isolated = _load(source)
    assert isolated.sample_sha256 == direct.sample_sha256
    assert isolated.parser_execution["status"] == "completed_under_limits"
    assert isolated.certificates()[0].sha256 == SIGNER


@pytest.mark.parametrize("extra", [None, "V2 Signer:", "Unknown signer:"])
def test_build_tools_37_certificate_labels(tmp_path, monkeypatch, extra):
    def verify(args, **kwargs):
        legacy = "--max-sdk-version" in args
        label = "V2 Signer:" if legacy else "V3.0 Signer:"
        stdout = (
            "Verified using v2 scheme (APK Signature Scheme v2): true\n"
            f"Verified using v3 scheme (APK Signature Scheme v3): {str(not legacy).lower()}\n"
            f"Number of signers: 1\n{label} certificate SHA-256 digest: {SIGNER}\n"
        )
        if extra:
            stdout += f"{extra} certificate SHA-256 digest: {SIGNER}\n"
        return apk.proctree.OwnedRun(0, stdout, "", False, True, True, False, ())

    monkeypatch.setattr(apk.proctree, "run_owned", verify)
    args = ((["fake"], {}), tmp_path / "member.apk", time.monotonic() + 20)
    if extra is None:
        assert apk._verified_split_signer(*args) == (SIGNER, ["v2", "v3"])
    else:
        with pytest.raises(apk.ApkParseError, match="certificate"):
            apk._verified_split_signer(*args)


@pytest.mark.parametrize("build_tools", [35, 37])
@pytest.mark.parametrize(
    ("stamp_status", "stamp_copies", "include_app", "accepted"),
    [
        ("true", 1, True, True),
        ("false", 1, True, False),
        (None, 1, True, False),
        ("true", 2, True, False),
        ("true", 1, False, False),
    ],
)
def test_source_stamp_is_not_an_app_signer(
    tmp_path, monkeypatch, build_tools, stamp_status, stamp_copies, include_app, accepted,
):
    def verify(args, **kwargs):
        legacy = "--max-sdk-version" in args
        label = "Signer #1" if build_tools == 35 else ("V2 Signer:" if legacy else "V3.0 Signer:")
        stamp_label = "Source Stamp Signer" if build_tools == 35 else "Source Stamp Signer:"
        stdout = (
            "Verified using v2 scheme (APK Signature Scheme v2): true\n"
            f"Verified using v3 scheme (APK Signature Scheme v3): {str(not legacy).lower()}\n"
            "Number of signers: 1\n"
        )
        if stamp_status is not None:
            stdout += f"Verified for SourceStamp: {stamp_status}\n"
        if include_app:
            stdout += f"{label} certificate SHA-256 digest: {SIGNER}\n"
        stdout += f"{stamp_label} certificate SHA-256 digest: {'f' * 64}\n" * stamp_copies
        return apk.proctree.OwnedRun(0, stdout, "", False, True, True, False, ())

    monkeypatch.setattr(apk.proctree, "run_owned", verify)
    args = ((["fake"], {}), tmp_path / "member.apk", time.monotonic() + 20)
    if accepted:
        assert apk._verified_split_signer(*args) == (SIGNER, ["v2", "v3"])
    else:
        with pytest.raises(apk.ApkParseError, match="certificate"):
            apk._verified_split_signer(*args)


def test_no_verifier_is_a_hard_error(monkeypatch):
    monkeypatch.setattr(apk.tools, "resolve_apksigner", lambda: None)
    with pytest.raises(apk.ApkParseError, match="requires apksigner"):
        _load(FIXTURES / "fixture.apks")


@pytest.mark.parametrize("worker", [False, True])
def test_signed_content_tampering_is_a_hard_error(tmp_path, members, verifier, worker):
    data = bytearray(members["assets.apk"])
    # Flip a byte in the APK signing block, leaving the ZIP layout intact.
    magic = data.index(b"APK Sig Block 42")
    data[magic - 64] ^= 1
    members["assets.apk"] = bytes(data)
    with pytest.raises(apk.ApkParseError, match="signature invalid"):
        if worker:
            _worker_request(_wrap(tmp_path / "worker-tampered.apks", members))
        else:
            _load(_wrap(tmp_path / "tampered.xapk", members))


@pytest.mark.parametrize(("field", "new_value"), [
    ("package", "other.synthetic.test"),
    ("version", ("2", "0")),
    ("signer", "b" * 64),
])
def test_mixed_verified_identity_is_rejected(tmp_path, members, verifier, monkeypatch, field, new_value):
    original = apk._split_manifest

    def manifest(raw):
        root, package, split_id, version = original(raw)
        if split_id == "config.en":
            package = new_value if field == "package" else package
            version = new_value if field == "version" else version
        return root, package, split_id, version

    monkeypatch.setattr(apk, "_split_manifest", manifest)
    if field == "signer":
        original_verify = apk._verified_split_signer

        def signer(command, staged, deadline):
            identity, schemes = original_verify(command, staged, deadline)
            if hashlib.sha256(staged.read_bytes()).hexdigest() == SPLIT_HASHES["config.en.apk"]:
                return new_value, schemes
            return identity, schemes

        monkeypatch.setattr(apk, "_verified_split_signer", signer)
    with pytest.raises(apk.ApkParseError, match="does not match"):
        _load(_wrap(tmp_path / "mixed.apks", members))
    if field == "signer":
        with pytest.raises(apk.ApkParseError, match="does not match"):
            _worker_request(_wrap(tmp_path / "worker-mixed.apks", members))


@pytest.mark.parametrize("extra", ["../extra.apk", "/extra.apk", "x\\extra.apk", "BASE.apk",
                                    "assets.apk/child", "aux.apk"])
def test_unsafe_paths_rejected_even_for_ignored_metadata(tmp_path, members, extra):
    portable = extra.replace("\\", "/")
    path = _wrap(tmp_path / "unsafe.xapk", {**members, portable: b""})
    if portable != extra:
        path.write_bytes(path.read_bytes().replace(portable.encode(), extra.encode()))
    with pytest.raises(apk.ApkParseError, match="path|duplicate|invalid_member_name"):
        _load(path)


def test_multiple_bases_and_missing_base_rejected(tmp_path, members, verifier):
    with pytest.raises(apk.ApkParseError, match="multiple bases"):
        _load(_wrap(tmp_path / "multiple.apks", {**members, "also-base.apk": members["base.apk"]}))
    with pytest.raises(apk.ApkParseError, match="exactly one base"):
        _load(_wrap(tmp_path / "missing.apks", {n: data for n, data in members.items() if n != "base.apk"}))


def test_actual_deflate_overflow_rejected_even_if_zip_advertises_less(tmp_path, members):
    path = _wrap(tmp_path / "overshoot.xapk", members)
    raw = bytearray(path.read_bytes())
    central = raw.index(b"PK\x01\x02")
    struct.pack_into("<I", raw, central + 24, 1)
    struct.pack_into("<I", raw, 22, 1)
    path.write_bytes(raw)
    with pytest.raises(apk.ApkParseError, match="archive_member_budget"):
        _load(path)


@pytest.mark.skipif(not DIRECTORY_SUPPORTED, reason="secure directory handles unavailable")
def test_directory_count_limit_fails_closed(tmp_path, monkeypatch, members):
    directory = tmp_path / "splits"
    directory.mkdir()
    for name, data in members.items():
        (directory / name).write_bytes(data)
    monkeypatch.setattr(apk, "_SPLIT_COUNT_LIMIT", 2)
    with pytest.raises(apk.ApkParseError, match="APK count"):
        _load(directory)


def test_directory_refuses_when_secure_handles_are_unavailable(tmp_path, monkeypatch, members):
    source = _directory(tmp_path / "splits", members)
    monkeypatch.setattr(apk, "_anchored_split_dirs_supported", lambda: False)
    with pytest.raises(apk.ApkParseError, match="Secure split directory handles are unavailable"):
        _load(source)


@pytest.mark.parametrize("mismatch", ["enumeration_inode", "final_identity", "final_names"])
def test_posix_inventory_rejects_inconsistent_receipts(tmp_path, monkeypatch, mismatch):
    source = _directory(tmp_path / "splits", {"base.apk": b"base", "config.apk": b"config"})
    anchor = 123
    names = ("base.apk", "config.apk")
    infos = {name: (source / name).stat() for name in names}
    alternate = tmp_path / "other.apk"
    alternate.write_bytes(b"other")
    other = alternate.stat()
    scans = 0
    reads = []

    def scan(fd):
        nonlocal scans
        assert fd == anchor
        scans += 1
        listed = (*names, "other.apk") if scans == 2 and mismatch == "final_names" else names
        return nullcontext([
            SimpleNamespace(name=name, inode=lambda info=entry_info(name): info.st_ino)
            for name in listed
        ])

    def entry_info(name):
        if name == "other.apk" or (
            name == "base.apk" and (mismatch == "enumeration_inode"
                                    or scans == 2 and mismatch == "final_identity")
        ):
            return other
        return infos[name]

    def anchored_stat(name, *, dir_fd, follow_symlinks):
        assert dir_fd == anchor and not follow_symlinks
        return infos[name] if mismatch == "enumeration_inode" else entry_info(name)

    def read(path, cap, *, dir_fd, expected):
        assert dir_fd == anchor and expected is infos[path.name]
        reads.append(path.name)
        return (source / path).read_bytes()

    from fxapk.core import evidence_archive

    monkeypatch.setattr(apk, "os", SimpleNamespace(scandir=scan, stat=anchored_stat, fstat=lambda fd: source.stat()))
    monkeypatch.setattr(apk, "_open_split_directory", lambda *_: nullcontext(anchor))
    monkeypatch.setattr(evidence_archive, "read_bounded_regular_file", read)
    with pytest.raises(apk.ApkParseError, match="identity changed|inventory changed"):
        apk._split_payloads(source, time.monotonic() + 10)
    assert reads == ([] if mismatch == "enumeration_inode" else list(names))


def test_bounded_read_requires_enumerated_identity(tmp_path):
    from fxapk.core.evidence_archive import ArchiveError, read_bounded_regular_file

    expected, candidate = tmp_path / "expected.apk", tmp_path / "candidate.apk"
    for path in (expected, candidate):
        path.write_bytes(b"fixture")
    kwargs = {}
    path = candidate
    fd = None
    try:
        if sys.platform != "win32" and DIRECTORY_SUPPORTED:
            fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
            kwargs = {"dir_fd": fd}
            path = Path(candidate.name)
        with pytest.raises(ArchiveError, match="apk_input_changed"):
            read_bounded_regular_file(path, 64, expected=expected.stat(), **kwargs)
        assert read_bounded_regular_file(path, 64, expected=candidate.stat(), **kwargs) == b"fixture"
    finally:
        if fd is not None:
            os.close(fd)


@pytest.mark.skipif(not DIRECTORY_SUPPORTED, reason="secure directory handles unavailable")
def test_directory_handle_requires_expected_identity(tmp_path):
    from fxapk.core.evidence_archive import ArchiveError

    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    with pytest.raises((apk.ApkParseError, ArchiveError), match="identity.changed"):
        with apk._open_split_directory(second, first.stat()):
            pytest.fail("unverified directory handle was accepted")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows file sharing policy")
def test_windows_directory_pins_reject_rename_and_child_writes(tmp_path, members):
    from fxapk.core.evidence_archive import _windows_split_pin

    source = _directory(tmp_path / "splits", members)
    member = source / "base.apk"
    with apk._open_split_directory(source, source.stat()):
        with pytest.raises(PermissionError):
            source.rename(tmp_path / "renamed")
        with _windows_split_pin(member, member.stat()) as stream:
            with pytest.raises(PermissionError):
                member.open("r+b")
            with pytest.raises(PermissionError):
                member.rename(source / "other.apk")
            assert stream is not None and stream.read() == members["base.apk"]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows junction")
@pytest.mark.parametrize("ancestor", [False, True])
def test_windows_directory_rejects_junction(tmp_path, members, ancestor):
    import _winapi

    real = tmp_path / "real"
    real.mkdir()
    _directory(real / "splits", members)
    alias = tmp_path / "alias"
    _winapi.CreateJunction(str(real), str(alias))
    source = alias / "splits" if ancestor else alias
    with pytest.raises(apk.ApkParseError, match="links_not_supported"):
        _load(source)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows file sharing policy")
def test_windows_directory_rejects_child_replacement(tmp_path, members):
    from fxapk.core.evidence_archive import ArchiveError, _windows_split_pin

    source = _directory(tmp_path / "splits", members)
    member = source / "base.apk"
    expected = member.stat()
    replacement = tmp_path / "replacement.apk"
    replacement.write_bytes(members["base.apk"])
    replacement.replace(member)
    with pytest.raises(ArchiveError, match="identity_changed"):
        with _windows_split_pin(member, expected):
            pytest.fail("unverified child identity was accepted")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows directory ingress")
@pytest.mark.parametrize("limit", ["_SPLIT_APK_BYTES", "_SPLIT_TOTAL_BYTES"])
def test_windows_directory_rejects_byte_overrun(tmp_path, members, monkeypatch, limit):
    source = _directory(tmp_path / "splits", members)
    monkeypatch.setattr(apk, limit, 1)
    with pytest.raises(apk.ApkParseError, match="byte budget"):
        _load(source)


@pytest.mark.parametrize("budget", ["_SPLIT_MANIFEST_BYTES", "_SPLIT_AXML_WORK"])
def test_compiled_manifest_budget_precedes_androguard(monkeypatch, members, budget):
    from androguard.core import axml

    with zipfile.ZipFile(io.BytesIO(members["base.apk"])) as archive:
        manifest = archive.read("AndroidManifest.xml")
    monkeypatch.setattr(apk, budget, 32)

    def unexpected(*args, **kwargs):
        pytest.fail("androguard reached before compiled manifest preflight")

    monkeypatch.setattr(axml, "AXMLParser", unexpected)
    monkeypatch.setattr(axml, "AXMLPrinter", unexpected)
    with pytest.raises(apk.ApkParseError, match="compiled XML policy"):
        apk._split_manifest(manifest)


@pytest.mark.parametrize("suffix", [".APKS", ".xapk", ""])
@pytest.mark.parametrize("command", ["analyze", "auto", "unpack", "repackage"])
def test_dynamic_cli_refuses_split_inputs_before_work(tmp_path, monkeypatch, suffix, command):
    from fxapk import cli
    from fxapk.dynamic import auto, repackage, unpack

    source = tmp_path / f"sample{suffix}"
    if suffix:
        source.touch()
    else:
        source.mkdir()

    def unexpected(*args, **kwargs):
        pytest.fail("parser, dynamic runner or adb reached")

    monkeypatch.setattr(cli, "_adb_owned_at_start", unexpected)
    monkeypatch.setattr(cli, "load_apk", unexpected)
    for module in (auto, repackage, unpack):
        monkeypatch.setattr(module, "run", unexpected)
    args = [command, str(source), *(["--dynamic"] if command == "analyze" else [])]
    result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == 2
    assert ("split inputs" if suffix or command == "analyze" else "directory") in result.output.lower()


@pytest.mark.parametrize("kind", ["directory", "apks", "xapk"])
def test_analyze_dynamic_gates_on_accepted_snapshot_kind(tmp_path, monkeypatch, kind):
    from fxapk import cli

    source = tmp_path / "sample.apk"
    source.touch()
    loaded = []

    def load(*args, **kwargs):
        loaded.append(True)
        return SimpleNamespace(main_dex_report={"split_bundle": {"input_kind": kind}})

    def unexpected(*args, **kwargs):
        pytest.fail("adb or dynamic runner reached")

    monkeypatch.setattr(cli, "load_apk", load)
    monkeypatch.setattr(cli, "_adb_owned_at_start", unexpected)
    monkeypatch.setattr(cli, "_cleanup_adb_quiet", unexpected)
    monkeypatch.setattr(cli.device, "has_device", unexpected)
    monkeypatch.setattr(cli, "_run_dynamic_after_static", unexpected)
    result = CliRunner().invoke(cli.app, ["analyze", str(source), "--dynamic", "--offline"])
    assert loaded and result.exit_code == 2
    assert "split inputs are static-only" in result.output


@pytest.mark.parametrize("mutation", ["no-v2", "rotated", "different", "no-signer", "multi-signer"])
def test_verifier_output_must_prove_a_stable_identity(tmp_path, monkeypatch, mutation):
    def run(args, **kwargs):
        current = "--max-sdk-version" not in args
        signer_count = 2 if mutation == "multi-signer" else 1
        digest = "0" * 64 if current and mutation == "different" else SIGNER
        lines = [
            f"Number of signers: {signer_count}",
            f"Verified using v2 scheme (APK Signature Scheme v2): {'false' if mutation == 'no-v2' else 'true'}",
        ]
        if mutation != "no-signer":
            lines.append(f"Signer #1 certificate SHA-256 digest: {digest}")
        if current and mutation == "rotated":
            lines.append("Verified using v3.1 scheme (APK Signature Scheme v3.1): true")
        return apk.proctree.OwnedRun(0, "\n".join(lines), "", False, True, True, False, ())

    monkeypatch.setattr(apk.proctree, "run_owned", run)
    with pytest.raises(apk.ApkParseError, match="[Ss]igner"):
        apk._verified_split_signer((["fake"], {}), tmp_path / "member.apk", time.monotonic() + 20)


@pytest.mark.parametrize("directory", [False, DIRECTORY_CASE])
def test_worker_snapshot_preserves_verified_native_bytes(verifier, directory, tmp_path, members, monkeypatch):
    from fxapk.core import parser_worker
    from fxapk.core.parser_limits import ParserLimits

    limits = ParserLimits(timeout_sec=20, memory_bytes=256 * 1024**2)
    source = _directory(tmp_path / "splits", members) if directory else FIXTURES / "fixture.apks"

    def transport(request, policy):
        assert request["path"] == str(source)
        assert policy == limits
        response = parser_worker._handle_request(request)
        assert response["kind"] == "snapshot"
        return {**response, "_run_receipt": {
            "ownership_complete": True, "termination_complete": True,
            "forced_tree_kill": False, "memory_limit_enforced": True,
        }}

    monkeypatch.setattr(parser_worker, "_run_operation", transport)
    ctx = parser_worker.run_parser_load(str(source), AnalysisConfig(online=False), None, None, None, limits)
    assert ctx.parser_limits == limits.to_dict()
    assert ctx.parser_execution["status"] == "completed_under_limits"
    assert ctx.apk_path == ""
    if directory:
        expected = hashlib.sha256(b"fxapk-split-directory-v1\0")
        for name in SPLIT_HASHES:
            expected.update(name.encode() + b"\0" + bytes.fromhex(SPLIT_HASHES[name]))
        assert ctx.sample_sha256 == expected.hexdigest()
    else:
        assert ctx.sample_sha256 == OUTER_HASHES["fixture.apks"]
    assert ctx.main_dex_report["split_bundle"]["verified_signer_sha256"] == SIGNER
    native = ctx.native_libs()
    assert len(native) == 1 and ctx.read_file(native[0]).startswith(b"\x7fELF")
    sources = ctx.main_dex_report["split_bundle"]["file_sources"]
    assert set(sources) == set(ctx.list_files())
    assert sources[native[0]]["split_member_path"] == native[0]
    assert sources[native[0]]["split_sha256"] == SPLIT_HASHES["config.arm64_v8a.apk"]


@pytest.mark.parametrize("mutation", [
    "none", "different-warning", "extra-warning", "stderr", "legacy-exit", "full-exit",
    "full-warning", "current-warning", "no-full-v3",
])
def test_verifier_legacy_warning_exception_is_exact(tmp_path, monkeypatch, mutation):
    calls = []
    warning = (
        "WARNING: APK Signature Scheme v2 signer #1: APK Signature Scheme v2 signer: "
        "0 references unknown APK signature scheme ID: 3"
    )

    def run(args, **kwargs):
        legacy = "--max-sdk-version" in args
        min_sdk = args[args.index("--min-sdk-version") + 1]
        window = "legacy" if legacy else "full" if min_sdk == "24" else "current"
        calls.append(window)
        assert ("-Werr" in args) == (not legacy)
        if legacy:
            assert args[args.index("--max-sdk-version") + 1] == "27"
        v3 = not legacy and mutation != "no-full-v3"
        stdout = (
            f"Verified using v2 scheme (APK Signature Scheme v2): {'false' if window == 'current' else 'true'}\n"
            f"Verified using v3 scheme (APK Signature Scheme v3): {str(v3).lower()}\n"
            f"Number of signers: 1\nSigner #1 certificate SHA-256 digest: {SIGNER}\n"
        )
        if legacy or mutation == f"{window}-warning":
            stdout += (warning.replace("ID: 3", "ID: 4") if mutation == "different-warning" else warning) + "\n"
        if legacy and mutation == "extra-warning":
            stdout += "WARNING: another diagnostic\n"
        stderr = warning if legacy and mutation == "stderr" else ""
        return apk.proctree.OwnedRun(int(mutation == f"{window}-exit"), stdout, stderr, False, True, True, False, ())

    monkeypatch.setattr(apk.proctree, "run_owned", run)
    args = ((["fake"], {}), tmp_path / "member.apk", time.monotonic() + 20)
    if mutation == "none":
        assert apk._verified_split_signer(*args) == (SIGNER, ["v2", "v3"])
        assert calls == ["full", "legacy", "current"]
    else:
        with pytest.raises(apk.ApkParseError, match="signature"):
            apk._verified_split_signer(*args)


@pytest.mark.parametrize(("attrs", "count", "error"), [
    (struct.pack("<II", 4, 0x3BA06F8C), 1, "rotation"),
    (b"", 2, "ambiguous"),
    (b"\x00", 1, "attributes"),
])
def test_v3_signer_requires_no_lineage_or_sdk_specific_signers(attrs, count, error):
    parsed = SimpleNamespace(
        parse_v3_signing_block=lambda: None,
        _v3_signing_data=[SimpleNamespace(signed_data=SimpleNamespace(additional_attributes=attrs))] * count,
    )
    with pytest.raises(apk.ApkParseError, match=error):
        apk._require_unrotated_v3(parsed)


@pytest.mark.parametrize(("owned", "terminated", "forced", "reasons", "message"), [
    (True, True, False, ("output_limit",), "capture policy"),
    (True, True, False, ("output_drain_unverified",), "capture policy"),
    (False, True, False, (), "process-tree"),
    (True, False, False, (), "process-tree"),
    (True, True, True, (), "process-tree"),
])
def test_verifier_rejects_unverified_execution(tmp_path, monkeypatch, owned, terminated, forced, reasons, message):
    stdout = f"Number of signers: 1\nSigner #1 certificate SHA-256 digest: {SIGNER}\n"
    monkeypatch.setattr(apk.proctree, "run_owned", lambda *args, **kwargs: apk.proctree.OwnedRun(
        0, stdout, "", False, owned, terminated, forced, reasons,
    ))
    with pytest.raises(apk.ApkParseError, match=message):
        apk._verified_split_signer((["fake"], {}), tmp_path / "member.apk", time.monotonic() + 20)


def test_owned_runner_caps_both_streams():
    for active in ("stdout", "stderr"):
        result = apk.proctree.run_owned(
            [sys.executable, "-c", f"import sys; sys.{active}.write('x' * 100)"],
            timeout=10, max_stdout_bytes=16, max_stderr_bytes=16,
        )
        assert getattr(result, active) == "x" * 16
        assert "output_limit" in result.reason_codes
        assert result.ownership_complete and result.termination_complete


def test_path_index_depth_budget_for_ordinary_nested_files():
    from fxapk.core.evidence_archive import ArchiveError, BoundedApkZip, Limits

    def archive_at_depth(depth):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as archive:
            archive.writestr("/".join(["folder"] * (depth - 1) + ["note.txt"]), b"note")
        return BoundedApkZip(raw.getvalue(), Limits(), time.monotonic() + 5)

    accepted = archive_at_depth(32)
    assert accepted.read(next(iter(accepted.files)), 4) == b"note"
    with pytest.raises(ArchiveError, match="path_index_budget"):
        archive_at_depth(33)
