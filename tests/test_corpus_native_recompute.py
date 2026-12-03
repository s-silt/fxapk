"""Production CLI checks for original-APK-bound native structure evidence."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from click import unstyle
from typer.testing import CliRunner

from fxapk import cli
from fxapk.analyzers.native_fingerprint import compute_elf_struct_fingerprint
from fxapk.core import corpus
from tests.test_manifest_poison import _build_axml_manifest
from tests.test_native_structural_linkage import _build_synthetic_elf64 as _build_elf64


_requires_pinned_original = pytest.mark.skipif(
    sys.platform not in {"linux", "win32"}, reason="original APK handle pinning requires Linux or Windows",
)


@pytest.mark.skipif(sys.platform in {"linux", "win32"}, reason="unsupported-platform CLI contract")
def test_original_cli_rejects_unsupported_platform(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    root.mkdir()
    path = tmp_path / "fixture.apk"
    path.write_bytes(b"synthetic fixture")
    result = CliRunner().invoke(
        cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(path)],
        env={"COLUMNS": "180", "NO_COLOR": "1"},
    )
    assert result.exit_code == 2
    message = " ".join(" ".join(line.strip("│ ").split()) for line in unstyle(result.stderr).splitlines())
    assert "original APK verification is supported only on Linux and Windows" in message, message


def _build_synthetic_elf64(*, writable_executable: bool = False, **kwargs) -> bytes:
    """APK fixture's dynamic table needs no mutation; map its segment read-only."""
    elf = bytearray(_build_elf64(**kwargs))
    if not writable_executable:
        struct.pack_into("<I", elf, 68, 5)  # RX PT_LOAD
        struct.pack_into("<I", elf, 124, 4)  # R PT_DYNAMIC
        shoff = struct.unpack_from("<Q", elf, 40)[0]
        shnum = struct.unpack_from("<H", elf, 60)[0]
        for index in range(shnum):
            off = shoff + 64 * index
            if struct.unpack_from("<I", elf, off + 4)[0] == 6:
                struct.pack_into("<Q", elf, off + 8, 2)  # SHF_ALLOC without SHF_WRITE
    return bytes(elf)


def _direct_native_manifest() -> bytes:
    strings = ("manifest", "package", "example.fixture", "application", "android",
               "http://schemas.android.com/apk/res/android", "extractNativeLibs")
    pool = bytearray()
    offsets = []
    for value in strings:
        encoded = value.encode()
        offsets.append(len(pool))
        pool.extend(bytes([len(encoded)] * 2) + encoded + b"\x00")
    pool.extend(b"\x00" * (-len(pool) % 4))
    table = struct.pack(f"<{len(offsets)}I", *offsets)
    start = 28 + len(table)
    string_chunk = struct.pack("<HH6I", 1, 28, start + len(pool), len(offsets), 0, 0x100, start, 0) + table + pool
    nil = 0xFFFFFFFF

    def node(kind: int, body: bytes) -> bytes:
        return struct.pack("<HHIII", kind, 16, len(body) + 16, 1, nil) + body

    def element(name: int, attr: bytes) -> bytes:
        return node(0x102, struct.pack("<IIHHHHHH", nil, name, 20, 20, 1, 0, 0, 0) + attr)

    package = struct.pack("<IIIHBBI", nil, 1, 2, 8, 0, 3, 2)
    extract = struct.pack("<IIIHBBI", 5, 6, nil, 8, 0, 0x12, 0)
    body = (string_chunk + node(0x100, struct.pack("<II", 4, 5)) + element(0, package)
            + element(3, extract) + node(0x103, struct.pack("<II", nil, 3))
            + node(0x103, struct.pack("<II", nil, 0)) + node(0x101, struct.pack("<II", 4, 5)))
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


@contextmanager
def _fixture_apk(
    path: Path, *, compression: int = zipfile.ZIP_STORED, direct_native: bool = False,
) -> Iterator[zipfile.ZipFile]:
    with zipfile.ZipFile(path, "w", compression=compression) as archive:
        yield archive
        root = _build_axml_manifest("example.fixture")
        end = struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, 0)
        manifest = root[:4] + struct.pack("<I", len(root) + len(end)) + root[8:] + end
        archive.writestr("AndroidManifest.xml", _direct_native_manifest() if direct_native else manifest)


@pytest.mark.parametrize("original_weak_alias,exact_bytes,unavailable", [
    (False, False, False), (True, False, False), (True, True, False), (True, True, True),
])
@_requires_pinned_original
def test_only_recomputed_original_members_count_for_structure(
    tmp_path: Path, original_weak_alias: bool, exact_bytes: bool, unavailable: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("elftools")
    root = tmp_path / "corpus"
    root.mkdir()
    samples = []
    apks = []
    for index in range(2):
        elf = _build_synthetic_elf64(
            symbols=[("Java_com_example_Demo_run", "global", "func", "default", True)],
            trailing_overlay=bytes([0 if exact_bytes else index]),
        )
        struct_sha, status = compute_elf_struct_fingerprint(elf)
        assert status == "ok" and struct_sha is not None
        path = tmp_path / f"fixture_{index}.apk"
        with _fixture_apk(path, compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("lib/arm64-v8a/libdemo.so", elf)
            if index == 0 and original_weak_alias:
                archive.writestr("assets/libhermes.so", elf)
            archive.writestr("assets/fixture-index.txt", str(index))
        sample_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        samples.append(sample_sha)
        report = {"schema_version": "1.3", "meta": {
            "sample_sha256": sample_sha, "tool_version": "2.2.1", "ruleset_digest": "rules",
            "sign_sha256": "9" * 64 if exact_bytes else None,
            "native_lib_hashes": [{
                "name": "libdemo.so", "sha256": hashlib.sha256(elf).hexdigest(),
                "struct_schema": "elf-struct-v1", "struct_status": "ok", "struct_sha256": struct_sha,
                "native_measurement_verified": True,
            }],
        }}
        assert corpus.add_report(root, report, json.dumps(report))["added"]
        apks.append(path)
    cmd = ["corpus", "link-candidates", "--corpus", str(root)]
    runner = CliRunner()
    implied = runner.invoke(cli.app, cmd, catch_exceptions=False)
    assert implied.exit_code == 0, implied.stderr
    review = json.loads(implied.stdout)
    assert review["count"] == int(exact_bytes)
    if exact_bytes:
        assert any(item["family"] == "native" for item in review["candidates"][0]["supporting_evidence"])
    assert {hint["sample_sha256"] for hint in review["native_structure_review_hints"]} == set(samples)
    assert all(hint["weight"] == 0 for hint in review["native_structure_review_hints"])

    if unavailable:
        from fxapk.analyzers import native_fingerprint

        monkeypatch.setattr(native_fingerprint, "_load_elftools", lambda: None)
    result = runner.invoke(cli.app, [*cmd, "--apk", str(apks[0]), "--apk", str(apks[1])], catch_exceptions=False)
    assert result.exit_code == 0, result.stderr
    ranked = json.loads(result.stdout)
    if exact_bytes:
        (pair,) = ranked["candidates"]
        assert all(item["family"] != "native" for item in pair["supporting_evidence"])
        assert any(item["family"] == "native" and item["weight"] == 0 for item in pair["excluded_evidence"])
    else:
        assert ranked["candidates"] == []
    if exact_bytes:
        apk_args = ["--apk", str(apks[0]), "--apk", str(apks[1])]
        explain_args = ["corpus", "link-explain", *samples, "--corpus", str(root)]
        absent = runner.invoke(cli.app, explain_args, catch_exceptions=False)
        assert absent.exit_code == 0 and json.loads(absent.stdout)["lookup_status"] == "found"
        explained = runner.invoke(cli.app, [*explain_args, *apk_args], catch_exceptions=False)
        assert explained.exit_code == 0, explained.stderr
        item = json.loads(explained.stdout)
        assert item["lookup_status"] == "found"
        assert item["candidate"]["review_priority_score"] == pair["review_priority_score"]
        groups = runner.invoke(cli.app, ["corpus", "link-groups", "--corpus", str(root), "--min-score", "0", *apk_args])
        assert groups.exit_code == 0, groups.stderr
        (group,) = json.loads(groups.stdout)["review_groups"]
        (edge,) = group["edges"]
        assert edge == item["candidate"]
        for private in (*samples, *map(str, apks), struct_sha):
            assert private not in explained.stdout and private not in groups.stdout
    hints = ranked["native_structure_review_hints"]
    assert hints and all(hint["weight"] == 0 for hint in hints)
    assert ("recomputed_loading_unverified" in {hint["status"] for hint in hints}) is not unavailable


@pytest.mark.parametrize("report_gap", [None, "structure", "alias"])
@_requires_pinned_original
def test_report_side_holds_out_verified_structure(tmp_path: Path, report_gap: str | None) -> None:
    pytest.importorskip("elftools")
    root = tmp_path / "corpus"
    root.mkdir()
    cmd = ["corpus", "link-candidates", "--corpus", str(root)]
    shared_elf = None
    for index in range(3):
        elf = _build_synthetic_elf64(
            symbols=[("Java_com_example_Demo_run", "global", "func", "default", True)],
            trailing_overlay=bytes([index]),
        )
        structural, status = compute_elf_struct_fingerprint(elf)
        assert status == "ok" and structural is not None
        if index == 0:
            shared_elf = elf
        path = tmp_path / f"variant-{index}.apk"
        with _fixture_apk(path) as archive:
            archive.writestr("lib/arm64-v8a/libdemo.so", elf)
        cmd.extend(["--apk", str(path)])
        native = {"name": "libdemo.so", "sha256": hashlib.sha256(elf).hexdigest()}
        if index:
            native.update(struct_schema="elf-struct-v1", struct_status="ok", struct_sha256=structural)
        report = {"schema_version": "1.3", "meta": {
            "sample_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "tool_version": "2.2.1", "ruleset_digest": "rules", "native_lib_hashes": [native],
        }}
        assert corpus.add_report(root, report, json.dumps(report))["added"]
    runner = CliRunner()
    before = runner.invoke(cli.app, cmd, catch_exceptions=False)
    assert before.exit_code == 0, before.stderr
    baseline = json.loads(before.stdout)
    assert baseline["count"] == 0
    assert any(hint["status"] == "recomputed_loading_unverified" for hint in baseline["native_structure_review_hints"])
    if report_gap:
        unavailable = {"schema_version": "1.3", "meta": {
            "sample_sha256": "d" * 64, "tool_version": "2.2.1", "ruleset_digest": "rules",
            **({"native_structure_unavailable": True} if report_gap == "structure"
               else {"native_alias_coverage": "incomplete"}),
        }}
        assert corpus.add_report(root, unavailable, json.dumps(unavailable))["added"]
        held = runner.invoke(cli.app, cmd, catch_exceptions=False)
        assert held.exit_code == 0, held.stderr
        held_report = json.loads(held.stdout)
        assert held_report["count"] == 0 and held_report["candidate_generation"]["status"] == "partial"
        return
    assert shared_elf is not None
    legacy = {"schema_version": "1.3", "meta": {
        "sample_sha256": "f" * 64, "tool_version": "2.2.1", "ruleset_digest": "rules",
        "native_lib_hashes": [{"name": "libhermes.so", "sha256": hashlib.sha256(shared_elf).hexdigest()}],
    }}
    assert corpus.add_report(root, legacy, json.dumps(legacy))["added"]
    after = runner.invoke(cli.app, cmd, catch_exceptions=False)
    assert after.exit_code == 0, after.stderr
    assert json.loads(after.stdout)["count"] == 0


@pytest.mark.parametrize("omitted", [False, True])
@_requires_pinned_original
def test_original_measurement_excludes_redundant_structure_on_legacy_shared_bytes(
    tmp_path: Path, omitted: bool,
) -> None:
    pytest.importorskip("elftools")
    root = tmp_path / "corpus"
    root.mkdir()
    elf = _build_synthetic_elf64(
        symbols=[("Java_com_example_Demo_run", "global", "func", "default", True)],
    )
    fingerprint, status = compute_elf_struct_fingerprint(elf)
    assert status == "ok" and fingerprint is not None
    originals = []
    for index in (1, 2):
        variant = elf + bytes([index])
        original = tmp_path / f"variant_{index}.apk"
        with _fixture_apk(original, compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("lib/arm64-v8a/libshared.so", elf)
            archive.writestr("lib/arm64-v8a/libvariant.so", variant)
        originals.append(original)
        report = {"schema_version": "1.3", "meta": {
            "sample_sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
            "tool_version": "2.2.1", "ruleset_digest": "rules",
            "sign_sha256": "b" * 64,
            "native_lib_hashes": [
                *([] if omitted and index == 2 else [{"name": "libshared.so", "sha256": hashlib.sha256(elf).hexdigest()}]),
                {"name": "libvariant.so", "sha256": hashlib.sha256(variant).hexdigest(),
                 "struct_sha256": fingerprint, "struct_status": "ok", "struct_schema": "elf-struct-v1"},
            ],
        }}
        assert corpus.add_report(root, report, json.dumps(report))["added"]
    result = CliRunner().invoke(cli.app, [
        "corpus", "link-candidates", "--corpus", str(root),
        "--apk", str(originals[0]), "--apk", str(originals[1]),
    ], catch_exceptions=False)
    assert result.exit_code == 0, result.stderr
    (pair,) = json.loads(result.stdout)["candidates"]
    assert [
        match["kind"] for item in pair["supporting_evidence"] for match in item["matches"]
    ] == ["certificate_sha256"]


def test_unrelated_alias_gap_preserves_existing_exact_recall(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    root.mkdir()
    digest = "f" * 64
    for identity in ("a" * 64, "b" * 64, "c" * 64):
        meta = {"sample_sha256": identity, "tool_version": "2.2.1", "ruleset_digest": "rules",
                "repack_identity_verdict": "unknown"}
        if identity.startswith("c"):
            meta["native_alias_coverage"] = "incomplete"
        else:
            meta["native_lib_hashes"] = [{"name": "libunique.so", "sha256": digest}]
        report = {"schema_version": "1.3", "meta": meta}
        assert corpus.add_report(root, report, json.dumps(report))["added"]
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root)])
    assert result.exit_code == 0, result.stderr
    ranked = json.loads(result.stdout)
    assert ranked["candidate_generation"]["status"] == "partial"
    (pair,) = ranked["candidates"]
    assert any(item["family"] == "native" for item in pair["supporting_evidence"])


@_requires_pinned_original
def test_one_original_preserves_byte_recall_not_loading_or_structure(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    root.mkdir()
    apk = tmp_path / "source.apk"
    member = _build_synthetic_elf64()
    digest = hashlib.sha256(member).hexdigest()
    with _fixture_apk(apk) as archive:
        archive.writestr("lib/arm64-v8a/libunique.so", member)
    sample = hashlib.sha256(apk.read_bytes()).hexdigest()
    for identity in (sample, "e" * 64):
        report = {"schema_version": "1.3", "meta": {
            "sample_sha256": identity, "tool_version": "2.2.1", "ruleset_digest": "rules",
            "repack_identity_verdict": "unknown",
            "native_lib_hashes": [{"name": "libunique.so", "sha256": digest}],
        }}
        assert corpus.add_report(root, report, json.dumps(report))["added"]
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(apk)])
    assert result.exit_code == 0, result.stderr
    ranked = json.loads(result.stdout)
    assert ranked["candidate_generation"]["status"] == "partial"
    (pair,) = ranked["candidates"]
    assert not pair["supporting_evidence"]
    assert any(item["value"] == digest and item["weight"] == 0 for item in pair["excluded_evidence"])


@pytest.mark.parametrize("with_static_sibling", [False, True])
@_requires_pinned_original
def test_unpack_revision_is_not_contradicted_by_original_zip(tmp_path: Path, with_static_sibling: bool) -> None:
    root = tmp_path / "corpus"
    root.mkdir()
    original = tmp_path / "before-unpack.apk"
    with _fixture_apk(original) as archive:
        archive.writestr("assets/input.txt", "synthetic")
    checked = hashlib.sha256(original.read_bytes()).hexdigest()
    digest = "f" * 64
    others = {"a" * 64, "b" * 64}
    for sample in (*sorted(others), checked):
        meta = {"sample_sha256": sample, "tool_version": "2.2.1", "ruleset_digest": "rules",
                "repack_identity_verdict": "unknown",
                "native_lib_hashes": [{"name": "libfixture.so", "sha256": digest}]}
        if sample == checked:
            if with_static_sibling:
                static = {"schema_version": "1.3", "meta": dict(meta)}
                assert corpus.add_report(root, static, json.dumps(static))["added"]
            meta["unpacked"] = True
        report = {"schema_version": "1.3", "meta": meta}
        assert corpus.add_report(root, report, json.dumps(report))["added"]
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(original)])
    assert result.exit_code == 0, result.stderr
    ranked = json.loads(result.stdout)
    (independent,) = [pair for pair in ranked["candidates"]
                      if {pair[side]["sample_sha256"] for side in ("left", "right")} == others]
    assert any(item["family"] == "native" for item in independent["supporting_evidence"])
    with_checked = [pair for pair in ranked["candidates"]
                    if checked in {pair[side]["sample_sha256"] for side in ("left", "right")}]
    for pair in with_checked:
        assert all(item["family"] != "native" for item in pair["supporting_evidence"])
    assert ranked["status"] == "partial"
    assert [hint for hint in ranked["native_byte_review_hints"] if hint["status"] == "unpacked_native_unverified"] == [
        {"sample_sha256": checked, "sha256": digest, "status": "unpacked_native_unverified", "weight": 0},
    ]
    contradictions = [hint for hint in ranked["native_byte_review_hints"]
                      if hint["status"] == "reported_byte_not_in_original"]
    assert len(contradictions) == int(with_static_sibling)
    if contradictions:
        assert contradictions[0]["sample_sha256"] == checked and contradictions[0]["weight"] == 0


@_requires_pinned_original
def test_verified_original_holds_out_report_only_exact_bytes(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    root.mkdir()
    apks = []
    for index in (1, 2):
        original = tmp_path / f"report_only_{index}.apk"
        with _fixture_apk(original) as archive:
            archive.writestr("assets/index.txt", str(index))
        apks.append(original)
        report = {"schema_version": "1.3", "meta": {
            "sample_sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
            "tool_version": "2.2.1", "ruleset_digest": "rules",
            "sign_sha256": "b" * 64,
            "native_lib_hashes": [{"name": "libdemo.so", "sha256": "c" * 64}],
        }}
        assert corpus.add_report(root, report, json.dumps(report))["added"]
    args = ["corpus", "link-candidates", "--corpus", str(root)]
    runner = CliRunner()
    legacy = runner.invoke(cli.app, args, catch_exceptions=False)
    assert legacy.exit_code == 0
    (candidate,) = json.loads(legacy.stdout)["candidates"]
    assert any(item["family"] == "native" for item in candidate["supporting_evidence"])
    checked = runner.invoke(cli.app, [*args, "--apk", str(apks[0]), "--apk", str(apks[1])], catch_exceptions=False)
    assert checked.exit_code == 0
    (candidate,) = json.loads(checked.stdout)["candidates"]
    assert [item["family"] for item in candidate["supporting_evidence"]] == ["signing"]
    assert any(
        item["reason"] == "reported-byte-not-in-original" and item["weight"] == 0
        for item in candidate["excluded_evidence"]
    )


@pytest.mark.skipif(os.name != "nt", reason="native Windows parent pin")
def test_cli_rejects_reparse_parent_before_reading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.core import atomic

    root = tmp_path / "corpus"
    root.mkdir()
    original = tmp_path / "untrusted_parent" / "original.apk"
    original.parent.mkdir()
    original.write_bytes(b"synthetic unopened")

    def reject_parent(path: Path):
        assert path == original.parent
        raise ValueError("parent reparse point refused")

    def unexpected_leaf(*args, **kwargs):
        pytest.fail("original APK leaf was opened after parent rejection")

    monkeypatch.setattr(atomic, "pin_windows_directory", reject_parent)
    monkeypatch.setattr(atomic, "open_windows_leaf_read", unexpected_leaf)
    result = CliRunner().invoke(
        cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(original)],
        catch_exceptions=False,
    )
    assert result.exit_code == 2 and not result.stdout
    assert "unsafe original APK path" in result.stderr


@pytest.mark.skipif(sys.platform not in {"linux", "win32"}, reason="local handle pinning platform")
@pytest.mark.parametrize("parent_alias", [True, False])
def test_real_original_path_rejects_symlink_before_data_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, parent_alias: bool,
) -> None:
    from fxapk.analyzers import native_fingerprint

    original = tmp_path / "local" / "original.apk"
    original.parent.mkdir()
    original.write_bytes(b"must remain unread")
    link = tmp_path / ("alias" if parent_alias else "alias.apk")
    try:
        link.symlink_to(original.parent if parent_alias else original, target_is_directory=parent_alias)
    except OSError as exc:
        if sys.platform == "win32" and getattr(exc, "winerror", None) == 1314:
            pytest.skip("creating a Windows test symlink requires Developer Mode")
        raise
    path = link / original.name if parent_alias else link

    def unexpected_data_read(*args, **kwargs):
        pytest.fail("alias must be refused before opening for data")

    monkeypatch.setattr(native_fingerprint, "_read_pinned_original", unexpected_data_read)
    with pytest.raises((native_fingerprint.NativeRecomputeError, OSError)):
        native_fingerprint._read_original_apk(path)


@pytest.mark.parametrize("unsupported_flag", [0x20, 0x40, 0x2000])
@_requires_pinned_original
def test_unhandled_archive_flags_refuse_original(tmp_path: Path, unsupported_flag: int) -> None:
    import struct

    root = tmp_path / "corpus"
    root.mkdir()
    path = tmp_path / "unsupported.apk"
    with _fixture_apk(path) as archive:
        archive.writestr("lib/arm64-v8a/libsynthetic.so", b"not executable")
    original = bytearray(path.read_bytes())
    central = original.index(b"\x50\x4b\x01\x02")
    struct.pack_into("<H", original, 6, unsupported_flag)
    struct.pack_into("<H", original, central + 8, unsupported_flag)
    path.write_bytes(original)
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(path)])
    assert result.exit_code == 2 and not result.stdout
    assert "unsupported native member flags" in result.stderr


@_requires_pinned_original
def test_multidisk_member_is_rejected_before_native_decode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import struct

    from fxapk.analyzers import native_fingerprint

    root = tmp_path / "corpus"
    root.mkdir()
    path = tmp_path / "member-volume.apk"
    with _fixture_apk(path) as archive:
        archive.writestr("lib/arm64-v8a/libfixture.so", b"synthetic bytes")
    original = bytearray(path.read_bytes())
    central = original.index(b"\x50\x4b\x01\x02")
    struct.pack_into("<H", original, central + 34, 1)
    path.write_bytes(original)

    def unexpected_decode(*args, **kwargs):
        pytest.fail("multi-disk member must not reach decoder")

    monkeypatch.setattr(native_fingerprint, "_verified_native_member", unexpected_decode)
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(path)])
    assert result.exit_code == 2 and not result.stdout
    assert "multi-disk member is not supported" in result.stderr


@_requires_pinned_original
def test_stored_member_rejects_inconsistent_size(tmp_path: Path) -> None:
    import struct

    root = tmp_path / "corpus"
    root.mkdir()
    path = tmp_path / "size-check.apk"
    with _fixture_apk(path, compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("lib/arm64-v8a/libfixture.so", b"synthetic test bytes")
    raw = bytearray(path.read_bytes())
    central = raw.index(b"\x50\x4b\x01\x02")
    struct.pack_into("<I", raw, 22, 1)
    struct.pack_into("<I", raw, central + 24, 1)
    path.write_bytes(raw)
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(path)])
    assert result.exit_code == 2 and not result.stdout
    assert "stored member size mismatch" in result.stderr


@_requires_pinned_original
def test_non_native_span_must_preflight_before_structure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.analyzers import native_fingerprint

    root = tmp_path / "corpus"
    root.mkdir()
    path = tmp_path / "members.apk"
    with _fixture_apk(path) as archive:
        archive.writestr("assets/fixture.txt", "synthetic harmless text")
        archive.writestr("lib/arm64-v8a/libdemo.so", b"synthetic native")
    infolist = zipfile.ZipFile.infolist

    def impossible_extent(self: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
        rows = infolist(self)
        rows[0].compress_size = rows[1].header_offset + 1
        return rows

    def unexpected_decode(*args, **kwargs):
        pytest.fail("member decode must not run before all declared spans pass")

    monkeypatch.setattr(zipfile.ZipFile, "infolist", impossible_extent)
    monkeypatch.setattr(native_fingerprint, "_verified_native_member", unexpected_decode)
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(path)])
    assert result.exit_code == 2 and not result.stdout
    assert "member extent exceeds its archive span" in result.stderr


def test_review_entrypoints_respect_the_engine_lookahead_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.core import linkage, linkage_review

    monkeypatch.setattr(linkage, "_MAX_NATIVE_ENVELOPES", 1)

    def rows():
        yield {"sample_sha256": "a" * 64}
        yield {"sample_sha256": "b" * 64}
        pytest.fail("review read beyond the engine's single lookahead row")

    explanation = linkage_review.explain_link_candidate(rows(), "a" * 64, "b" * 64)
    groups = linkage_review.build_review_groups(rows())
    assert explanation["status"] == groups["status"] == "partial"


def test_sectionless_elf_is_unavailable_not_malformed() -> None:
    import struct

    data = bytearray(_build_synthetic_elf64(
        symbols=[("Java_com_example_Demo_run", "global", "func", "default", True)],
    ))
    struct.pack_into("<Q", data, 40, 0)
    struct.pack_into("<HHH", data, 58, 0, 0, 0)
    assert compute_elf_struct_fingerprint(bytes(data)) == (None, "unavailable")


@_requires_pinned_original
def test_unassessed_original_structure_marks_legacy_coverage_partial(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    root.mkdir()
    member = b"\x7fELF\0unsupported synthetic native format"
    path = tmp_path / "legacy.apk"
    with _fixture_apk(path) as archive:
        archive.writestr("lib/arm64-v8a/liblegacy.so", member)
    report = {"schema_version": "1.3", "meta": {
        "sample_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "tool_version": "2.2.1", "ruleset_digest": "rules", "repack_identity_verdict": "unknown",
        "native_lib_hashes": [{"name": "liblegacy.so", "sha256": hashlib.sha256(member).hexdigest()}],
    }}
    assert corpus.add_report(root, report, json.dumps(report))["added"]
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(path)])
    assert result.exit_code == 0, result.stderr
    ranked = json.loads(result.stdout)
    assert ranked["candidate_generation"]["status"] == "partial"
    assert "unassessed ELF structure" in ranked["candidate_generation"]["note"]


@pytest.mark.parametrize("member_name, writable_executable", [
    ("assets/libfixture.so", False), ("lib/x86_64/libfixture.so", False), ("lib/arm64-v8a/libfixture.so", True),
])
@_requires_pinned_original
def test_same_elf_bytes_without_android_role_cannot_score_native(
    tmp_path: Path, member_name: str, writable_executable: bool,
) -> None:
    pytest.importorskip("elftools")
    root = tmp_path / "corpus"
    root.mkdir()
    elf = _build_synthetic_elf64(symbols=[("Java_com_example_Demo_run", "global", "func", "default", True)],
                                writable_executable=writable_executable)
    digest = hashlib.sha256(elf).hexdigest()
    originals = []
    for index in range(2):
        path = tmp_path / f"unqualified-{index}.apk"
        with _fixture_apk(path) as archive:
            archive.writestr(member_name, elf)
            archive.writestr("assets/id.txt", str(index))
        report = {"schema_version": "1.3", "meta": {
            "sample_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "tool_version": "2.2.1", "ruleset_digest": "rules", "sign_sha256": "a" * 64,
            "native_lib_hashes": [{"name": "libfixture.so", "sha256": digest}],
        }}
        assert corpus.add_report(root, report, json.dumps(report))["added"]
        originals += ["--apk", str(path)]
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), *originals])
    assert result.exit_code == 0, result.stderr
    (pair,) = json.loads(result.stdout)["candidates"]
    assert {item["family"] for item in pair["supporting_evidence"]} == {"signing"}
    assert any(row["reason"] == "native-loading-role-unverified" for row in pair["excluded_evidence"])


@pytest.mark.parametrize("packaging", ["unaligned", "compressed", "aligned"])
@_requires_pinned_original
def test_original_manifest_direct_loading_controls_native_weight(tmp_path: Path, packaging: str) -> None:
    pytest.importorskip("elftools")
    root = tmp_path / "corpus"
    root.mkdir()
    elf = _build_synthetic_elf64(symbols=[("Java_com_example_Demo_run", "global", "func", "default", True)])
    digest = hashlib.sha256(elf).hexdigest()
    apk_args = []
    for index in range(2):
        path = tmp_path / f"direct-{index}.apk"
        with _fixture_apk(path, direct_native=True) as archive:
            library = zipfile.ZipInfo("lib/arm64-v8a/libfixture.so")
            if packaging == "compressed":
                library.compress_type = zipfile.ZIP_DEFLATED
            elif packaging == "aligned":
                padding = 16384 - 30 - len(library.filename) - 4
                library.extra = struct.pack("<HH", 0xD935, padding) + bytes(padding)
            archive.writestr(library, elf)
            archive.writestr("assets/id.txt", str(index))
        report = {"schema_version": "1.3", "meta": {
            "sample_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "tool_version": "2.2.1", "ruleset_digest": "rules", "sign_sha256": "a" * 64,
            "native_lib_hashes": [{"name": "libfixture.so", "sha256": digest}],
        }}
        assert corpus.add_report(root, report, json.dumps(report))["added"]
        apk_args.extend(["--apk", str(path)])
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), *apk_args])
    assert result.exit_code == 0, result.stderr
    (pair,) = json.loads(result.stdout)["candidates"]
    assert not any(item["family"] == "native" for item in pair["supporting_evidence"])
    assert any(item["family"] == "native" and item["weight"] == 0 for item in pair["excluded_evidence"])
    assert any(item["family"] == "signing" for item in pair["supporting_evidence"])


@_requires_pinned_original
def test_plain_zip_cannot_be_positive_original_apk(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    root.mkdir()
    path = tmp_path / "plain.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("assets/data.txt", b"ordinary ZIP")
    result = CliRunner().invoke(cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(path)])
    assert result.exit_code == 2 and not result.stdout
    assert "APK manifest is missing" in result.stderr


@_requires_pinned_original
def test_cli_rejects_valid_unrelated_original(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    root.mkdir()
    path = tmp_path / "unrelated.apk"
    with _fixture_apk(path) as archive:
        archive.writestr("assets/index.txt", "unrelated")
    result = CliRunner().invoke(
        cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(path)],
        catch_exceptions=False,
    )
    assert result.exit_code == 2 and not result.stdout
    assert "unmatched_original_apk" in result.stderr


@_requires_pinned_original
def test_originals_count_for_prevalence_when_legacy_reports_omit_structure(tmp_path: Path) -> None:
    pytest.importorskip("elftools")
    root = tmp_path / "corpus"
    root.mkdir()
    base = _build_synthetic_elf64(
        symbols=[("Java_com_example_Demo_run", "global", "func", "default", True)],
    )
    originals: list[str] = []
    for index in range(5):
        data = base + bytes([index])
        fingerprint, status = compute_elf_struct_fingerprint(data)
        assert status == "ok" and fingerprint is not None
        path = tmp_path / f"cohort_{index}.apk"
        with _fixture_apk(path) as archive:
            archive.writestr("lib/arm64-v8a/libdemo.so", data)
        originals.extend(["--apk", str(path)])
        native = {"name": "libdemo.so", "sha256": hashlib.sha256(data).hexdigest()}
        if index < 2:
            native.update(struct_sha256=fingerprint, struct_status="ok", struct_schema="elf-struct-v1")
        report = {"schema_version": "1.3", "meta": {
            "sample_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "tool_version": "2.2.1",
            "ruleset_digest": "rules", "native_lib_hashes": [native],
            "build_provenance": {"self_hosted": [{"identifier": "sdk-build", "root": "/ws"}]},
        }}
        assert corpus.add_report(root, report, json.dumps(report), case_id=f"case-{index}")["added"]
    result = CliRunner().invoke(
        cli.app, ["corpus", "link-candidates", "--corpus", str(root), *originals], catch_exceptions=False,
    )
    assert result.exit_code == 0, result.stderr
    ranked = json.loads(result.stdout)
    assert ranked["candidates"]
    assert all(item["family"] != "native" for pair in ranked["candidates"] for item in pair["supporting_evidence"])
    assert all(item["weight"] == 0 for item in ranked["native_structure_review_hints"])


@_requires_pinned_original
def test_cli_rejects_unverified_deflate_completion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import zlib

    root = tmp_path / "corpus"
    root.mkdir()
    path = tmp_path / "fixture.apk"
    with _fixture_apk(path, compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("lib/arm64-v8a/libdemo.so", b"synthetic fixture")
    real_inflate = zlib.decompressobj

    class IncompleteDecoder:
        eof = False
        unused_data = b""
        unconsumed_tail = b""

        def __init__(self, window: int) -> None:
            self.inner = real_inflate(window)

        def decompress(self, data: bytes, limit: int) -> bytes:
            return self.inner.decompress(data, limit)

    monkeypatch.setattr(zlib, "decompressobj", IncompleteDecoder)
    result = CliRunner().invoke(
        cli.app, ["corpus", "link-candidates", "--corpus", str(root), "--apk", str(path)],
        catch_exceptions=False,
    )
    assert result.exit_code == 2
    assert not result.stdout
    assert "did not terminate" in result.stderr
