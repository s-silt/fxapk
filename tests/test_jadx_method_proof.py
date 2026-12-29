"""Synthetic declarations and byte-level DEX fixtures. No process, device or network."""
from __future__ import annotations

import hashlib
import json
import struct
import zipfile
import zlib
from collections import Counter
from pathlib import Path

import pytest

from fxapk.analyzers import jadx
from fxapk.analyzers import jadx_method_proof as proof

_OWNER = "demo.Host$job$1$2"
_KEY = (_OWNER, "work", ("int",), "int")
_SIGNATURE = "Ldemo/Host$job$1$2;->work(I)I"
_CODE_OFFSET = 224
_JAVA = """package demo;
public class Host {
    public void start() {
        new Task() { // from class: demo.Host$job$1
            /* JADX INFO: renamed from: demo.Host$job$1$2, reason: invalid class name */
            public static final class AnonymousClass2 {
                public int work(int r1) {
                    throw new UnsupportedOperationException("Method not decompiled: demo.Host$job$1.AnonymousClass2.work(int):int");
                }
            }
        };
    }
}
"""
_EMPTY = "package demo;\npublic class Host {\n}\n"


def _dex(
    words: tuple[int, ...] = (0x1012, 0x000F), *, owner_idx: int = 0,
    code_off: int = _CODE_OFFSET, ins: int = 2, flags: int = 1,
) -> bytes:
    """One class and one virtual method. insns contain const/4 v0, 1 then return v0."""
    strings = (b"Ldemo/Host$job$1$2;", b"I", b"J", b"work", b"II", b"Method not decompiled: synthetic")
    data = bytearray(_CODE_OFFSET + 16 + len(words) * 2)
    data[:8] = b"dex\n037\0"
    struct.pack_into("<II", data, 36, 112, 0x12345678)
    struct.pack_into("<IIIIII", data, 56, len(strings), 112, 3, 136, 1, 148)
    struct.pack_into("<IIII", data, 88, 1, 160, 1, 168)
    struct.pack_into("<III", data, 136, 0, 1, 2)
    struct.pack_into("<III", data, 148, 4, 1, 200)
    struct.pack_into("<HHI", data, 160, owner_idx, 0, 3)
    struct.pack_into("<8I", data, 168, 0, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 208, 0)
    struct.pack_into("<IH", data, 200, 1, 1)
    data[208:214] = bytes([0, 0, 0, 1, 0, flags])
    if code_off:
        data[214:216] = bytes([(code_off & 0x7F) | 0x80, code_off >> 7])
    struct.pack_into("<HHHHII", data, _CODE_OFFSET, 3, ins, 0, 0, 0, len(words))
    struct.pack_into(f"<{len(words)}H", data, _CODE_OFFSET + 16, *words)
    for i, item in enumerate(strings):
        struct.pack_into("<I", data, 112 + 4 * i, len(data))
        data.extend(bytes([len(item)]) + item + b"\0")
    struct.pack_into("<I", data, 32, len(data))
    struct.pack_into("<II", data, 104, len(data) - 200, 200)
    data[12:32] = hashlib.sha1(data[32:], usedforsecurity=False).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    return bytes(data)


def _apk(root: Path, *members: bytes) -> tuple[str, str]:
    path = root / "sample.apk"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for i, member in enumerate(members, start=1):
            archive.writestr("classes.dex" if i == 1 else f"classes{i}.dex", member)
    identity = hashlib.sha256(hashlib.sha256(path.read_bytes()).digest()).hexdigest()
    return str(path), identity


def _observe(root: Path, primary: str = _JAVA, fallback: str = _EMPTY) -> tuple[dict, dict[int, str]]:
    apk, digest = _apk(root, _dex())
    relative = "sources/demo/Host.java"
    gaps = jadx._JavaGaps()
    gaps.collect(primary, relative)
    listing = root / "listing"
    path = listing / relative
    path.parent.mkdir(parents=True)
    path.write_text(fallback, encoding="utf-8")
    stats: dict = Counter()
    unresolved = jadx._scan_instruction_targets(listing, gaps, lambda text, rel: 0, stats)
    emitted: dict[int, str] = {}
    jadx._verify_unresolved_dex(apk, [], digest, gaps, unresolved, stats, emit=emitted.__setitem__)
    return stats, emitted


def test_raw_instruction_proof_preserves_fallback_gap_and_binds_real_offsets(tmp_path: Path) -> None:
    stats, emitted = _observe(tmp_path)
    assert emitted == {0: _SIGNATURE}
    assert stats["matched_methods"] == stats["instruction_lines"] == 0
    assert stats["unresolved_methods"] == stats["dex_matched_methods"] == 1
    assert stats["remaining_unverified_methods"] == 0 and stats["dex_instruction_count"] == 2
    review = stats["dex_review"]
    assert review["verified_methods"] == 1 and review["status"] == "ok"
    assert review["bytes_scanned"] == len(_dex())
    (record,) = review["records"]
    assert record["target_index"] == 0 and record["dex_ordinal"] == 0
    assert record["also_in_fallback"] is False and record["instruction_count"] == 2
    assert record["code_item_offset"] == 224 and record["insns_offset"] == 240 and record["insns_bytes"] == 4
    assert record["dex_sha256"] == hashlib.sha256(_dex()).hexdigest()
    assert record["method_descriptor_sha256"] == hashlib.sha256(_SIGNATURE.encode()).hexdigest()
    assert record["insns_sha256"] == hashlib.sha256(bytes.fromhex("12100f00")).hexdigest()
    assert all(token not in json.dumps(stats) for token in ("demo", "work(", "$job", "Host.java"))


def test_distinct_anonymous_scopes_cannot_shadow_named_class_or_double_count(tmp_path: Path) -> None:
    top = """    /* JADX INFO: renamed from: demo.Host$job$1$2, reason: invalid class name */
    public static class AnonymousClass2 {
        public int work(int r1) {
            throw new UnsupportedOperationException("Method not decompiled: demo.Host.AnonymousClass2.work(int):int");
        }
    }
"""
    primary = _JAVA.replace("job", "other").replace("    public void start()", top + "    public void start()")
    primary = primary.replace("                    throw new", "                    // ignored: throw new")
    fallback = _EMPTY[:-2] + top.replace(
        'throw new UnsupportedOperationException("Method not decompiled: demo.Host.AnonymousClass2.work(int):int");',
        "int r0 = r1 + 1\n            return r0",
    ) + "}\n"
    stats, emitted = _observe(tmp_path, primary, fallback)
    assert emitted == {0: _SIGNATURE}
    assert stats["matched_methods"] == 1 and not stats["unresolved_methods"]
    assert not stats["dex_matched_methods"] and not stats["dex_instruction_count"]
    assert stats["dex_review"]["verified_methods"] == stats["dex_review"]["overlap_methods"] == 1
    assert stats["dex_review"]["records"][0]["also_in_fallback"] is True


@pytest.mark.parametrize(("generic", "expected"), [("<T>", 1), ("<T extends Number>", 0), ("", 0)])
def test_only_explicit_unbounded_type_variable_erases_to_object(
    tmp_path: Path, generic: str, expected: int,
) -> None:
    primary = """package demo;
public class Host {
    public int work(java.lang.Object r1) {
        throw new UnsupportedOperationException("Method not decompiled: demo.Host.work(java.lang.Object):int");
    }
}
"""
    fallback = "package demo;\npublic class Host" + generic + """ {
    public int work(T r1) {
        int r0 = 1
        return r0
    }
}
"""
    stats, emitted = _observe(tmp_path, primary, fallback)
    assert stats["matched_methods"] == expected
    assert stats["remaining_unverified_methods"] == 1 - expected and not emitted


@pytest.mark.parametrize(("token", "replacement"), [
    ("public int work(int", "public int work(long"),
    ("public int work(int", "public int other(int"),
    ("work(int):int", "work(long):int"),
    ("// from class: demo.Host$job$1", "// from class: demo.Other$job$1"),
    ("renamed from: demo.Host$job$1$2", "renamed from: demo.Host$other$1$2"),
    ("class AnonymousClass2", "class AnonymousClass3"),
    ("class AnonymousClass2", "class Other"),
])
def test_wrong_owner_overload_or_forged_stub_cannot_claim_real_dex_method(
    tmp_path: Path, token: str, replacement: str,
) -> None:
    stats, emitted = _observe(tmp_path, _JAVA.replace(token, replacement))
    assert stats["remaining_unverified_methods"] == 1 and stats["dex_matched_methods"] == 0
    assert stats["dex_review"]["records"] == [] and emitted == {}


@pytest.mark.parametrize("members", [
    (_dex(), _dex()),  # a duplicate class in a later DEX cancels an earlier match
    (_dex(), b"dex\n037\0"),  # an unreadable member cannot be used to exclude duplicates
    (_dex(owner_idx=1),),
    (_dex(code_off=0),),
    (_dex(ins=1),),
    (_dex(words=()),),
    (_dex(words=(0x001A,)),),  # incomplete const-string
    (_dex(words=(0x0228, 0x0013, 0x0001, 0x000F)),),  # branch into the middle of an instruction
    (_dex(words=(0x001A, 5, 0x000F)),),  # a literal decompiler stub inside genuine code
    (_dex(words=(0x002B, 4, 0, 0x000F)),),  # missing switch payload
    (_dex()[:-1] + b"\x01",),  # valid ZIP CRC, invalid internal DEX digest
])
def test_no_callback_for_incomplete_or_ambiguous_code(tmp_path: Path, members: tuple[bytes, ...]) -> None:
    apk, digest = _apk(tmp_path, *members)
    emitted: dict[int, str] = {}
    review = proof.verify_code(apk, [], digest, {0: _KEY}, emit=emitted.__setitem__)
    assert review["status"] in {"failed", "partial"} and review["reason_codes"]
    assert not emitted and not review["records"]


def test_exact_staged_identity_extra_dex_and_duplicate_target(tmp_path: Path) -> None:
    apk, digest = _apk(tmp_path, _dex())
    extra = tmp_path / "extra.dex"
    extra.write_bytes(_dex())
    unmatched = proof.verify_code(apk, [str(extra)], digest, {0: _KEY})
    assert unmatched["reason_codes"] == ["dex_input_identity_mismatch"]
    combined = jadx._staged_identity(apk, [str(extra)])
    duplicate = proof.verify_code(apk, [str(extra)], combined, {0: _KEY})
    assert "duplicate_dex_class" in duplicate["reason_codes"] and not duplicate["records"]
    repeated = proof.verify_code(apk, [], digest, {0: _KEY, 1: _KEY})
    assert "duplicate_target" in repeated["reason_codes"] and not repeated["records"]


def test_instruction_budget_refuses_partial_code_item(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk, digest = _apk(tmp_path, _dex())
    monkeypatch.setattr(proof, "_MAX_INSPECTED_BYTES", 3)
    review = proof.verify_code(apk, [], digest, {0: _KEY})
    assert review["reason_codes"] == ["dex_instruction_limit"] and not review["records"]


@pytest.mark.parametrize(("begin", "end"), [("/*", "*/"), ('String payload = """', '""";'), ("/* unclosed", "")])
def test_literal_or_comment_cannot_claim_real_dex_code(tmp_path: Path, begin: str, end: str) -> None:
    marker = next(line for line in _JAVA.splitlines() if "Method not decompiled:" in line)
    fake = _JAVA.replace(marker, f"                    {begin}\n{marker}\n                    {end}\n                    return 1;")
    gaps = jadx._JavaGaps()
    gaps.collect(fake, "sources/demo/Host.java")
    assert gaps.stubs == 0 and not gaps.targets and not gaps.inline_owners
    stats, emitted = _observe(tmp_path, fake)
    assert not emitted and not stats["dex_review"]["records"]


def test_real_stub_survives_identical_commented_copy_escaped_literals_and_crlf(tmp_path: Path) -> None:
    marker = next(line for line in _JAVA.splitlines() if "Method not decompiled:" in line)
    before = r'''    String text = "\" /*";
    char quote = '"';
    // /*
    /*
''' + marker + "\n    */\n"
    primary = _JAVA.replace("    public void start()", before + "    public void start()").replace("\n", "\r\n")
    gaps = jadx._JavaGaps()
    gaps.collect(primary, "sources/demo/Host.java")
    assert gaps.stubs == len(gaps.targets) == 1
    stats, emitted = _observe(tmp_path, primary)
    assert emitted == {0: _SIGNATURE}
    assert stats["dex_review"]["verified_methods"] == 1


def test_two_distinct_methods_sharing_code_cannot_be_reported_twice(tmp_path: Path) -> None:
    data = bytearray(_dex())
    data.extend(b"\0" * (-len(data) % 4))
    # Relocate the method table and append another public virtual method with the same code_off.
    struct.pack_into("<II", data, 88, 2, len(data))
    data.extend(struct.pack("<HHIHHI", 0, 0, 3, 0, 0, 5))
    struct.pack_into("<I", data, 112 + 5 * 4, len(data))
    data.extend(b"\x04also\0")
    data[211] = 2
    data[216:220] = bytes([1, 1, 0xE0, 1])
    struct.pack_into("<I", data, 32, len(data))
    struct.pack_into("<I", data, 104, len(data) - 200)
    data[12:32] = hashlib.sha1(data[32:], usedforsecurity=False).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    apk, digest = _apk(tmp_path, bytes(data))
    targets = {0: _KEY, 1: (_OWNER, "also", ("int",), "int")}
    for i, target in targets.items():
        assert proof.verify_code(apk, [], digest, {i: target})["status"] == "ok"
    emitted: dict[int, str] = {}
    review = proof.verify_code(apk, [], digest, targets, emit=emitted.__setitem__)
    assert "dex_code_overlap" in review["reason_codes"]
    assert review["status"] == "partial" and not emitted and not review["records"]
