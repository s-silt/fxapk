"""Case-sensitive identity checks on hash-bound inert ZIP members (no extraction)."""
from __future__ import annotations

import hashlib
import io
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast
from zipfile import ZipFile

import pytest

from fxapk.core.appframework import read_static_markers

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext


def _fixture(names: list[str]) -> bytes:
    stream = io.BytesIO()
    with ZipFile(stream, "w") as archive:
        seen: set[str] = set()
        for ix, name in enumerate(names):
            value = b"" if name.endswith("/") else bytes([ix])
            if name in seen:
                with pytest.warns(UserWarning, match="Duplicate name"):
                    archive.writestr(name, value)
            else:
                archive.writestr(name, value)
            seen.add(name)
    return stream.getvalue()


def _read(tmp_path: Path, raw: bytes, *names: str) -> dict[str, tuple[bytes | None, str]]:
    apk = tmp_path / "inert.apk"
    apk.write_bytes(raw)
    ctx = SimpleNamespace(apk_path=str(apk), sample_sha256=hashlib.sha256(raw).hexdigest())
    return read_static_markers(cast("AnalysisContext", ctx), dict.fromkeys(names, 32))


def test_signed_block_layout_keeps_unrelated_metadata_and_case_distinct(tmp_path: Path) -> None:
    # A structural signing-block envelope, NOT a signature-verification fixture.
    names = ["assets/A", "assets/a", "META-INF/LICENSE", "META-INF/LICENSE", "assets/", "assets/"]
    raw = _fixture(names)
    with ZipFile(io.BytesIO(raw)) as archive:
        central = archive.start_dir
    eocd = raw.rindex(b"PK\x05\x06")
    block = struct.pack("<QQ", 24, 24) + b"APK Sig Block 42"
    shifted = bytearray(raw[:central] + block + raw[central:])
    struct.pack_into("<I", shifted, eocd + len(block) + 16, central + len(block))
    assert _read(tmp_path, bytes(shifted), "assets/A", "assets/a", "META-INF/LICENSE") == {
        "assets/A": (b"\x00", "parsed"), "assets/a": (b"\x01", "parsed"),
        "META-INF/LICENSE": (None, "ambiguous"),
    }


@pytest.mark.parametrize("target", ["classes.dex", "resources.arsc", "AndroidManifest.xml", "assets/item"])
def test_duplicate_requested_member_only_blocks_itself(tmp_path: Path, target: str) -> None:
    assert _read(tmp_path, _fixture([target, target, "res/other"]), target, "res/other") == {
        target: (None, "ambiguous"), "res/other": (b"\x02", "parsed"),
    }


@pytest.mark.parametrize("spelling", ["assets//data", "assets/./data", "assets/tmp/../data",
                                      r"assets\data", "/assets/data", "assets/data\x00suffix"])
def test_aliases_never_substitute_for_canonical_target(tmp_path: Path, spelling: str) -> None:
    target = "assets/data"
    # Preserve the raw directory spelling on Windows too: the ZIP writer
    # normalizes a backslash and would silently truncate a NUL suffix.
    placeholder = spelling.replace("\\", "!").replace("\x00", "~")
    raw = _fixture([target, "assets/Data", placeholder]).replace(placeholder.encode(), spelling.encode())
    assert _read(tmp_path, raw, target, "assets/Data") == {
        target: (None, "ambiguous"), "assets/Data": (b"\x01", "parsed"),
    }


@pytest.mark.parametrize("reverse", [False, True])
def test_explicit_directory_conflict_preserves_distinct_siblings(tmp_path: Path, reverse: bool) -> None:
    names = ["res/", "res/a/", "res/a", "res/a/b", "res/a/b/c/", "res/a!", "res/A"]
    if reverse:
        names.reverse()
    assert _read(tmp_path, _fixture(names), "res/a", "res/a/b", "res/a!", "res/A") == {
        "res/a": (None, "ambiguous"), "res/a/b": (None, "ambiguous"),
        "res/a!": (bytes([names.index("res/a!")]), "parsed"),
        "res/A": (bytes([names.index("res/A")]), "parsed"),
    }


def test_file_directory_collision_does_not_hide_sibling(tmp_path: Path) -> None:
    names = ["assets/p", "assets/p/page", "assets/p!"]
    assert _read(tmp_path, _fixture(names), *names) == {
        "assets/p": (None, "ambiguous"), "assets/p/page": (None, "ambiguous"),
        "assets/p!": (b"\x02", "parsed"),
    }
