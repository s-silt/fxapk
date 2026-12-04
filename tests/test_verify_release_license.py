"""Exercise the license verifier through the same command used by rehearsal CI."""

from __future__ import annotations

import gzip
import io
import subprocess
import sys
import tarfile
import tomllib
import warnings
from pathlib import Path
from zipfile import ZipFile

import pytest

from tools import verify_release_license
from tools.release_preflight import PROJECTS, archive_names, projects

ROOT = Path(__file__).resolve().parents[1]
METADATA = b"Metadata-Version: 2.4\nLicense-Expression: MIT\nLicense-File: LICENSE\n\n"
CORE = archive_names(projects(ROOT)[0])
CORE_WHEEL = next(name for name in CORE if name.endswith(".whl"))
CORE_SDIST = next(name for name in CORE if name.endswith(".tar.gz"))


def _write_archive(path: Path, metadata: bytes, license_bytes: bytes | None, *, duplicate: bool = False) -> None:
    if path.suffix == ".whl":
        prefix = path.name.removesuffix("-py3-none-any.whl") + ".dist-info"
        with ZipFile(path, "w") as archive:
            archive.writestr(f"{prefix}/METADATA", metadata)
            if license_bytes is not None:
                name = f"{prefix}/licenses/LICENSE"
                archive.writestr(name, license_bytes)
                if duplicate:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore", UserWarning)
                        archive.writestr(name, license_bytes)
    else:
        prefix = path.name.removesuffix(".tar.gz")
        with tarfile.open(path, "w:gz") as archive:
            members = [(f"{prefix}/PKG-INFO", metadata)]
            if license_bytes is not None:
                members.append((f"{prefix}/LICENSE", license_bytes))
                if duplicate:
                    members.append(members[-1])
            for name, data in members:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))


@pytest.fixture
def archives(tmp_path: Path) -> Path:
    for project_path, project in zip(PROJECTS, projects(ROOT), strict=True):
        license_bytes = (ROOT / project_path).with_name("LICENSE").read_bytes()
        for name in archive_names(project):
            _write_archive(tmp_path / name, METADATA, license_bytes)
    return tmp_path


def _verify(archives: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "tools.verify_release_license", "--archives", str(archives)],
        cwd=ROOT, check=False, capture_output=True, text=True, timeout=30,
    )


def test_accepts_all_sixteen_archives(archives: Path) -> None:
    assert len(PROJECTS) == 8
    assert len(list(archives.iterdir())) == 16
    result = _verify(archives)
    assert result.returncode == 0, result.stderr
    assert "release license check OK:" in result.stdout


def test_all_eight_projects_align_pep639_and_license_files() -> None:
    assert len(PROJECTS) == 8
    for project_path in PROJECTS:
        pyproject_file = ROOT / project_path
        data = tomllib.loads(pyproject_file.read_text(encoding="utf-8"))
        assert "setuptools>=77.0.3" in data["build-system"]["requires"], project_path
        project = data["project"]
        assert project["license"] == "MIT", project_path
        assert project["license-files"] == ["LICENSE"], project_path
        assert pyproject_file.with_name("LICENSE").is_file(), project_path


@pytest.mark.parametrize(
    "project_path",
    [
        "plugins/fxapk-hermes/pyproject.toml",
        "plugins/fxapk-mcp/pyproject.toml",
        "plugins/fxapk-ebpf/pyproject.toml",
    ],
)
@pytest.mark.parametrize("suffix", [".whl", ".tar.gz"])
@pytest.mark.parametrize("defect", ["missing", "no-expression"])
def test_rejects_missing_or_defective_hermes_and_mcp_archives(
    archives: Path, project_path: str, suffix: str, defect: str,
) -> None:
    index = PROJECTS.index(project_path)
    name = next(n for n in archive_names(projects(ROOT)[index]) if n.endswith(suffix))
    target = archives / name
    if defect == "missing":
        target.unlink()
    else:
        source = (ROOT / project_path).with_name("LICENSE").read_bytes()
        _write_archive(target, METADATA.replace(b"License-Expression: MIT\n", b""), source)
    result = _verify(archives)
    assert result.returncode == 1
    assert name in result.stderr
    assert not result.stdout


@pytest.mark.parametrize("name", [CORE_WHEEL, CORE_SDIST])
@pytest.mark.parametrize(
    ("defect", "diagnostic"),
    [
        ("legacy-version", "one supported Metadata-Version"),
        ("duplicate-version", "one supported Metadata-Version"),
        ("invalid-version", "one supported Metadata-Version"),
        ("legacy-license-field", "legacy License field"),
        ("oversized-metadata", "member exceeds"),
        ("no-expression", "exactly one License-Expression: MIT"),
        ("duplicate-header", "exactly one License-File: LICENSE"),
        ("missing-license", "expected one regular"),
        ("duplicate-license", "expected one regular"),
        ("same-size-different-license", "LICENSE bytes differ"),
    ],
)
def test_rejects_defective_archive(archives: Path, name: str, defect: str, diagnostic: str) -> None:
    metadata = METADATA
    source = (ROOT / "LICENSE").read_bytes()
    license_bytes: bytes | None = source
    if defect == "legacy-version":
        metadata = metadata.replace(b"2.4", b"2.3")
    elif defect == "duplicate-version":
        metadata = b"Metadata-Version: 2.4\n" + metadata
    elif defect == "invalid-version":
        metadata = metadata.replace(b"2.4", b"2.invalid")
    elif defect == "legacy-license-field":
        metadata = b"License: MIT\n" + metadata
    elif defect == "oversized-metadata":
        metadata += b"x" * (256 * 1024)
    elif defect == "no-expression":
        metadata = metadata.replace(b"License-Expression: MIT\n", b"")
    elif defect == "duplicate-header":
        metadata = metadata.replace(b"\n\n", b"\nLicense-File: LICENSE\n\n")
    elif defect == "missing-license":
        license_bytes = None
    elif defect == "same-size-different-license":
        license_bytes = bytes([source[0] ^ 1]) + source[1:]
    _write_archive(archives / name, metadata, license_bytes, duplicate=defect == "duplicate-license")
    result = _verify(archives)
    assert result.returncode == 1
    assert name in result.stderr
    assert diagnostic in result.stderr
    assert not result.stdout


def test_rejects_missing_last_plugin_sdist(archives: Path) -> None:
    name = next(name for name in archive_names(projects(ROOT)[-1]) if name.endswith(".tar.gz"))
    (archives / name).unlink()
    result = _verify(archives)
    assert result.returncode == 1
    assert name in result.stderr


@pytest.mark.parametrize("name", [CORE_WHEEL, CORE_SDIST])
def test_rejects_archive_member_count_over_budget(
    archives: Path, monkeypatch: pytest.MonkeyPatch, name: str,
) -> None:
    monkeypatch.setattr(verify_release_license, "MAX_MEMBERS", 1)
    reader = verify_release_license.wheel_contents if name.endswith(".whl") else verify_release_license.sdist_contents
    with pytest.raises(ValueError, match="member count budget"):
        reader(archives / name)


def test_caps_tar_decompression_before_reading_more_members(
    archives: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(verify_release_license, "MAX_TAR_BYTES", 1024)
    with pytest.raises(ValueError, match="decompression budget"):
        verify_release_license.sdist_contents(archives / CORE_SDIST)


def test_tar_budget_rejects_cumulative_overrun_after_exact_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Every request fits the original budget. Only the total crosses it.
    monkeypatch.setattr(verify_release_license, "MAX_TAR_BYTES", 6)
    with gzip.GzipFile(fileobj=io.BytesIO(gzip.compress(b"abcdefgh"))) as stream:
        reader = verify_release_license._TarBudget(stream)
        assert reader.read(3) == b"abc"
        assert reader.read(3) == b"def"
        with pytest.raises(ValueError, match="decompression budget"):
            reader.read(2)


@pytest.mark.parametrize(
    ("raw_name", "is_dir", "orig_name", "required_root"),
    [
        ("pkg-1.0.0/PKG-INFO", False, None, "pkg-1.0.0"),
        ("pkg-1.0.0/src/pkg/", True, None, "pkg-1.0.0"),
        ("pkg-1.0.0.dist-info/METADATA", False, "pkg-1.0.0.dist-info/METADATA", None),
        ("pkg/sub/", True, "pkg/sub/", None),
    ],
)
def test_accepts_canonical_member_names(
    raw_name: str, is_dir: bool, orig_name: str | None, required_root: str | None,
) -> None:
    assert (
        verify_release_license._validate_member_name(
            raw_name,
            is_dir=is_dir,
            orig_name=orig_name,
            required_root=required_root,
        )
        == raw_name
    )


@pytest.mark.parametrize(
    ("raw_name", "is_dir", "orig_name", "required_root"),
    [
        ("", False, None, None),
        ("pkg/bad\x00name", False, None, None),
        ("pkg\\PKG-INFO", False, None, None),
        ("/pkg/PKG-INFO", False, None, None),
        ("C:pkg/PKG-INFO", False, None, None),
        ("pkg:alt/PKG-INFO", False, None, None),
        ("pkg//PKG-INFO", False, None, None),
        ("pkg/sub//", True, None, None),
        ("pkg/./PKG-INFO", False, None, None),
        ("pkg/../PKG-INFO", False, None, None),
        ("pkg/PKG-INFO/", False, None, None),
        ("pkg/PKG-INFO.", False, None, None),
        ("pkg/PKG-INFO ", False, None, None),
        ("pkg ./PKG-INFO", False, None, None),
        ("pkg./PKG-INFO", False, None, None),
        ("pkg/PKG-INFO", False, "pkg\\PKG-INFO", None),
        ("other-1.0.0/PKG-INFO", False, None, "pkg-1.0.0"),
    ],
)
def test_rejects_noncanonical_member_names(
    raw_name: str, is_dir: bool, orig_name: str | None, required_root: str | None,
) -> None:
    with pytest.raises(ValueError):
        verify_release_license._validate_member_name(
            raw_name,
            is_dir=is_dir,
            orig_name=orig_name,
            required_root=required_root,
        )


def test_sdist_rejects_invalid_member_name_before_filtering(monkeypatch: pytest.MonkeyPatch) -> None:
    class _StubMember:
        name = "../outside"
        size = 0

        def issym(self) -> bool:
            return False

        def islnk(self) -> bool:
            return False

        def isdir(self) -> bool:
            return False

        def isreg(self) -> bool:
            raise AssertionError("name validation must run before filtering")

    class _StubArchive:
        def __enter__(self) -> _StubArchive:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def __iter__(self):
            yield _StubMember()

    monkeypatch.setattr(verify_release_license.gzip, "open", lambda *_, **__: io.BytesIO(b""))
    monkeypatch.setattr(verify_release_license.tarfile, "open", lambda *_, **__: _StubArchive())

    with pytest.raises(ValueError, match="non-canonical"):
        verify_release_license.sdist_contents(Path("pkg-1.0.0.tar.gz"))



@pytest.mark.parametrize("link_type", [tarfile.SYMTYPE, tarfile.LNKTYPE])
def test_sdist_rejects_link_members_before_filtering(
    monkeypatch: pytest.MonkeyPatch, link_type: bytes,
) -> None:
    member = tarfile.TarInfo("pkg-1.0.0/extra.txt")
    member.type = link_type
    member.linkname = "LICENSE"

    class _StubArchive:
        def __enter__(self) -> _StubArchive:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def __iter__(self):
            yield member

        def extractfile(self, _: tarfile.TarInfo) -> None:
            raise AssertionError("link member must be rejected before extraction")

    monkeypatch.setattr(verify_release_license.gzip, "open", lambda *_, **__: io.BytesIO(b""))
    monkeypatch.setattr(verify_release_license.tarfile, "open", lambda *_, **__: _StubArchive())

    with pytest.raises(ValueError, match="link member"):
        verify_release_license.sdist_contents(Path("pkg-1.0.0.tar.gz"))

def test_wheel_rejects_altered_or_case_ambiguous_member_names(monkeypatch: pytest.MonkeyPatch) -> None:
    class _StubZipInfo:
        def __init__(self, filename: str, orig_filename: str) -> None:
            self.filename = filename
            self.orig_filename = orig_filename
            self.external_attr = 0
            self.file_size = 0

        def is_dir(self) -> bool:
            return self.filename.endswith("/")

    class _StubZip:
        entries: list[_StubZipInfo] = []

        def __init__(self, *_: object) -> None:
            pass

        def __enter__(self) -> _StubZip:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def infolist(self) -> list[_StubZipInfo]:
            return self.entries

        def open(self, *_: object) -> io.BytesIO:
            raise AssertionError("name validation must run before opening members")

    monkeypatch.setattr(verify_release_license.zipfile, "ZipFile", _StubZip)

    _StubZip.entries = [_StubZipInfo("pkg-1.0.0.dist-info/METADATA", "pkg-1.0.0.dist-info\\METADATA")]
    with pytest.raises(ValueError, match="non-canonical"):
        verify_release_license.wheel_contents(Path("pkg-1.0.0-py3-none-any.whl"))

    _StubZip.entries = [
        _StubZipInfo("pkg-1.0.0.dist-info/METADATA", "pkg-1.0.0.dist-info/METADATA"),
        _StubZipInfo("pkg-1.0.0.dist-info/metadata", "pkg-1.0.0.dist-info/metadata"),
    ]
    with pytest.raises(ValueError, match="ambiguous"):
        verify_release_license.wheel_contents(Path("pkg-1.0.0-py3-none-any.whl"))
