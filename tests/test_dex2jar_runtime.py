"""Classpath integrity checks using only disposable directories and local tools."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from fxapk.core.dex2jar_runtime import _verified, _venv_root, configure_worker_env, dex2jar_jars


def test_venv_discovery_returns_only_pinned_absolute_members() -> None:
    override = os.environ.get("FXAPK_DEX2JAR_HOME")
    root = _venv_root() if override is None else Path(override)
    if root is None or not root.exists():
        assert dex2jar_jars() == ()
        return
    expected = tuple(str(path) for path in sorted((root / "lib").glob("*.jar")))
    assert len(expected) == 16 and dex2jar_jars() == expected
    assert all(Path(path).is_absolute() and os.pathsep not in path for path in expected)


def test_invalid_explicit_root_never_falls_back_to_an_installed_copy(tmp_path: Path) -> None:
    env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR", "TEMP", "TMP") if key in os.environ}
    env["FXAPK_DEX2JAR_HOME"] = str(tmp_path)
    cmd = [
        sys.executable, "-I", "-B", "-c",
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "from fxapk.core.dex2jar_runtime import dex2jar_jars; "
        "assert dex2jar_jars() == ()",
        str(Path(__file__).resolve().parents[1]),
    ]
    subprocess.run(cmd, check=True, timeout=20, env=env)


def test_worker_environment_does_not_inherit_classpath() -> None:
    env = {"FXAPK_DEX2JAR_HOME": "obsolete"}
    configure_worker_env(env)
    assert env.get("FXAPK_DEX2JAR_HOME") == os.environ.get("FXAPK_DEX2JAR_HOME")
    assert set(env) <= {"FXAPK_DEX2JAR_HOME"}


@pytest.mark.parametrize("relative", ["lib", "folder/../lib"])
def test_non_absolute_roots_are_forbidden(relative: str) -> None:
    with pytest.raises(ValueError, match="dex2jar_untrusted_root"):
        _verified(Path(relative))


def test_classpath_separator_is_never_accepted(tmp_path: Path) -> None:
    folder = tmp_path / ("one" + os.pathsep + "two")
    (folder / "lib").mkdir(parents=True)
    with pytest.raises(ValueError, match="dex2jar_untrusted_root"):
        _verified(folder)


def test_equal_count_without_pinned_contents_is_rejected(tmp_path: Path) -> None:
    lib = tmp_path / "lib"
    lib.mkdir()
    for index in range(16):
        (lib / f"fixture-{index}.jar").write_bytes(b"untrusted")
    with pytest.raises(ValueError, match="dex2jar_distribution_mismatch"):
        _verified(tmp_path)
    (lib / "extra.jar").write_bytes(b"untrusted")
    (lib / "extra2.jar").write_bytes(b"untrusted")
    with pytest.raises(ValueError, match="dex2jar_unexpected_entries"):
        _verified(tmp_path)


def test_linked_jar_is_rejected_before_hashing(tmp_path: Path) -> None:
    source = tmp_path / "ordinary"
    source.write_bytes(b"untrusted")
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "fixture.jar").hardlink_to(source)
    with pytest.raises(ValueError, match="dex2jar_invalid_member"):
        _verified(tmp_path)
