"""Real isolated native execution and fail-closed selection of an optional build."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from fxapk.core.offline_review import emulate, runner
from fxapk.core.proctree import OwnedRun, run_owned
from fxapk.core.unicorn_runtime import (
    _protect_pin,
    _registered,
    _selection,
    configure_worker_env,
)
from tools.build_unicorn_windows import _prepare


def _child(code: str, env: dict[str, str]) -> OwnedRun:
    boot = "import sys; sys.path.insert(0, sys.argv[1])\n" + code
    return run_owned(
        [sys.executable, "-I", "-B", "-X", "faulthandler", "-c", boot,
         str(Path(__file__).resolve().parents[1])],
        timeout=45, env=env, max_stdout_bytes=65536, max_stderr_bytes=1024**2,
    )


def test_runtime_identity_requires_a_real_elf_execution(tmp_path: Path) -> None:
    env = runner._worker_env()
    env["LIBUNICORN_PATH"] = "untrusted-search-directory"
    configure_worker_env(env)
    assert "LIBUNICORN_PATH" not in env
    child = _child("""
import faulthandler, json
from fxapk.core.offline_review.emulate import _review_in_worker
from fxapk.core.unicorn_runtime import load_unicorn, runtime_identity
from tests.test_emulate_dynamic_elf import _so, CODE
uc = load_unicorn()
assert not runtime_identity(uc)["tcg_precommit_verified"]
result = _review_in_worker(_so(), {
    "format": "elf", "entry": CODE + 0x40,
    "vectors": [{"args": [1], "expected_return": 5}, {"args": [2], "expected_return": 5}],
})
assert faulthandler.is_enabled()
print(json.dumps(result))
""", env)
    # Keep the complete native diagnostic stream in both runs. On Windows the
    # upstream demand allocator may emit a handled first-chance exception.
    (tmp_path / "runtime.stderr.log").write_text(child.stderr, encoding="utf-8")
    assert child.returncode == 0 and not child.reason_codes, child.stderr
    assert child.ownership_complete and child.termination_complete
    result = json.loads(child.stdout)
    assert result["state"] == "ok" and result["relocations_applied"] == 3
    assert [r["returned"] and r["output_matches"] for r in result["vectors"]] == [True, True]
    identity = result["unicorn_runtime"]
    if _selection() is not None:
        assert identity == {"runtime": "windows_precommit", "tcg_precommit_verified": True}
        assert "access violation" not in child.stderr.lower(), child.stderr
    else:
        assert identity["runtime"] in {"default", "external"}
        assert identity["tcg_precommit_verified"] is False


def test_direct_review_preserves_the_selected_runtime() -> None:
    env = runner._worker_env()
    configure_worker_env(env)
    result = emulate.review(bytes.fromhex("c0035fd6"), {
        "format": "raw_aarch64", "entry": 0,
        "vectors": [{"args": [2], "expected_return": 2}, {"args": [3], "expected_return": 3}],
    })
    assert result["state"] == "ok"
    assert result["unicorn_runtime"]["tcg_precommit_verified"] is (_selection() is not None)


def test_standard_mode_uses_original_engine_even_with_explicit_pins() -> None:
    env = runner._worker_env()
    env.update(FXAPK_UNICORN_MODE="standard", FXAPK_UNICORN_DLL="unused", FXAPK_UNICORN_SHA256="unused")
    child = _child("""
import json
from fxapk.core.unicorn_runtime import _selection, load_unicorn, runtime_identity
assert _selection() is None
print(json.dumps(runtime_identity(load_unicorn())))
""", env)
    assert child.returncode == 0 and not child.reason_codes, child.stderr
    identity = json.loads(child.stdout)
    assert identity["tcg_precommit_verified"] is False
    assert identity["runtime"] in {"default", "external"}


def test_invalid_runtime_mode_cannot_silently_choose_a_library() -> None:
    env = runner._worker_env()
    env["FXAPK_UNICORN_MODE"] = "unset-by-typo"
    child = _child("from fxapk.core.unicorn_runtime import load_unicorn; load_unicorn()", env)
    assert child.returncode != 0 and "unicorn_runtime_mode_invalid" in child.stderr


def test_missing_install_and_incomplete_or_plaintext_registration_differ(tmp_path: Path) -> None:
    folder = tmp_path / "private"
    assert _registered(folder) is None
    (folder / "library").mkdir(parents=True)
    with pytest.raises(ValueError, match="unicorn_runtime_registration_invalid"):
        _registered(folder)
    (folder / "install.dpapi").write_bytes(b"a" * 64)
    with pytest.raises(ValueError, match="unicorn_runtime_(registration_invalid|platform_unsupported)"):
        _registered(folder)


def test_protected_pin_is_bound_to_its_install_directory(tmp_path: Path) -> None:
    folder, other = tmp_path / "first", tmp_path / "other"
    pin = b"e" * 64
    if sys.platform != "win32":
        with pytest.raises(ValueError, match="unicorn_runtime_platform_unsupported"):
            _protect_pin(pin, folder, seal=True)
        return
    record = _protect_pin(pin, folder, seal=True)
    assert record != pin
    for target in (folder, other):
        (target / "library").mkdir(parents=True)
        (target / "install.dpapi").write_bytes(record)
    assert _registered(folder) == (folder / "library" / "unicorn.dll", pin.decode())
    with pytest.raises(ValueError, match="unicorn_runtime_registration_invalid"):
        _registered(other)
    (folder / "install.dpapi").write_bytes(record[:-1])
    with pytest.raises(ValueError, match="unicorn_runtime_registration_invalid"):
        _registered(folder)


def test_missing_digest_never_falls_back_to_default_library() -> None:
    env = runner._worker_env()
    env["FXAPK_UNICORN_DLL"] = "untrusted"
    child = _child("from fxapk.core.unicorn_runtime import load_unicorn; load_unicorn()", env)
    assert child.returncode != 0 and "unicorn_runtime_selection_invalid" in child.stderr


def test_worker_cannot_relabel_a_preloaded_standard_binding() -> None:
    import importlib.util

    if importlib.util.find_spec("unicorn") is None:
        pytest.skip("optional review dependencies unavailable")
    env = runner._worker_env()
    configure_worker_env(env)
    child = _child("""
import unicorn
from fxapk.core.unicorn_runtime import _selection, load_unicorn
assert load_unicorn() is unicorn and _selection() is None
print("standard-binding-preserved")
""", env)
    if _selection() is None:
        assert child.returncode == 0 and "standard-binding-preserved" in child.stdout
    else:
        assert child.returncode != 0 and "unicorn_runtime_loaded_mismatch" in child.stderr


@pytest.mark.parametrize("reason", ["path_invalid", "digest_mismatch", "marker_missing"])
def test_reject_untrusted_runtime_before_import(tmp_path: Path, reason: str) -> None:
    folder = tmp_path / "runtime"
    folder.mkdir()
    library = folder / "unicorn.dll"
    data = b"not an executable"
    library.write_bytes(data)
    if reason == "path_invalid":
        (folder / "extra.dll").write_bytes(data)
    env = runner._worker_env()
    env["FXAPK_UNICORN_DLL"] = str(library)
    env["FXAPK_UNICORN_SHA256"] = (
        "a" * 64 if reason == "digest_mismatch" else hashlib.sha256(data).hexdigest()
    )
    child = _child("from fxapk.core.unicorn_runtime import load_unicorn; load_unicorn()", env)
    assert child.returncode != 0
    if sys.platform == "win32" and sys.maxsize > 2**32:
        assert f"unicorn_runtime_{reason}" in child.stderr, child.stderr
    else:
        assert "unicorn_runtime_platform_unsupported" in child.stderr


def test_build_rejects_changed_sdist_before_extracting(tmp_path: Path) -> None:
    archive = tmp_path / "unicorn-2.1.4.tar.gz"
    archive.write_bytes(bytes(2900334))
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        _prepare(archive, tmp_path)
    assert list(tmp_path.iterdir()) == [archive]
