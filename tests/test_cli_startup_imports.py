"""Fresh-process import contracts, not machine-dependent timing thresholds."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = r'''
import importlib.abc
import importlib.metadata
import runpy
import sys
from types import SimpleNamespace

class NoHTTPImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "fxapk.config.fetch" or fullname.split(".")[0] == "requests":
            raise AssertionError("HTTP implementation imported during lightweight CLI startup")

# Synthetic inert plugin: any load during a core invocation is a contract violation.
selected = []
loaded = []
def trap_load():
    loaded.append("flutter")
    raise AssertionError("unrelated plugin entry point loaded")
class Entries:
    def select(self, **kwargs):
        selected.append(kwargs.get("group"))
        return [SimpleNamespace(
            name="flutter", value="fxapk_flutter.plugin:plugin_factory",
            dist=SimpleNamespace(metadata={"Name": "fxapk-flutter"}), load=trap_load,
        )]
importlib.metadata.entry_points = lambda: Entries()
sys.meta_path.insert(0, NoHTTPImports())
args = sys.argv[1:]
if not args:
    import fxapk.cli
else:
    sys.argv = ["fxapk", *args]
    try:
        runpy.run_module("fxapk.cli", run_name="__main__")
    except SystemExit as exc:
        assert exc.code in (None, 0)
assert selected == [] and loaded == []
assert "requests" not in sys.modules
assert "fxapk.config.fetch" not in sys.modules
heavy = sorted(m for m in sys.modules if m.split(".")[0] == "androguard" or m.startswith("fxapk.analyzers."))
assert not heavy, heavy
'''


def _runtime_env() -> dict[str, str]:
    # Only inherit platform runtime settings, not integration credentials or Python overrides.
    runtime_names = {
        "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC",
        "PATHEXT", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
        "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "VIRTUAL_ENV",
    }
    env = {name: value for name, value in os.environ.items() if name.upper() in runtime_names}
    # Pin both ends of this test-owned pipe, independently of the host locale.
    env["PYTHONIOENCODING"] = "utf-8:strict"
    return env


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", _SCRIPT, *args], cwd=_ROOT, env=_runtime_env(),
        input="", capture_output=True, text=True, encoding="utf-8", timeout=30,
    )


@pytest.mark.parametrize("args", [
    [], ["--version"], ["leak-scan", "--diff", "-"],
    ["digest", "--help"], ["letters", "--help"], ["corpus", "--help"], ["case", "--help"],
])
def test_lightweight_cli_does_not_load_http_implementation(args: list[str]) -> None:
    result = _run(args)
    assert result.returncode == 0, result.stderr


def _synthetic_report(tmp_path: Path) -> Path:
    report = tmp_path / "report.json"
    report.write_text(json.dumps({
        "analysis_status": "complete", "completeness": 1.0,
        "critical_failures": [], "leads": [],
        "package": "test.synthetic.startup", "source": "https://startup.synthetic.test/",
    }), encoding="utf-8")
    return report


@pytest.mark.parametrize("command", ["digest", "letters", "corpus-ls", "case-status"])
def test_successful_core_commands_stay_lightweight(command: str, tmp_path: Path) -> None:
    report = _synthetic_report(tmp_path)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    letters_out = tmp_path / "letters-out"
    args = {
        "digest": ["digest", str(report)],
        "letters": ["letters", str(report), "--out", str(letters_out)],
        "corpus-ls": ["corpus", "ls", "--corpus", str(corpus)],
        "case-status": ["case", "status", str(report), "--json"],
    }[command]

    result = _run(args)

    # Failure text only carries the subprocess stderr for this synthetic fixture, never report values.
    assert result.returncode == 0, result.stderr
    if command == "digest":
        assert json.loads(result.stdout)["integrity"]["analysis_status"] == "complete"
    elif command == "corpus-ls":
        assert json.loads(result.stdout[result.stdout.index("{"):]) == {"count": 0, "samples": []}
    elif command == "case-status":
        assert set(json.loads(result.stdout)) >= {"package_integrity", "analysis", "closure", "review"}


def test_origin_ip_validation_still_delegates_to_shared_policy(monkeypatch) -> None:
    import fxapk.config.fetch as fetch
    from fxapk.core.origin_check import _public_ip

    seen = []

    def reject(address):
        seen.append(str(address))
        return True

    monkeypatch.setattr(fetch, "_ip_is_blocked", reject)
    with pytest.raises(ValueError, match="not a public Internet address"):
        _public_ip("192.0.2.1")
    assert seen == ["192.0.2.1"]
