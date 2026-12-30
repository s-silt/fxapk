from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from tools import audit_lock


ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = json.loads((ROOT / "tests/fixtures/forensic_lock_advisories.json").read_text(encoding="utf-8"))


def install(site: Path, name: str, version: str) -> None:
    info = site / f"{name.replace('-', '_')}-{version}.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="utf-8")


def test_snapshot_identifies_all_three_previously_locked_versions() -> None:
    rows = SNAPSHOT["dependencies"]
    pins = {row["name"]: row["version"] for row in rows}
    result = audit_lock.verify_report(pins, SNAPSHOT)
    assert result["raw_findings"] == 7
    assert len(result["findings"]) == 5
    assert {row["package"] for row in result["findings"]} == {"certifi", "cryptography", "urllib3"}


@pytest.mark.parametrize("package", ["certifi", "cryptography", "urllib3"])
def test_replaying_each_previous_pin_restores_its_findings(package: str) -> None:
    pins, _ = audit_lock.read_lock(ROOT / "requirements.lock")
    known = {(row["name"], row["version"]): row["vulns"] for row in SNAPSHOT["dependencies"]}

    def replay() -> list[str]:
        rows = [
            {"name": name, "version": version, "vulns": known.get((name, version), [])}
            for name, version in pins.items()
        ]
        result = audit_lock.verify_report(pins, {"dependencies": rows})
        return sorted({entry["package"] for entry in result["findings"]})

    assert replay() == []
    pins[package] = next(version for name, version in known if name == package)
    assert replay() == [package]


def test_alias_bridge_is_one_finding_per_package() -> None:
    vulns = [
        {"id": "A", "aliases": ["B"]},
        {"id": "D", "aliases": ["C"]},
        {"id": "B", "aliases": ["C"]},
    ]
    rows = [{"name": name, "version": "1.0", "vulns": vulns} for name in ("one", "two")]
    result = audit_lock.verify_report({"one": "1.0", "two": "1.0"}, {"dependencies": rows})
    assert result["findings"] == [
        {"package": name, "ids": ["A", "B", "C", "D"]} for name in ("one", "two")
    ]


@pytest.mark.parametrize("kind", ["empty", "skipped", "missing", "different", "duplicate", "malformed", "extra"])
def test_incomplete_or_wrong_audit_never_passes(kind: str) -> None:
    row = {"name": "one", "version": "1.0", "vulns": []}
    second = {"name": "two", "version": "2.0", "vulns": []}
    rows = {
        "empty": [],
        "skipped": [row, {**second, "skip_reason": "unavailable"}],
        "missing": [row],
        "different": [row, {**second, "version": "3.0"}],
        "duplicate": [row, second, row],
        "malformed": [row, {**second, "vulns": [{}]}],
        "extra": [row, second, {**row, "name": "other"}],
    }[kind]
    with pytest.raises(audit_lock.AuditError):
        audit_lock.verify_report({"one": "1.0", "two": "2.0"}, {"dependencies": rows})


def test_lock_marker_selection_and_installation(tmp_path: Path) -> None:
    lock = tmp_path / "requirements.lock"
    lock.write_text('Demo_Pkg==1.0\nexcluded==9 ; python_version < "3.0"\n', encoding="utf-8")
    site = tmp_path / "site"
    site.mkdir()
    pins, excluded = audit_lock.read_lock(lock)
    assert pins == {"demo-pkg": "1.0"} and excluded == ["excluded"]
    with pytest.raises(audit_lock.AuditError, match="SITE_INVALID"):
        audit_lock.check_installed(tmp_path / "absent", pins)
    with pytest.raises(audit_lock.AuditError, match="SITE_EMPTY"):
        audit_lock.check_installed(site, pins)
    install(site, "pip", "1.0")
    with pytest.raises(audit_lock.AuditError, match="MISSING"):
        audit_lock.check_installed(site, pins)
    install(site, "demo_pkg", "1.0")
    audit_lock.check_installed(site, pins)
    with pytest.raises(audit_lock.AuditError, match="VERSION"):
        audit_lock.check_installed(site, {"demo-pkg": "0.9"})
    install(site, "other", "2.0")
    with pytest.raises(audit_lock.AuditError, match="UNEXPECTED"):
        audit_lock.check_installed(site, pins)


def test_site_refresh_sees_new_distribution_even_if_timestamp_unchanged(tmp_path: Path) -> None:
    import os

    install(tmp_path, "demo", "1.0")
    before = tmp_path.stat()
    audit_lock.check_installed(tmp_path, {"demo": "1.0"})
    install(tmp_path, "unexpected", "2.0")
    os.utime(tmp_path, ns=(before.st_atime_ns, before.st_mtime_ns))
    with pytest.raises(audit_lock.AuditError, match="UNEXPECTED"):
        audit_lock.check_installed(tmp_path, {"demo": "1.0"})


@pytest.mark.parametrize("text", ["", "# empty", "pkg>=1", "pkg==1.*", "foo_bar==1\nfoo-bar==1",
                                   "foo[bar]==1", "dep==2 ; python_version < '2'"])
def test_bad_lock_rejected(tmp_path: Path, text: str) -> None:
    lock = tmp_path / "test.lock"
    lock.write_text(text, encoding="utf-8")
    with pytest.raises(audit_lock.AuditError):
        audit_lock.read_lock(lock)


def test_root_lock_coverage_follows_packaging_markers() -> None:
    path = ROOT / "requirements.lock"
    pins, skipped = audit_lock.read_lock(path)
    expected = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        req = Requirement(line)
        if not req.marker or req.marker.evaluate():
            expected[canonicalize_name(req.name)] = next(iter(req.specifier)).version
    assert pins == expected
    assert ("win32-setctime" in skipped) == (sys.platform != "win32")
    assert ("backports-zstd" in skipped) == (sys.version_info >= (3, 14))


@pytest.mark.parametrize(("code", "body", "stderr", "reason"), [
    (0, "clean", "", "AUDIT_COMPLETED"),
    (1, "hit", "", "AUDIT_FINDINGS"),
    (0, "hit", "", "AUDIT_FINDINGS"),
    (1, "", "requests.exceptions.ConnectionError: failed", "AUDIT_SERVICE_ERROR"),
    (2, "", "usage: pip-audit", "AUDIT_TOOL_ERROR"),
    (1, "clean", "", "AUDIT_TOOL_ERROR"),
    (0, "", "", "AUDIT_REPORT_INVALID"),
])
def test_runtime_exit_and_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    code: int, body: str, stderr: str, reason: str,
) -> None:
    lock = tmp_path / "test.lock"
    lock.write_text('one==1.0\nunused==2.0 ; python_version < "3.0"\n', encoding="utf-8")
    install(tmp_path, "one", "1.0")

    def invoke(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert cmd[:3] == [sys.executable, "-m", "pip_audit"]
        assert "--strict" in cmd and "--disable-pip" in cmd
        assert Path(cmd[cmd.index("-r") + 1]).read_text().splitlines() == ["one==1.0"]
        assert 0 < float(str(kwargs["timeout"])) <= 180
        vulns = [{"id": "TEST-1", "aliases": []}] if body == "hit" else []
        data = {"dependencies": [{"name": "one", "version": "1.0", "vulns": vulns}]}
        return subprocess.CompletedProcess(cmd, code, json.dumps(data) if body else "", stderr)

    monkeypatch.setattr(subprocess, "run", invoke)
    result = audit_lock.main(tmp_path, lock)
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["reason"] == reason
    assert receipt["excluded"] == ["unused"]
    assert (result == 0) == (reason == "AUDIT_COMPLETED")


def test_ci_does_not_replace_regular_audit_or_mix_in_asc() -> None:
    import yaml

    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    normal, locked = (jobs[key] for key in ("audit", "audit-locked"))
    assert "python tools/audit_retry.py" in str(normal["steps"])
    assert not locked.get("continue-on-error")
    commands = "\n".join(step.get("run", "") for step in locked["steps"])
    assert "install -r requirements.lock" in commands
    assert "install --no-deps ." in commands and "pip check" in commands
    assert "python -m tools.audit_lock" in commands and "plugins/fxapk-asc" not in commands
    assert "|| true" not in commands and not any(step.get("continue-on-error") for step in locked["steps"])
