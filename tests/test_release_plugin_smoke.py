"""Offline checks of the installed-wheel smoke test's failure contracts."""
from __future__ import annotations

import json
import subprocess
from importlib.metadata import Distribution, EntryPoint, PackageNotFoundError
from pathlib import Path
from types import SimpleNamespace

import pytest

from tools import release_plugin_smoke as smoke

# Independent literals: an accidental change in the checker must not update its fixtures.
ENTRIES = {
    "android_ui": ("fxapk-android-ui", "fxapk_android_ui.plugin:plugin_factory"),
    "ebpf": ("fxapk-ebpf", "fxapk_ebpf.plugin:load_plugin"),
    "flutter": ("fxapk-flutter", "fxapk_flutter.plugin:plugin_factory"),
    "hermes": ("fxapk-hermes", "fxapk_hermes.plugin:plugin_factory"),
    "rea": ("fxapk-rea", "fxapk_rea.plugin:plugin_factory"),
}


def mcp_dist(
    root: Path,
    *,
    name: str = "fxapk-mcp",
    license_expr: str | None = "MIT",
    requires: tuple[str, ...] = ("fxapk>=2.0.6,<3", "mcp>=2.3,<3"),
    script_name: str = "fxapk-mcp",
    script_target: str = "fxapk_mcp.server:main",
    editable: bool = False,
    include_script: bool = True,
) -> tuple[Distribution, list[EntryPoint]]:
    info = root / f"{name.replace('-', '_')}-0.1.0.dist-info"
    info.mkdir(exist_ok=True)
    lines = [f"Name: {name}", "Version: 0.1.0"]
    if license_expr is not None:
        lines.append(f"License-Expression: {license_expr}")
    for req in requires:
        lines.append(f"Requires-Dist: {req}")
    (info / "METADATA").write_text("\n".join(lines) + "\n", encoding="utf-8")
    if include_script:
        (info / "entry_points.txt").write_text(
            f"[console_scripts]\n{script_name} = {script_target}\n",
            encoding="utf-8",
        )
    elif (info / "entry_points.txt").exists():
        (info / "entry_points.txt").unlink()
    origin = {"url": "file:///synthetic/sample.whl", "archive_info": {}}
    if editable:
        origin = {"url": "file:///synthetic/source", "dir_info": {"editable": True}}
    (info / "direct_url.json").write_text(json.dumps(origin), encoding="utf-8")
    dist = Distribution.at(info)
    scripts = [ep for ep in dist.entry_points if ep.group == "console_scripts"]
    return dist, scripts


def entry(root: Path, name: str, owner: str, target: str, *, editable: bool = False) -> EntryPoint:
    info = root / f"{owner.replace('-', '_')}-1.0.dist-info"
    info.mkdir(exist_ok=True)
    (info / "METADATA").write_text(f"Name: {owner}\nVersion: 1.0\n", encoding="utf-8")
    (info / "entry_points.txt").write_text(f"[{smoke.GROUP}]\n{name} = {target}\n", encoding="utf-8")
    origin = {"url": "file:///synthetic/sample.whl", "archive_info": {}}
    if editable:
        origin = {"url": "file:///synthetic/source", "dir_info": {"editable": True}}
    (info / "direct_url.json").write_text(json.dumps(origin), encoding="utf-8")
    return Distribution.at(info).entry_points[name]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("missing", "unexpected_plugin_entries"),
        ("duplicate", "unexpected_plugin_entries"),
        ("owner", "unexpected_plugin_target"),
        ("target", "unexpected_plugin_target"),
        ("editable", "local_wheel_required"),
        ("extra_core", "unexpected_plugin_entries"),
    ],
)
def test_registry_rejects_wrong_install(tmp_path: Path, change: str, reason: str) -> None:
    entries = [
        entry(tmp_path, name, owner, target if change != "target" or name != "flutter" else "wrong:factory",
              editable=change == "editable" and name == "flutter")
        if change != "owner" or name != "flutter"
        else entry(tmp_path, name, "wrong-flutter", target)
        for name, (owner, target) in ENTRIES.items()
    ]
    if change == "missing":
        entries.pop()
    if change == "duplicate":
        entries[-1] = entries[0]
    with pytest.raises(smoke.SmokeFailure, match=f"^{reason}$"):
        smoke.validate_registry(entries, "core" if change == "extra_core" else "registered")


def test_registry_accepts_supported_modes(tmp_path: Path) -> None:
    smoke.validate_registry([], "core")
    smoke.validate_registry([
        entry(tmp_path, name, owner, target)
        for name, (owner, target) in ENTRIES.items()
    ], "registered")


@pytest.mark.parametrize("value", [False, "0", None])
def test_flutter_count_is_not_coerced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: object) -> None:
    payload = json.dumps({"status": "configured", "execution_verified": False, "entries": value})
    monkeypatch.setattr(smoke, "run_cli", lambda args, root: subprocess.CompletedProcess(args, 0, payload))
    with pytest.raises(smoke.SmokeFailure, match="flutter_valid_receipt"):
        smoke.flutter_check(tmp_path, valid=True)


@pytest.mark.parametrize("broken", [False, True])
def test_main_checks_installed_registry_and_sanitizes_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], broken: bool,
) -> None:
    entries = [entry(tmp_path, name, owner, target) for name, (owner, target) in ENTRIES.items()]
    mcp, mcp_scripts = mcp_dist(tmp_path)

    def fake_entry_points(*, group: str) -> list[EntryPoint]:
        if group == "fxapk.plugins":
            return entries
        if group == "console_scripts":
            return mcp_scripts
        return []

    def fake_distribution(name: str) -> object:
        if name == "fxapk-mcp":
            return mcp
        return SimpleNamespace(version="2.0.6")

    monkeypatch.setattr(smoke, "entry_points", fake_entry_points)
    monkeypatch.setattr(smoke, "distribution", fake_distribution)
    require_wheel = smoke.require_local_wheel
    monkeypatch.setattr(smoke, "require_local_wheel", lambda dist: (
        require_wheel(dist) if isinstance(dist, Distribution) else None
    ))
    monkeypatch.setattr(smoke, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=1),
                     prefix="venv", base_prefix="base", executable="test-python"))
    monkeypatch.setattr(smoke, "flutter_check", lambda root, *, valid: None)
    monkeypatch.setattr(smoke, "hermes_check", lambda root: None)

    def load(self: EntryPoint) -> object:
        if broken and self.name == "flutter":
            raise RuntimeError("synthetic private diagnostic")
        return lambda: None

    def run_cli(args: list[str], root: Path, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if args == ["--version"]:
            stdout = "fxapk 2.0.6"
        elif args == ["hermes", "--help"]:
            stdout = "inspect"
        elif args == ["rea", "--help"]:
            stdout = "attach"
        elif args == ["ebpf", "--help"]:
            stdout = "locate-offsets"
        else:
            stdout = "capabilities"
        return subprocess.CompletedProcess(args, 0, stdout, "")

    def run_installed(argv: list[str], root: Path, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        joined = " ".join(argv)
        if "cold_start_plugin_import_detected" in joined:
            return subprocess.CompletedProcess(argv, 0, "fxapk 2.0.6\n", "")
        if "rea_registration_ok" in argv[-1]:
            return subprocess.CompletedProcess(argv, 0, "rea_registration_ok", "")
        if "ebpf_registration_ok" in argv[-1]:
            return subprocess.CompletedProcess(argv, 0, "ebpf_registration_ok", "")
        if "mcp_offline_contract_ok" in argv[-1]:
            return subprocess.CompletedProcess(argv, 0, "mcp_offline_contract_ok", "")
        if "fxapk_ebpf" in argv:
            return subprocess.CompletedProcess(argv, 2, "", "No such command 'ebpf'")
        return subprocess.CompletedProcess(argv, 2, "", "No such command 'rea'")

    monkeypatch.setattr(EntryPoint, "load", load)
    monkeypatch.setattr(smoke, "run_cli", run_cli)
    monkeypatch.setattr(smoke, "_run_cli_ex", run_cli)
    monkeypatch.setattr(smoke, "run_installed", run_installed)
    monkeypatch.setattr(smoke, "_run_installed_ex", run_installed)
    rc = smoke.main(["registered", "--expect-version", "2.0.6"])
    captured = capsys.readouterr()
    assert not captured.err
    assert "synthetic private diagnostic" not in captured.out
    receipt = json.loads(captured.out)
    assert rc == (1 if broken else 0)
    assert receipt["status"] == ("failed" if broken else "passed")
    assert receipt["reason"] == ("plugin_load_failed" if broken else None)
    if not broken:
        assert receipt["checks"] == [
            "entry_point_inventory", "mcp_metadata_contract", "installed_version",
            "entry_point_loading", "ui_help", "hermes_help", "cold_start_version_zero_plugins",
            "rea_opt_out", "ebpf_opt_out", "rea_registration_offline", "ebpf_registration_offline",
            "rea_default_help", "ebpf_default_help",
            "flutter_valid", "flutter_invalid", "hermes_invalid", "mcp_offline_contract",
        ]


def test_opt_out_rejects_hidden_import(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def result(argv: list[str], root: Path, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 2, "", "No such command 'rea'\nfxapk_rea_import_detected")

    monkeypatch.setattr(smoke, "_run_installed_ex", result)
    with pytest.raises(smoke.SmokeFailure, match="^rea_imported_when_env_disabled$"):
        smoke.check_rea_default(tmp_path, installed=True)

    monkeypatch.setattr(
        smoke,
        "run_installed",
        lambda argv, root: subprocess.CompletedProcess(argv, 0, "fxapk 2.0.6\n", "cold_start_plugin_import_detected:fxapk_rea\n"),
    )
    with pytest.raises(smoke.SmokeFailure, match="^cold_start_imported_plugins$"):
        smoke.check_cold_start_version(tmp_path)


def test_registration_failure_is_not_an_optional_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def result(argv: list[str], root: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 1, "", "synthetic registration failure")

    monkeypatch.setattr(smoke, "run_installed", result)
    with pytest.raises(smoke.SmokeFailure, match="^rea_registration_failed$"):
        smoke.check_rea_registration(tmp_path)


def test_ebpf_opt_out_and_registration_contracts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        smoke,
        "_run_installed_ex",
        lambda argv, root, **_kwargs: subprocess.CompletedProcess(
            argv, 2, "", "No such command 'ebpf'\nfxapk_ebpf_import_detected",
        ),
    )
    with pytest.raises(smoke.SmokeFailure, match="^ebpf_imported_when_env_disabled$"):
        smoke.check_ebpf_default(tmp_path, installed=True)

    monkeypatch.setattr(
        smoke,
        "run_installed",
        lambda argv, root: subprocess.CompletedProcess(argv, 1, "", "synthetic ebpf failure"),
    )
    with pytest.raises(smoke.SmokeFailure, match="^ebpf_registration_failed$"):
        smoke.check_ebpf_registration(tmp_path)


def test_hermes_check_accepts_fail_closed_receipt_and_rejects_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    good = json.dumps({"status": "failed", "coverage_gap": "not_hbc", "endpoint_candidates": []})
    monkeypatch.setattr(smoke, "run_cli", lambda args, root: subprocess.CompletedProcess(args, 1, good))
    smoke.hermes_check(tmp_path)

    for rc, stdout, reason in [
        (0, good, "hermes_invalid_exit"),
        (1, "{not-json", "hermes_invalid_receipt"),
        (1, json.dumps({"status": "ok", "coverage_gap": None, "endpoint_candidates": []}), "hermes_invalid_receipt"),
    ]:
        monkeypatch.setattr(smoke, "run_cli", lambda args, root, r=rc, s=stdout: subprocess.CompletedProcess(args, r, s))
        with pytest.raises(smoke.SmokeFailure, match=f"^{reason}$"):
            smoke.hermes_check(tmp_path)


@pytest.mark.parametrize(
    ("mode", "patch", "reason"),
    [
        ("core", "present_in_core", "unexpected_mcp_distribution"),
        ("core", "script_in_core", "unexpected_mcp_script"),
        ("registered", "missing_dist", "mcp_distribution_missing"),
        ("registered", "editable", "local_wheel_required"),
        ("registered", "wrong_license", "mcp_license_metadata"),
        ("registered", "missing_mcp_dep", "mcp_requires_dist"),
        ("registered", "missing_core_dep", "mcp_requires_dist"),
        ("registered", "missing_script", "mcp_console_script_missing"),
        ("registered", "wrong_script_target", "unexpected_mcp_script"),
    ],
)
def test_validate_mcp_distribution_contracts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, patch: str, reason: str,
) -> None:
    kwargs: dict[str, object] = {}
    if patch == "editable":
        kwargs["editable"] = True
    elif patch == "wrong_license":
        kwargs["license_expr"] = "Apache-2.0"
    elif patch == "missing_mcp_dep":
        kwargs["requires"] = ("fxapk>=2.0.6,<3",)
    elif patch == "missing_core_dep":
        kwargs["requires"] = ("mcp>=2.3,<3",)
    elif patch == "missing_script":
        kwargs["include_script"] = False
    elif patch == "wrong_script_target":
        kwargs["script_target"] = "wrong:main"
    dist, scripts = mcp_dist(tmp_path, **kwargs)  # type: ignore[arg-type]

    def fake_distribution(name: str) -> Distribution:
        if patch == "missing_dist" or (mode == "core" and patch != "present_in_core"):
            raise PackageNotFoundError(name)
        return dist

    def fake_entry_points(*, group: str) -> list[EntryPoint]:
        if group == "console_scripts" and (mode == "registered" or patch == "script_in_core"):
            return scripts
        return []

    monkeypatch.setattr(smoke, "distribution", fake_distribution)
    monkeypatch.setattr(smoke, "entry_points", fake_entry_points)
    with pytest.raises(smoke.SmokeFailure, match=f"^{reason}$"):
        smoke.validate_mcp_distribution(mode)


def test_validate_mcp_distribution_accepts_core_and_registered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dist, scripts = mcp_dist(tmp_path)

    monkeypatch.setattr(
        smoke, "distribution", lambda name: (_ for _ in ()).throw(PackageNotFoundError(name)),
    )
    monkeypatch.setattr(smoke, "entry_points", lambda *, group: [])
    smoke.validate_mcp_distribution("core")

    monkeypatch.setattr(smoke, "distribution", lambda name: dist)
    monkeypatch.setattr(
        smoke, "entry_points", lambda *, group: scripts if group == "console_scripts" else [],
    )
    smoke.validate_mcp_distribution("registered")


def test_mcp_offline_contract_failure_is_not_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        smoke,
        "run_installed",
        lambda argv, root: subprocess.CompletedProcess(argv, 1, "", "offline contract failed"),
    )
    with pytest.raises(smoke.SmokeFailure, match="^mcp_offline_contract_failed$"):
        smoke.check_mcp_offline_contract(tmp_path)
