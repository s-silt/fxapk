"""自检诊断（AI 友好）测试：结构稳定、每项含 status+fix、CLI 出 JSON。"""

from __future__ import annotations

import importlib.abc
import importlib.metadata
import json
import socket
import subprocess
import sys
from types import SimpleNamespace

import click
import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.plugins import registry
from fxapk.selfcheck import build_extra_components, build_plugin_components, run_selfcheck

runner = CliRunner()


def test_selfcheck_structure() -> None:
    res = run_selfcheck(online=False, probe_network=False)
    assert isinstance(res["components"], list) and res["components"]
    assert isinstance(res["summary"], dict)
    assert isinstance(res["ok"], bool)
    for c in res["components"]:
        assert set(c) == {"name", "category", "status", "detail", "fix"}
        assert c["status"] in {"ok", "missing", "disabled", "unreachable", "unavailable"}
    names = {c["name"] for c in res["components"]}
    assert {
        "core",
        "version",
        "decrypt",
        "jadx",
        "adb",
        "frida",
        "frida-dexdump",
        "mitmproxy",
        "device",
        "online-enrichment",
    } <= names
    assert not any(c["category"] == "extra" for c in res["components"])


def test_selfcheck_static_inventory_structure() -> None:
    res = run_selfcheck(online=False, probe_network=False, _static_inventory=True)
    for c in res["components"]:
        assert set(c) == {"name", "category", "status", "detail", "fix"}
        assert c["status"] in {"ok", "missing", "disabled", "unreachable"}
    extra_names = {c["name"] for c in res["components"] if c["category"] == "extra"}
    plugin_names = {c["name"] for c in res["components"] if c["category"] == "plugin"}
    assert extra_names == {"extra:jadx", "extra:review", "extra:pcap", "extra:ml"}
    assert plugin_names == {
        "plugin:android_ui",
        "plugin:asc",
        "plugin:ebpf",
        "plugin:flutter",
        "plugin:hermes",
        "plugin:mcp",
        "plugin:rea",
    }


def test_core_always_ok() -> None:
    res = run_selfcheck(online=False, probe_network=False)
    core = next(c for c in res["components"] if c["name"] == "core")
    assert core["status"] == "ok"


def test_cli_selfcheck_emits_json() -> None:
    res = runner.invoke(cli.app, ["selfcheck", "--offline", "--no-probe"])
    assert res.exit_code == 0
    payload = json.loads(res.output)
    by_name = {c["name"]: c for c in payload["components"]}
    assert by_name["core"]["status"] == "ok"
    assert by_name["device"]["status"] == "disabled"
    assert by_name["online-enrichment"]["status"] == "disabled"
    assert {c["name"] for c in payload["components"] if c["category"] == "extra"} == {
        "extra:jadx",
        "extra:review",
        "extra:pcap",
        "extra:ml",
    }
    assert {c["name"] for c in payload["components"] if c["category"] == "plugin"} == {
        "plugin:android_ui",
        "plugin:asc",
        "plugin:ebpf",
        "plugin:flutter",
        "plugin:hermes",
        "plugin:mcp",
        "plugin:rea",
    }


def test_cli_selfcheck_help_documents_offline_and_no_probe_behavior() -> None:
    import typer.main

    cmd = typer.main.get_command(cli.app).commands["selfcheck"]
    assert [p.name for p in cmd.params] == ["online", "probe"]
    assert [opt for p in cmd.params for opt in (*p.opts, *p.secondary_opts)] == [
        "--online",
        "--offline",
        "--probe",
        "--no-probe",
    ]
    res = runner.invoke(cli.app, ["selfcheck", "--help"])
    assert res.exit_code == 0
    normalized = " ".join(click.unstyle(res.stdout).split())
    assert "--offline" in normalized
    assert "--no-probe" in normalized
    assert "零网络/设备副作用" in normalized or "零出网" in normalized
    assert "adb" in normalized


@pytest.mark.parametrize("static_inventory", [False, True])
def test_selfcheck_reports_installed_rea_disabled_without_loading(
    monkeypatch: pytest.MonkeyPatch,
    static_inventory: bool,
) -> None:
    def fail_load():
        raise RuntimeError("disabled plugin imported")

    entry = SimpleNamespace(
        name="rea",
        value="fxapk_rea.plugin:plugin_factory",
        dist=SimpleNamespace(metadata={"Name": "fxapk-rea"}),
        load=fail_load,
    )
    monkeypatch.setattr(registry, "_entry_points", lambda: [entry])
    monkeypatch.delenv("FXAPK_ENABLE_REA", raising=False)
    monkeypatch.setenv("FXAPK_DISABLE_REA", "1")
    monkeypatch.setattr("fxapk.core.registry.detect_capabilities", lambda **_kwargs: set())
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])

    res = (
        run_selfcheck(online=False, probe_network=False, _static_inventory=True)
        if static_inventory
        else run_selfcheck(online=False, probe_network=False)
    )

    plugin_rows = [c for c in res["components"] if c["category"] == "plugin"]
    if not static_inventory:
        assert [c["name"] for c in plugin_rows] == ["plugin:rea"]
    rea = next(item for item in plugin_rows if item["name"] == "plugin:rea")
    assert rea["status"] == "disabled"
    assert rea["detail"] == "rea_disabled"
    assert "FXAPK_DISABLE_REA=1" in rea["fix"]
    assert "安装" not in rea["fix"]
    core = next(item for item in res["components"] if item["name"] == "core")
    assert core["status"] == "ok"


def test_selfcheck_default_legacy_discovery_omits_absent_and_isolates_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("fxapk.selfcheck.build_version_component", lambda: {
        "name": "version", "category": "core", "status": "ok", "detail": "ok", "fix": "",
    })
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])
    monkeypatch.setattr(registry, "_entry_points", lambda: [])

    empty_res = run_selfcheck(online=False, probe_network=False)
    assert set(empty_res) == {"components", "summary", "ok"}
    assert [c for c in empty_res["components"] if c["category"] == "plugin"] == []
    assert [c for c in empty_res["components"] if c["category"] == "extra"] == []
    assert empty_res["ok"] is True

    healthy = SimpleNamespace(name="flutter", api_version="1", register_cli=lambda _app: None)

    def broken_factory():
        raise RuntimeError("synthetic-secret-msg")

    entries = [
        SimpleNamespace(
            name="flutter",
            value="fxapk_flutter.plugin:plugin_factory",
            dist=SimpleNamespace(metadata={"Name": "fxapk-flutter"}),
            load=lambda: lambda: healthy,
        ),
        SimpleNamespace(
            name="android_ui",
            value="fxapk_android_ui.plugin:plugin_factory",
            dist=SimpleNamespace(metadata={"Name": "fxapk-android-ui"}),
            load=lambda: broken_factory,
        ),
    ]
    monkeypatch.setattr(registry, "_entry_points", lambda: entries)

    res = run_selfcheck(online=False, probe_network=False)
    assert set(res) == {"components", "summary", "ok"}
    plugin_rows = {c["name"]: c for c in res["components"] if c["category"] == "plugin"}
    assert set(plugin_rows) == {"plugin:android_ui", "plugin:flutter"}
    assert plugin_rows["plugin:android_ui"]["status"] == "unavailable"
    assert plugin_rows["plugin:android_ui"]["detail"] == "RuntimeError"
    assert plugin_rows["plugin:flutter"]["status"] == "ok"
    assert res["summary"].get("unavailable", 0) == 1
    assert res["ok"] is True
    assert "synthetic-secret-msg" not in json.dumps(res)


def test_selfcheck_default_legacy_preserves_plugin_trust_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    load_calls = 0

    def fail_load():
        nonlocal load_calls
        load_calls += 1
        raise AssertionError("untrusted or unknown entry point must not be loaded")

    entries = [
        SimpleNamespace(
            name="flutter",
            value="fxapk_flutter.plugin:plugin_factory",
            dist=SimpleNamespace(metadata={"Name": "evil-pkg"}),
            load=fail_load,
        ),
        SimpleNamespace(
            name="hermes",
            value="evil:factory",
            dist=SimpleNamespace(metadata={"Name": "fxapk-hermes"}),
            load=fail_load,
        ),
        SimpleNamespace(
            name="unknown_plugin",
            value="unknown:factory",
            dist=SimpleNamespace(metadata={"Name": "fxapk-unknown"}),
            load=fail_load,
        ),
    ]
    monkeypatch.setattr(registry, "_entry_points", lambda: entries)
    monkeypatch.setattr("fxapk.selfcheck.build_version_component", lambda: {
        "name": "version", "category": "core", "status": "ok", "detail": "ok", "fix": "",
    })
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])

    res = run_selfcheck(online=False, probe_network=False)
    plugin_rows = {c["name"]: c for c in res["components"] if c["category"] == "plugin"}

    assert load_calls == 0
    assert set(plugin_rows) == {"plugin:flutter", "plugin:hermes"}
    assert plugin_rows["plugin:flutter"]["status"] == "unavailable"
    assert plugin_rows["plugin:flutter"]["detail"] == "plugin_distribution_untrusted"
    assert plugin_rows["plugin:hermes"]["status"] == "unavailable"
    assert plugin_rows["plugin:hermes"]["detail"] == "plugin_entry_point_untrusted"
    assert res["ok"] is True


def test_selfcheck_lists_all_six_plugins_from_metadata_without_importing_runtime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    blocked_roots = {
        "fxapk_android_ui",
        "fxapk_asc",
        "droidasc",
        "axml",
        "mutf8",
        "fxapk_ebpf",
        "fxapk_flutter",
        "fxapk_hermes",
        "fxapk_mcp",
        "mcp",
        "fxapk_rea",
    }

    class _NoPluginRuntimeImport(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname, path=None, target=None):  # noqa: ANN001, ARG002
            if fullname.split(".", 1)[0] in blocked_roots:
                raise AssertionError(f"selfcheck imported heavy plugin runtime: {fullname}")
            return None

    def fail_load():
        raise AssertionError("plugin entry point load() must not run during selfcheck")

    dists = {
        "pyelftools": SimpleNamespace(version="0.32", metadata={"Name": "pyelftools"}),
        "droidasc": SimpleNamespace(version="0.1.2.post2", metadata={"Name": "droidasc"}),
        "axml": SimpleNamespace(version="0.0.2", metadata={"Name": "axml"}),
        "mutf8": SimpleNamespace(version="1.1.0", metadata={"Name": "mutf8"}),
        "mcp": SimpleNamespace(version="2.3.0", metadata={"Name": "mcp"}),
        "fxapk-android-ui": SimpleNamespace(version="0.2.0", metadata={"Name": "fxapk-android-ui"}),
        "fxapk-asc": SimpleNamespace(version="0.1.2", metadata={"Name": "fxapk-asc"}),
        "fxapk-ebpf": SimpleNamespace(version="0.1.0", metadata={"Name": "fxapk-ebpf"}),
        "fxapk-flutter": SimpleNamespace(version="0.2.0", metadata={"Name": "fxapk-flutter"}),
        "fxapk-hermes": SimpleNamespace(version="0.1.0", metadata={"Name": "fxapk-hermes"}),
        "fxapk-mcp": SimpleNamespace(
            version="0.1.0",
            metadata={"Name": "fxapk-mcp"},
            entry_points=[
                SimpleNamespace(
                    group="console_scripts",
                    name="fxapk-mcp",
                    value="fxapk_mcp.server:main",
                )
            ],
        ),
        "fxapk-rea": SimpleNamespace(version="0.2.0", metadata={"Name": "fxapk-rea"}),
    }

    def fake_distribution(name: str):
        key = name.lower().replace("_", "-")
        if key not in dists:
            raise importlib.metadata.PackageNotFoundError(name)
        return dists[key]

    entries = [
        SimpleNamespace(
            name="android_ui",
            value="fxapk_android_ui.plugin:plugin_factory",
            dist=dists["fxapk-android-ui"],
            load=fail_load,
        ),
        SimpleNamespace(
            name="ebpf",
            value="fxapk_ebpf.plugin:load_plugin",
            dist=dists["fxapk-ebpf"],
            load=fail_load,
        ),
        SimpleNamespace(
            name="flutter",
            value="fxapk_flutter.plugin:plugin_factory",
            dist=dists["fxapk-flutter"],
            load=fail_load,
        ),
        SimpleNamespace(
            name="hermes",
            value="fxapk_hermes.plugin:plugin_factory",
            dist=dists["fxapk-hermes"],
            load=fail_load,
        ),
        SimpleNamespace(
            name="rea",
            value="fxapk_rea.plugin:plugin_factory",
            dist=dists["fxapk-rea"],
            load=fail_load,
        ),
    ]

    finder = _NoPluginRuntimeImport()
    monkeypatch.setattr(sys, "meta_path", [finder, *sys.meta_path])
    monkeypatch.setattr(registry, "_entry_points", lambda: entries)
    monkeypatch.setattr(importlib.metadata, "distribution", fake_distribution)
    monkeypatch.delenv("FXAPK_ENABLE_REA", raising=False)
    monkeypatch.delenv("FXAPK_DISABLE_REA", raising=False)
    monkeypatch.delenv("FXAPK_ENABLE_EBPF", raising=False)
    monkeypatch.delenv("FXAPK_DISABLE_EBPF", raising=False)
    monkeypatch.setattr("fxapk.selfcheck.build_version_component", lambda: {
        "name": "version", "category": "core", "status": "ok", "detail": "ok", "fix": "",
    })
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])

    res = run_selfcheck(online=False, probe_network=False, _static_inventory=True)
    plugin_rows = {c["name"]: c for c in res["components"] if c["category"] == "plugin"}

    assert set(plugin_rows) == {
        "plugin:android_ui",
        "plugin:asc",
        "plugin:ebpf",
        "plugin:flutter",
        "plugin:hermes",
        "plugin:mcp",
        "plugin:rea",
    }
    for ready_name in (
        "plugin:android_ui",
        "plugin:asc",
        "plugin:ebpf",
        "plugin:flutter",
        "plugin:hermes",
        "plugin:mcp",
        "plugin:rea",
    ):
        assert plugin_rows[ready_name]["status"] == "ok"
        assert plugin_rows[ready_name]["fix"] == ""
        assert "仅静态" in plugin_rows[ready_name]["detail"]
        assert "未校验版本约束" in plugin_rows[ready_name]["detail"]
        assert "未导入或验证运行时" in plugin_rows[ready_name]["detail"]
    assert res["ok"] is True

    cli_res = runner.invoke(cli.app, ["selfcheck", "--offline", "--no-probe"])
    assert cli_res.exit_code == 0
    cli_payload = json.loads(cli_res.output)
    cli_plugins = {c["name"]: c for c in cli_payload["components"] if c["category"] == "plugin"}
    assert set(cli_plugins) == set(plugin_rows)
    assert cli_plugins["plugin:rea"]["status"] == "ok"
    assert cli_plugins["plugin:ebpf"]["status"] == "ok"

    # Root CLI --disable-rea / --disable-ebpf opt out cleanly without leaking state across calls.
    opt_out_res = runner.invoke(
        cli.app, ["--disable-rea", "--disable-ebpf", "selfcheck", "--offline", "--no-probe"]
    )
    assert opt_out_res.exit_code == 0
    opt_out_plugins = {
        c["name"]: c for c in json.loads(opt_out_res.output)["components"] if c["category"] == "plugin"
    }
    assert opt_out_plugins["plugin:rea"]["status"] == "disabled"
    assert opt_out_plugins["plugin:rea"]["detail"] == "rea_disabled"
    assert opt_out_plugins["plugin:ebpf"]["status"] == "disabled"
    assert opt_out_plugins["plugin:ebpf"]["detail"] == "ebpf_disabled"

    after_res = runner.invoke(cli.app, ["selfcheck", "--offline", "--no-probe"])
    assert after_res.exit_code == 0
    after_plugins = {
        c["name"]: c for c in json.loads(after_res.output)["components"] if c["category"] == "plugin"
    }
    assert after_plugins["plugin:rea"]["status"] == "ok"
    assert after_plugins["plugin:ebpf"]["status"] == "ok"


def test_selfcheck_incomplete_optional_plugins_stay_missing_and_keep_overall_ok(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dists = {
        "axml": SimpleNamespace(version="0.0.2", metadata={"Name": "axml"}),
        "mutf8": SimpleNamespace(version="1.1.0", metadata={"Name": "mutf8"}),
        "fxapk-asc": SimpleNamespace(version="0.1.2", metadata={"Name": "fxapk-asc"}),
        "fxapk-mcp": SimpleNamespace(
            version="0.1.0",
            metadata={"Name": "fxapk-mcp"},
            entry_points=[
                SimpleNamespace(
                    group="console_scripts",
                    name="fxapk-mcp",
                    value="fxapk_mcp.server:main",
                )
            ],
        ),
        "fxapk-flutter": SimpleNamespace(version="0.2.0", metadata={"Name": "fxapk-flutter"}),
    }

    def fake_distribution(name: str):
        key = name.lower().replace("_", "-")
        if key not in dists:
            raise importlib.metadata.PackageNotFoundError(name)
        return dists[key]

    entries = [
        SimpleNamespace(
            name="flutter",
            value="fxapk_flutter.plugin:plugin_factory",
            dist=dists["fxapk-flutter"],
            load=lambda: None,
        )
    ]

    monkeypatch.setattr(registry, "_entry_points", lambda: entries)
    monkeypatch.setattr(importlib.metadata, "distribution", fake_distribution)
    monkeypatch.setattr("fxapk.selfcheck.build_version_component", lambda: {
        "name": "version", "category": "core", "status": "ok", "detail": "ok", "fix": "",
    })
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])

    rows = {c["name"]: c for c in build_plugin_components()}
    assert len(rows) == 7
    for plugin_name, expected_missing in (
        ("plugin:asc", "droidasc"),
        ("plugin:mcp", "mcp"),
        ("plugin:flutter", "pyelftools"),
    ):
        assert rows[plugin_name]["status"] == "missing"
        assert f"missing_dependencies:{expected_missing}" in rows[plugin_name]["detail"]
        assert rows[plugin_name]["fix"]
    assert rows["plugin:rea"]["status"] == "missing"

    res = run_selfcheck(online=False, probe_network=False, _static_inventory=True)
    assert res["ok"] is True


def test_selfcheck_distinguishes_optional_extras_from_executables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dists = {
        "tree-sitter": SimpleNamespace(version="0.24.0", metadata={"Name": "tree-sitter"}),
        "pyelftools": SimpleNamespace(version="0.32", metadata={"Name": "pyelftools"}),
        "scikit-learn": SimpleNamespace(version="1.8.2", metadata={"Name": "scikit-learn"}),
    }

    def fake_distribution(name: str):
        key = name.lower().replace("_", "-")
        if key not in dists:
            raise importlib.metadata.PackageNotFoundError(name)
        return dists[key]

    monkeypatch.setattr(importlib.metadata, "distribution", fake_distribution)
    monkeypatch.setattr("fxapk.core.tools.jadx_selection", lambda: ("path", (["jadx"], {})))
    monkeypatch.setattr("fxapk.core.tools.has_adb", lambda: False)
    monkeypatch.setattr("fxapk.core.device.has_frida", lambda: False)
    monkeypatch.setattr("fxapk.core.device.has_frida_dexdump", lambda: False)
    monkeypatch.setattr("fxapk.core.device.has_mitmproxy", lambda: True)
    monkeypatch.setattr("fxapk.selfcheck.build_version_component", lambda: {
        "name": "version", "category": "core", "status": "ok", "detail": "ok", "fix": "",
    })
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])
    monkeypatch.setattr(registry, "_entry_points", lambda: [])

    res = run_selfcheck(online=False, probe_network=False, _static_inventory=True)
    by_name = {c["name"]: c for c in res["components"]}

    assert {c["name"] for c in res["components"] if c["category"] == "extra"} == {
        "extra:jadx",
        "extra:review",
        "extra:pcap",
        "extra:ml",
    }

    # jadx executable is installed, whereas Python extra:jadx lacks tree-sitter-java.
    assert by_name["jadx"]["category"] == "tool"
    assert by_name["jadx"]["status"] == "ok"
    assert "source=path" in by_name["jadx"]["detail"]
    assert by_name["extra:jadx"]["category"] == "extra"
    assert by_name["extra:jadx"]["status"] == "missing"
    assert "tree-sitter-java" in by_name["extra:jadx"]["detail"]
    assert "fxapk[jadx]" in by_name["extra:jadx"]["fix"]

    # mitmproxy executable is installed, whereas extra:pcap lacks cryptography.
    assert by_name["mitmproxy"]["status"] == "ok"
    assert by_name["extra:pcap"]["status"] == "missing"
    assert "cryptography" in by_name["extra:pcap"]["detail"]
    assert by_name["extra:review"]["status"] == "missing"

    # extra:ml metadata is present (existence check only, no version constraint parser).
    assert by_name["extra:ml"]["status"] == "ok"
    assert by_name["extra:ml"]["fix"] == ""
    assert "仅检测到声明依赖元数据存在" in by_name["extra:ml"]["detail"]
    assert "未校验版本约束" in by_name["extra:ml"]["detail"]
    assert "未导入或验证运行时" in by_name["extra:ml"]["detail"]
    assert res["ok"] is True


def test_extra_components_defend_against_corrupt_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken_distribution(_name: str):
        raise RuntimeError("corrupt metadata")

    monkeypatch.setattr(importlib.metadata, "distribution", broken_distribution)
    rows = build_extra_components()
    assert [r["name"] for r in rows] == ["extra:jadx", "extra:review", "extra:pcap", "extra:ml"]
    assert all(r["status"] == "missing" and r["fix"] for r in rows)


@pytest.mark.parametrize(
    ("dist_obj", "expected_status"),
    [
        (SimpleNamespace(version="1.8.2"), "missing"),
        (SimpleNamespace(version="1.8.2", metadata=None), "missing"),
        (SimpleNamespace(version="1.8.2", metadata={}), "missing"),
        (SimpleNamespace(version="1.8.2", metadata={"Name": ""}), "missing"),
        (SimpleNamespace(version="1.8.2", metadata={"Name": "   "}), "missing"),
        (SimpleNamespace(version="1.8.2", metadata={"Name": 123}), "missing"),
        (SimpleNamespace(version="1.8.2", metadata={"Name": "wrong-pkg"}), "missing"),
        (SimpleNamespace(version="", metadata={"Name": "scikit-learn"}), "missing"),
        (SimpleNamespace(version="   ", metadata={"Name": "scikit-learn"}), "missing"),
        (SimpleNamespace(version=None, metadata={"Name": "scikit-learn"}), "missing"),
        (SimpleNamespace(version="1.8.2", metadata={"Name": "Scikit_Learn"}), "ok"),
    ],
)
def test_extra_components_require_matching_nonempty_name_and_version(
    monkeypatch: pytest.MonkeyPatch,
    dist_obj: object,
    expected_status: str,
) -> None:
    def fake_distribution(name: str):
        if name == "scikit-learn":
            return dist_obj
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "distribution", fake_distribution)
    rows = {r["name"]: r for r in build_extra_components()}
    assert set(rows) == {"extra:jadx", "extra:review", "extra:pcap", "extra:ml"}
    assert rows["extra:ml"]["status"] == expected_status
    if expected_status == "ok":
        assert "未校验版本约束" in rows["extra:ml"]["detail"]
    else:
        assert rows["extra:ml"]["fix"]


@pytest.mark.parametrize("static_inventory", [False, True])
@pytest.mark.parametrize(
    ("online", "probe_network"),
    [(False, True), (True, False), (False, False)],
)
def test_offline_and_no_probe_perform_zero_external_or_device_requests(
    monkeypatch: pytest.MonkeyPatch,
    static_inventory: bool,
    online: bool,
    probe_network: bool,
) -> None:
    def forbidden(*_args, **_kwargs):
        raise AssertionError("external network or device request attempted")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr("fxapk.core.registry._has_network", forbidden)
    monkeypatch.setattr("fxapk.core.registry.detect_capabilities", forbidden)
    monkeypatch.setattr("fxapk.core.device.has_device", forbidden)
    monkeypatch.setattr("fxapk.core.device.adb_devices", forbidden)
    monkeypatch.setattr("fxapk.core.device.ensure_adb_server", forbidden)

    res = (
        run_selfcheck(online=online, probe_network=probe_network, _static_inventory=True)
        if static_inventory
        else run_selfcheck(online=online, probe_network=probe_network)
    )
    by_name = {c["name"]: c for c in res["components"]}
    assert by_name["online-enrichment"]["status"] == "disabled"
    assert by_name["device"]["status"] == "disabled"


@pytest.mark.parametrize("flags", [["--offline"], ["--no-probe"], ["--offline", "--no-probe"]])
def test_cli_selfcheck_offline_and_no_probe_perform_zero_external_or_device_requests(
    monkeypatch: pytest.MonkeyPatch,
    flags: list[str],
) -> None:
    def forbidden(*_args, **_kwargs):
        raise AssertionError("external network or device request attempted")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr("fxapk.core.registry._has_network", forbidden)
    monkeypatch.setattr("fxapk.core.registry.detect_capabilities", forbidden)
    monkeypatch.setattr("fxapk.core.device.has_device", forbidden)
    monkeypatch.setattr("fxapk.core.device.adb_devices", forbidden)
    monkeypatch.setattr("fxapk.core.device.ensure_adb_server", forbidden)

    res = runner.invoke(cli.app, ["selfcheck", *flags])
    assert res.exit_code == 0
    by_name = {c["name"]: c for c in json.loads(res.output)["components"]}
    assert by_name["online-enrichment"]["status"] == "disabled"
    assert by_name["device"]["status"] == "disabled"


def test_cli_selfcheck_preserves_diagnostic_payload_and_offline_flags(monkeypatch) -> None:
    calls = []
    payload = {
        "components": [{
            "name": "version", "category": "core", "status": "ok",
            "detail": "distribution=读取失败 | distribution_status=error consistency=unverifiable",
            "fix": "",
        }],
        "summary": {"ok": 1}, "ok": True,
    }

    def synthetic_selfcheck(*, online, probe_network, _static_inventory):
        assert _static_inventory is True
        calls.append((online, probe_network))
        return payload

    monkeypatch.setattr("fxapk.selfcheck.run_selfcheck", synthetic_selfcheck)
    result = runner.invoke(cli.app, ["selfcheck", "--offline", "--no-probe"])
    assert result.exit_code == 0
    assert calls == [(False, False)]
    assert json.loads(result.output) == payload
    assert "读取失败" in result.output


@pytest.mark.parametrize("enable_rea", [None, "1"])
def test_selfcheck_always_lists_all_six_plugins_when_absent_and_rea_not_installed(
    monkeypatch: pytest.MonkeyPatch,
    enable_rea: str | None,
) -> None:
    if enable_rea is None:
        monkeypatch.delenv("FXAPK_ENABLE_REA", raising=False)
    else:
        monkeypatch.setenv("FXAPK_ENABLE_REA", enable_rea)

    def missing_distribution(name: str):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(registry, "_entry_points", lambda: [])
    monkeypatch.setattr(importlib.metadata, "distribution", missing_distribution)
    monkeypatch.setattr("fxapk.selfcheck.build_version_component", lambda: {
        "name": "version", "category": "core", "status": "ok", "detail": "ok", "fix": "",
    })
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])

    res = run_selfcheck(online=False, probe_network=False, _static_inventory=True)
    plugin_rows = {c["name"]: c for c in res["components"] if c["category"] == "plugin"}

    assert set(plugin_rows) == {
        "plugin:android_ui",
        "plugin:asc",
        "plugin:ebpf",
        "plugin:flutter",
        "plugin:hermes",
        "plugin:mcp",
        "plugin:rea",
    }
    for row in plugin_rows.values():
        assert set(row) == {"name", "category", "status", "detail", "fix"}
        assert row["status"] == "missing"
        assert "plugin_not_installed" in row["detail"]
        assert row["fix"]
    assert plugin_rows["plugin:rea"]["detail"] != "rea_disabled"
    assert plugin_rows["plugin:ebpf"]["detail"] != "ebpf_disabled"
    assert res["ok"] is True


def test_selfcheck_malformed_single_plugin_metadata_does_not_hide_other_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _BrokenEntryPoint:
        @property
        def name(self):
            raise RuntimeError("corrupt entry point name")

    class _BrokenDist:
        version = "0.1.2"

        @property
        def metadata(self):
            raise RuntimeError("corrupt dist metadata")

    dists = {
        "pyelftools": SimpleNamespace(version="0.32", metadata={"Name": "pyelftools"}),
        "mcp": SimpleNamespace(version="2.3.0", metadata={"Name": "mcp"}),
        "fxapk-android-ui": _BrokenDist(),
        "fxapk-asc": _BrokenDist(),
        "fxapk-ebpf": SimpleNamespace(version="0.1.0", metadata={"Name": "fxapk-ebpf"}),
        "fxapk-flutter": SimpleNamespace(version="0.2.0", metadata={"Name": "fxapk-flutter"}),
        "fxapk-hermes": SimpleNamespace(version="0.1.0", metadata={"Name": "fxapk-hermes"}),
        "fxapk-mcp": SimpleNamespace(
            version="0.1.0",
            metadata={"Name": "fxapk-mcp"},
            entry_points=[
                SimpleNamespace(
                    group="console_scripts",
                    name="fxapk-mcp",
                    value="fxapk_mcp.server:main",
                )
            ],
        ),
        "fxapk-rea": SimpleNamespace(version="0.2.0", metadata={"Name": "fxapk-rea"}),
    }

    def fake_distribution(name: str):
        key = name.lower().replace("_", "-")
        if key not in dists:
            raise importlib.metadata.PackageNotFoundError(name)
        return dists[key]

    entries = [
        _BrokenEntryPoint(),
        SimpleNamespace(
            name="android_ui",
            value="fxapk_android_ui.plugin:plugin_factory",
            dist=dists["fxapk-android-ui"],
            load=lambda: None,
        ),
        SimpleNamespace(
            name="ebpf",
            value="fxapk_ebpf.plugin:load_plugin",
            dist=dists["fxapk-ebpf"],
            load=lambda: None,
        ),
        SimpleNamespace(
            name="flutter",
            value="fxapk_flutter.plugin:plugin_factory",
            dist=dists["fxapk-flutter"],
            load=lambda: None,
        ),
        SimpleNamespace(
            name="hermes",
            value="fxapk_hermes.plugin:plugin_factory",
            dist=dists["fxapk-hermes"],
            load=lambda: None,
        ),
        SimpleNamespace(
            name="rea",
            value="fxapk_rea.plugin:plugin_factory",
            dist=dists["fxapk-rea"],
            load=lambda: None,
        ),
    ]

    monkeypatch.delenv("FXAPK_ENABLE_REA", raising=False)
    monkeypatch.delenv("FXAPK_DISABLE_REA", raising=False)
    monkeypatch.delenv("FXAPK_ENABLE_EBPF", raising=False)
    monkeypatch.delenv("FXAPK_DISABLE_EBPF", raising=False)
    monkeypatch.setattr(registry, "_entry_points", lambda: entries)
    monkeypatch.setattr(importlib.metadata, "distribution", fake_distribution)
    monkeypatch.setattr("fxapk.selfcheck.build_version_component", lambda: {
        "name": "version", "category": "core", "status": "ok", "detail": "ok", "fix": "",
    })
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])

    res = run_selfcheck(online=False, probe_network=False, _static_inventory=True)
    plugin_rows = {c["name"]: c for c in res["components"] if c["category"] == "plugin"}

    assert set(plugin_rows) == {
        "plugin:android_ui",
        "plugin:asc",
        "plugin:ebpf",
        "plugin:flutter",
        "plugin:hermes",
        "plugin:mcp",
        "plugin:rea",
    }
    assert plugin_rows["plugin:android_ui"]["status"] == "missing"
    assert plugin_rows["plugin:asc"]["status"] == "missing"
    assert plugin_rows["plugin:ebpf"]["status"] == "ok"
    assert plugin_rows["plugin:flutter"]["status"] == "ok"
    assert plugin_rows["plugin:hermes"]["status"] == "ok"
    assert plugin_rows["plugin:mcp"]["status"] == "ok"
    assert plugin_rows["plugin:rea"]["status"] == "ok"
    assert res["ok"] is True


@pytest.mark.parametrize(
    "case",
    [
        "missing_attr",
        "empty_entries",
        "wrong_group",
        "malformed_string",
        "malformed_item",
        "malformed_raising",
        "wrong_target",
        "duplicate_same",
        "duplicate_mixed",
    ],
)
def test_selfcheck_mcp_console_script_requires_exact_single_entry(
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    class _RaisingIterable:
        def __iter__(self):
            raise RuntimeError("corrupt entry points")

    valid_ep = SimpleNamespace(
        group="console_scripts",
        name="fxapk-mcp",
        value="fxapk_mcp.server:main",
    )
    mcp_dist_kwargs: dict[str, object] = {
        "version": "0.1.0",
        "metadata": {"Name": "fxapk-mcp"},
    }
    if case == "missing_attr":
        pass
    elif case == "empty_entries":
        mcp_dist_kwargs["entry_points"] = []
    elif case == "wrong_group":
        mcp_dist_kwargs["entry_points"] = [
            SimpleNamespace(group="fxapk.plugins", name="fxapk-mcp", value="fxapk_mcp.server:main")
        ]
    elif case == "malformed_string":
        mcp_dist_kwargs["entry_points"] = "fxapk-mcp = fxapk_mcp.server:main"
    elif case == "malformed_item":
        mcp_dist_kwargs["entry_points"] = [SimpleNamespace(group=123, name="fxapk-mcp", value="x")]
    elif case == "malformed_raising":
        mcp_dist_kwargs["entry_points"] = _RaisingIterable()
    elif case == "wrong_target":
        mcp_dist_kwargs["entry_points"] = [
            SimpleNamespace(group="console_scripts", name="fxapk-mcp", value="evil:main")
        ]
    elif case == "duplicate_same":
        mcp_dist_kwargs["entry_points"] = [valid_ep, valid_ep]
    elif case == "duplicate_mixed":
        mcp_dist_kwargs["entry_points"] = [
            valid_ep,
            SimpleNamespace(group="console_scripts", name="fxapk-mcp", value="other:main"),
        ]

    dists = {
        "mcp": SimpleNamespace(version="2.3.0", metadata={"Name": "mcp"}),
        "fxapk-mcp": SimpleNamespace(**mcp_dist_kwargs),
    }

    def fake_distribution(name: str):
        key = name.lower().replace("_", "-")
        if key not in dists:
            raise importlib.metadata.PackageNotFoundError(name)
        return dists[key]

    monkeypatch.setattr(registry, "_entry_points", lambda: [])
    monkeypatch.setattr(importlib.metadata, "distribution", fake_distribution)
    monkeypatch.setattr("fxapk.selfcheck.build_version_component", lambda: {
        "name": "version", "category": "core", "status": "ok", "detail": "ok", "fix": "",
    })
    monkeypatch.setattr("fxapk.selfcheck.build_credential_components", lambda: [])

    res = run_selfcheck(online=False, probe_network=False, _static_inventory=True)
    plugin_rows = {c["name"]: c for c in res["components"] if c["category"] == "plugin"}
    assert len(plugin_rows) == 7
    assert plugin_rows["plugin:mcp"]["status"] == "missing"
    assert plugin_rows["plugin:mcp"]["fix"]
    assert res["ok"] is True
