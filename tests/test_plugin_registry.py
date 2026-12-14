from __future__ import annotations

from types import SimpleNamespace

import pytest

from fxapk.plugins import registry


def test_discovery_ignores_unlisted_entry_point(monkeypatch) -> None:
    entry = SimpleNamespace(name="unexpected", load=lambda: None)
    monkeypatch.setattr(registry, "_entry_points", lambda: [entry])

    plugins, statuses = registry.discover_plugins()

    assert plugins == []
    assert statuses == []


def test_discovery_isolates_bad_plugin(monkeypatch) -> None:
    def broken():
        raise RuntimeError("bad plugin")

    entry = SimpleNamespace(
        name="android_ui",
        value="fxapk_android_ui.plugin:plugin_factory",
        dist=SimpleNamespace(metadata={"Name": "fxapk-android-ui"}),
        load=lambda: broken,
    )
    monkeypatch.setattr(registry, "_entry_points", lambda: [entry])

    plugins, statuses = registry.discover_plugins()

    assert plugins == []
    assert statuses == [{"name": "android_ui", "status": "unavailable", "reason": "RuntimeError"}]


def _trusted_entry(*, distribution="fxapk-android-ui", value="fxapk_android_ui.plugin:plugin_factory", loaded=None):
    plugin = SimpleNamespace(name="android_ui", api_version="1", register_cli=lambda app: None)

    def load():
        if loaded is not None:
            loaded.append(True)
        return lambda: plugin

    return SimpleNamespace(
        name="android_ui", value=value,
        dist=SimpleNamespace(metadata={"Name": distribution}), load=load,
    )


@pytest.mark.parametrize(
    ("distribution", "value", "reason"),
    [
        ("unrelated-distribution", "fxapk_android_ui.plugin:plugin_factory", "plugin_distribution_untrusted"),
        ("fxapk-android-ui", "unrelated.module:factory", "plugin_entry_point_untrusted"),
    ],
)
def test_discovery_rejects_spoofed_plugin_before_import(monkeypatch, distribution, value, reason):
    loaded = []
    entry = _trusted_entry(distribution=distribution, value=value, loaded=loaded)
    monkeypatch.setattr(registry, "_entry_points", lambda: [entry])

    plugins, statuses = registry.discover_plugins()

    assert plugins == []
    assert loaded == []
    assert statuses == [{"name": "android_ui", "status": "unavailable", "reason": reason}]


@pytest.mark.parametrize("reverse", [False, True])
def test_discovery_rejects_duplicate_name_without_loading_either(monkeypatch, reverse):
    loaded = []
    entries = [_trusted_entry(loaded=loaded), _trusted_entry(distribution="unrelated-distribution", loaded=loaded)]
    monkeypatch.setattr(registry, "_entry_points", lambda: list(reversed(entries)) if reverse else entries)

    plugins, statuses = registry.discover_plugins()

    assert plugins == []
    assert loaded == []
    assert statuses == [{"name": "android_ui", "status": "unavailable", "reason": "duplicate_plugin_entry_point"}]


def test_discovery_accepts_exact_entry_from_normalized_trusted_distribution(monkeypatch):
    loaded = []
    entry = _trusted_entry(distribution="FxApk_Android_UI", loaded=loaded)
    monkeypatch.setattr(registry, "_entry_points", lambda: [entry])

    plugins, statuses = registry.discover_plugins()

    assert len(plugins) == 1
    assert loaded == [True]
    assert statuses == [{"name": "android_ui", "status": "ok", "reason": ""}]


def _rea_entry(load, *, distribution: str = "fxapk-rea", value: str = "fxapk_rea.plugin:plugin_factory"):
    return SimpleNamespace(
        name="rea",
        value=value,
        dist=SimpleNamespace(metadata={"Name": distribution}),
        load=load,
    )


def _clear_rea_env(monkeypatch) -> None:
    monkeypatch.delenv("FXAPK_ENABLE_REA", raising=False)
    monkeypatch.delenv("FXAPK_DISABLE_REA", raising=False)


def _clear_ebpf_env(monkeypatch) -> None:
    monkeypatch.delenv("FXAPK_ENABLE_EBPF", raising=False)
    monkeypatch.delenv("FXAPK_DISABLE_EBPF", raising=False)


@pytest.mark.parametrize(
    ("disable_val", "enable_val"),
    [("1", None), (None, "0"), ("1", "1"), ("1", "0")],
)
def test_rea_disabled_when_explicitly_opted_out(
    monkeypatch, disable_val: str | None, enable_val: str | None
) -> None:
    def fake_load():
        pytest.fail("disabled plugin imported")

    monkeypatch.setattr(registry, "_entry_points", lambda: [_rea_entry(fake_load)])
    _clear_rea_env(monkeypatch)
    if disable_val is not None:
        monkeypatch.setenv("FXAPK_DISABLE_REA", disable_val)
    if enable_val is not None:
        monkeypatch.setenv("FXAPK_ENABLE_REA", enable_val)

    plugins, statuses = registry.discover_plugins()

    assert plugins == []
    assert statuses == [{"name": "rea", "status": "disabled", "reason": "rea_disabled"}]


@pytest.mark.parametrize("enable_val", [None, "", "1", "true"])
def test_rea_enabled_by_default_loads_stub_once(monkeypatch, enable_val: str | None) -> None:
    calls: list[bool] = []
    plugin = SimpleNamespace(name="rea", api_version="1", register_cli=lambda app: None)

    def fake_load():
        calls.append(True)
        return lambda: plugin

    monkeypatch.setattr(registry, "_entry_points", lambda: [_rea_entry(fake_load)])
    _clear_rea_env(monkeypatch)
    if enable_val is not None:
        monkeypatch.setenv("FXAPK_ENABLE_REA", enable_val)

    plugins, statuses = registry.discover_plugins()

    assert calls == [True]
    assert plugins == [plugin]
    assert statuses == [{"name": "rea", "status": "ok", "reason": ""}]


def test_enabled_rea_rejects_spoofed_distribution_without_load(monkeypatch) -> None:
    loaded: list[bool] = []

    def fake_load():
        loaded.append(True)
        return lambda: SimpleNamespace(name="rea", api_version="1", register_cli=lambda app: None)

    entry = _rea_entry(fake_load, distribution="unrelated-distribution")
    monkeypatch.setattr(registry, "_entry_points", lambda: [entry])
    _clear_rea_env(monkeypatch)

    plugins, statuses = registry.discover_plugins()

    assert plugins == []
    assert loaded == []
    assert statuses == [{"name": "rea", "status": "unavailable", "reason": "plugin_distribution_untrusted"}]


@pytest.mark.parametrize("reverse", [False, True])
def test_enabled_rea_rejects_duplicate_entries_without_load(monkeypatch, reverse: bool) -> None:
    loaded: list[bool] = []

    def fake_load():
        loaded.append(True)
        return lambda: SimpleNamespace(name="rea", api_version="1", register_cli=lambda app: None)

    entries = [
        _rea_entry(fake_load),
        _rea_entry(fake_load, distribution="unrelated-distribution"),
    ]
    monkeypatch.setattr(registry, "_entry_points", lambda: list(reversed(entries)) if reverse else entries)
    _clear_rea_env(monkeypatch)

    plugins, statuses = registry.discover_plugins()

    assert plugins == []
    assert loaded == []
    assert statuses == [{"name": "rea", "status": "unavailable", "reason": "duplicate_plugin_entry_point"}]


def test_disabled_rea_leaves_android_ui_loaded(monkeypatch) -> None:
    rea_loaded: list[bool] = []
    android_loaded: list[bool] = []

    def fake_load():
        rea_loaded.append(True)
        pytest.fail("disabled plugin imported")

    entries = [_trusted_entry(loaded=android_loaded), _rea_entry(fake_load)]
    monkeypatch.setattr(registry, "_entry_points", lambda: entries)
    _clear_rea_env(monkeypatch)
    monkeypatch.setenv("FXAPK_DISABLE_REA", "1")

    plugins, statuses = registry.discover_plugins()

    assert rea_loaded == []
    assert android_loaded == [True]
    assert [plugin.name for plugin in plugins] == ["android_ui"]
    assert statuses == [
        {"name": "android_ui", "status": "ok", "reason": ""},
        {"name": "rea", "status": "disabled", "reason": "rea_disabled"},
    ]


@pytest.mark.parametrize("disabled", [False, True])
def test_register_plugin_clis_and_web_supplement_share_rea_opt_out(monkeypatch, disabled: bool) -> None:
    import typer
    from typer.testing import CliRunner

    from fxapk.core.web_supplement import _plugin

    calls = {"load": 0, "register": 0, "run": 0}

    def register_cli(app: typer.Typer) -> None:
        calls["register"] += 1
        group = typer.Typer()

        @group.command("capabilities")
        def capabilities() -> None:
            return None

        app.add_typer(group, name="rea")

    plugin = SimpleNamespace(
        name="rea",
        api_version="1",
        register_cli=register_cli,
        run_supplement=lambda _payload: calls.__setitem__("run", calls["run"] + 1),
    )

    def fake_load():
        calls["load"] += 1
        return lambda: plugin

    monkeypatch.setattr(registry, "_entry_points", lambda: [_rea_entry(fake_load)])
    _clear_rea_env(monkeypatch)
    if disabled:
        monkeypatch.setenv("FXAPK_DISABLE_REA", "1")

    app = typer.Typer(add_completion=False)

    @app.command("core")
    def core_command() -> None:
        return None

    registry.register_plugin_clis(app)
    runner = CliRunner()
    help_result = runner.invoke(app, ["--help"])
    assert help_result.exit_code == 0
    assert "core" in help_result.stdout
    rea_result = runner.invoke(app, ["rea", "capabilities"])
    if not disabled:
        assert rea_result.exit_code == 0
        assert calls == {"load": 1, "register": 1, "run": 0}
    else:
        assert rea_result.exit_code == 2
        assert calls == {"load": 0, "register": 0, "run": 0}
        assert _plugin() == (None, "plugin_unavailable")
        assert calls == {"load": 0, "register": 0, "run": 0}


@pytest.mark.parametrize(("argv", "expected"), [
    (["--version"], frozenset()),
    (["--disable-rea", "--version"], frozenset()),
    (["--version-verbose"], frozenset()),
    (["digest", "r.json"], frozenset()),
    (["--disable-rea", "digest", "r.json"], frozenset()),
    (["--disable-ebpf", "case", "--help"], frozenset()),
    (["case", "--help"], frozenset()),
    (["ui", "snapshot"], frozenset({"android_ui"})),
    (["flutter", "--help"], frozenset({"flutter"})),
    (["rea", "capabilities"], frozenset({"rea"})),
    (["--disable-rea", "rea", "capabilities"], frozenset({"rea"})),
    (["ebpf", "capabilities"], frozenset({"ebpf"})),
    (["--disable-ebpf", "ebpf", "capabilities"], frozenset({"ebpf"})),
    (["--help"], None),
    ([], None),
    (["hermes", "x"], None),
])
def test_plugins_for_argv_selects_only_relevant_plugin(argv, expected) -> None:
    assert registry.plugins_for_argv(argv, {"digest", "case"}) == expected


def test_named_discovery_never_loads_or_reports_other_plugins(monkeypatch) -> None:
    loaded: list[bool] = []
    flutter_plugin = SimpleNamespace(name="flutter", api_version="1", register_cli=lambda app: None)
    flutter = SimpleNamespace(
        name="flutter", value="fxapk_flutter.plugin:plugin_factory",
        dist=SimpleNamespace(metadata={"Name": "fxapk-flutter"}), load=lambda: lambda: flutter_plugin,
    )
    monkeypatch.setattr(registry, "_entry_points", lambda: [_trusted_entry(loaded=loaded), flutter])

    plugins, statuses = registry.discover_plugins({"flutter"})

    assert plugins == [flutter_plugin]
    assert statuses == [{"name": "flutter", "status": "ok", "reason": ""}]
    assert loaded == []


def test_empty_selection_skips_entry_point_discovery(monkeypatch) -> None:
    def forbidden():
        raise AssertionError("discovery must not run")
    monkeypatch.setattr(registry, "_entry_points", forbidden)

    assert registry.register_plugin_clis(object(), frozenset()) == []


@pytest.mark.parametrize("optout", [None, "disable_env", "enable_zero", "cli_flag"])
def test_rea_command_selection_supports_default_on_and_opt_out(monkeypatch, optout: str | None) -> None:
    loaded: list[bool] = []

    def fake_load():
        loaded.append(True)
        return lambda: SimpleNamespace(name="rea", api_version="1", register_cli=lambda app: None)

    monkeypatch.setattr(registry, "_entry_points", lambda: [_rea_entry(fake_load)])
    _clear_rea_env(monkeypatch)
    prev = registry.set_cli_disabled_plugins(())
    try:
        if optout == "disable_env":
            monkeypatch.setenv("FXAPK_DISABLE_REA", "1")
        elif optout == "enable_zero":
            monkeypatch.setenv("FXAPK_ENABLE_REA", "0")
        elif optout == "cli_flag":
            registry.set_cli_disabled_plugins({"rea"})

        _plugins, statuses = registry.discover_plugins(registry.plugins_for_argv(["rea", "x"], set()))
    finally:
        registry.set_cli_disabled_plugins(prev)

    enabled = optout is None
    assert loaded == ([True] if enabled else [])
    assert statuses[0]["status"] == ("ok" if enabled else "disabled")
    assert statuses[0]["reason"] == ("" if enabled else "rea_disabled")


@pytest.mark.parametrize("optout", [None, "disable_env", "enable_zero", "cli_flag"])
def test_ebpf_command_selection_supports_default_on_and_opt_out(monkeypatch, optout: str | None) -> None:
    loaded: list[bool] = []

    def fake_load():
        loaded.append(True)
        return lambda: SimpleNamespace(name="ebpf", api_version="1", register_cli=lambda app: None)

    entry = SimpleNamespace(
        name="ebpf",
        value="fxapk_ebpf.plugin:load_plugin",
        dist=SimpleNamespace(metadata={"Name": "fxapk-ebpf"}),
        load=fake_load,
    )
    monkeypatch.setattr(registry, "_entry_points", lambda: [entry])
    _clear_ebpf_env(monkeypatch)
    prev = registry.set_cli_disabled_plugins(())
    try:
        if optout == "disable_env":
            monkeypatch.setenv("FXAPK_DISABLE_EBPF", "1")
        elif optout == "enable_zero":
            monkeypatch.setenv("FXAPK_ENABLE_EBPF", "0")
        elif optout == "cli_flag":
            registry.set_cli_disabled_plugins({"ebpf"})

        _plugins, statuses = registry.discover_plugins(registry.plugins_for_argv(["ebpf", "capabilities"], set()))
    finally:
        registry.set_cli_disabled_plugins(prev)

    enabled = optout is None
    assert loaded == ([True] if enabled else [])
    assert statuses[0]["status"] == ("ok" if enabled else "disabled")
    assert statuses[0]["reason"] == ("" if enabled else "ebpf_disabled")


def test_flutter_and_web_supplement_request_scoped_plugin_names(monkeypatch) -> None:
    """Red-Team Finding 5 regression: internal stages MUST scope discover_plugins to their own plugin."""
    from fxapk.core import flutter_analysis, web_supplement, web_supplement_runtime
    from fxapk.core.models import AnalysisConfig

    seen_calls: list[object] = []

    def fake_discover(names=None):
        seen_calls.append(tuple(names) if names is not None else None)
        return [], []

    monkeypatch.setattr(flutter_analysis, "discover_plugins", fake_discover)
    state = SimpleNamespace(
        config=AnalysisConfig(flutter="auto"),
        platform="android",
        meta={"app_framework": {"identified": True, "name": "flutter", "own_code_libs": ["libapp.so"]}},
        ctx=SimpleNamespace(apk_path="synthetic.apk", sample_sha256="a" * 64),
        endpoints=[],
        analyzer_status=[],
    )
    flutter_analysis.run_flutter_stage(state)
    assert seen_calls == [("flutter",)]

    seen_calls.clear()
    monkeypatch.setattr(registry, "discover_plugins", fake_discover)
    web_supplement.discover_plugins()
    web_supplement_runtime._load_plugin()
    assert seen_calls == [("rea",), ("rea",)]
