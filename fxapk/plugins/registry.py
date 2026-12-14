"""Optional plugin discovery with strict failure isolation."""
from __future__ import annotations

import importlib.metadata
import logging
import os
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from fxapk.plugins.contracts import PLUGIN_API_VERSION

logger = logging.getLogger(__name__)

_ENTRYPOINT_GROUP = "fxapk.plugins"
_ALLOWED = {
    "flutter": ("fxapk-flutter", "fxapk_flutter.plugin:plugin_factory"),
    "android_ui": ("fxapk-android-ui", "fxapk_android_ui.plugin:plugin_factory"),
    "rea": ("fxapk-rea", "fxapk_rea.plugin:plugin_factory"),
    "hermes": ("fxapk-hermes", "fxapk_hermes.plugin:plugin_factory"),
    "ebpf": ("fxapk-ebpf", "fxapk_ebpf.plugin:load_plugin"),
}

# Top-level command name -> plugin entry-point name, for plugins whose command
# differs from or is known by its entry name. Unlisted commands fall back to all.
_COMMAND_PLUGINS = {"flutter": "flutter", "ui": "android_ui", "rea": "rea", "ebpf": "ebpf"}
_VERSION_FLAGS = frozenset({"--version", "--version-verbose"})
_OPT_OUT_ENVS: dict[str, tuple[str, str]] = {
    "rea": ("FXAPK_DISABLE_REA", "FXAPK_ENABLE_REA"),
    "ebpf": ("FXAPK_DISABLE_EBPF", "FXAPK_ENABLE_EBPF"),
}
_DISABLE_CLI_FLAGS: dict[str, str] = {
    "--disable-rea": "rea",
    "--disable-ebpf": "ebpf",
}
_CLI_DISABLED_PLUGINS: frozenset[str] = frozenset()


def disabled_plugins_from_argv(argv: Iterable[str]) -> frozenset[str]:
    """Return plugin names explicitly opted out via root CLI flags before the subcommand."""
    disabled: set[str] = set()
    for arg in argv:
        if arg == "--":
            break
        plugin = _DISABLE_CLI_FLAGS.get(arg)
        if plugin is not None:
            disabled.add(plugin)
            continue
        if not arg.startswith("-"):
            break
    return frozenset(disabled)


def set_cli_disabled_plugins(names: Iterable[str]) -> frozenset[str]:
    """Replace process-scoped CLI opt-out plugin state and return the previous set."""
    global _CLI_DISABLED_PLUGINS
    previous = _CLI_DISABLED_PLUGINS
    _CLI_DISABLED_PLUGINS = frozenset(name for name in names if name in _OPT_OUT_ENVS)
    return previous


def get_cli_disabled_plugins() -> frozenset[str]:
    """Return the current process-scoped CLI opt-out plugin names."""
    return _CLI_DISABLED_PLUGINS


def is_plugin_disabled(
    name: str,
    env: Mapping[str, str] | None = None,
    *,
    cli_disabled: Iterable[str] | None = None,
) -> bool:
    """Return True only when an optional plugin is explicitly disabled by env or CLI."""
    pair = _OPT_OUT_ENVS.get(name)
    if pair is None:
        return False
    disabled_set = _CLI_DISABLED_PLUGINS if cli_disabled is None else frozenset(cli_disabled)
    if name in disabled_set:
        return True
    source = os.environ if env is None else env
    disable_key, enable_key = pair
    return source.get(disable_key) == "1" or source.get(enable_key) == "0"


def plugins_for_argv(argv: Iterable[str], core_commands: Iterable[str]) -> frozenset[str] | None:
    """Plugin names one CLI invocation needs; ``None`` means every allowed plugin.

    Core commands and bare version flags need none. A known plugin command needs
    only its own plugin. Help, missing or unknown commands keep full discovery so
    the listing and "No such command" behaviour stay unchanged.
    """
    args = [arg for arg in argv if arg not in _DISABLE_CLI_FLAGS]
    command = next((arg for arg in args if not arg.startswith("-")), None)
    if command is None:
        return frozenset() if _VERSION_FLAGS.intersection(args) else None
    if command in _COMMAND_PLUGINS:
        return frozenset({_COMMAND_PLUGINS[command]})
    if command in set(core_commands):
        return frozenset()
    return None


def _entry_points() -> Iterable[importlib.metadata.EntryPoint]:
    discovered = importlib.metadata.entry_points()
    if hasattr(discovered, "select"):
        return discovered.select(group=_ENTRYPOINT_GROUP)
    return discovered.get(_ENTRYPOINT_GROUP, ())


def discover_plugins(names: Iterable[str] | None = None) -> tuple[list[Any], list[dict[str, str]]]:
    """Load known optional plugins without letting one affect core commands.

    ``names`` restricts discovery to those plugins; others are neither loaded nor reported.
    """
    wanted = None if names is None else frozenset(names)
    if wanted is not None and not wanted:
        return [], []
    plugins: list[Any] = []
    statuses: list[dict[str, str]] = []
    try:
        entries = sorted(_entry_points(), key=lambda item: item.name)
    except Exception:
        logger.exception("[plugins] entry-point discovery failed")
        return [], [{"name": "plugins", "status": "unavailable", "reason": "discovery_failed"}]

    counts = Counter(entry.name for entry in entries if entry.name in _ALLOWED)
    seen: set[str] = set()
    for entry in entries:
        if entry.name not in _ALLOWED or entry.name in seen or (wanted is not None and entry.name not in wanted):
            continue
        seen.add(entry.name)
        if is_plugin_disabled(entry.name):
            statuses.append({"name": entry.name, "status": "disabled", "reason": f"{entry.name}_disabled"})
            continue
        if counts[entry.name] != 1:
            statuses.append({"name": entry.name, "status": "unavailable", "reason": "duplicate_plugin_entry_point"})
            continue
        try:
            distribution, expected_entry = _ALLOWED[entry.name]
            metadata = getattr(getattr(entry, "dist", None), "metadata", {})
            name = metadata.get("Name", "")
            normalized = re.sub(r"[-_.]+", "-", name).lower() if isinstance(name, str) else ""
            if normalized != distribution:
                statuses.append({"name": entry.name, "status": "unavailable", "reason": "plugin_distribution_untrusted"})
                continue
            if entry.value != expected_entry:
                statuses.append({"name": entry.name, "status": "unavailable", "reason": "plugin_entry_point_untrusted"})
                continue
            factory = entry.load()
            plugin = factory()
            if getattr(plugin, "name", "") != entry.name:
                raise ValueError("plugin_name_mismatch")
            if getattr(plugin, "api_version", "") != PLUGIN_API_VERSION:
                raise ValueError("plugin_api_version_unsupported")
            if not callable(getattr(plugin, "register_cli", None)):
                raise ValueError("plugin_register_cli_missing")
            plugins.append(plugin)
            statuses.append({"name": entry.name, "status": "ok", "reason": ""})
        except Exception as exc:  # noqa: BLE001 - external plugin must never break fxapk
            logger.exception("[plugins] failed loading %s", entry.name)
            statuses.append({"name": entry.name, "status": "unavailable", "reason": type(exc).__name__})
    return plugins, statuses


def register_plugin_clis(app: Any, names: Iterable[str] | None = None) -> list[dict[str, str]]:
    """Register optional command groups and return their discovery state."""
    plugins, statuses = discover_plugins(names)
    for plugin in plugins:
        try:
            plugin.register_cli(app)
        except Exception as exc:  # noqa: BLE001 - command registration is optional
            logger.exception("[plugins] failed registering CLI for %s", plugin.name)
            statuses = [
                {**status, "status": "unavailable", "reason": type(exc).__name__}
                if status["name"] == plugin.name else status
                for status in statuses
            ]
    return statuses
