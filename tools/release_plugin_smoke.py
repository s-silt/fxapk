"""Check the offline CLI contract of installed fxapk wheels; does not build or publish.

Create a fresh venv for each mode. Pass the exact paths of the core and,
for registered/full mode, the plugin wheels directly to pip (not package names
found through an index). For example, install from a local wheelhouse::

    /path/to/venv/bin/python -m pip install --no-index --find-links /path/to/wheelhouse \
        CORE.whl UI.whl EBPF.whl FLUTTER.whl HERMES.whl REA.whl
    /path/to/venv/bin/python -m pip install --no-deps --no-index \
        /path/to/wheelhouse/ASC.whl /path/to/wheelhouse/MCP.whl

Then run from outside the checkout with the same venv Python::

    /path/to/venv/bin/python -I /path/to/checkout/tools/release_plugin_smoke.py \
        --expect-version VERSION core
    /path/to/venv/bin/python -I /path/to/checkout/tools/release_plugin_smoke.py \
        --expect-version VERSION full

Modes:
- ``core``: core wheel only (all seven optional plugins absent/disabled).
- ``registered``: core + 5 ``fxapk.plugins`` wheels + ``fxapk-mcp`` (CI/release compatibility).
- ``full``: all 8 locally prebuilt wheels (core + 5 ``fxapk.plugins`` + ``fxapk-asc``
  + ``fxapk-mcp``), including isolated venv CLI/submodule origin checks (handling
  namespace package ``fxapk_hermes`` via submodule spec paths), REA/eBPF enabled-by-default,
  cold-start zero-plugin-import, and opt-out checks, ``selfcheck --offline`` / ``--no-probe``,
  eight read-only MCP registrations, and a minimal synthetic offline ``analyze`` -> ``digest`` -> ``evidence pack/verify`` + damaged-copy check.

Use separate environments for ``core`` and ``registered``/``full``. ``fxapk-asc`` and
``fxapk-mcp`` may be installed with ``--no-deps`` so offline smoke validates their
local wheel provenance, metadata, isolated module paths, and console/CLI contracts
without fetching external PyPI packages.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from importlib.metadata import (
    Distribution,
    EntryPoint,
    PackageNotFoundError,
    distribution,
    entry_points,
)
from pathlib import Path

GROUP = "fxapk.plugins"
CONSOLE_GROUP = "console_scripts"
REGISTERED = {
    "android_ui": ("fxapk-android-ui", "fxapk_android_ui.plugin:plugin_factory"),
    "ebpf": ("fxapk-ebpf", "fxapk_ebpf.plugin:load_plugin"),
    "flutter": ("fxapk-flutter", "fxapk_flutter.plugin:plugin_factory"),
    "hermes": ("fxapk-hermes", "fxapk_hermes.plugin:plugin_factory"),
    "rea": ("fxapk-rea", "fxapk_rea.plugin:plugin_factory"),
}
ASC_DIST = "fxapk-asc"
ASC_REQUIRED_DEPS = ("droidasc", "axml", "mutf8")
MCP_DIST = "fxapk-mcp"
MCP_SCRIPT = ("fxapk-mcp", "fxapk_mcp.server:main")
ALL_PLUGIN_NAMES = ("android_ui", "asc", "ebpf", "flutter", "hermes", "mcp", "rea")


class SmokeFailure(Exception):
    """A failed check, with a stable diagnostic independent of machine paths."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise SmokeFailure(code)


def _normalize_name(raw: str | None) -> str:
    return re.sub(r"[-_.]+", "-", (raw or "").lower())


def _requires_include(dist: Distribution, names: tuple[str, ...]) -> bool:
    requires = [_normalize_name(req.strip()) for req in (dist.requires or ())]
    return all(
        any(re.match(rf"^{re.escape(name)}(?:[<>=!~; \[]|$)", req) for req in requires)
        for name in names
    )


def validate_registry(entries: list[EntryPoint], mode: str) -> None:
    wanted = REGISTERED if mode in {"registered", "full"} else {}
    require(
        len(entries) == len(wanted) and {entry.name for entry in entries} == set(wanted),
        "unexpected_plugin_entries",
    )
    for entry in entries:
        owner = entry.dist
        if owner is None:
            raise SmokeFailure("plugin_distribution_missing")
        name = _normalize_name(owner.metadata["Name"])
        require((name, entry.value) == wanted[entry.name], "unexpected_plugin_target")
        require_local_wheel(owner)
        if mode == "full":
            require(
                owner.metadata.get_all("License-Expression", []) == ["MIT"],
                "plugin_license_metadata",
            )


def validate_asc_distribution(mode: str) -> None:
    if mode == "core":
        try:
            distribution(ASC_DIST)
        except PackageNotFoundError:
            return
        raise SmokeFailure("unexpected_asc_distribution")
    try:
        dist = distribution(ASC_DIST)
    except PackageNotFoundError as exc:
        raise SmokeFailure("asc_distribution_missing") from exc
    require_local_wheel(dist)
    require(dist.metadata.get_all("License-Expression", []) == ["MIT"], "asc_license_metadata")
    require(_requires_include(dist, ASC_REQUIRED_DEPS), "asc_requires_dist")
    asc_plugin_entries = [
        ep
        for ep in entry_points(group=GROUP)
        if ep.dist is not None and _normalize_name(ep.dist.metadata["Name"]) == ASC_DIST
    ]
    require(not asc_plugin_entries, "unexpected_asc_plugin_entry")


def validate_mcp_distribution(mode: str) -> None:
    if mode == "core":
        try:
            distribution(MCP_DIST)
        except PackageNotFoundError:
            pass
        else:
            raise SmokeFailure("unexpected_mcp_distribution")
        scripts = [ep for ep in entry_points(group=CONSOLE_GROUP) if ep.name == MCP_SCRIPT[0]]
        require(not scripts, "unexpected_mcp_script")
        return
    try:
        dist = distribution(MCP_DIST)
    except PackageNotFoundError as exc:
        raise SmokeFailure("mcp_distribution_missing") from exc
    require_local_wheel(dist)
    require(dist.metadata.get_all("License-Expression", []) == ["MIT"], "mcp_license_metadata")
    require(_requires_include(dist, ("fxapk", "mcp")), "mcp_requires_dist")
    mcp_plugin_entries = [
        ep
        for ep in entry_points(group=GROUP)
        if ep.dist is not None and _normalize_name(ep.dist.metadata["Name"]) == MCP_DIST
    ]
    require(not mcp_plugin_entries, "unexpected_mcp_plugin_entry")
    scripts = [ep for ep in entry_points(group=CONSOLE_GROUP) if ep.name == MCP_SCRIPT[0]]
    require(len(scripts) == 1, "mcp_console_script_missing")
    script = scripts[0]
    owner = script.dist
    if owner is None:
        raise SmokeFailure("mcp_distribution_missing")
    name = _normalize_name(owner.metadata["Name"])
    require((name, script.value) == MCP_SCRIPT, "unexpected_mcp_script")
    require_local_wheel(owner)


def _run_installed_ex(
    argv: list[str],
    root: Path,
    *,
    extra_env: dict[str, str] | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    # Retain OS runtime settings, but not project flags, Python import paths or user config.
    env = {
        key: value
        for key, value in os.environ.items()
        if key.upper()
        in {"PATH", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "LANG", "LC_ALL"}
    }
    for key in (
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "TMP",
        "TEMP",
        "TMPDIR",
    ):
        env[key] = str(root)
    env.update(PYTHONUTF8="1", NO_COLOR="1")
    if extra_env:
        env.update(extra_env)
    try:
        return subprocess.run(
            argv,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SmokeFailure("cli_timeout") from exc
    except (OSError, UnicodeError) as exc:
        raise SmokeFailure("cli_unavailable") from exc


def run_installed(argv: list[str], root: Path) -> subprocess.CompletedProcess[str]:
    return _run_installed_ex(argv, root)


def _cli_executable() -> Path:
    return Path(sys.executable).parent / ("fxapk.exe" if os.name == "nt" else "fxapk")


def run_cli(args: list[str], root: Path) -> subprocess.CompletedProcess[str]:
    return run_installed([str(_cli_executable()), *args], root)


def _run_cli_ex(
    args: list[str],
    root: Path,
    *,
    extra_env: dict[str, str] | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    return _run_installed_ex(
        [str(_cli_executable()), *args],
        root,
        extra_env=extra_env,
        timeout=timeout,
    )


def _extract_import_path(detail: str) -> str:
    start_marker = "import_path="
    end_marker = " distribution="
    start = detail.find(start_marker)
    if start < 0:
        return ""
    start += len(start_marker)
    end = detail.find(end_marker, start)
    return detail[start:end].strip() if end > start else ""


def check_cli_executable_in_venv() -> None:
    prefix = Path(sys.prefix).resolve()
    checkout = Path(__file__).resolve().parents[1]
    exe = _cli_executable()
    require(exe.is_file(), "cli_executable_missing")
    resolved = exe.resolve()
    require(
        resolved.is_relative_to(prefix) and not resolved.is_relative_to(checkout),
        "cli_outside_venv",
    )


_ISOLATED_ORIGIN_PROBE = """
import importlib.util
from pathlib import Path
import sys

try:
    mode = sys.argv[1]
    checkout = Path(sys.argv[2]).resolve()
    prefix = Path(sys.prefix).resolve()
    modules = ["fxapk.cli"]
    if mode == "full":
        modules.extend([
            "fxapk_android_ui.plugin",
            "fxapk_ebpf.plugin",
            "fxapk_ebpf.uprobe_offset_locator",
            "fxapk_flutter.plugin",
            "fxapk_hermes.plugin",
            "fxapk_hermes.worker",
            "fxapk_rea.plugin",
            "fxapk_asc.worker",
            "fxapk_mcp.server",
        ])
    for mod in modules:
        spec = importlib.util.find_spec(mod)
        if spec is None or spec.origin is None:
            raise RuntimeError(f"missing_spec:{mod}")
        origin = Path(spec.origin).resolve()
        if not origin.is_relative_to(prefix) or origin.is_relative_to(checkout):
            raise RuntimeError(f"unexpected_origin:{mod}")
    if mode == "full":
        # Hermes is a namespace package: validate submodule_search_locations, never root __file__.
        hermes_ns = importlib.util.find_spec("fxapk_hermes")
        if hermes_ns is None or not hermes_ns.submodule_search_locations:
            raise RuntimeError("missing_hermes_namespace")
        for loc in hermes_ns.submodule_search_locations:
            resolved = Path(loc).resolve()
            if not resolved.is_relative_to(prefix) or resolved.is_relative_to(checkout):
                raise RuntimeError("unexpected_hermes_namespace_location")
        import fxapk_asc
        if "droidasc" in sys.modules:
            raise RuntimeError("asc_imported_droidasc")
except Exception:
    sys.exit(1)
print("isolated_origins_ok")
"""


def check_isolated_origins(root: Path, mode: str) -> None:
    checkout = Path(__file__).resolve().parents[1]
    proc = _run_installed_ex(
        [sys.executable, "-I", "-c", _ISOLATED_ORIGIN_PROBE, mode, str(checkout)],
        root,
    )
    require(
        proc.returncode == 0 and proc.stdout.strip() == "isolated_origins_ok",
        "isolated_origins_failed",
    )


def check_selfcheck_offline(root: Path, mode: str) -> None:
    prefix = Path(sys.prefix).resolve()
    proc = _run_cli_ex(["selfcheck", "--offline"], root)
    require(proc.returncode == 0, "selfcheck_offline_exit")
    try:
        payload = json.loads(proc.stdout)
    except ValueError as exc:
        raise SmokeFailure("selfcheck_offline_json") from exc
    require(isinstance(payload, dict) and payload.get("ok") is True, "selfcheck_offline_not_ok")
    by_name = {
        row["name"]: row
        for row in payload.get("components", [])
        if isinstance(row, dict) and isinstance(row.get("name"), str)
    }
    version_row = by_name.get("version")
    if not isinstance(version_row, dict) or version_row.get("status") != "ok":
        raise SmokeFailure("selfcheck_version_not_ok")
    import_path = _extract_import_path(str(version_row.get("detail", "")))
    require(
        bool(import_path) and Path(import_path).resolve().is_relative_to(prefix),
        "selfcheck_cli_outside_venv",
    )
    require(
        (by_name.get("online-enrichment") or {}).get("status") == "disabled"
        and (by_name.get("device") or {}).get("status") == "disabled",
        "selfcheck_offline_probes_not_disabled",
    )

    plugin_rows = {
        name: by_name.get(f"plugin:{name}") for name in ALL_PLUGIN_NAMES
    }
    require(all(isinstance(row, dict) for row in plugin_rows.values()), "selfcheck_plugins_missing")

    if mode == "core":
        for row in plugin_rows.values():
            assert isinstance(row, dict)
            require(
                row.get("status") == "missing"
                and "plugin_not_installed" in str(row.get("detail", "")),
                "selfcheck_core_plugin_unexpected",
            )
        return

    # mode == "full"
    rea_row = plugin_rows["rea"]
    assert isinstance(rea_row, dict)
    require(rea_row.get("status") == "ok", "selfcheck_rea_not_ok")
    ebpf_row = plugin_rows["ebpf"]
    assert isinstance(ebpf_row, dict)
    require(ebpf_row.get("status") == "ok", "selfcheck_ebpf_not_ok")
    for ready_name in ("android_ui", "hermes"):
        row = plugin_rows[ready_name]
        assert isinstance(row, dict)
        require(row.get("status") == "ok", f"selfcheck_{ready_name}_not_ok")
    for dep_gated_name in ("flutter", "asc", "mcp"):
        row = plugin_rows[dep_gated_name]
        assert isinstance(row, dict)
        status = row.get("status")
        detail = str(row.get("detail", ""))
        valid_installed = status == "ok" or (
            status == "missing" and detail.startswith("missing_dependencies:")
        )
        require(valid_installed, f"selfcheck_{dep_gated_name}_metadata_invalid")

    # Verify --no-probe also skips outward network and device probes.
    no_probe = _run_cli_ex(["selfcheck", "--no-probe"], root)
    require(no_probe.returncode == 0, "selfcheck_no_probe_exit")
    try:
        np_payload = json.loads(no_probe.stdout)
    except ValueError as exc:
        raise SmokeFailure("selfcheck_no_probe_json") from exc
    np_by_name = {
        row["name"]: row
        for row in (np_payload.get("components", []) if isinstance(np_payload, dict) else [])
        if isinstance(row, dict) and isinstance(row.get("name"), str)
    }
    require(
        (np_by_name.get("online-enrichment") or {}).get("status") == "disabled"
        and (np_by_name.get("device") or {}).get("status") == "disabled",
        "selfcheck_no_probe_not_disabled",
    )

    # Verify explicit opt-out turns plugin:rea / plugin:ebpf to disabled without mutating host env.
    for plugin_name, cli_args, env_override, detail_code in (
        ("rea", ["selfcheck", "--offline"], {"FXAPK_DISABLE_REA": "1"}, "rea_disabled"),
        ("rea", ["--disable-rea", "selfcheck", "--offline"], None, "rea_disabled"),
        ("ebpf", ["selfcheck", "--offline"], {"FXAPK_DISABLE_EBPF": "1"}, "ebpf_disabled"),
        ("ebpf", ["--disable-ebpf", "selfcheck", "--offline"], None, "ebpf_disabled"),
    ):
        disabled_proc = _run_cli_ex(cli_args, root, extra_env=env_override)
        require(disabled_proc.returncode == 0, f"selfcheck_{plugin_name}_opt_out_exit")
        try:
            disabled_payload = json.loads(disabled_proc.stdout)
        except ValueError as exc:
            raise SmokeFailure(f"selfcheck_{plugin_name}_opt_out_json") from exc
        disabled_by_name = {
            row["name"]: row
            for row in (disabled_payload.get("components", []) if isinstance(disabled_payload, dict) else [])
            if isinstance(row, dict) and isinstance(row.get("name"), str)
        }
        target_row = disabled_by_name.get(f"plugin:{plugin_name}") or {}
        require(
            target_row.get("status") == "disabled" and target_row.get("detail") == detail_code,
            f"selfcheck_{plugin_name}_opt_out_not_disabled",
        )


def check_dex_capabilities(root: Path, mode: str) -> None:
    proc = _run_cli_ex(["dex", "capabilities"], root)
    require(proc.returncode == 0, "dex_capabilities_exit")
    try:
        receipt = json.loads(proc.stdout)
    except ValueError as exc:
        raise SmokeFailure("dex_capabilities_receipt") from exc
    require(
        isinstance(receipt, dict)
        and receipt.get("schema_version") == "dex-query-receipt/1"
        and receipt.get("provider") == "asc"
        and receipt.get("engine_executed") is False
        and isinstance(receipt.get("available"), bool),
        "dex_capabilities_receipt",
    )
    if mode == "core":
        require(
            receipt.get("available") is False and receipt.get("reason") == "provider_unavailable",
            "dex_capabilities_core_unexpected",
        )
    elif receipt.get("available") is False:
        reason = receipt.get("reason")
        require(isinstance(reason, str) and bool(reason), "dex_capabilities_reason_missing")


def check_rea_enabled_help(root: Path) -> None:
    proc = _run_cli_ex(["rea", "--help"], root)
    require(proc.returncode == 0 and "attach" in proc.stdout, "rea_enabled_help_failed")


def check_ebpf_enabled_help(root: Path) -> None:
    proc = _run_cli_ex(["ebpf", "--help"], root)
    require(proc.returncode == 0 and "locate-offsets" in proc.stdout, "ebpf_enabled_help_failed")


def _synthetic_apk(path: Path) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.example.synthetic"/>')
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 200)
        zf.writestr("assets/config.json", '{"api":"https://api.example.com/v1"}')


def _corrupt_first_member(src: Path, dst: Path) -> None:
    data = bytearray(src.read_bytes())
    with zipfile.ZipFile(src) as zf:
        info = next(
            (item for item in zf.infolist() if not item.is_dir() and item.compress_size > 0),
            None,
        )
    require(info is not None, "archive_corrupt_no_member")
    assert info is not None
    header = info.header_offset
    require(data[header : header + 4] == b"PK\x03\x04", "archive_corrupt_header")
    name_len = int.from_bytes(data[header + 26 : header + 28], "little")
    extra_len = int.from_bytes(data[header + 28 : header + 30], "little")
    payload_start = header + 30 + name_len + extra_len
    offset = payload_start + min(1, info.compress_size - 1)
    require(offset < len(data), "archive_corrupt_offset")
    data[offset] ^= 0xFF
    dst.write_bytes(bytes(data))


def check_synthetic_offline_pipeline(root: Path) -> None:
    work = root / "offline-pipeline"
    work.mkdir()
    apk = work / "synthetic.apk"
    _synthetic_apk(apk)
    expected_sha256 = hashlib.sha256(apk.read_bytes()).hexdigest()
    out = work / "out"

    analyzed = _run_cli_ex(["analyze", str(apk), "--offline", "--out", str(out)], root, timeout=120)
    require(analyzed.returncode == 0, "offline_analyze_failed")
    report_path = out / "synthetic.json"
    require(report_path.is_file(), "offline_report_missing")
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise SmokeFailure("offline_report_invalid_json") from exc
    require(
        isinstance(report, dict)
        and isinstance(report.get("meta"), dict)
        and report["meta"].get("sample_sha256") == expected_sha256
        and report["meta"].get("online") is False,
        "offline_report_contract_failed",
    )

    digested = _run_cli_ex(["digest", str(report_path)], root, timeout=60)
    require(digested.returncode == 0, "offline_digest_failed")
    try:
        digest_payload = json.loads(digested.stdout)
    except ValueError as exc:
        raise SmokeFailure("offline_digest_invalid_json") from exc
    require(
        isinstance(digest_payload, dict) and digest_payload.get("sha256") == expected_sha256,
        "offline_digest_contract_failed",
    )

    archive = work / "evidence.zip"
    packed = _run_cli_ex(["evidence", "pack", str(out), "--out", str(archive)], root, timeout=60)
    require(packed.returncode == 0 and archive.is_file(), "evidence_pack_failed")

    verified = _run_cli_ex(["evidence", "verify", str(archive)], root, timeout=60)
    require(verified.returncode == 0, "evidence_verify_failed")
    lines = [line for line in verified.stdout.strip().splitlines() if line.strip()]
    try:
        verify_receipt = json.loads(lines[-1]) if lines else None
    except ValueError as exc:
        raise SmokeFailure("evidence_verify_invalid_json") from exc
    require(
        isinstance(verify_receipt, dict) and verify_receipt.get("state") == "verified",
        "evidence_verify_not_verified",
    )

    damaged = work / "evidence-corrupt.zip"
    _corrupt_first_member(archive, damaged)
    rejected = _run_cli_ex(["evidence", "verify", str(damaged)], root, timeout=60)
    require(rejected.returncode != 0, "damaged_evidence_not_rejected")
    err_lines = [line for line in rejected.stderr.strip().splitlines() if line.strip()]
    try:
        reject_receipt = json.loads(err_lines[-1]) if err_lines else None
    except ValueError as exc:
        raise SmokeFailure("damaged_evidence_invalid_receipt") from exc
    require(
        isinstance(reject_receipt, dict) and reject_receipt.get("state") == "failed",
        "damaged_evidence_not_failed",
    )


_COLD_START_VERSION_PROBE = r"""
import sys

PLUGIN_ROOTS = {
    "fxapk_rea",
    "fxapk_ebpf",
    "fxapk_flutter",
    "fxapk_android_ui",
    "fxapk_hermes",
    "fxapk_asc",
    "fxapk_mcp",
}
attempted = set()

def audit(event, args):
    if event == "import":
        root = args[0].split(".")[0]
        if root in PLUGIN_ROOTS:
            attempted.add(root)

sys.addaudithook(audit)
sys.argv = ["fxapk", "--version"]
try:
    from fxapk.cli import main
    main()
finally:
    loaded = attempted | {name.split(".")[0] for name in sys.modules if name.split(".")[0] in PLUGIN_ROOTS}
    if loaded:
        sys.stderr.write("cold_start_plugin_import_detected:" + ",".join(sorted(loaded)) + "\n")
"""


def check_cold_start_version(root: Path) -> None:
    probe = run_installed([sys.executable, "-I", "-c", _COLD_START_VERSION_PROBE], root)
    require("cold_start_plugin_import_detected" not in probe.stderr, "cold_start_imported_plugins")
    require(probe.returncode == 0 and probe.stdout.strip().startswith("fxapk "), "cold_start_version_failed")


_OPT_OUT_PROBE = r"""
import sys

plugin_root = sys.argv[1]
cli_args = sys.argv[2:]
attempted = False

def audit(event, args):
    global attempted
    if event == "import" and args[0].split(".")[0] == plugin_root:
        attempted = True

sys.addaudithook(audit)
sys.argv = ["fxapk", *cli_args]
try:
    from fxapk.cli import main
    main()
finally:
    # importlib-based entry loaders may not fire the Python import audit event.
    if attempted or any(name.split(".")[0] == plugin_root for name in sys.modules):
        sys.stderr.write(f"{plugin_root}_import_detected\n")
"""


def check_rea_default(root: Path, *, installed: bool = True) -> None:
    if not installed:
        probe = run_installed([sys.executable, "-I", "-c", _OPT_OUT_PROBE, "fxapk_rea", "rea", "--help"], root)
        require("fxapk_rea_import_detected" not in probe.stderr, "rea_imported_when_missing")
        require(probe.returncode == 2 and "No such command 'rea'" in probe.stderr, "rea_not_disabled")
        return
    env_probe = _run_installed_ex(
        [sys.executable, "-I", "-c", _OPT_OUT_PROBE, "fxapk_rea", "rea", "--help"],
        root,
        extra_env={"FXAPK_DISABLE_REA": "1"},
    )
    require("fxapk_rea_import_detected" not in env_probe.stderr, "rea_imported_when_env_disabled")
    require(env_probe.returncode == 2 and "No such command 'rea'" in env_probe.stderr, "rea_env_opt_out_failed")
    flag_probe = _run_installed_ex(
        [sys.executable, "-I", "-c", _OPT_OUT_PROBE, "fxapk_rea", "--disable-rea", "rea", "--help"],
        root,
    )
    require("fxapk_rea_import_detected" not in flag_probe.stderr, "rea_imported_when_flag_disabled")
    require(flag_probe.returncode == 2 and "No such command 'rea'" in flag_probe.stderr, "rea_flag_opt_out_failed")


# Test only local command registration, without turning on REA in the core CLI.
# A sentinel is added so Typer cannot flatten the REA group into a single command.
_REA_REGISTRATION = """
from contextlib import redirect_stderr, redirect_stdout
from importlib.metadata import entry_points
from io import StringIO
import sys

try:
    with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
        import typer
        from fxapk.plugins.contracts import PLUGIN_API_VERSION

        entry = entry_points(group="fxapk.plugins", name="rea")["rea"]
        plugin = entry.load()()
        if plugin.name != "rea" or plugin.api_version != PLUGIN_API_VERSION:
            raise ValueError("rea_plugin_contract")
        app = typer.Typer()
        @app.command()
        def sentinel():
            pass
        plugin.register_cli(app)
        command = typer.main.get_command(app)
        context = command.make_context("fxapk", ["rea", "--help"], resilient_parsing=True)
        group = command.get_command(context, "rea")
        if group is None or "attach" not in group.commands:
            raise ValueError("rea_commands_missing")
except Exception:
    sys.exit(1)
print("rea_registration_ok")
"""


def check_rea_registration(root: Path) -> None:
    proc = run_installed([sys.executable, "-I", "-c", _REA_REGISTRATION], root)
    require(proc.returncode == 0 and proc.stdout.strip() == "rea_registration_ok",
            "rea_registration_failed")


def check_ebpf_default(root: Path, *, installed: bool = True) -> None:
    if not installed:
        probe = run_installed([sys.executable, "-I", "-c", _OPT_OUT_PROBE, "fxapk_ebpf", "ebpf", "--help"], root)
        require("fxapk_ebpf_import_detected" not in probe.stderr, "ebpf_imported_when_missing")
        require(probe.returncode == 2 and "No such command 'ebpf'" in probe.stderr, "ebpf_not_disabled")
        return
    env_probe = _run_installed_ex(
        [sys.executable, "-I", "-c", _OPT_OUT_PROBE, "fxapk_ebpf", "ebpf", "--help"],
        root,
        extra_env={"FXAPK_DISABLE_EBPF": "1"},
    )
    require("fxapk_ebpf_import_detected" not in env_probe.stderr, "ebpf_imported_when_env_disabled")
    require(env_probe.returncode == 2 and "No such command 'ebpf'" in env_probe.stderr, "ebpf_env_opt_out_failed")
    flag_probe = _run_installed_ex(
        [sys.executable, "-I", "-c", _OPT_OUT_PROBE, "fxapk_ebpf", "--disable-ebpf", "ebpf", "--help"],
        root,
    )
    require("fxapk_ebpf_import_detected" not in flag_probe.stderr, "ebpf_imported_when_flag_disabled")
    require(flag_probe.returncode == 2 and "No such command 'ebpf'" in flag_probe.stderr, "ebpf_flag_opt_out_failed")


_EBPF_REGISTRATION = """
from contextlib import redirect_stderr, redirect_stdout
from importlib.metadata import entry_points
from io import StringIO
from pathlib import Path
import sys
import tempfile

try:
    with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
        import typer
        from fxapk.plugins.contracts import PLUGIN_API_VERSION

        entry = entry_points(group="fxapk.plugins", name="ebpf")["ebpf"]
        plugin = entry.load()()
        if plugin.name != "ebpf" or plugin.api_version != PLUGIN_API_VERSION:
            raise ValueError("ebpf_plugin_contract")
        if "fxapk_ebpf.uprobe_offset_locator" in sys.modules:
            raise ValueError("ebpf_eager_weights_import")
        app = typer.Typer()
        @app.command()
        def sentinel():
            pass
        plugin.register_cli(app)
        if "fxapk_ebpf.uprobe_offset_locator" in sys.modules:
            raise ValueError("ebpf_register_cli_eager_weights_import")
        command = typer.main.get_command(app)
        context = command.make_context("fxapk", ["ebpf", "--help"], resilient_parsing=True)
        group = command.get_command(context, "ebpf")
        if group is None or not {"capabilities", "locate-offsets"} <= set(group.commands):
            raise ValueError("ebpf_commands_missing")
        from fxapk_ebpf.plugin import EXPECTED_SIGNATURES_FILE_SHA256, capabilities_report, locate_offsets
        cap = capabilities_report()
        if (
            cap.get("status") != "ok"
            or cap.get("signatures_file_sha256") != EXPECTED_SIGNATURES_FILE_SHA256
            or cap.get("live_attach_authorized") is not False
        ):
            raise ValueError("ebpf_capabilities_contract")
        with tempfile.TemporaryDirectory() as tmp:
            dummy = Path(tmp) / "unverified.bin"
            dummy.write_bytes(b"not-an-elf-binary")
            res = locate_offsets(dummy)
            if res.get("status") != "offset_unverified":
                raise ValueError("ebpf_offset_unverified_contract")
except Exception:
    sys.exit(1)
print("ebpf_registration_ok")
"""


def check_ebpf_registration(root: Path) -> None:
    proc = run_installed([sys.executable, "-I", "-c", _EBPF_REGISTRATION], root)
    require(
        proc.returncode == 0 and proc.stdout.strip() == "ebpf_registration_ok",
        "ebpf_registration_failed",
    )


def flutter_check(root: Path, *, valid: bool) -> None:
    case = "flutter_valid" if valid else "flutter_invalid"
    fixture = root / f"{case}.json"
    fixture.write_text(
        json.dumps({"schema_version": "fxapk-flutter-toolchain/1", "entries": []} if valid else {}),
        encoding="utf-8",
    )
    proc = run_cli(["flutter", "capabilities", "--toolchain", str(fixture)], root)
    require(proc.returncode == (0 if valid else 1), case + "_exit")
    try:
        receipt = json.loads(proc.stdout)
    except ValueError as exc:
        raise SmokeFailure(case + "_receipt") from exc
    require(
        isinstance(receipt, dict)
        and receipt.get("status") == ("configured" if valid else "unavailable")
        and receipt.get("execution_verified") is False
        and ((type(receipt.get("entries")) is int and receipt["entries"] == 0) if valid
             else receipt.get("reason") == "invalid_toolchain"),
        case + "_receipt",
    )


def hermes_check(root: Path) -> None:
    fixture = root / "hermes_invalid.hbc"
    fixture.write_bytes(b"not-hbc!")
    proc = run_cli(["hermes", "inspect", str(fixture)], root)
    require(proc.returncode == 1, "hermes_invalid_exit")
    try:
        receipt = json.loads(proc.stdout)
    except ValueError as exc:
        raise SmokeFailure("hermes_invalid_receipt") from exc
    require(
        isinstance(receipt, dict)
        and receipt.get("status") == "failed"
        and receipt.get("coverage_gap") == "not_hbc"
        and receipt.get("endpoint_candidates") == [],
        "hermes_invalid_receipt",
    )


_MCP_OFFLINE_PROBE = """
import ast
import importlib.util
import os
from pathlib import Path
import sys

try:
    prefix = Path(sys.prefix).resolve()
    for mod in (
        "fxapk_mcp",
        "fxapk_mcp.corpus_io",
        "fxapk_mcp.projection",
        "fxapk_mcp.report_views",
        "fxapk_mcp.provenance_views",
        "fxapk_mcp.server",
    ):
        spec = importlib.util.find_spec(mod)
        if spec is None or spec.origin is None:
            raise RuntimeError(f"missing_spec:{mod}")
        if not Path(spec.origin).resolve().is_relative_to(prefix):
            raise RuntimeError(f"unexpected_origin:{mod}")
    # Read the installed registrations without importing the optional MCP SDK.
    tree = ast.parse(Path(spec.origin).read_text(encoding="utf-8"))
    tools = [
        {kw.arg: kw.value for kw in decorator.keywords}
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        for decorator in node.decorator_list
        if isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and decorator.func.attr == "tool"
    ]
    expected = {
        "corpus_match", "evidence_slice", "blocked_claims", "five_layer_attribution",
        "provider_roles", "evidenced_actionability", "subpoena_receipts", "decode_provenance",
    }
    if len(tools) != len(expected) or {ast.literal_eval(tool["name"]) for tool in tools} != expected:
        raise RuntimeError("mcp_tool_inventory")
    for tool in tools:
        annotation = tool.get("annotations")
        if not isinstance(annotation, ast.Name) or getattr(annotation, "id") != "_READ_ONLY_ANNOTATIONS":
            raise RuntimeError("mcp_tool_annotation")
    exe = Path(sys.executable).parent / ("fxapk-mcp.exe" if os.name == "nt" else "fxapk-mcp")
    if not exe.is_file():
        raise RuntimeError("missing_console_script")
    from fxapk_mcp.corpus_io import CorpusRootError, resolve_corpus_root
    from fxapk_mcp.projection import corpus_match
    from fxapk_mcp import report_views

    try:
        resolve_corpus_root("relative/path")
    except CorpusRootError:
        pass
    else:
        raise RuntimeError("relative_root_accepted")
    res = corpus_match([], sample_sha256="not-a-sha256")
    if not isinstance(res, dict) or res.get("status") != "invalid_query":
        raise RuntimeError("invalid_query_contract")
    if not callable(getattr(report_views, "project_blocked_claims", None)):
        raise RuntimeError("report_views_missing")
except Exception:
    sys.exit(1)
print("mcp_offline_contract_ok")
"""


def check_mcp_offline_contract(root: Path) -> None:
    proc = run_installed([sys.executable, "-I", "-c", _MCP_OFFLINE_PROBE], root)
    require(
        proc.returncode == 0 and proc.stdout.strip() == "mcp_offline_contract_ok",
        "mcp_offline_contract_failed",
    )


def require_local_wheel(dist: Distribution) -> None:
    raw_origin = dist.read_text("direct_url.json")
    try:
        origin = json.loads(raw_origin) if raw_origin else None
    except ValueError as exc:
        raise SmokeFailure("local_wheel_required") from exc
    require(
        isinstance(origin, dict)
        and isinstance(origin.get("archive_info"), dict)
        and "dir_info" not in origin
        and isinstance(origin.get("url"), str)
        and origin["url"].startswith("file://")
        and origin["url"].endswith(".whl"),
        "local_wheel_required",
    )


def smoke(mode: str, expect_version: str, root: Path, checks: list[str]) -> None:
    require(bool(sys.flags.isolated) and sys.prefix != sys.base_prefix, "wheel_venv_required")
    core = distribution("fxapk")
    require_local_wheel(core)
    if mode == "full":
        require(core.metadata.get_all("License-Expression", []) == ["MIT"], "core_license_metadata")
    entries = list(entry_points(group=GROUP))
    validate_registry(entries, mode)
    checks.append("entry_point_inventory")
    if mode in {"core", "full"}:
        validate_asc_distribution(mode)
        checks.append("asc_metadata_contract" if mode == "full" else "asc_absent")
    validate_mcp_distribution(mode)
    checks.append("mcp_metadata_contract" if mode in {"registered", "full"} else "mcp_absent")
    if mode in {"core", "full"}:
        check_cli_executable_in_venv()
        checks.append("cli_executable_in_venv")
    ver = run_cli(["--version"], root)
    require(
        core.version == expect_version and ver.returncode == 0
        and ver.stdout.strip() == f"fxapk {expect_version}",
        "version",
    )
    checks.append("installed_version")
    if mode in {"core", "full"}:
        ver_verbose = _run_cli_ex(["--version-verbose"], root)
        require(ver_verbose.returncode == 0, "version_verbose")
        checks.append("version_verbose")
        check_isolated_origins(root, mode)
        checks.append("isolated_module_origins")
    if mode in {"registered", "full"}:
        for entry in entries:
            try:
                factory = entry.load()
            except Exception as exc:  # Third-party plugin boundary: never expose its traceback.
                raise SmokeFailure("plugin_load_failed") from exc
            require(callable(factory), "plugin_factory_not_callable")
        checks.append("entry_point_loading")
        ui = run_cli(["ui", "--help"], root)
        require(ui.returncode == 0 and "capabilities" in ui.stdout, "ui_help")
        checks.append("ui_help")
        hermes = run_cli(["hermes", "--help"], root)
        require(hermes.returncode == 0 and "inspect" in hermes.stdout, "hermes_help")
        checks.append("hermes_help")
        if mode == "full":
            dex = _run_cli_ex(["dex", "--help"], root)
            require(
                dex.returncode == 0 and "capabilities" in dex.stdout and "query" in dex.stdout,
                "dex_help",
            )
            checks.append("dex_help")
    check_cold_start_version(root)
    checks.append("cold_start_version_zero_plugins")
    check_rea_default(root, installed=mode in {"registered", "full"})
    checks.append("rea_opt_out" if mode in {"registered", "full"} else "rea_absent")
    check_ebpf_default(root, installed=mode in {"registered", "full"})
    checks.append("ebpf_opt_out" if mode in {"registered", "full"} else "ebpf_absent")
    if mode == "core":
        check_selfcheck_offline(root, "core")
        checks.append("selfcheck_offline_core")
        check_dex_capabilities(root, "core")
        checks.append("dex_capabilities_core")
    if mode in {"registered", "full"}:
        check_rea_registration(root)
        checks.append("rea_registration_offline")
        check_ebpf_registration(root)
        checks.append("ebpf_registration_offline")
        check_rea_enabled_help(root)
        checks.append("rea_default_help")
        check_ebpf_enabled_help(root)
        checks.append("ebpf_default_help")
        for valid in (True, False):
            flutter_check(root, valid=valid)
            checks.append("flutter_valid" if valid else "flutter_invalid")
        hermes_check(root)
        checks.append("hermes_invalid")
        check_mcp_offline_contract(root)
        checks.append("mcp_offline_contract")
        if mode == "full":
            check_dex_capabilities(root, "full")
            checks.append("dex_capabilities_full")
            check_selfcheck_offline(root, "full")
            checks.append("selfcheck_offline_full")
            check_synthetic_offline_pipeline(root)
            checks.append("synthetic_offline_pipeline")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["core", "registered", "full"])
    parser.add_argument("--expect-version", required=True)
    ns = parser.parse_args(argv)
    checks: list[str] = []
    reason: str | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="fxapk-plugin-smoke-") as tmp:
            smoke(ns.mode, ns.expect_version, Path(tmp), checks)
    except SmokeFailure as exc:
        reason = str(exc)
    except (OSError, ImportError) as exc:
        reason = type(exc).__name__
    print(json.dumps({
        "schema": "fxapk-release-plugin-smoke/1",
        "mode": ns.mode,
        "expected_version": ns.expect_version,
        "status": "passed" if reason is None else "failed",
        "checks": checks,
        "reason": reason,
    }, sort_keys=True))
    return int(reason is not None)


if __name__ == "__main__":
    raise SystemExit(main())
