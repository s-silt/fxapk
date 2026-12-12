"""Optional CLI and static analysis hook. Registration performs no tool probing."""

from __future__ import annotations

import json
from pathlib import Path
from sys import platform
from typing import Any
import uuid

import typer

from fxapk.plugins.contracts import PLUGIN_API_VERSION

from .evidence import FlutterError, validate_bundle
from .index import query
from .projection import attach, project
from .runtime import analyze, capabilities

app = typer.Typer(help="Offline Flutter AOT tools. Deep analysis requires a prepared Blutter toolchain.")


def output(value: dict) -> None:
    typer.echo(json.dumps(value, ensure_ascii=False))


def fail(exc: Exception) -> None:
    output({"status": "failed", "reason": str(exc) if isinstance(exc, FlutterError) else "io_failed"})
    raise typer.Exit(1)


@app.command("capabilities")
def capabilities_command(apk: Path | None = typer.Option(None, "--apk"), toolchain: Path | None = typer.Option(None, "--toolchain")):
    result = capabilities(apk, toolchain)
    output(result)
    if result["status"] == "unavailable":
        raise typer.Exit(1)


def _unicode_summary(libapp: str) -> dict[str, str | int]:
    """Inspect one pinned local file without activating the analysis backend."""
    if platform != "win32":
        return {"status": "unavailable", "reason": "unsupported_platform"}

    import ctypes
    import os

    from .aot_unicode import unicode_coverage
    from .evidence import MAX_FILE

    try:
        # These APIs are newer than the minimum core for the other commands.
        from fxapk.core.atomic import open_windows_leaf_read, pin_windows_directory
        from fxapk.core.bounded_io import read_limited

        path = Path(libapp)
        if not path.name or (path.anchor and not path.is_absolute()):
            return {"status": "unavailable", "reason": "input_unavailable"}
        with pin_windows_directory(path.absolute().parent, leaf_budget=path.name) as parent:
            # Check the pinned volume GUID, never the mutable DOS drive alias.
            drive_type = getattr(ctypes, "windll").kernel32.GetDriveTypeW
            if drive_type(ctypes.c_wchar_p(parent.path.anchor)) != 3:  # DRIVE_FIXED
                return {"status": "unavailable", "reason": "input_unavailable"}
            with open_windows_leaf_read(parent, path.name) as stream:
                before = os.fstat(stream.fileno())
                if before.st_size > MAX_FILE:
                    return {"status": "unavailable", "reason": "budget"}
                raw = read_limited(stream, before.st_size)
                after = os.fstat(stream.fileno())
                if (len(raw) != before.st_size or after.st_size != before.st_size
                        or after.st_mtime_ns != before.st_mtime_ns):
                    return {"status": "unavailable", "reason": "input_changed"}
    except (ImportError, TypeError):
        return {"status": "unavailable", "reason": "unsupported_core"}
    except (OSError, ValueError):
        return {"status": "unavailable", "reason": "input_unavailable"}

    coverage = unicode_coverage(raw)
    fields = ("status", "reason", "canonical_strings", "utf16le_objects", "basic_han_objects")
    return {name: coverage[name] for name in fields if name in coverage}


@app.command("unicode-coverage", context_settings={"ignore_unknown_options": True})
def unicode_coverage_command(libapp: list[str] = typer.Argument(..., metavar="LIBAPP_SO")) -> None:
    """Count AOT strings without Docker on Windows fixed local volumes only.

    Other platforms return unsupported_platform. No strings or paths are printed.
    """
    # Receive raw text: Click's Path converter can stat a remote path before us.
    if len(libapp) != 1:
        output({"status": "unavailable", "reason": "invalid_arguments"})
        raise typer.Exit(2)
    result = _unicode_summary(libapp[0])
    output(result)
    if result["status"] != "partial":
        raise typer.Exit(1)


@app.command("analyze")
def analyze_command(apk: Path, out: Path = typer.Option(..., "--out"), toolchain: Path | None = typer.Option(None, "--toolchain"),
                    timeout: int = typer.Option(300, "--timeout", min=1, max=1800), no_cache: bool = typer.Option(False, "--no-cache")):
    try:
        result = analyze(apk, out, toolchain, timeout=timeout, use_cache=not no_cache)
        output({"status": result["status"], "cache_hit": result["cache_hit"],
                "functions": result["coverage"]["functions"], "runtime_observed": False})
    except (FlutterError, OSError) as exc:
        fail(exc)


@app.command("query")
def query_command(bundle: Path, symbol: str | None = typer.Option(None, "--symbol"), text: str | None = typer.Option(None, "--text"),
                  limit: int = typer.Option(30, "--limit", min=1, max=200)):
    try:
        validate_bundle(bundle)
        typer.echo("Query output contains original local evidence values; it is not redacted.", err=True)
        output(query(bundle, symbol, text, limit))
    except (FlutterError, OSError) as exc:
        fail(exc)


@app.command("attach")
def attach_command(bundle: Path, report: Path = typer.Option(..., "--report"), out: Path = typer.Option(..., "--out")):
    try:
        output(attach(bundle, report, out))
    except (FlutterError, OSError) as exc:
        fail(exc)


class FlutterPlugin:
    name = "flutter"
    api_version = PLUGIN_API_VERSION

    def register_cli(self, parent: Any) -> None:
        parent.add_typer(app, name="flutter")

    def capabilities(self) -> dict[str, Any]:
        return {"analyze": "prepared_docker_toolchain", "query": "offline", "attach": "offline"}

    def run_static(self, request: dict[str, Any]) -> dict[str, Any]:
        relative = "flutter/" + uuid.uuid4().hex
        root = Path(request["out_dir"]) / relative
        try:
            path = Path(request["toolchain"]) if request.get("toolchain") else None
            analyze(Path(request["apk"]), root, path, timeout=request.get("timeout", 300),
                    expected_apk_sha256=request["expected_apk_sha256"])
            return project(root, relative)
        except (FlutterError, OSError) as exc:
            return {"metadata": {"schema_version": "fxapk-flutter/1", "status": "failed",
                                 "reason": str(exc) if isinstance(exc, FlutterError) else "io_failed",
                                 "bundle": relative, "runtime_observed": False}, "endpoints": []}


def plugin_factory() -> FlutterPlugin:
    return FlutterPlugin()
