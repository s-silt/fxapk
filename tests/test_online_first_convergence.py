"""W2-A defensive-safe passive default convergence tests for ``analyze-web``.

All tests are strictly mocked / offline: zero external network requests, zero
sample-host connections, and zero live URL fetches.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.core import pipeline
from fxapk.core.models import (
    ANALYSIS_MODE_PASSIVE,
    Endpoint,
    EnrichmentResult,
)
from fxapk.core.registry import BaseEnricher, discover_enrichers

DOC_HOST = "api.example.com"


class _FakePassiveEnricher(BaseEnricher):
    name = "fake_passive_ref"
    applies_to = ["domain", "ip"]
    phase = "attribution"
    active = False

    def __init__(self, seen: list[str]) -> None:
        self._seen = seen

    def enrich(self, ep: Endpoint) -> EnrichmentResult:
        self._seen.append(ep.value)
        return EnrichmentResult(provider=self.name, ok=True, data={"provider_ref": "mocked"})


class _FakeActiveEnricher(BaseEnricher):
    name = "fake_active_probe"
    applies_to = ["domain", "ip"]
    phase = "attribution"
    active = True

    def __init__(self, seen: list[str]) -> None:
        self._seen = seen

    def enrich(self, ep: Endpoint) -> EnrichmentResult:
        self._seen.append(ep.value)
        return EnrichmentResult(provider=self.name, ok=True, data={"probed": True})


def _make_web_evidence(tmp_path: Path) -> Path:
    root = tmp_path / "web_ev"
    root.mkdir()
    (root / "index.html").write_text(
        f'<html><script>window.apiBase = "https://{DOC_HOST}/v1/config";</script></html>',
        encoding="utf-8",
    )
    return root


def _forbid_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("direct network/socket call is forbidden in W2-A tests")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    monkeypatch.setattr(pipeline, "fetch_config_object", _deny)


def test_analyze_web_defaults_to_passive_online_enrichment_with_zero_direct_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Default ``analyze-web`` enables passive third-party enrichment and blocks active/fetch."""
    _forbid_network(monkeypatch)
    passive_seen: list[str] = []
    active_seen: list[str] = []
    monkeypatch.setattr(
        pipeline,
        "discover_enrichers",
        lambda: [_FakePassiveEnricher(passive_seen), _FakeActiveEnricher(active_seen)],
    )
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    root = _make_web_evidence(tmp_path)
    out_dir = tmp_path / "out"
    result = CliRunner().invoke(
        cli.app,
        ["analyze-web", str(root), "--out", str(out_dir), "--fmt", "json", "--origin", "w2a-default"],
    )
    assert result.exit_code == 0, result.output

    report = json.loads((out_dir / "w2a-default.json").read_text(encoding="utf-8"))
    assert report["meta"]["online"] is True
    assert report["meta"]["mode"] == ANALYSIS_MODE_PASSIVE
    assert report["meta"].get("enrichment_skipped_offline") is not True
    assert "fake_active_probe" in (report["meta"].get("active_enrichers_skipped_passive_mode") or [])
    assert active_seen == []
    assert DOC_HOST in passive_seen


def test_analyze_web_explicit_offline_preserves_zero_enrichment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Explicit ``--offline`` disables all enrichment and preserves offline provenance."""
    _forbid_network(monkeypatch)
    passive_seen: list[str] = []
    active_seen: list[str] = []
    monkeypatch.setattr(
        pipeline,
        "discover_enrichers",
        lambda: [_FakePassiveEnricher(passive_seen), _FakeActiveEnricher(active_seen)],
    )
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    root = _make_web_evidence(tmp_path)
    out_dir = tmp_path / "out_offline"
    result = CliRunner().invoke(
        cli.app,
        [
            "analyze-web",
            str(root),
            "--offline",
            "--out",
            str(out_dir),
            "--fmt",
            "json",
            "--origin",
            "w2a-offline",
        ],
    )
    assert result.exit_code == 0, result.output

    report = json.loads((out_dir / "w2a-offline.json").read_text(encoding="utf-8"))
    assert report["meta"]["online"] is False
    assert report["meta"]["mode"] == ANALYSIS_MODE_PASSIVE
    assert report["meta"]["enrichment_skipped_offline"] is True
    assert passive_seen == []
    assert active_seen == []


def test_analyze_web_enforces_passive_mode_even_with_env_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``FXAPK_DEFAULT_MODE`` cannot elevate ``analyze-web`` out of passive mode."""
    _forbid_network(monkeypatch)
    monkeypatch.setenv("FXAPK_DEFAULT_MODE", "authorized-active")
    active_seen: list[str] = []
    monkeypatch.setattr(
        pipeline,
        "discover_enrichers",
        lambda: [_FakeActiveEnricher(active_seen)],
    )
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    root = _make_web_evidence(tmp_path)
    out_dir = tmp_path / "out_env"
    result = CliRunner().invoke(
        cli.app,
        ["analyze-web", str(root), "--out", str(out_dir), "--fmt", "json", "--origin", "w2a-env"],
    )
    assert result.exit_code == 0, result.output

    report = json.loads((out_dir / "w2a-env.json").read_text(encoding="utf-8"))
    assert report["meta"]["mode"] == ANALYSIS_MODE_PASSIVE
    assert active_seen == []


def test_discovered_production_enrichers_are_passive() -> None:
    """Guard: all production enrichers discovered by default must be passive (``active=False``)."""
    enrichers = discover_enrichers()
    assert enrichers, "expected production enrichers to be discovered"
    active_names = [
        getattr(enricher, "name", type(enricher).__name__)
        for enricher in enrichers
        if getattr(enricher, "active", False)
    ]
    assert active_names == [], f"unexpected active production enrichers: {active_names}"


def test_analyze_web_enrich_option_profiles_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR-R3: analyze-web --enrich [all|attribution-only|offline] and conflict validation."""
    _forbid_network(monkeypatch)

    class _FakeOverseasEnricher(BaseEnricher):
        name = "fake_overseas_ref"
        applies_to = ["domain", "ip"]
        phase = "overseas"
        active = False

        def __init__(self, seen: list[str]) -> None:
            self._seen = seen

        def enrich(self, ep: Endpoint) -> EnrichmentResult:
            self._seen.append(ep.value)
            return EnrichmentResult(provider=self.name, ok=True, data={"overseas_ref": "mocked"})

    root = _make_web_evidence(tmp_path)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    # 1) --enrich attribution-only runs attribution enricher and skips overseas phase.
    attr_seen: list[str] = []
    overseas_seen: list[str] = []
    monkeypatch.setattr(
        pipeline,
        "discover_enrichers",
        lambda: [_FakePassiveEnricher(attr_seen), _FakeOverseasEnricher(overseas_seen)],
    )
    out_attr = tmp_path / "out_attr"
    res_attr = CliRunner().invoke(
        cli.app,
        [
            "analyze-web",
            str(root),
            "--enrich",
            "attribution-only",
            "--out",
            str(out_attr),
            "--fmt",
            "json",
            "--origin",
            "w2a-attr",
        ],
    )
    assert res_attr.exit_code == 0, res_attr.output
    assert DOC_HOST in attr_seen
    assert overseas_seen == []

    # 2) --enrich all runs both attribution and overseas phases.
    attr_all: list[str] = []
    overseas_all: list[str] = []
    monkeypatch.setattr(
        pipeline,
        "discover_enrichers",
        lambda: [_FakePassiveEnricher(attr_all), _FakeOverseasEnricher(overseas_all)],
    )
    out_all = tmp_path / "out_all"
    res_all = CliRunner().invoke(
        cli.app,
        [
            "analyze-web",
            str(root),
            "--enrich",
            "all",
            "--out",
            str(out_all),
            "--fmt",
            "json",
            "--origin",
            "w2a-all",
        ],
    )
    assert res_all.exit_code == 0, res_all.output
    assert DOC_HOST in attr_all
    assert DOC_HOST in overseas_all

    # 3) --enrich offline disables enrichment.
    attr_off: list[str] = []
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [_FakePassiveEnricher(attr_off)])
    out_off = tmp_path / "out_enrich_off"
    res_off = CliRunner().invoke(
        cli.app,
        [
            "analyze-web",
            str(root),
            "--enrich",
            "offline",
            "--out",
            str(out_off),
            "--fmt",
            "json",
            "--origin",
            "w2a-enrich-off",
        ],
    )
    assert res_off.exit_code == 0, res_off.output
    rep_off = json.loads((out_off / "w2a-enrich-off.json").read_text(encoding="utf-8"))
    assert rep_off["meta"]["online"] is False
    assert attr_off == []

    # 4) Conflicting --offline --enrich all and invalid --enrich value fail closed with exit 2.
    res_conflict = CliRunner().invoke(
        cli.app,
        ["analyze-web", str(root), "--offline", "--enrich", "all", "--out", str(tmp_path / "out_c")],
    )
    assert res_conflict.exit_code == 2
    res_invalid = CliRunner().invoke(
        cli.app,
        ["analyze-web", str(root), "--enrich", "bogus", "--out", str(tmp_path / "out_inv")],
    )
    assert res_invalid.exit_code == 2
