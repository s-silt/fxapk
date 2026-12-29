"""Cross-check the worker, pipeline, saved reports, and default companion artifacts."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest
from typer.testing import CliRunner

from fxapk.cli import app
from fxapk.commands._shared import _publish_letter_drafts
from fxapk.core import apk
from fxapk.core.models import AnalysisConfig
from fxapk.core.parser_worker import snapshot_to_dict
from fxapk.core.upload_config import android, resources
from fxapk.core.upload_config.model import sha
from fxapk.core.upload_config.package import inspect_package
from fxapk.report import letters
from tests.fixtures.dex_query.dexgen import DexClassSpec, DexMethodSpec, build_dex
from tests.test_letters import _payment_lead
from tests.test_parser_bridge import _make_apk, _set_limits
from tests.test_upload_config import HOST, URL, empty
from tests.test_upload_projection import _android, _ios, _outputs


@pytest.mark.parametrize("mode", [False, True])
def test_real_parser_respects_caller_settings(tmp_path, monkeypatch, mode):
    from fxapk.core.apk import ApkParseError

    _set_limits(monkeypatch)
    path = tmp_path / "package.apk"
    _make_apk(path, **{"assets/example": b'{"uploadIp":"192.0.2.1"}'})
    cfg = AnalysisConfig(
        online=False,
        upload_config=mode,
        upload_peer="companion.apk" if mode else None,
        upload_trace="observations" if mode else None,
        upload_vdex="example.vdex" if mode else None,
    )
    if sys.platform == "darwin":
        # The parser policy fails closed when process memory limits are unavailable.
        with pytest.raises(ApkParseError):
            apk.load_sample(str(path), cfg)
        return
    ctx = apk.load_sample(str(path), cfg)
    assert ctx.parser_execution["parser_isolation"] == "enforced"
    assert ctx.config == cfg
    assert not any(k.startswith("upload_") for k in snapshot_to_dict(ctx)["config"])


@pytest.mark.parametrize(
    "data, kind",
    [
        (f"mnc_up_url={URL}", "mnemonic"),
        (f"[wallet]\npostPrivateKeyUrl={URL}", "private_key"),
        (f"# config\n[submitMnemonic]\nurl={URL}", "mnemonic"),
        (f"[uploadPrivateKey]\nserver={HOST}\nport=443", "private_key"),
        (f"submitPrivateKeyUrl={URL}", "private_key"),
    ],
)
def test_section_or_property(data, kind):
    r = empty()
    resources.inspect(r, "app.ini", data.encode())
    assert not r["gaps"] and len(r["targets"]) == 1
    assert r["targets"][0]["ip"] == HOST and r["targets"][0]["role"] == kind


@pytest.mark.parametrize("field", ["signUpUrl", "follow_up_endpoint", "backup_url", "setUpIP"])
def test_compound_up_is_not_upload(field):
    r = empty()
    resources.inspect(r, "defaults.json", json.dumps({field: URL}).encode())
    assert not r["targets"]


def test_ini_never_borrows_from_another_section():
    r = empty()
    resources.inspect(
        r, "settings.ini", f"[uploadMnemonic]\nip={HOST}\n[default]\nport=8443".encode()
    )
    assert [t["port"] for t in r["targets"]] == [None]
    bad = empty()
    resources.inspect(bad, "config.ini", f"[upload]\nip={HOST}\n[upload]\nip={HOST}".encode())
    assert bad["gaps"] == ["config_parse_incomplete"]
    assert not bad["targets"]


def test_dex_declarations_use_same_roles_as_resource_fields():
    methods = ("postPrivateKey", "collectPrivateKey", "reportPrivateKey")
    specs = tuple(DexMethodSpec(n, (), "V", "synthetic") for n in methods)
    sample = build_dex((DexClassSpec("Ldemo/Wallet;", specs),))
    result = empty()
    android.dex(result, "classes.dex", sample.data)
    assert not result["gaps"]
    assert {q["name"] for q in result["dex"][0]["methods"]} == set(methods)


def test_excluded_config_is_not_an_unqualified_negative(tmp_path):
    path = tmp_path / "oversize.apk"
    _make_apk(path, **{"assets/config.json": b" " * (512 << 10) + b"{}"})
    r = inspect_package(path, sha(path.read_bytes()), "android")
    assert r["status"] == "partial" and r["large_resources_excluded"] == 1
    assert "config_size_limit" in r["gaps"] and not r["targets"]


def test_old_report_exposes_excluded_resources():
    r = _android()
    r["large_resources_excluded"] = 2
    d, h = _outputs(r)
    assert d["status"] == "partial" and d["large_resources_excluded"] == 2
    assert "2 个候选资源超过 512 KiB" in h


def test_properties_filter_does_not_rely_on_url_containing_a_verb():
    r = empty()
    resources.inspect(r, "config.properties", b"mnc_up_url=https://192.0.2.19/path")
    assert [t["role"] for t in r["targets"]] == ["mnemonic"]


@pytest.mark.parametrize("wrong", ["not_started", "hidden_gap", "invalid_count", "contradictory"])
def test_saved_initializer_without_coverage_cannot_show_endpoint(wrong):
    r = _ios()
    lib = r["libraries"][0]
    if wrong == "not_started":
        lib["initializers_started"] = 0
    if wrong == "hidden_gap":
        r.update(status="hit", gaps=[])
    if wrong == "invalid_count":
        lib["initializer_count"] = 0
    if wrong == "contradictory":
        lib["initializers_started"] = True
    d, h = _outputs(r)
    assert not d["candidate_ips"] and d["status"] == "unknown"
    assert r["targets"][0]["url"] not in h


def _runtime():
    r = _android()
    r["dex"] = [{"member": "classes.dex", "sha256": sha(b"dex")}]
    r["vdex"] = dict(
        scope="original_dex_comparison_only",
        sha256=sha(b"vdex"),
        matches=[dict(member="classes.dex", compact=False, offset=24, match="sha256")],
    )
    return r


@pytest.mark.parametrize("offset", [None, -1, 24, True, (256 << 20) + 1])
def test_wrong_runtime_offset(offset):
    r = _runtime()
    r["vdex"]["matches"].append(dict(r["vdex"]["matches"][0], offset=offset))
    d, h = _outputs(r)
    assert not d["candidate_ips"] and "运行时 DEX 对照" not in h


def test_repeated_member_keeps_strongest_evidence():
    r = _runtime()
    matches = r["vdex"]["matches"]
    matches.append(dict(matches[0], offset=2048, match="header_only"))
    matches.append(dict(matches[0], offset=4096))
    d, h = _outputs(r)
    assert len(d["candidate_ips"]) == 1
    assert "整段 SHA-256 相同 1 项，仅头部匹配 0 项" in h


def _drafts():
    leads = [dict(_payment_lead(), value=n) for n in ("DemoPAY", "demopay", "DEMOPAY-2")]
    rows = letters.build_letters({"leads": leads})
    assert len(rows) == 3
    return rows


def _check_drafts(folder: Path, drafts):
    files = [p for p in folder.glob("*.md") if p.name != "index.md"]
    assert len(files) == len({p.name.casefold() for p in files}) == len(drafts)
    assert sorted(p.read_text("utf-8") for p in files) == sorted(d["body_md"] for d in drafts)
    index = (folder / "index.md").read_text("utf-8")
    assert all(index.count(f"({p.name})") == 1 for p in files)


def test_case_collisions_do_not_overwrite_or_drop_letters(tmp_path):
    drafts = _drafts()
    folder = tmp_path / "letters"
    assert _publish_letter_drafts(drafts, folder)
    _check_drafts(folder, drafts)
    assert not _publish_letter_drafts(drafts, folder)
    _check_drafts(folder, drafts)
    other = tmp_path / "api"
    paths = letters.write_letters(drafts, str(other))
    assert len(paths) == 4
    _check_drafts(other / "letters", drafts)


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_offline_default_companions_with_real_input(tmp_path, monkeypatch):
    sample = tmp_path / "defaults.apk"
    _make_apk(sample, **{"assets/profile": json.dumps({"submitMnemonicUrl": URL}).encode()})
    drafts = _drafts()
    # Only fix the list of printable drafts. The original sample, parser, pipeline,
    # isolated inspection, reports, default companion publisher and CLI are real.
    monkeypatch.setattr(letters, "build_letters", lambda report: drafts)
    monkeypatch.setenv("FXAPK_NO_DEVICE_PROBE", "1")
    out = tmp_path / "out"
    args = ["analyze", str(sample), "--offline", "--out", str(out)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, (result.output[-500:], str(result.exception))
    primary = (out / "defaults.json").read_bytes()
    report = json.loads(primary)
    assert report["meta"]["upload_config"]["unique_ips"] == [HOST]
    assert HOST in (out / "defaults.html").read_text("utf-8")
    assert json.loads((out / "digest.json").read_bytes())["upload_config"]["candidate_ips"] == [
        HOST
    ]
    assert json.loads((out / "provider-plan.json").read_bytes())["source_report_sha256"] == sha(
        primary
    )
    _check_drafts(out / "letters", drafts)
    assert CliRunner().invoke(app, args).exit_code != 0
    assert (out / "defaults.json").read_bytes() == primary
