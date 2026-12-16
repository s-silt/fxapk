"""iOS intake backend (synthetic IPA / .app / Mach-O / profile fixtures only)."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import plistlib
import struct
import warnings
import zipfile
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import ios_loader, parser_worker
from fxapk.core.apk import ApkParseError
from fxapk.core.ios_loader import INTERNAL_PREFIX, IOS_BUNDLE_META_KEY, load_ios_sample
from fxapk.core.models import AnalysisConfig
from fxapk.core.sample_loader import compute_directory_bundle_digest, load_sample_inprocess
from fxapk.core.snapshot import SnapshotContext
from tests.test_macho_static import IDENTIFIER, TEAM, build_macho, cms_signed, make_cert

APP = "Payload/Demo.app/"
HBC = (0x1F1903C103BC1FC6).to_bytes(8, "little")
DEV_CERT = make_cert("iPhone Distribution: Synthetic Corp (TEAMSYN001)", serial=0x0D0E0F)
ROOT_CERT = make_cert("Synthetic Interception Root", serial=0x0F0F0F)
INFO = {
    "CFBundleIdentifier": IDENTIFIER, "CFBundleExecutable": "Demo",
    "CFBundleDisplayName": "Synthetic Demo", "CFBundleShortVersionString": "1.2.3",
    "CFBundleVersion": "45", "MinimumOSVersion": "15.0",
    "NSCameraUsageDescription": "Scan synthetic codes",
    "CFBundleURLTypes": [{"CFBundleURLSchemes": ["syntheticdemo"]}],
}
PROVISION: dict[str, Any] = {
    "AppIDName": "Synthetic Demo", "UUID": "SYNTHETIC-UUID-0001", "Name": "Synthetic AdHoc",
    "TeamIdentifier": [TEAM], "TeamName": "Synthetic Corp",
    "CreationDate": dt.datetime(2024, 1, 1), "ExpirationDate": dt.datetime(2025, 1, 1),
    "TimeToLive": 366, "Platform": ["iOS"],
    "ProvisionedDevices": ["SYNTHETIC-UDID-0001", "SYNTHETIC-UDID-0002"],
    "Entitlements": {"application-identifier": f"{TEAM}.{IDENTIFIER}", "get-task-allow": False},
    "DeveloperCertificates": [DEV_CERT, DEV_CERT],
}
MOBILECONFIG: dict[str, Any] = {
    "PayloadType": "Configuration", "PayloadIdentifier": "test.synthetic.profile",
    "PayloadUUID": "SYNTHETIC-UUID-0002", "PayloadDisplayName": "Synthetic Profile",
    "PayloadOrganization": "Synthetic Org", "PayloadRemovalDisallowed": True,
    "ConsentText": {"default": "synthetic consent"}, "PayloadVersion": 1,
    "PayloadContent": [
        {"PayloadType": "com.apple.webClip.managed", "PayloadIdentifier": "test.synthetic.clip",
         "PayloadUUID": "W1", "URL": "https://clip.synthetic.test/start?ref=1", "Label": "Demo",
         "FullScreen": True, "IsRemovable": False},
        {"PayloadType": "com.apple.mdm", "PayloadIdentifier": "test.synthetic.mdm",
         "PayloadUUID": "M1", "ServerURL": "https://mdm.synthetic.test/server",
         "CheckInURL": "https://mdm.synthetic.test/checkin", "Topic": "test.synthetic.topic",
         "AccessRights": 8191},
        {"PayloadType": "com.apple.dnsSettings.managed", "PayloadIdentifier": "test.synthetic.dns",
         "PayloadUUID": "D1", "DNSSettings": {
             "DNSProtocol": "HTTPS", "ServerURL": "https://doh.synthetic.test/dns-query",
             "ServerAddresses": ["203.0.113.53"]}},
        {"PayloadType": "com.apple.security.root", "PayloadIdentifier": "test.synthetic.root",
         "PayloadUUID": "R1", "PayloadCertificateFileName": "root.cer",
         "PayloadContent": ROOT_CERT},
        {"PayloadType": "com.apple.vpn.managed", "PayloadIdentifier": "test.synthetic.vpn",
         "PayloadUUID": "V1", "VPNType": "IKEv2", "IKEv2": {"RemoteAddress": "198.51.100.20"}},
    ],
}
SIGNER = make_cert("Synthetic Profile Signer", serial=0x070707)


def _provision_cms() -> bytes:
    return cms_signed(plistlib.dumps(PROVISION), [SIGNER])


def _members() -> dict[str, bytes]:
    return {
        APP + "Info.plist": plistlib.dumps(INFO, fmt=plistlib.FMT_BINARY),
        APP + "Demo": build_macho(),
        APP + "embedded.mobileprovision": _provision_cms(),
        APP + "config.json": b'{"api": "https://cfg.synthetic.test/v2", "ip": "192.0.2.10"}',
        APP + "settings.plist": plistlib.dumps({"Endpoint": "https://set.synthetic.test"},
                                               fmt=plistlib.FMT_BINARY),
        APP + "main.jsbundle": HBC + b"\x00" * 64,
        APP + "Localizable.strings": '"k" = "https://str.synthetic.test";'.encode("utf-16"),
        APP + "Pandora/apps/__UNI__ABC123/www/manifest.json": b'{"id": "__UNI__ABC123"}',
        APP + "Frameworks/Flutter.framework/Flutter": b"\xcf\xfa\xed\xfe" + b"\x00" * 60,
        APP + "Frameworks/App.framework/App": b"\xcf\xfa\xed\xfe" + b"\x00" * 60,
        APP + "Frameworks/libswift_synthetic.dylib": b"\xcf\xfa\xed\xfe" + b"\x00" * 60,
        APP + "PlugIns/Share.appex/Info.plist": plistlib.dumps({"CFBundleIdentifier": "x.share"}),
        APP + "profiles/embedded.mobileconfig": plistlib.dumps(MOBILECONFIG),
        APP + "Assets.car": b"\x00\x01binary",
    }


def _zip(members: dict[str, bytes],
         extra: list[tuple[zipfile.ZipInfo, bytes]] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
        for info, data in extra or []:
            zf.writestr(info, data)
    return buf.getvalue()


def _ipa(tmp_path: Path, members: dict[str, bytes] | None = None,
         extra: list[tuple[zipfile.ZipInfo, bytes]] | None = None) -> Path:
    path = tmp_path / "Demo.ipa"
    path.write_bytes(_zip(_members() if members is None else members, extra or []))
    return path


def _bundle(ctx: SnapshotContext) -> dict[str, Any]:
    raw = ctx.read_file(IOS_BUNDLE_META_KEY)
    assert raw is not None and len(raw) <= ios_loader.MAX_BUNDLE_JSON_BYTES
    return json.loads(raw.decode("utf-8"))


def _limits() -> dict[str, int]:
    return {"timeout_sec": 60, "memory_bytes": 1 << 30, "max_output_bytes": 1 << 28,
            "max_stderr_bytes": 65536}


def test_ipa_end_to_end(tmp_path: Path) -> None:
    traversal = zipfile.ZipInfo("Payload/../../evil.json")
    internal = zipfile.ZipInfo(INTERNAL_PREFIX + "ios_bundle.json")
    link = zipfile.ZipInfo(APP + "link")
    link.external_attr = 0o120777 << 16
    path = _ipa(tmp_path, extra=[(traversal, b"{}"), (internal, b'{"forged": 1}'),
                                 (link, b"/etc")])
    ctx = load_ios_sample(path, AnalysisConfig(), "ios_ipa")
    assert ctx.sample_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert (ctx.platform, ctx.apk_path, ctx.manifest_xml, ctx.permissions()) == (
        "ios", str(path), "", [])
    assert ctx.package_name == IDENTIFIER and ctx.dex_available and ctx.apk_validation_ok
    names = ctx.list_files()
    assert IOS_BUNDLE_META_KEY not in names and IOS_BUNDLE_META_KEY in ctx._files
    assert not any(n.startswith(INTERNAL_PREFIX) or ".." in n for n in names)
    assert APP + "link" not in names
    assert ctx.declared_sizes is not None and set(names) <= set(ctx.declared_sizes)
    assert set(ctx._files) - {IOS_BUNDLE_META_KEY} <= set(names)
    # Binary plists retain exact raw bytes in ctx._files (authentic member_sha256) and emit decoded DexStringRecord leaves.
    assert ctx._files[APP + "Info.plist"] == _members()[APP + "Info.plist"]
    rec_map = {(r.provenance.get("source"), r.value): r for r in ctx.dex_string_records() if isinstance(r.provenance, dict)}
    assert ("plist", "https://set.synthetic.test") in rec_map
    set_rec = rec_map[("plist", "https://set.synthetic.test")]
    assert set_rec.provenance["member_sha256"] == hashlib.sha256(_members()[APP + "settings.plist"]).hexdigest()
    assert b"https://cfg.synthetic.test/v2" in (ctx.read_file(APP + "config.json") or b"")
    assert (ctx.read_file(APP + "Localizable.strings") or b"") == _members()[APP + "Localizable.strings"]
    assert APP + "Pandora/apps/__UNI__ABC123/www/manifest.json" in ctx._files
    assert APP + "main.jsbundle" not in ctx._files and APP + "Assets.car" not in ctx._files
    bundle = _bundle(ctx)
    assert "forged" not in bundle
    assert bundle["app_name"] == "Synthetic Demo" and bundle["version_name"] == "1.2.3"
    assert bundle["version_code"] == "45" and bundle["min_os_version"] == "15.0"
    assert bundle["privacy_usage_descriptions"] == {"NSCameraUsageDescription": "Scan synthetic codes"}
    prov = bundle["mobileprovision"]
    assert prov["provision_type"] == "adhoc" and prov["TeamIdentifier"] == [TEAM]
    assert prov["ProvisionedDevices"] == ["SYNTHETIC-UDID-0001", "SYNTHETIC-UDID-0002"]
    assert prov["provisioned_device_count"] == 2 and prov["CreationDate"] == "2024-01-01T00:00:00Z"
    assert len(prov["DeveloperCertificates"]) == 1
    assert bundle["mobileprovision_cms"]["signed"] is True
    assert bundle["flutter_app_member"] == APP + "Frameworks/App.framework/App"
    assert bundle["flutter_engine_member"] == APP + "Frameworks/Flutter.framework/Flutter"
    assert bundle["hermes_members"] == [APP + "main.jsbundle"]
    assert bundle["plugins"] == ["Share.appex"]
    assert bundle["macho"]["code_directory"]["team_id"] == TEAM
    assert bundle["mobileconfigs"][0]["mobileconfig"]["payload_count"] == 5
    notes = bundle["member_notes"]
    assert notes["Payload/../../evil.json"] == "path_traversal"
    assert notes[INTERNAL_PREFIX + "ios_bundle.json"] == "internal_prefix"
    assert notes[APP + "link"] == "symlink"
    cert_shas = {c.sha256 for c in ctx.certificates()}
    assert len(cert_shas) == 1  # executable Mach-O signer only
    assert hashlib.sha256(DEV_CERT).hexdigest() not in cert_shas  # permitted dev certs stay in summary
    assert hashlib.sha256(SIGNER).hexdigest() not in cert_shas  # profile signer: summary only
    libs = ctx.native_libs()
    assert "@rpath/Flutter.framework/Flutter" in libs
    assert APP + "Frameworks/App.framework/App" in libs
    assert APP + "Frameworks/libswift_synthetic.dylib" in libs
    record = next(r for r in ctx.dex_string_records() if r.value.endswith("/v1/login"))
    assert record.provenance == {"source": "macho", "kind": "macho_static", "binary": APP + "Demo",
                                 "section": "__TEXT,__cstring", "encoding": "utf-8"}
    assert record.locator == {"member": APP + "Demo", "section": "__TEXT,__cstring",
                              "file_offset": 0x1000}


def test_ipa_snapshot_crosses_ipc_and_dispatches(tmp_path: Path) -> None:
    path = _ipa(tmp_path)
    ctx = load_sample_inprocess(str(path), AnalysisConfig())
    assert isinstance(ctx, SnapshotContext) and ctx.platform == "ios"
    ctx.parser_limits, ctx.hiddenapi_relaxation = _limits(), {}
    back = parser_worker.snapshot_from_dict(json.loads(json.dumps(parser_worker.snapshot_to_dict(ctx))))
    assert back.read_file(IOS_BUNDLE_META_KEY) == ctx.read_file(IOS_BUNDLE_META_KEY)
    assert IOS_BUNDLE_META_KEY not in back.list_files()
    assert back.sample_sha256 == ctx.sample_sha256


def test_ipa_ambiguous_metadata_is_rejected(tmp_path: Path) -> None:
    members = _members()
    members[APP + "info.plist"] = members[APP + "Info.plist"]
    with pytest.raises(ApkParseError, match="ambiguous"):
        load_ios_sample(_ipa(tmp_path, members), AnalysisConfig(), "ios_ipa")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        dup = _zip(_members(), [(zipfile.ZipInfo(APP + "Info.plist"), b"<plist/>")])
    (tmp_path / "dup.ipa").write_bytes(dup)
    with pytest.raises(ApkParseError, match="ambiguous"):
        load_ios_sample(tmp_path / "dup.ipa", AnalysisConfig(), "ios_ipa")


def test_ipa_lying_size_and_budgets_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = bytearray(_zip(_members()))
    name = (APP + "config.json").encode()
    pos = data.find(b"PK\x01\x02")
    while pos >= 0:
        name_len = struct.unpack_from("<H", data, pos + 28)[0]
        if data[pos + 46:pos + 46 + name_len] == name:
            break
        pos = data.find(b"PK\x01\x02", pos + 4)
    assert pos >= 0
    struct.pack_into("<I", data, pos + 24, 3)  # central directory under-declares the size
    path = tmp_path / "lying.ipa"
    path.write_bytes(bytes(data))
    ctx = load_ios_sample(path, AnalysisConfig(), "ios_ipa")
    assert APP + "config.json" not in ctx._files
    assert _bundle(ctx)["member_notes"][APP + "config.json"] in {"read_failed", "member_size_mismatch"}
    monkeypatch.setattr(ios_loader, "MAX_TOTAL_DECOMPRESSED", 4096)
    ctx = load_ios_sample(_ipa(tmp_path), AnalysisConfig(), "ios_ipa")
    assert "total_budget" in _bundle(ctx)["member_notes"].values()
    monkeypatch.setattr(ios_loader, "MAX_ZIP_MEMBERS", 3)
    with pytest.raises(ApkParseError, match="too_many_members"):
        load_ios_sample(_ipa(tmp_path), AnalysisConfig(), "ios_ipa")


def _write_tree(root: Path, members: dict[str, bytes]) -> None:
    for name, data in members.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def test_ios_dir_is_a_closed_directory_snapshot(tmp_path: Path) -> None:
    root = tmp_path / "bundle"
    _write_tree(root, _members())
    _write_tree(root, {INTERNAL_PREFIX + "ios_bundle.json": b'{"forged": 1}'})
    ctx = load_ios_sample(root, AnalysisConfig(), "ios_dir")
    expected = compute_directory_bundle_digest(
        (name, data) for name, data in _members().items())
    assert ctx.sample_sha256 == expected and ctx.apk_path == ""
    assert ctx.main_dex_report == {"directory_bundle": {
        "input_kind": "directory", "platform": "ios", "member_count": len(_members())}}
    assert parser_worker._closed_directory_snapshot(ctx, sample_mode="auto")
    assert not any(n.startswith(INTERNAL_PREFIX) for n in ctx.list_files())
    bundle = _bundle(ctx)
    assert "forged" not in bundle and bundle["mobileprovision"]["provision_type"] == "adhoc"
    assert ctx.package_name == IDENTIFIER and ctx.dex_available
    assert bundle["bundle_id"] == IDENTIFIER


def test_ios_dir_app_root_and_links(tmp_path: Path) -> None:
    root = tmp_path / "Demo.app"
    members = {k[len(APP):]: v for k, v in _members().items()}
    _write_tree(root, members)
    try:
        os.symlink(root / "config.json", root / "alias.json")
    except (OSError, NotImplementedError) as exc:
        print(f"symlink unavailable: {type(exc).__name__}")
    ctx = load_ios_sample(root, AnalysisConfig(), "ios_dir")
    assert ctx.package_name == IDENTIFIER and "alias.json" not in ctx.list_files()
    assert _bundle(ctx)["flutter_app_member"] == "Frameworks/App.framework/App"
    link = tmp_path / "linked"
    try:
        os.symlink(root, link, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink unavailable: {type(exc).__name__}")
    with pytest.raises(ApkParseError, match="symlink"):
        load_ios_sample(link, AnalysisConfig(), "ios_dir")


def test_empty_ios_dir_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(ApkParseError):
        load_ios_sample(tmp_path / "empty", AnalysisConfig(), "ios_dir")


def test_bare_macho(tmp_path: Path) -> None:
    path = tmp_path / "Demo"
    path.write_bytes(build_macho())
    ctx = load_ios_sample(path, AnalysisConfig(), "ios_macho")
    assert ctx.package_name == IDENTIFIER and ctx.dex_available and ctx.list_files() == []
    assert ctx.sample_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert any(r.value == "wss://ws.synthetic.test/ch" for r in ctx.dex_string_records())
    assert len(ctx.certificates()) == 1
    assert _bundle(ctx)["macho"]["entitlements"]["get-task-allow"] is False


def test_signed_mobileconfig_profile(tmp_path: Path) -> None:
    path = tmp_path / "synthetic.mobileconfig"
    path.write_bytes(cms_signed(plistlib.dumps(MOBILECONFIG), [SIGNER]))
    ctx = load_ios_sample(path, AnalysisConfig(), "ios_profile")
    assert ctx.package_name == "test.synthetic.profile" and ctx.list_files() == [path.name]
    assert ctx.sample_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert [c.sha256 for c in ctx.certificates()] == [hashlib.sha256(SIGNER).hexdigest()]
    assert any(r.value == "https://clip.synthetic.test/start?ref=1" for r in ctx.dex_string_records())
    bundle = _bundle(ctx)
    assert bundle["signed"] is True and bundle["cms"]["cms_errors"] == []
    cfg = bundle["mobileconfig"]
    assert cfg["PayloadRemovalDisallowed"] is True and cfg["payload_count"] == 5
    by_type = {p["PayloadType"]: p for p in cfg["payloads"]}
    assert by_type["com.apple.webClip.managed"]["URL"] == "https://clip.synthetic.test/start?ref=1"
    assert by_type["com.apple.mdm"]["CheckInURL"] == "https://mdm.synthetic.test/checkin"
    dns = by_type["com.apple.dnsSettings.managed"]["DNSSettings"]
    assert dns["ServerURL"] == "https://doh.synthetic.test/dns-query"
    root = by_type["com.apple.security.root"]
    assert root["embedded_cert"]["sha256"] == hashlib.sha256(ROOT_CERT).hexdigest()
    assert root["PayloadContent"] == {"size": len(ROOT_CERT),
                                      "sha256": hashlib.sha256(ROOT_CERT).hexdigest()}
    assert by_type["com.apple.vpn.managed"]["IKEv2"]["RemoteAddress"] == "198.51.100.20"


def test_unsigned_enterprise_mobileprovision(tmp_path: Path) -> None:
    prov = dict(PROVISION, ProvisionsAllDevices=True)
    prov.pop("ProvisionedDevices")
    path = tmp_path / "enterprise.mobileprovision"
    path.write_bytes(plistlib.dumps(prov))
    ctx = load_ios_sample(path, AnalysisConfig(), "ios_profile")
    bundle = _bundle(ctx)
    assert bundle["signed"] is False and ctx.package_name == "Synthetic Demo"
    assert bundle["mobileprovision"]["provision_type"] == "enterprise"
    assert ctx.certificates() == []
    assert [c["sha256"] for c in bundle["mobileprovision"]["DeveloperCertificates"]] == [hashlib.sha256(DEV_CERT).hexdigest()]


def test_profile_with_entity_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "evil.mobileconfig"
    path.write_bytes(b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY a "b">]>'
                     b"<plist><dict><key>PayloadType</key><string>&a;</string></dict></plist>")
    with pytest.raises(ApkParseError, match="plist_entity_rejected"):
        load_ios_sample(path, AnalysisConfig(), "ios_profile")


def test_bundle_json_is_sanitised_and_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    summary = {"input_kind": "ios_ipa", "when": dt.datetime(2024, 1, 1, 8, 0),
               "blob": b"\x01\x02", "ratio": float("nan"), "info_plist": {"x": "y" * 5000}}
    decoded = json.loads(ios_loader._encode_bundle(summary))
    assert decoded["when"] == "2024-01-01T08:00:00Z" and decoded["ratio"] is None
    assert decoded["blob"] == {"bytes_len": 2, "sha256": hashlib.sha256(b"\x01\x02").hexdigest()}
    monkeypatch.setattr(ios_loader, "MAX_BUNDLE_JSON_BYTES", 1024)
    capped = json.loads(ios_loader._encode_bundle(summary))
    assert capped["info_plist"] == {"omitted": "bundle_json_cap"}
    assert capped["omitted_keys"] == ["info_plist"]


def test_unknown_kind_and_link_inputs_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "Demo"
    path.write_bytes(build_macho())
    with pytest.raises(ApkParseError, match="unsupported_ios_kind"):
        load_ios_sample(path, AnalysisConfig(), "windows_pe")
    link = tmp_path / "alias"
    try:
        os.symlink(path, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink unavailable: {type(exc).__name__}")
    with pytest.raises(ApkParseError, match="symlink"):
        load_ios_sample(link, AnalysisConfig(), "ios_macho")
