"""Only generated fixtures. No app samples, external lookups or device access."""

from __future__ import annotations

import base64
import json
import plistlib
import struct
import sys
import zipfile
from types import SimpleNamespace

import pytest

from fxapk.core import upload_config
from fxapk.core.upload_config import android, ios, resources, trace
from fxapk.core.upload_config.macho import Segment, _bindings
from fxapk.core.upload_config.model import Gap, projection, role, sha, target
from fxapk.core.upload_config.package import inspect_package

HOST = "192.0.2.19"
URL = f"https://{HOST}/submit"
BUNDLE = "org.example.demo"


def apk(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", b"<manifest/>")
        for name, data in entries.items():
            z.writestr(name, data)
    return sha(path.read_bytes())


def empty():
    return {"targets": [], "gaps": [], "dex": [], "platform": "android", "sample_sha256": "a" * 64}


@pytest.mark.parametrize(
    "value, fmt",
    [
        (json.dumps({"sendMnemonicUrl": URL}).encode(), "json"),
        (plistlib.dumps({"sendMnemonicUrl": URL}, fmt=plistlib.FMT_BINARY), "plist"),
        (plistlib.dumps({"sendMnemonicUrl": URL}), "plist"),
        (f"send_mnemonic_url = {URL}\n".encode(), "properties"),
        (f'<map><string name="mnemonic_upload_url">{URL}</string></map>'.encode(), "xml"),
        (base64.b64encode(json.dumps({"sendMnemonicUrl": URL}).encode()), "base64/json"),
        (json.dumps([{"upload": {"mnemonic": {"url": URL}}}]).encode().hex().encode(), "hex/json"),
    ],
)
def test_renamed_resource(value, fmt, tmp_path):
    path = tmp_path / "other.apk"
    digest = apk(path, {"assets/opaque": value})
    r = inspect_package(path, digest, "android")
    assert r["status"] == "hit" and r["unique_ips"] == [HOST]
    (dest,) = r["targets"]
    assert dest["format"] == fmt and dest["role"] == "mnemonic"
    assert dest["member_sha256"] == sha(value) and dest["url"] == URL
    assert not dest["runtime_observed"] and not dest["body_verified"] and not r["network_access"]


def test_structured_and_literal_destinations():
    data = {
        "privateKeyUpload": {"host": "2001:db8::4", "port": 8443, "scheme": "https", "path": "/v1"},
        "uploadIP": HOST,
        "uploadServer": "192.0.2.28:8080",
        "sendReport": "http://upload.example.org/log?ignored=1#more",
        "help": URL,
        "mnemonicUpload": {"token": URL},
        "privateKey": URL,
    }
    r = empty()
    resources.inspect(r, "other.json", json.dumps(data).encode())
    hosts = {x["host"]: x for x in r["targets"]}
    assert len(r["targets"]) == 4
    assert (
        hosts[HOST]["scheme"] is None and hosts[HOST]["port"] is None and hosts[HOST]["url"] is None
    )
    assert hosts["192.0.2.28"]["port"] == 8080
    assert hosts["2001:db8::4"]["role"] == "private_key"
    assert hosts["2001:db8::4"]["url"] == "https://[2001:db8::4]:8443/v1"
    assert hosts["upload.example.org"]["ip"] is None
    assert "ignored" not in json.dumps(r)


@pytest.mark.parametrize(
    "bad",
    [
        "https://a:b@192.0.2.5/q",
        "file:///tmp/1",
        "ftp://192.0.2.3/",
        "https://invalid",
        "http://192.0.2.2:0/",
        "http://192.0.2.5:65536",
        "http://192.0.2.7\\x",
        "http://[fe80::1%25lo]/",
        "javascript:alert(1)",
        "http://999.30.1.1",
    ],
)
def test_rejected_urls(bad):
    assert target(bad) is None


def test_no_secret_or_tls_false_positive():
    assert role("sendClientKeyExchangeMessage") is None
    assert role("uploadApiKey") is None
    assert role("walletSeed") is None
    assert role("submitPrivateKey") == "private_key"
    for suffix in ["/token/discard", "/0123456789ABCDEF", "/v_1" * 20]:
        data = target("https://192.0.2.1" + suffix + "?q=discard#discard")
        assert data and data["redacted"] and data["path"] is None
        assert "discard" not in str(data)
    r = empty()
    resources.inspect(r, "a", b'{"uploadUrl":"https://192.0.2.1","uploadUrl":"https://192.0.2.2"}')
    assert r["targets"] == [] and "config_parse_incomplete" in r["gaps"]


def test_comparison_and_identity(tmp_path):
    first, second = tmp_path / "app.apk", tmp_path / "peer.apk"
    s = apk(first, {"assets/data.dat": b"upload_ip=192.0.2.19", "assets/one": b"x"})
    other = apk(second, {"assets/data.dat": b"upload_ip=192.0.2.21", "assets/two": b"y"})
    r = inspect_package(first, s, "android", second)
    d = r["comparison"]
    assert d["changed_count"] == d["only_input"] == d["only_peer"] == d["equal_members"] == 1
    assert d["changed"][0]["member"] == "assets/data.dat" and d["peer_sha256"] == other
    assert r["unique_ips"] == [HOST]
    with pytest.raises(Gap, match="sample_hash_mismatch"):
        inspect_package(first, other, "android")
    second.write_bytes(b"broken")
    r = inspect_package(first, s, "android", second)
    assert r["status"] == "partial" and r["unique_ips"] == [HOST]


@pytest.mark.parametrize("name", ["../escape", "/absolute", "a\\b", "C:/root", "./x", "a//b"])
def test_zip_member_names(tmp_path, name):
    f = tmp_path / "input.apk"
    # Windows normalizes backslashes on *write*. Change both filename records
    # of a synthetic archive so the reader really sees the intended bytes.
    apk(f, {"q" * len(name): b"x"})
    raw = f.read_bytes().replace(b"q" * len(name), name.encode("ascii"))
    f.write_bytes(raw)
    expected = sha(raw)
    with pytest.raises(Gap, match="unsafe_member"):
        inspect_package(f, expected, "android")


def test_duplicate_member(tmp_path):
    f = tmp_path / "input.apk"
    with pytest.warns(UserWarning, match="Duplicate"):
        expected = apk(f, {"AndroidManifest.xml": b"duplicate"})
    with pytest.raises(Gap, match="ambiguous"):
        inspect_package(f, expected, "android")


def test_ipa_configuration_survives_missing_executable(tmp_path):
    f = tmp_path / "other.ipa"
    folder = "Payload/Another.app/"
    with zipfile.ZipFile(f, "w") as z:
        z.writestr(
            folder + "Info.plist",
            plistlib.dumps({"CFBundleIdentifier": BUNDLE, "CFBundleExecutable": "Missing"}),
        )
        z.writestr(folder + "Frameworks/something", json.dumps({"mnemonic_upload_url": URL}))
        z.writestr("outside.json", json.dumps({"upload_ip": "192.0.2.20"}))
    r = inspect_package(f, sha(f.read_bytes()), "ios")
    assert (
        r["unique_ips"] == [HOST] and r["status"] == "partial" and "member_unreadable" in r["gaps"]
    )


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_isolated_worker_and_safe_digest(tmp_path, monkeypatch):
    f = tmp_path / "test.apk"
    digest = apk(f, {"assets/item": b"upload_ip=192.0.2.19"})
    r = upload_config.inspect(f, digest, "android", BUNDLE)
    assert r["status"] == "hit" and r["sample_sha256"] == digest
    r["targets"].append({"ip": "untrusted", "url": "malformed", "private": "not-for-digest"})
    view = projection(r)
    assert view["candidate_ips"] == [HOST] and view["connect_attempts"] is None
    assert "not-for-digest" not in str(view)
    assert upload_config.inspect(f, "", "android", BUNDLE)["status"] == "failed"
    assert upload_config.inspect(f, digest, "ios", BUNDLE, trace=tmp_path)["status"] == "failed"
    monkeypatch.setattr(
        upload_config, "run_owned", lambda *a, **kw: SimpleNamespace(timed_out=True)
    )
    assert upload_config.inspect(f, digest, "android", BUNDLE)["gaps"] == ["review_timeout"]


def elf(extra=b""):
    return (
        b"\x7fELF\0POST\0getOutputStream\0uploadMnemonic\0sendPrivateKey\0"
        + URL.encode()
        + b"\0"
        + extra
    )


def test_native_evidence_and_rejections():
    r = empty()
    android.native(r, "lib/arm64-v8a/alternate.so", elf())
    (rec,) = r["targets"]
    assert set(rec["markers"]) == {"mnemonic", "private_key"}
    assert rec["url"] == URL and not rec["runtime_observed"]
    for data in [
        elf().replace(b"POST", b"GET"),
        elf().replace(b"getOutputStream", b"noise"),
        elf(b"http://192.0.2.23/"),
        elf().replace(b"\x7fELF", b"data"),
    ]:
        r = empty()
        android.native(r, "lib/other.so", data)
        assert not r["targets"]


def android_log(folder):
    r = empty()
    android.native(r, "lib/demo.so", elf())
    r["dex"] = [{"methods": [{"owner": "org.example.Sender"}]}]

    def stamp(second):
        return f"2026-01-01T11:00:{second:02d}+00:00"

    log = dict(
        app_proc=BUNDLE,
        pid=7,
        end_pid=7,
        uid=101,
        process_start="100",
        sha256=r["sample_sha256"],
        start=stamp(0),
        end=stamp(31),
    )
    check = dict(
        pid=7,
        end_pid=7,
        process_ticks=100,
        sample_sha=r["sample_sha256"],
        start=stamp(1),
        end=stamp(30),
        libs={"demo": {"sha": sha(elf())}},
    )
    confirm = dict(
        pid=7,
        pid_end=7,
        process_start=100,
        sha=r["sample_sha256"],
        vector_match=True,
        tap_start=stamp(4),
        tap_end=stamp(5),
    )
    for name, doc in (("log", log), ("runtime-check", check), ("confirm", confirm)):
        (folder / (name + ".json")).write_text(json.dumps(doc), encoding="utf8")
    common = dict(tid=9, peer=HOST, host_time=stamp(6))
    events = [
        dict(kind="observer_ready", pid=7, host_time=stamp(2)),
        dict(
            kind="url_open",
            proto="https",
            matched_path="/submit",
            frames=["org.example.Sender$1.run"],
            ms=100,
            **common,
        ),
        dict(kind="request_method", method="POST", matched_path="/submit", ms=110, **common),
        dict(kind="connect", port=443, ms=120, **common),
    ]
    return r, events


def save(folder, events):
    (folder / "connections.jsonl").write_text(
        "\n".join(json.dumps(e) for e in events), encoding="utf8"
    )


@pytest.mark.parametrize("method", ["POST", None])
def test_trace_correlated_only(tmp_path, method):
    r, ev = android_log(tmp_path)
    if method is None:
        del ev[2]
    save(tmp_path, ev)
    trace.review(r, tmp_path, None, BUNDLE)
    (x,) = r["trace"]["events"]
    assert (
        x["method"] == method
        and x["elapsed_ms"] == 20
        and x["dex_frame"] == "org.example.Sender$1.run"
    )
    assert r["trace"]["scope"] == "connect_attempt_only" and not r["targets"][0]["body_verified"]
    assert projection(r)["connect_attempts"] == 1


@pytest.mark.parametrize(
    "file,key,value",
    [
        ("log", "sha256", "b" * 64),
        ("confirm", "pid_end", 35),
        ("runtime-check", "process_ticks", 111),
        ("confirm", "vector_match", False),
        ("confirm", "tap_start", "2026-01-01T15:05:00+00:00"),
    ],
)
def test_wrong_identity_or_window(tmp_path, file, key, value):
    r, ev = android_log(tmp_path)
    save(tmp_path, ev)
    f = tmp_path / (file + ".json")
    f.write_text(json.dumps({**json.loads(f.read_bytes()), key: value}), encoding="utf8")
    with pytest.raises(Gap, match="mismatch"):
        trace.review(r, tmp_path, None, BUNDLE)
    assert "trace" not in r


@pytest.mark.parametrize("index,key,value", [(0, "pid", 53), (1, "uid", 105), (3, "pid", 53)])
def test_reject_swapped_observer_log(tmp_path, index, key, value):
    r, ev = android_log(tmp_path)
    ev[index][key] = value
    save(tmp_path, ev)
    with pytest.raises(Gap, match="event_process_mismatch"):
        trace.review(r, tmp_path, None, BUNDLE)


@pytest.mark.parametrize(
    "index,key,value",
    [
        (1, "proto", "http"),
        (1, "matched_path", "/wrong"),
        (3, "port", 1443),
        (3, "ms", 1710),
        (3, "tid", 4),
        (3, "peer", "192.0.2.2"),
        (3, "host_time", "2026-01-01T11:00:36+00:00"),
        (1, "host_time", "2026-01-01T11:00:02+00:00"),
    ],
)
def test_unrelated_events_not_correlated(tmp_path, index, key, value):
    r, ev = android_log(tmp_path)
    ev[index][key] = value
    save(tmp_path, ev)
    trace.review(r, tmp_path, None, BUNDLE)
    assert not r["trace"]["events"] and "no_correlated_connect" in r["gaps"]


def test_vdex_matches_and_bad_digest(tmp_path):
    b = bytearray(112)
    b[:8] = b"dex\n035\0"
    struct.pack_into("<3I", b, 32, 112, 112, 0x12345678)
    r = empty()
    android.dex(r, "classes.dex", bytes(b))
    assert not r["gaps"]
    dest = tmp_path / "record.vdex"
    for header, expected in [(b"dex\n035\0", "sha256"), (b"cdex001\0", "header_only")]:
        data = b"vdex" + header + b[8:]
        dest.write_bytes(data)
        assert trace._maps(r, dest, sha(data))["matches"][0]["match"] == expected
        with pytest.raises(Gap, match="unbound_vdex"):
            trace._maps(r, dest, "a" * 64)
    android.dex(r, "other.dex", b"bad")
    assert "bad_dex_table" in r["gaps"]


def test_arm64_pairs_signed_immediate_and_registers():
    assert ios._pair(0x2050, 0x90000009, 0xF9400D20) == 0x2018
    assert ios._pair(0x2050, 0x9000000A, 0xF9400D20) is None
    assert ios._branch(0x2050, 0x97FFFFFF) == 0x204C
    assert ios._branch(0x2050, 0xD65F03C0) is None
    seg = Segment(4096, 4096, 0, 4096, 3)
    assert list(_bindings(b"\x40demo\0\x70\x08\x90\0", [seg])) == [(4104, "demo")]
    with pytest.raises(Gap):
        list(_bindings(b"\x70\x80", [seg]))


def test_request_reference_requires_all_three_calls():
    from fxapk.core.upload_config.macho import Image
    from tests.test_upload_initializers import ENTRY, RET, _image

    # Synthetic single-page ARM64 layout, with image-relative addresses.
    data = bytearray(4096)

    def word(pc, n):
        struct.pack_into("<I", data, pc, n)

    def branch(pc, dst):
        word(pc, 0x94000000 + (dst - pc) // 4)

    def pair(pc, ref, reg):
        word(pc, 0x90000009)
        word(pc + 4, 0xF9400120 + ((ref // 8) << 10) + reg)

    pair(0, 0x800, 2)
    pair(8, 0x808, 0)
    branch(16, 0x80)
    for j, text in enumerate(
        [b"URLWithString:", b"setHTTPBody:", b"dataTaskWithRequest:completionHandler:"]
    ):
        stub, ref, addr = 0x100 + j * 8, 0x200 + j * 8, 0x300 + j * 64
        branch(0x80 + j * 4, stub)
        pair(stub, ref, 1)
        struct.pack_into("<Q", data, ref, addr)
        data[addr : addr + len(text)] = text
    word(0x8C, 0xD65F03C0)
    sections = {
        "__text": (0, 0xA0),
        "__objc_stubs": (0x100, 24),
        "__objc_selrefs": (0x200, 24),
        "__cstring": (0x300, 192),
    }

    # Use the real segment and section readers for the synthetic ARM64 page.
    image = Image(_image([ENTRY], {ENTRY: [RET]}))
    image.blob = bytes(data)
    image.segments = [Segment(0, len(data), 0, len(data), 5)]
    image.sections = sections
    image.roles = {0x808: "mnemonic"}
    observed = {"channels": {0x800: "testseed7"}, "slot_values": {0x808: {}}}
    refs = ios.references(image, observed)
    assert refs[0x808]["channel"] == "testseed7"
    assert refs[0x808]["selectors"] == {"url": "0x80", "body": "0x84", "send": "0x88"}
    word(0x84, 0xD503201F)
    image.blob = bytes(data)
    assert ios.references(image, observed) == {}


def test_unavailable_library_is_reported(monkeypatch):
    r = empty()
    r["libraries"] = []

    def reject(_):
        raise Gap("encrypted_image_not_run")

    monkeypatch.setattr(ios, "Image", reject)
    ios.inspect_dylib(r, "lib.dylib", b"unit", "app/", BUNDLE, {})
    assert not r["targets"] and r["gaps"] == ["encrypted_image_not_run"]
    assert r["libraries"][0]["status"] == "incomplete"


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_cli_strict_and_no_overwrite(tmp_path, monkeypatch):
    from typer.testing import CliRunner
    from fxapk.cli import app
    from fxapk.core import apk as loader

    sample = tmp_path / "demo.apk"
    digest = apk(sample, {"assets/one": b"upload_ip=192.0.2.19", "classes.dex": b"partial"})
    output = tmp_path / "review.json"
    monkeypatch.setattr(
        loader,
        "load_sample",
        lambda path, config: SimpleNamespace(
            sample_sha256=digest, platform="android", package_name=BUNDLE
        ),
    )
    runner = CliRunner()
    cmd = ["upload-config", str(sample), "--output", str(output)]
    r = runner.invoke(app, [*cmd, "--strict"])
    assert r.exit_code == 3, r.output
    saved = output.read_bytes()
    result = json.loads(saved)
    assert result["status"] == "partial" and result["unique_ips"] == [HOST]
    assert runner.invoke(app, cmd).exit_code == 2 and output.read_bytes() == saved
    assert runner.invoke(app, ["upload-config", str(sample), "--vdex", str(sample)]).exit_code == 2
    assert (
        runner.invoke(
            app, ["analyze", str(sample), "--offline", "--upload-peer", str(sample)]
        ).exit_code
        == 2
    )


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_guest_return_without_destination_cannot_succeed():
    import importlib.util
    from fxapk.core.proctree import run_owned

    if importlib.util.find_spec("unicorn") is None:
        pytest.skip("optional review dependencies unavailable")
    # Run the native backend only in a bounded child, as in the application.
    child = run_owned(
        [
            sys.executable,
            "-c",
            "from tests.test_upload_config import _check_return; _check_return()",
        ],
        timeout=20,
        memory_bytes=3 * 1024**3,
        max_stdout_bytes=1024,
        max_stderr_bytes=4096,
    )
    assert child.returncode == 0 and not child.reason_codes, child.stderr


def _check_return():
    # The parent already checked availability. Import through the same loader as the worker.
    from fxapk.core.unicorn_runtime import _selection
    from fxapk.core.upload_config.initializer import Initializer
    from fxapk.core.upload_config.macho import Image
    from tests.test_upload_initializers import ENTRY, RET, _image

    image = Image(_image([ENTRY], {ENTRY: [RET]}))
    vm = Initializer(image, "Payload/Unit.app/", BUNDLE, {})
    assert vm.u.ctl_get_tcg_buffer_size() == 32 * 1024**2
    with pytest.raises(Gap, match="resource_out_of_scope"):
        vm.resource("/private/file")
    with pytest.raises(Gap, match="no_observed_destination"):
        vm.run()
    result = vm.run(allow_empty=True)
    assert result["initializer_runs"][0]["return_kind"] == "ret"
    assert not result["observations"]
    assert result["engine_runtime"]["tcg_precommit_verified"] is (_selection() is not None)
