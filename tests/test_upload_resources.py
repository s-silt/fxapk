"""Synthetic byte-level regressions for text resources, images and saved entry coverage."""

from __future__ import annotations

import json
import plistlib
import zipfile

import pytest

from fxapk.core.upload_config import resources, resource_scan
from fxapk.core.upload_config.model import sha
from fxapk.core.upload_config.package import inspect_package
from fxapk.core.upload_config.presentation import project_upload
from tests.test_macho_static import build_macho
from tests.test_upload_config import HOST, URL, empty
from tests.test_upload_projection import _ios, _outputs


def test_java_logical_lines_and_references_are_separate():
    data = (
        b"# ignored comment https://test.example.invalid\n"
        b"caption = \\\r\n  [WARNING]: second line\n"
        b"key\\:one : sample\\ttext\n"
        b"upload\\u004dnemonicUrl=https\\://192.0.\\\n   2.19/submit\n"
        b"literal=two\\\\\nnext=continued\n"
    )
    parsed, joins = resource_scan.properties(data)
    assert len(parsed) == 5 and joins == 2
    assert parsed["literal"] == "two\\" and parsed["key:one"] == "sample\ttext"
    assert parsed["caption"] == "[WARNING]: second line"
    assert parsed["uploadMnemonicUrl"] == URL
    state = empty()
    resources.inspect(state, "messages.properties", data)
    assert not state["gaps"] and len(state["targets"]) == 1
    assert state["targets"][0]["url"] == URL
    assert state["text_resources"][0]["fields"] == 5
    assert "second line" not in json.dumps(state)


def test_reference_lines_do_not_consume_named_properties():
    data = b"Reference:\nhttps://test.example.org/link\nhttps://test.example.org/next\n"
    state = empty()
    resources.inspect(state, "README", data)
    assert not state["gaps"] and not state["targets"]
    (note,) = state["text_resources"]
    assert note["format"] == "reference_text" and note["url_count"] == 2
    assert note["sha256"] == sha(data) and note["bytes_read"] == len(data)
    resources.inspect(state, "other", data + b"\nsubmitMnemonicUrl=" + URL.encode())
    assert [entry["host"] for entry in state["targets"]] == [HOST]
    assert "test.example.org" not in json.dumps(state)


@pytest.mark.parametrize(
    "data",
    [
        b"uploadIP=192.0.2.1\nuploadIP=192.0.2.2",
        b"x=\\u00z0",
        b"submitPrivateKey=unfinished\\",
    ],
)
def test_ambiguous_properties_fail_closed(data):
    state = empty()
    resources.inspect(state, "messages.properties", data)
    assert state["gaps"] == ["config_parse_incomplete"] and not state["targets"]


def test_renamed_json_still_uses_structural_marker():
    state = empty()
    resources.inspect(state, "data.properties", b'{"sendMnemonicUrl":"https://192.0.2.19/submit"}')
    assert state["targets"][0]["url"] == URL
    assert state["targets"][0]["format"] == "json"


def _ipa(tmp_path, member, extra=None):
    main = build_macho()
    package = tmp_path / "sample.ipa"
    root = "Payload/Program.app/"
    info = {"CFBundleIdentifier": "com.example.ios", "CFBundleExecutable": "Program"}
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(root + "Info.plist", plistlib.dumps(info))
        z.writestr(root + "Program", main)
        z.writestr(root + "Frameworks/Thing.framework/Thing", member)
        if extra:
            z.writestr(root + "large.dat", extra)
    return inspect_package(package, sha(package.read_bytes()), "ios")


def test_large_image_counts_invalid_dotted_strings_and_reports_bad_wallet_encoding(tmp_path):
    raw = build_macho() + bytes(550000)
    raw += b"999.777.666.555\0sendMnemonicUrl=https://example.org/unreadable-\xff\0"
    result = _ipa(tmp_path, raw)
    (image,) = result["large_images"]
    assert raw.count(b"198.51.100.7") == 1  # Already present in the synthetic Mach-O.
    assert image["rejected_ipv4_literals"] == 1 and image["ipv4_literals"] == 1
    assert image["status"] == result["status"] == "partial"
    assert image["bytes_screened"] == len(raw)
    assert "native_assignment_encoding" in result["gaps"] and not result["targets"]


@pytest.mark.parametrize("encoding", ["ascii", "utf-16le"])
def test_large_image_address_beyond_text_budget(tmp_path, encoding):
    text = ('"postPrivateKeyUrl":"' + URL + '"').encode(encoding)
    prefix = build_macho() + bytes(560000)
    raw = prefix + text + b"\0\0"
    r = _ipa(tmp_path, raw)
    assert r["status"] == "hit" and "large_resources_excluded" not in r
    (image,) = r["large_images"]
    assert image["sha256"] == sha(raw) and image["wallet_assignments"] == 1
    assert image["size"] == image["bytes_screened"] == len(raw)
    (t,) = r["targets"]
    assert t["url"] == URL and t["role"] == "private_key"
    assert t["offset"] == raw.index(URL.encode(encoding), len(prefix))
    assert t["offset"] > 512 << 10 and not t["runtime_observed"]
    m = {"platform": "ios", "sample_sha256": r["sample_sha256"], "upload_config": r}
    d = project_upload(m, compact=True)
    assert d and d["large_images_checked"] == 1 and d["candidate_ips"] == [HOST]
    image["bytes_screened"] -= 1
    invalid = project_upload(m, compact=True)
    assert invalid and not invalid["candidate_ips"]


def test_unbound_strings_and_excluded_unknown_resource(tmp_path):
    raw = build_macho() + bytes(540000) + b"uploadMnemonic\0https://192.0.2.1/test\0"
    r = _ipa(tmp_path, raw, bytes(540000))
    assert len(r["large_images"]) == 1 and r["large_resources_excluded"] == 1
    assert r["large_images"][0]["wallet_assignments"] == 0
    assert r["large_images"][0]["url_literals"] >= 1 and not r["targets"]
    assert r["status"] == "partial" and "config_size_limit" in r["gaps"]


def test_magic_alone_is_not_a_scanned_image(tmp_path):
    r = _ipa(tmp_path, b"\xcf\xfa\xed\xfe" + bytes(540000))
    assert r["status"] == "partial" and "native_image_invalid" in r["gaps"]
    assert r["large_images"][0]["bytes_screened"] == 0 and not r["targets"]


def _repeated():
    r = _ios()
    r.update(gaps=["initializer_incomplete"])
    lib = r["libraries"][0]
    lib.update(initializers_started=2, initializers_completed=1, documents=[])
    lib["reads"][0]["initializer_index"] = 0
    lib["initializer_runs"] = [
        dict(
            index=i,
            entry=hex(256 + 32 * i),
            started=True,
            completed=bool(i),
            stop="returned" if i else "unsupported_system_service",
            context="fresh_after_failure" if i else "initial",
            read_indices=[] if i else [0],
            document_indices=[],
            target_indices=[0],
            static_scan=dict(scope="entry_linear_static", status="scanned", instruction_count=2),
        )
        for i in range(2)
    ]
    r["targets"][0].update(
        initializer_index=0, additional_writes=[dict(initializer_index=1, write="0x120")]
    )
    return r


def test_repeated_writes_are_not_distinct_addresses():
    d, h = _outputs(_repeated())
    assert (
        d["initializer_count"]
        == d["initializers_started"]
        == d["initializers_statically_checked"]
        == 2
    )
    assert d["initializers_completed"] == 1 and d["request_references"] == 1
    assert "独立重启" in h and "正常返回 1 个" in h


@pytest.mark.parametrize(
    "field,value",
    [
        ("target_indices", []),
        ("target_indices", [0, 0]),
        ("started", False),
        ("completed", False),
        ("context", "sequential"),
        ("read_indices", [0]),
        ("index", False),
        ("entry", "0x11"),
    ],
)
def test_swapped_or_impossible_entry_link_is_not_shown(field, value):
    r = _repeated()
    r["libraries"][0]["initializer_runs"][1][field] = value
    d, h = _outputs(r)
    assert not d["candidate_ips"] and r["targets"][0]["url"] not in h
