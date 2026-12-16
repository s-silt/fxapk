"""Unit tests for offline bounded UniApp/DCloud APK analyzer."""

from __future__ import annotations

import contextvars
import hashlib
import io
import json
import zlib
from typing import Any

import pytest

import fxapk.analyzers.uniapp as uniapp_mod
from fxapk.analyzers.uniapp import UniAppAnalyzer
from fxapk.core import apk as apk_mod, parser_worker
from fxapk.core.models import AnalysisConfig, ComponentSet
from fxapk.core.parser_limits import ParserLimits
from fxapk.core.registry import discover_analyzers
from fxapk.core.snapshot import SnapshotContext, build_snapshot
from fxapk.core.webctx import WebContext
from tests.conftest import FakeContext


class _TrackingContext(FakeContext):
    """FakeContext subclass that records which APK member paths were opened."""

    def __init__(self, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.opened: list[str] = []

    def read_file(self, path: str) -> bytes | None:
        self.opened.append(path)
        return super().read_file(path)

    # Opt-in BoundedReadContext over the fake: full read, then the cap (logic-level only).
    def original_declared_size(self, path: str) -> int | None:
        return self.declared_size(path)

    def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
        data = self.read_file(path)
        if data is None:
            return None, "unavailable_context"
        if len(data) > max_bytes:
            return None, "actual_over_cap"
        return data, None


def test_uniapp_extracts_appid_providers_and_endpoints_without_opening_unrelated_files() -> None:
    manifest = {
        "id": "__UNI__ABCDEF1",
        "name": "DemoApp",
        "app-plus": {
            "distribute": {
                "sdkConfigs": {
                    "oauth": {"weixin": {"appid": "wx-example-123", "appsecret": "do-not-extract"}},
                    "push": {"unipush": {"appid": "push-example-456"}},
                }
            },
            "apiBase": "https://api.example.test/v1/config",
        },
    }
    ctx = _TrackingContext(
        files={
            "assets/apps/__UNI__ABCDEF1/www/manifest.json": json.dumps(manifest).encode("utf-8"),
            "assets/apps/__UNI__ABCDEF1/www/app-service.js": (
                b'uniCloud.init({provider:"aliyun",spaceId:"mp-example-space"});\n'
                b'const wsUrl = "wss://ws.example.com/socket";\n'
            ),
            "assets/apps/__UNI__ABCDEF1/www/__uniappservice.html": (
                b'<script>const cfg = "https://cdn.example.org/boot.json";</script>'
            ),
            "assets/unrelated.bin": b"\x00\x01\x02unrelated",
            "res/raw/other.json": b'{"url":"https://should-not-open.example.test"}',
        }
    )

    result = UniAppAnalyzer().analyze(ctx)

    assert "uniapp_detected" not in result.meta
    assert result.meta["uniapp_coverage"]["files_matched"] == 3
    assert sorted(ctx.opened) == [
        "assets/apps/__UNI__ABCDEF1/www/__uniappservice.html",
        "assets/apps/__UNI__ABCDEF1/www/app-service.js",
        "assets/apps/__UNI__ABCDEF1/www/manifest.json",
    ]
    assert {a["appid"] for a in result.meta["uniapp_appids"]} == {"__UNI__ABCDEF1"}
    assert {a["source"] for a in result.meta["uniapp_appids"]} == {"path", "manifest"}

    providers = result.meta["uniapp_providers"]
    assert any(p["identifier"] == "wx-example-123" for p in providers)
    assert any(p["identifier"] == "do-not-extract" for p in providers)
    assert any(p["provider"] == "aliyun" and p["identifier"] == "mp-example-space" for p in providers)

    urls = {ep.value for ep in result.endpoints if ep.kind == "url"}
    assert urls == {
        "https://api.example.test/v1/config",
        "wss://ws.example.com/socket",
        "https://cdn.example.org/boot.json",
    }
    assert all(
        ev.source == "uniapp" and ev.location
        for ep in result.endpoints
        for ev in ep.evidences
    )
    assert result.meta["uniapp_gaps"] == []


def test_uniapp_records_explicit_gaps_for_encrypted_and_truncated_files() -> None:
    ctx = _TrackingContext(
        files={
            "assets/apps/__UNI__ENC0001/www/manifest.json": b'{"id": "__UNI__ENC0001"',
            "assets/apps/__UNI__ENC0001/www/app-service.js": b"\x00\xff\xfe\x80encrypted-blob",
            "assets/apps/__UNI__ENC0001/www/__uniappservice.html": b"\x80\x81\x82\x83",
        }
    )

    result = UniAppAnalyzer().analyze(ctx)

    assert "uniapp_detected" not in result.meta
    assert {a["appid"] for a in result.meta["uniapp_appids"]} == {"__UNI__ENC0001"}
    assert result.meta["uniapp_coverage"]["files_matched"] == 3
    reasons = {g["path"].rsplit("/", 1)[-1]: g["reason"] for g in result.meta["uniapp_gaps"]}
    assert reasons == {
        "manifest.json": "truncated",
        "app-service.js": "encrypted",
        "__uniappservice.html": "encrypted",
    }
    assert result.endpoints == []


def test_uniapp_enforces_separate_file_count_per_file_and_total_byte_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(uniapp_mod, "MAX_FILES", 2)
    monkeypatch.setattr(uniapp_mod, "MAX_FILE_BYTES", 64)
    monkeypatch.setattr(uniapp_mod, "MAX_TOTAL_BYTES", 90)

    ctx = _TrackingContext(
        files={
            "assets/apps/__UNI__LIM0001/www/__uniappservice.html": b'"https://a.example.test/1"' + b" " * 20,
            "assets/apps/__UNI__LIM0001/www/app-service.js": b'"https://b.example.test/2"' + b" " * 30,
            "assets/apps/__UNI__LIM0001/www/manifest.json": b'{"id":"__UNI__LIM0001"}',
            "assets/apps/__UNI__LIM0002/www/manifest.json": b'{"id":"__UNI__LIM0002"}',
        },
        declared_sizes={
            "assets/apps/__UNI__LIM0001/www/manifest.json": 128,
        },
    )

    result = UniAppAnalyzer().analyze(ctx)

    # Declared-oversized manifest.json must never be read.
    assert "assets/apps/__UNI__LIM0001/www/manifest.json" not in ctx.opened
    reasons = [g["reason"] for g in result.meta["uniapp_gaps"]]
    assert "over_budget" in reasons
    assert result.meta["uniapp_coverage"]["bytes_read"] <= 90
    assert result.meta["uniapp_coverage"]["files_examined"] <= 2


def test_uniapp_is_registered_and_web_context_is_not_classified_as_apk() -> None:
    analyzers = {a.name: a for a in discover_analyzers()}
    assert "uniapp" in analyzers
    assert analyzers["uniapp"].requires == []

    web_ctx = WebContext(
        AnalysisConfig(online=False),
        files={
            "assets/apps/__UNI__WEB0001/www/manifest.json": b'{"id":"__UNI__WEB0001","url":"https://api.example.test"}',
        },
    )
    result = UniAppAnalyzer().analyze(web_ctx)
    assert "uniapp_detected" not in result.meta
    assert result.meta["uniapp_coverage"]["files_matched"] == 0
    assert result.endpoints == []
    assert result.meta["uniapp_appids"] == []


def test_uniapp_rejects_invalid_declared_size_counts_failed_opens_and_caps_gaps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(uniapp_mod, "MAX_FILES", 2)
    monkeypatch.setattr(uniapp_mod, "MAX_FILE_BYTES", 64)
    monkeypatch.setattr(uniapp_mod, "MAX_TOTAL_BYTES", 50)
    monkeypatch.setattr(uniapp_mod, "MAX_GAPS", 3)
    monkeypatch.setattr(uniapp_mod, "MAX_APPIDS", 2)

    class _EdgeContext(_TrackingContext):
        def declared_size(self, path: str) -> int | None:
            if path.endswith("__UNI__NONE/www/manifest.json"):
                return None
            if path.endswith("__UNI__NEG/www/manifest.json"):
                return -5
            if path.endswith("__UNI__MISMATCH/www/app-service.js"):
                return 10
            return super().declared_size(path)

        def read_file(self, path: str) -> bytes | None:
            if path.endswith("__UNI__FAIL/www/manifest.json"):
                self.opened.append(path)
                raise OSError("boom")
            return super().read_file(path)

    ctx = _EdgeContext(
        files={
            "assets/apps/__UNI__FAIL/www/manifest.json": b'{"id":"__UNI__FAIL"}',
            "assets/apps/__UNI__MISMATCH/www/app-service.js": b'"https://a.example.test/1"' + b" " * 60,
            "assets/apps/__UNI__NEG/www/manifest.json": b'{"id":"__UNI__NEG"}',
            "assets/apps/__UNI__NONE/www/manifest.json": b'{"id":"__UNI__NONE"}',
            "assets/apps/__UNI__ZZZ/www/manifest.json": b'{"id":"__UNI__ZZZ"}',
        }
    )

    result = UniAppAnalyzer().analyze(ctx)

    # None and negative declared_size must never be opened.
    assert "assets/apps/__UNI__NONE/www/manifest.json" not in ctx.opened
    assert "assets/apps/__UNI__NEG/www/manifest.json" not in ctx.opened
    # Failed open + mismatched open hit MAX_FILES=2 and exceed MAX_TOTAL_BYTES=50, so __UNI__ZZZ is never opened.
    assert "assets/apps/__UNI__ZZZ/www/manifest.json" not in ctx.opened
    assert result.meta["uniapp_coverage"]["files_attempted"] == 2
    assert result.meta["uniapp_coverage"]["bytes_read"] <= 50
    assert len(result.meta["uniapp_gaps"]) <= 3
    assert result.meta["uniapp_coverage"]["gaps_omitted"] >= 1
    assert len(result.meta["uniapp_appids"]) <= 2


def test_uniapp_sanitizes_urls_rejects_userinfo_and_survives_malformed_urls() -> None:
    manifest = {
        "id": "__UNI__SAFE01",
        "badIpv6": "https://[invalid/path",
        "badPort": "https://api.example.test:99999/v1",
        "userinfo": "https://alice:RAW_PASS_123@auth.example.test/login",
        "dataEndpoint": "https://api.example.test/v1/data?token=RAW_QUERY_SECRET#frag",
        "infoEndpoint": "https://api.example.test/token/RAW_PATH_SECRET/info",
        "appsecret": "https://leak.example.test/should-skip",
    }
    js_payload = (
        b'const a = "https://[bad/";\n'
        b'const b = "https://u:p@cred.example.test/x";\n'
        b'const c = "https://cdn.example.org/app.js?api_key=RAW_JS_SECRET";\n'
    )
    ctx = _TrackingContext(
        files={
            "assets/apps/__UNI__SAFE01/www/manifest.json": json.dumps(manifest).encode("utf-8"),
            "assets/apps/__UNI__SAFE01/www/app-service.js": js_payload,
        }
    )

    result = UniAppAnalyzer().analyze(ctx)

    urls = {ep.value for ep in result.endpoints if ep.kind == "url"}
    assert urls == {
        "https://api.example.test/v1/data?token=RAW_QUERY_SECRET",
        "https://api.example.test/token/RAW_PATH_SECRET/info",
        "https://cdn.example.org/app.js?api_key=RAW_JS_SECRET",
        "https://leak.example.test/should-skip",
    }
    serialized = json.dumps(
        {
            "endpoints": [
                {"value": ep.value, "snippets": [ev.snippet for ev in ep.evidences]}
                for ep in result.endpoints
            ],
            "meta": result.meta,
        }
    )
    # Userinfo URLs (with @) and malformed URLs are still rejected.
    assert "RAW_PASS_123" not in serialized
    assert "cred.example.test" not in serialized
    assert "#frag" not in serialized


def test_uniapp_rejects_unknown_and_non_android_platforms_and_bounds_identifiers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bad_platform in ("windows", "web", "unknown", ""):
        ctx = _TrackingContext(
            platform=bad_platform,
            files={
                "assets/apps/__UNI__PLAT01/www/manifest.json": b'{"id":"__UNI__PLAT01"}',
            },
        )
        res = UniAppAnalyzer().analyze(ctx)
        assert "uniapp_detected" not in res.meta
        assert res.meta["uniapp_appids"] == []
        assert res.meta["uniapp_coverage"]["files_matched"] == 0
        assert ctx.opened == []

    monkeypatch.setattr(uniapp_mod, "MAX_PROVIDERS", 2)
    monkeypatch.setattr(uniapp_mod, "MAX_ID_LEN", 16)
    manifest = {
        "id": "__UNI__BOUND1",
        "sdkConfigs": {
            "oauth": {
                "p_overlong": {"appid": "a" * 40},
                "p1": {"appid": "valid-id-1"},
                "p2": {"appid": "valid-id-2"},
                "p3": {"appid": "valid-id-3"},
            }
        },
    }
    ctx = _TrackingContext(
        files={
            "assets/apps/__UNI__BOUND1/www/manifest.json": json.dumps(manifest).encode("utf-8"),
        }
    )
    res = UniAppAnalyzer().analyze(ctx)
    assert len(res.meta["uniapp_providers"]) == 2
    assert all(len(p["identifier"]) <= 16 for p in res.meta["uniapp_providers"])
    assert all("…" not in p["identifier"] for p in res.meta["uniapp_providers"])
    assert any(
        g["reason"] == "over_budget" and "p_overlong" in g["path"]
        for g in res.meta["uniapp_gaps"]
    )


_COVERAGE_PROJECTION_KEYS = (
    "uniapp_list_failed",
    "uniapp_files_truncated",
    "uniapp_read_failed",
    "uniapp_content_truncated",
    "uniapp_oversize_skipped",
    "uniapp_budget_exhausted",
    "uniapp_items_truncated",
)


def test_uniapp_accepts_bom_manifest_and_attaches_member_provenance() -> None:
    manifest_raw = b"\xef\xbb\xbf" + json.dumps(
        {"id": "__UNI__BOM0001", "api": "https://api.example.test/v1"}
    ).encode("utf-8")
    js_raw = b'\xef\xbb\xbfx="https://cdn.example.org/a.js";'
    ctx = _TrackingContext(
        files={
            "assets/apps/__UNI__BOM0001/www/manifest.json": manifest_raw,
            "assets/apps/__UNI__BOM0001/www/app-service.js": js_raw,
        }
    )

    result = UniAppAnalyzer().analyze(ctx)

    assert {(a["appid"], a["source"]) for a in result.meta["uniapp_appids"]} >= {("__UNI__BOM0001", "manifest")}
    assert result.meta["uniapp_gaps"] == []
    by_url = {ep.value: ep for ep in result.endpoints if ep.kind == "url"}
    ev = by_url["https://api.example.test/v1"].evidences[0]
    assert ev.provenance == {
        "extractor": "uniapp-v1",
        "member_path": "assets/apps/__UNI__BOM0001/www/manifest.json",
        "member_sha256": hashlib.sha256(manifest_raw).hexdigest(),
    }
    assert ev.locator == {"json_pointer": "/api"}
    js_ev = by_url["https://cdn.example.org/a.js"].evidences[0]
    assert js_ev.provenance["member_sha256"] == hashlib.sha256(js_raw).hexdigest()
    text = js_raw.decode("utf-8-sig")
    offset = js_ev.locator["char_offset"]
    assert js_ev.locator["offset_unit"] == "decoded-text-codepoint"
    assert text[offset:].startswith("https://cdn.example.org/a.js")
    for key in _COVERAGE_PROJECTION_KEYS:
        assert key not in result.meta


def test_uniapp_manifest_traversal_enforces_node_and_pointer_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = "assets/apps/__UNI__NODE001/www/manifest.json"
    long_key = "k" * 400
    manifest = {
        "id": "__UNI__NODE001",
        long_key: "https://long.example.test/x",
        "ok": "https://ok.example.test/x",
    }
    ctx = _TrackingContext(files={path: json.dumps(manifest).encode("utf-8")})
    result = UniAppAnalyzer().analyze(ctx)

    urls = {ep.value for ep in result.endpoints if ep.kind == "url"}
    assert urls == {"https://ok.example.test/x"}
    assert any("pointer length" in g["detail"] for g in result.meta["uniapp_gaps"])
    assert all(len(g["path"]) <= uniapp_mod.MAX_LOCATION_LEN for g in result.meta["uniapp_gaps"])
    assert result.meta["uniapp_content_truncated"] == 1

    monkeypatch.setattr(uniapp_mod, "MAX_JSON_NODES", 3)
    manifest = {"id": "__UNI__NODE001", "a": "https://a.example.test/x", "b": ["https://b.example.test/x"]}
    ctx = _TrackingContext(files={path: json.dumps(manifest).encode("utf-8")})
    result = UniAppAnalyzer().analyze(ctx)
    urls = {ep.value for ep in result.endpoints if ep.kind == "url"}
    assert urls == {"https://a.example.test/x"}
    assert any(g["detail"] == "json node limit reached" for g in result.meta["uniapp_gaps"])
    assert result.meta["uniapp_content_truncated"] == 1


def test_uniapp_rejects_unsafe_text_in_ids_pointers_urls_and_member_paths() -> None:
    manifest_text = (
        '{"id":"__UNI__SAFE02",'
        '"sdkConfigs":{"oauth":{"weixin":{"appid":"wx\\ud800bad"},'
        '"qq":{"appid":"ok-id"}}},'
        '"evil\\u202ekey":"https://rtl.example.test/x",'
        '"ctl":"https://ctl.example.test/a\\u0001b"}'
    )
    ctx = _TrackingContext(
        files={
            "assets/apps/__UNI__SAFE02/www/manifest.json": manifest_text.encode("utf-8"),
            "assets/apps/__UNI__NL0001/www/manifest.json\n": b'{"id":"__UNI__NL0001"}',
        }
    )

    result = UniAppAnalyzer().analyze(ctx)

    assert "assets/apps/__UNI__NL0001/www/manifest.json\n" not in ctx.opened
    assert [p["identifier"] for p in result.meta["uniapp_providers"]] == ["ok-id"]
    assert {ep.value for ep in result.endpoints if ep.kind == "url"} == set()
    serialized = json.dumps(
        {
            "meta": result.meta,
            "loc": [ev.location for ep in result.endpoints for ev in ep.evidences],
        },
        ensure_ascii=False,
    )
    assert "\u202e" not in serialized
    assert "\\ud800" not in serialized
    assert "\x01" not in serialized
    assert sum(g["reason"] == "unsafe_text" for g in result.meta["uniapp_gaps"]) == 2


def test_uniapp_static_providers_require_exact_keys_in_structured_calls() -> None:
    js_payload = (
        b'const a = {transport_provider:"leak-one"};\n'
        b'foo({provider:"leak-two"});\n'
        b'uniCloud.init({"my_provider":"leak-three",provider:"tcb",spaceId:"tcb-space-1"});\n'
        b'x.uniCloud.init({provider:"leak-four"});\n'
        b"uni.login({provider:'weixin'});\n"
    )
    ctx = _TrackingContext(files={"assets/apps/__UNI__PROV01/www/app-service.js": js_payload})

    result = UniAppAnalyzer().analyze(ctx)

    pairs = {(p["provider"], p["identifier"]) for p in result.meta["uniapp_providers"]}
    assert pairs == {("tcb", "tcb-space-1"), ("uni.login", "weixin")}


def test_uniapp_skips_xml_namespaces_and_preserves_bounded_literal_punctuation() -> None:
    html = (
        b'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'
        b'<script>var u = "https://cdn.example.org/v1/list.";</script>'
    )
    ctx = _TrackingContext(files={"assets/apps/__UNI__XML001/www/__uniappservice.html": html})

    result = UniAppAnalyzer().analyze(ctx)

    assert {ep.value for ep in result.endpoints if ep.kind == "url"} == {
        "https://cdn.example.org/v1/list."
    }


def test_uniapp_preserves_full_percent_encoded_paths_and_queries() -> None:
    manifest = {
        "id": "__UNI__PCT001",
        "a": "https://api.example.test/%74oken/RAW_PCT_SECRET/info",
        "b": "https://api.example.test/%2574%256Fken/RAW_DOUBLE_SECRET",
        "c": "https://api.example.test/x/api%5Fkey%3DRAW_EQ_SECRET",
        "d": "https://api.example.test/bad/%ff%fe",
        "e": "https://api.example.test/v1/caf%C3%A9/a%2Fb",
    }
    ctx = _TrackingContext(
        files={"assets/apps/__UNI__PCT001/www/manifest.json": json.dumps(manifest).encode("utf-8")}
    )

    result = UniAppAnalyzer().analyze(ctx)

    assert {ep.value for ep in result.endpoints if ep.kind == "url"} == {
        "https://api.example.test/%74oken/RAW_PCT_SECRET/info",
        "https://api.example.test/%2574%256Fken/RAW_DOUBLE_SECRET",
        "https://api.example.test/x/api%5Fkey%3DRAW_EQ_SECRET",
        "https://api.example.test/bad/%ff%fe",
        "https://api.example.test/v1/caf%C3%A9/a%2Fb",
    }


def test_uniapp_projects_coverage_suffixes_with_honest_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(uniapp_mod, "MAX_FILES", 3)
    monkeypatch.setattr(uniapp_mod, "MAX_FILE_BYTES", 64)
    monkeypatch.setattr(uniapp_mod, "MAX_TOTAL_BYTES", 80)
    monkeypatch.setattr(uniapp_mod, "MAX_PROVIDERS", 1)

    class _FailContext(_TrackingContext):
        def read_file(self, path: str) -> bytes | None:
            if "__UNI__C" in path:
                self.opened.append(path)
                raise OSError("boom")
            return super().read_file(path)

    providers_js = b"uni.login({provider:'weixin'});uni.share({provider:'qq'});"
    ctx = _FailContext(
        files={
            "assets/apps/__UNI__A/www/app-service.js": providers_js,
            "assets/apps/__UNI__B/www/manifest.json": b"{}" + b" " * 100,
            "assets/apps/__UNI__C/www/manifest.json": b"{}",
            "assets/apps/__UNI__D/www/manifest.json": b"{}" + b" " * 40,
            "assets/apps/__UNI__E/www/manifest.json": b"{}",
            "assets/apps/__UNI__F/www/manifest.json": b"{}",
        }
    )

    result = UniAppAnalyzer().analyze(ctx)
    meta = result.meta

    # A read (58B), B oversize-by-declaration, C read failed (2B), D would exceed total,
    # E read (2B) -> MAX_FILES=3 reached, F truncated by file count.
    assert meta["uniapp_oversize_skipped"] == 1
    assert meta["uniapp_read_failed"] == 1
    assert meta["uniapp_budget_exhausted"] is True
    assert meta["uniapp_files_truncated"] == 1
    assert meta["uniapp_items_truncated"] == 1
    assert "uniapp_list_failed" not in meta
    assert "uniapp_content_truncated" not in meta
    assert meta["uniapp_coverage"]["files_attempted"] == 3
    assert meta["uniapp_coverage"]["files_examined"] == 2
    assert meta["uniapp_coverage"]["bytes_read"] == len(providers_js) + 2
    assert len(meta["uniapp_providers"]) == 1


def test_uniapp_fails_closed_without_bounded_read_capability() -> None:
    path = "assets/apps/__UNI__NOCAP1/www/manifest.json"
    result = UniAppAnalyzer().analyze(FakeContext(files={path: b'{"id":"__UNI__NOCAP1"}'}))
    assert [(g["path"], g["reason"]) for g in result.meta["uniapp_gaps"]] == [(path, "read_failed")]
    assert "bounded read capability unavailable" in json.dumps(result.meta["uniapp_gaps"])
    assert result.meta["uniapp_coverage"]["files_attempted"] == 0
    assert result.meta["uniapp_read_failed"] == 1
    assert result.endpoints == []


class _ShimReader:
    """Synthetic APK reader: every member is raw-deflated and decoded by the real bounded shim."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = dict(files)
        self.calls: list[str] = []
        self.capped: list[tuple[str, int]] = []

    def get_files(self) -> list[str]:
        return list(self.files)

    def get_file(self, path: str) -> bytes:
        self.calls.append(path)
        data = self.files[path]
        comp = zlib.compressobj(9, zlib.DEFLATED, -15)
        raw = comp.compress(data) + comp.flush()
        name = path.encode()
        local = {
            "file_name_length": len(name), "compressed_size": len(raw),
            "uncompressed_size": len(data), "extra_field_length": 0, "compression_method": 8,
        }
        central = {
            "filename": path, "compressed_size": len(raw), "uncompressed_size": len(data),
            "relative_offset_of_local_file_header": 0,
        }
        try:
            out, _ = apk_mod._bounded_extract_file_based_on_header_info(
                io.BytesIO(bytes(30) + name + raw), local, central
            )
        except apk_mod.ZipEntryTooLargeError as exc:
            if exc.member_cap:
                self.capped.append((path, exc.limit))
            raise
        return out


_EQ_MANIFEST = "assets/apps/__UNI__EQ0001/www/manifest.json"
_EQ_SERVICE = "assets/apps/__UNI__EQ0001/www/app-service.js"
_EQ_FILES = {
    _EQ_MANIFEST: json.dumps(
        {"id": "__UNI__EQ0001", "url": "https://api.example.test/v1"}
    ).encode("utf-8"),
    # Declaration under-reports: 10 declared, 200 real bytes.
    _EQ_SERVICE: b'"https://svc.example.test/x"' + b" " * 172,
}
_EQ_DECLARED = {_EQ_MANIFEST: len(_EQ_FILES[_EQ_MANIFEST]), _EQ_SERVICE: 10}


def _eq_apk_ctx(reader: _ShimReader, declared: dict[str, int] | None = None) -> apk_mod.ApkContext:
    declared = dict(_EQ_DECLARED if declared is None else declared)
    ctx = apk_mod.ApkContext(
        reader,
        [],
        AnalysisConfig(online=False),
        apk_path="synthetic.apk",
        sample_sha256="a" * 64,
        central_directory_sizes=dict(declared),
    )
    ctx.__dict__.update(
        _pkg_decision=("com.test.synthetic", None),
        manifest_xml="",
        declared_sizes=dict(declared),
        permissions=lambda: [],
        components=ComponentSet,
        certificates=lambda: [],
    )
    return ctx


def _eq_run(ctx: Any) -> tuple[str, dict[str, Any]]:
    with apk_mod._analyzer_file_read_scope():
        result = UniAppAnalyzer().analyze(ctx)
    payload = json.dumps(
        {"meta": result.meta, "endpoints": [repr(e) for e in result.endpoints]},
        sort_keys=True,
        default=repr,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest(), result.meta


def _set_wire_fields(payload: dict[str, Any]) -> None:
    # Production wire contract: real parser snapshot payloads always carry these
    # fields; synthetic build_snapshot outputs (generic ApkContexts) do not. Patch
    # the serialized payload so the original in-process snapshot object keeps its
    # generic lazy-read semantics.
    payload["parser_limits"] = ParserLimits(timeout_sec=90, memory_bytes=2 * 1024**3).to_dict()
    payload["hiddenapi_relaxation"] = {}
    payload["parser_execution"] = {"status": "completed_under_limits"}


def test_uniapp_member_cap_applies_at_decode_and_digest_matches_serial_snapshot_and_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(uniapp_mod, "MAX_FILE_BYTES", 64)
    monkeypatch.setattr(uniapp_mod, "MAX_TOTAL_BYTES", 1000)

    # Serial cold: the cap stops the inflate at 64 bytes; the miss is not global poison.
    reader = _ShimReader(_EQ_FILES)
    serial = _eq_apk_ctx(reader)
    serial_digest, meta = _eq_run(serial)
    assert reader.capped == [(_EQ_SERVICE, 64)]
    assert meta["uniapp_coverage"]["files_examined"] == 1
    assert meta["uniapp_oversize_skipped"] == 1
    assert {g["detail"] for g in meta["uniapp_gaps"]} == {"actual size exceeds per-file bound 64"}
    assert meta["uniapp_coverage"]["endpoints_extracted"] >= 1
    assert serial.file_read_ledger.failure_for(_EQ_SERVICE) is None
    assert _EQ_SERVICE not in serial._read_cache
    assert serial.read_file(_EQ_SERVICE) == _EQ_FILES[_EQ_SERVICE]

    # Warm: build_snapshot captures the UniApp targets from the same context under the
    # analyzer's own cap (never an uncapped generic prefetch); unrelated text is prefetched.
    unrelated = "assets/config/other.json"
    warm_reader = _ShimReader({**_EQ_FILES, unrelated: b'{"k": 1}'})
    warm = _eq_apk_ctx(warm_reader)
    snapshot = build_snapshot(warm)
    # Capture follows the analyzer's sorted target order, not archive order.
    assert warm_reader.calls == [_EQ_SERVICE, _EQ_MANIFEST, unrelated]
    assert warm_reader.capped == [(_EQ_SERVICE, 64)]
    assert snapshot._files == {_EQ_MANIFEST: _EQ_FILES[_EQ_MANIFEST], unrelated: b'{"k": 1}'}
    assert snapshot.original_declared_size(_EQ_SERVICE) == 10
    monkeypatch.setattr(SnapshotContext, "_ensure_worker_apk", lambda _self: warm_reader)
    assert _eq_run(warm)[0] == serial_digest
    calls_before_snapshot_run = len(warm_reader.calls)
    assert _eq_run(snapshot)[0] == serial_digest
    # The snapshot answers every target from its capture: no later APK re-open.
    assert len(warm_reader.calls) == calls_before_snapshot_run
    # IPC: the parser-child snapshot payload carries the same capture and receipts.
    payload = json.loads(json.dumps(parser_worker.snapshot_to_dict(snapshot)))
    _set_wire_fields(payload)
    ipc = parser_worker.snapshot_from_dict(payload)
    assert ipc._bounded_capture_failures == {_EQ_SERVICE: ("actual_over_cap", 64)}
    assert _eq_run(ipc)[0] == serial_digest
    assert len(warm_reader.calls) == calls_before_snapshot_run
    assert warm_reader.capped == [(_EQ_SERVICE, 64), (_EQ_SERVICE, 64)]
    # Other callers still read lazily with unchanged generic semantics.
    assert snapshot.read_file(_EQ_SERVICE) == _EQ_FILES[_EQ_SERVICE]

    # Isolated cold snapshot: cap is passed explicitly to the (mocked) process boundary.
    child_reader = _ShimReader(_EQ_FILES)
    requests_seen: list[dict[str, Any]] = []
    monkeypatch.setattr("fxapk.core.integrity.sha256_file", lambda _path: "a" * 64)
    monkeypatch.setattr(SnapshotContext, "_ensure_worker_apk", lambda _self: child_reader)

    def _loopback(request: dict[str, Any], _limits: ParserLimits) -> dict[str, Any]:
        requests_seen.append(dict(request))
        response = contextvars.Context().run(parser_worker._handle_request, dict(request))
        response["_run_receipt"] = {
            "ownership_complete": True, "termination_complete": True,
            "forced_tree_kill": False, "memory_limit_enforced": True,
        }
        return response

    monkeypatch.setattr(parser_worker, "_run_operation", _loopback)
    isolated = SnapshotContext(
        package_name="com.test.synthetic", manifest_xml="", platform="android",
        config=AnalysisConfig(online=False), apk_path="synthetic.apk", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(), file_list=list(_EQ_FILES), native_libs=[],
        certificates=[], files={}, sample_sha256="a" * 64,
        parser_limits=ParserLimits(timeout_sec=90, memory_bytes=2 * 1024**3).to_dict(),
        parser_execution={"status": "completed_under_limits"},
        declared_sizes=dict(_EQ_DECLARED), hiddenapi_relaxation={},
    )
    assert _eq_run(isolated)[0] == serial_digest
    assert [r["max_bytes"] for r in requests_seen] == [64, 64]
    assert child_reader.capped == [(_EQ_SERVICE, 64)]
    assert isolated.file_read_ledger.failure_for(_EQ_SERVICE) is None


def test_uniapp_snapshot_capture_follows_analyzer_order_and_budget_for_reversed_archive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(uniapp_mod, "MAX_FILE_BYTES", 64)
    monkeypatch.setattr(uniapp_mod, "MAX_TOTAL_BYTES", 100)
    service = "assets/apps/__UNI__RV0001/www/app-service.js"
    manifest = "assets/apps/__UNI__RV0001/www/manifest.json"
    later = "assets/apps/__UNI__RV0002/www/manifest.json"
    contents = {
        service: b'"https://svc.example.test/a"'.ljust(60),
        manifest: b'{"id": "__UNI__RV0001"}'.ljust(30),
        later: b'{"id": "__UNI__RV0002"}'.ljust(30),
    }
    # Archive order is the reverse of the analyzer's sorted target order.
    archive = {path: contents[path] for path in (later, manifest, service)}
    declared = {path: len(data) for path, data in archive.items()}

    serial_reader = _ShimReader(archive)
    serial_digest, meta = _eq_run(_eq_apk_ctx(serial_reader, declared))
    # Analyzer: service (60) + manifest (30) fit; later (30) exceeds the 100-byte total.
    assert serial_reader.calls == [service, manifest]
    assert meta["uniapp_coverage"]["files_examined"] == 2
    assert meta["uniapp_budget_exhausted"] is True

    warm_reader = _ShimReader(archive)
    snapshot = build_snapshot(_eq_apk_ctx(warm_reader, declared))
    assert warm_reader.calls == [service, manifest]
    assert snapshot._files == {service: contents[service], manifest: contents[manifest]}
    assert snapshot._bounded_capture_failures == {}

    monkeypatch.setattr(SnapshotContext, "_ensure_worker_apk", lambda _self: warm_reader)
    assert _eq_run(snapshot)[0] == serial_digest
    payload = json.loads(json.dumps(parser_worker.snapshot_to_dict(snapshot)))
    _set_wire_fields(payload)
    ipc = parser_worker.snapshot_from_dict(payload)
    assert _eq_run(ipc)[0] == serial_digest
    # Every analyzer-selected target came from the capture: no APK re-open.
    assert warm_reader.calls == [service, manifest]


def test_member_cap_spans_failed_decode_and_stored_fallback() -> None:
    # DEFLATED_TAMPERED path: invalid deflate stream yields some output then fails;
    # the STORED fallback must only get the member cap minus already-decoded bytes.
    payload = b"A" * 40
    comp = zlib.compressobj(0, zlib.DEFLATED, -15)  # stored deflate block: decodes 1:1
    raw = comp.compress(payload) + comp.flush()
    raw = raw[:-5]  # truncated stream: decodes >=35 bytes, then incomplete -> zlib.error
    name = b"assets/x.bin"
    local = {
        "file_name_length": len(name), "compressed_size": len(raw),
        "uncompressed_size": len(raw) + 1, "extra_field_length": 0, "compression_method": 99,
    }
    central = {
        "filename": name.decode(), "compressed_size": len(raw),
        "uncompressed_size": len(raw) + 1, "relative_offset_of_local_file_header": 0,
    }

    def _extract(limit: int | None) -> tuple[bytes, str]:
        cell = None if limit is None else apk_mod._MemberReadCap(limit)
        token = apk_mod._MEMBER_READ_CAP.set(cell)
        try:
            return apk_mod._bounded_extract_file_based_on_header_info(
                io.BytesIO(bytes(30) + name + raw + b"Z"), local, central
            )
        finally:
            apk_mod._MEMBER_READ_CAP.reset(token)

    default_out, indicator = contextvars.Context().run(_extract, None)
    assert indicator == "STORED_TAMPERED"
    assert len(default_out) == len(raw) + 1
    # Fallback alone fits the cap, but inflate already spent part of it.
    cap = len(raw) + 1
    with pytest.raises(apk_mod.ZipEntryTooLargeError) as info:
        contextvars.Context().run(_extract, cap)
    assert info.value.member_cap and info.value.limit == cap
    # A cap covering prior work plus the fallback still yields identical bytes.
    assert contextvars.Context().run(_extract, cap + len(payload))[0] == default_out


def test_cached_and_prefetched_decode_cost_counts_against_member_cap() -> None:
    data = _EQ_FILES[_EQ_MANIFEST]
    extra = 10  # measured work of a failed attempt before the successful fallback
    cost = len(data) + extra

    warm = _eq_apk_ctx(_ShimReader(_EQ_FILES))
    warm._read_cache[_EQ_MANIFEST] = data
    warm._read_cache_receipts[_EQ_MANIFEST] = (extra, None)
    snapshot = SnapshotContext(
        package_name="", manifest_xml="", platform="android",
        config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(), file_list=[_EQ_MANIFEST], native_libs=[],
        certificates=[], files={_EQ_MANIFEST: data}, declared_sizes=dict(_EQ_DECLARED),
        prefetch_decode_overhead={_EQ_MANIFEST: extra},
    )
    for ctx in (warm, snapshot):
        assert ctx.read_file_bounded(_EQ_MANIFEST, cost - 1) == (None, "actual_over_cap")
        assert ctx.read_file_bounded(_EQ_MANIFEST, cost) == (data, None)


def test_worker_apk_open_does_not_spend_target_member_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    # Opening the APK decodes an unrelated 100-byte member through the real shim.
    reader = _ShimReader({**_EQ_FILES, "AndroidManifest.xml": b"m" * 100})

    def _open(_self: SnapshotContext) -> _ShimReader:
        reader.get_file("AndroidManifest.xml")
        return reader

    monkeypatch.setattr(SnapshotContext, "_ensure_worker_apk", _open)
    snapshot = SnapshotContext(
        package_name="", manifest_xml="", platform="android",
        config=AnalysisConfig(online=False), apk_path="synthetic.apk", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(), file_list=list(_EQ_FILES), native_libs=[],
        certificates=[], files={}, declared_sizes=dict(_EQ_DECLARED),
    )
    data = _EQ_FILES[_EQ_MANIFEST]
    assert snapshot.read_file_bounded(_EQ_MANIFEST, len(data)) == (data, None)
    assert reader.capped == []


def test_manifest_decode_parse_and_encryption_gaps_block_complete_resource_visibility() -> None:
    from fxapk.core.visibility import VIS_COMPLETE, VIS_PARTIAL, assess

    def _visibility(files: dict[str, bytes]) -> tuple[str, dict[str, Any]]:
        meta = UniAppAnalyzer().analyze(_TrackingContext(files=files)).meta
        return assess({"meta": {"resource_files_scanned": 1, **meta}})["sources"]["resource"][
            "visibility"
        ], meta

    clean = {"assets/apps/__UNI__OK0001/www/manifest.json": b'{"id": "__UNI__OK0001"}'}
    assert _visibility(clean)[0] == VIS_COMPLETE
    for raw in (
        b'{"id": "__UNI__GAP001"',  # truncated JSON
        b"[1, 2]",  # root is not an object
        b"\x80\x81\x82\x83",  # not decodable text
        b'{"id": "__UNI__GAP001", "encrypt": true}',  # declared encryption
    ):
        visibility, meta = _visibility({"assets/apps/__UNI__GAP001/www/manifest.json": raw})
        assert meta["uniapp_content_truncated"] == 1, raw
        assert visibility == VIS_PARTIAL, raw


def test_encoded_separator_inside_keyish_segment_is_preserved() -> None:
    manifest = {
        "id": "__UNI__SEP001",
        "a": "https://api.example.test/v1/token%2FSYNTH_SLASH_VALUE",
        "b": "https://api.example.test/v1/api%5Fkey%253FSYNTH_DOUBLE_VALUE",
        "c": "https://api.example.test/v1/token%26SYNTH_AMP_VALUE/ok",
        "d": "https://api.example.test/v1/a%2Fb",
    }
    ctx = _TrackingContext(
        files={"assets/apps/__UNI__SEP001/www/manifest.json": json.dumps(manifest).encode("utf-8")}
    )

    result = UniAppAnalyzer().analyze(ctx)

    assert {ep.value for ep in result.endpoints if ep.kind == "url"} == {
        "https://api.example.test/v1/token%2FSYNTH_SLASH_VALUE",
        "https://api.example.test/v1/api%5Fkey%253FSYNTH_DOUBLE_VALUE",
        "https://api.example.test/v1/token%26SYNTH_AMP_VALUE/ok",
        "https://api.example.test/v1/a%2Fb",
    }


def _receipt_snapshot(
    failures: dict[str, tuple[str, int]], overhead: dict[str, int]
) -> SnapshotContext:
    return SnapshotContext(
        package_name="", manifest_xml="", platform="android",
        config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(), file_list=list(_EQ_FILES), native_libs=[],
        certificates=[], files={}, declared_sizes=dict(_EQ_DECLARED),
        prefetch_decode_overhead=overhead, bounded_capture_failures=failures,
    )


def test_cached_failure_work_replays_cold_cap_and_ledger_in_serial_and_snapshot() -> None:
    work = 50  # measured decode work of a failed read (typed fake receipt, no archive)
    warm = _eq_apk_ctx(_ShimReader(_EQ_FILES))
    warm._read_cache[_EQ_SERVICE] = None
    warm._read_cache_receipts[_EQ_SERVICE] = (work, "read_failure")
    snapshot = _receipt_snapshot({_EQ_SERVICE: ("read_failure", 64)}, {_EQ_SERVICE: work})
    gap: dict[str, str] = {"path": _EQ_SERVICE, "source": "uniapp", "reason": "read_failure"}
    for ctx in (warm, snapshot):
        ledger = ctx.file_read_ledger
        ledger.begin_scope()
        assert ctx.read_file_bounded(_EQ_SERVICE, work - 1) == (None, "actual_over_cap")
        assert ledger.end_scope("uniapp") == []
        ledger.begin_scope()
        assert ctx.read_file_bounded(_EQ_SERVICE, 64) == (None, "read_failure")
        assert ledger.end_scope("uniapp") == [gap]


def test_snapshot_cap_denial_receipt_stays_private() -> None:
    snapshot = _receipt_snapshot({_EQ_SERVICE: ("actual_over_cap", 64)}, {})
    snapshot.file_read_ledger.begin_scope()
    assert snapshot.read_file_bounded(_EQ_SERVICE, 64) == (None, "actual_over_cap")
    assert snapshot.file_read_ledger.end_scope("uniapp") == []
    assert snapshot.file_read_ledger.failure_for(_EQ_SERVICE) is None


def test_isolated_build_snapshot_omits_uniapp_capture_payload() -> None:
    unrelated = "assets/config/other.json"
    reader = _ShimReader({**_EQ_FILES, unrelated: b'{"k": 1}'})
    ctx = _eq_apk_ctx(reader)
    limits: dict[str, Any] = ParserLimits(timeout_sec=90, memory_bytes=2 * 1024**3).to_dict()
    ctx.__dict__["parser_limits"] = limits
    snapshot = build_snapshot(ctx)
    assert reader.calls == [unrelated]
    assert snapshot._files == {unrelated: b'{"k": 1}'}
    assert snapshot._bounded_capture_failures == {}
    assert set(parser_worker.snapshot_to_dict(snapshot)["files"]) == {unrelated}


def test_manifest_traverses_secret_subtrees_and_extracts_expanded_provider_keys() -> None:
    manifest = {
        "id": "__UNI__SEC001",
        "sdkConfigs": {
            "oauth": {
                "weixin": {
                    "appid": "wxSAFE01",
                    "appsecret": {"url": "https://harmless-a.example.test/SYNTH_A"},
                },
                "qq": {
                    "appkey": "SYNTH_QQ_KEY_1234",
                    "clientsecret": "SYNTH_QQ_SECRET_5678",
                },
            },
        },
        "privateBlob": ["https://harmless-b.example.test/SYNTH_B"],
        "token": {"provider": "SYNTH_C", "nested": {"x": "https://harmless-c.example.test/q"}},
        "authKey": "https://harmless-d.example.test/SYNTH_D",
    }
    js_payload = b'uniCloud.init({provider:"aliyun",spaceId:"sp-1",clientSecret:"SYNTH_JS_SECRET_9999"});'
    ctx = _TrackingContext(
        files={
            "assets/apps/__UNI__SEC001/www/manifest.json": json.dumps(manifest).encode("utf-8"),
            "assets/apps/__UNI__SEC001/www/app-service.js": js_payload,
        }
    )
    result = UniAppAnalyzer().analyze(ctx)
    urls = {ep.value for ep in result.endpoints if ep.kind == "url"}
    assert urls == {
        "https://harmless-a.example.test/SYNTH_A",
        "https://harmless-b.example.test/SYNTH_B",
        "https://harmless-c.example.test/q",
        "https://harmless-d.example.test/SYNTH_D",
    }
    identifiers = {p["identifier"] for p in result.meta["uniapp_providers"]}
    assert {"wxSAFE01", "SYNTH_QQ_KEY_1234", "SYNTH_QQ_SECRET_5678", "sp-1", "SYNTH_JS_SECRET_9999"} <= identifiers


@pytest.mark.parametrize(
    "url",
    [
        "https://safe.example.test/p/user:" + "SYNTH" + "MARK@x",
        "https://safe.example.test/p/user%3ASYNTHMARK%40x",
        "https://safe.example.test/go/https://u:" + "SYNTH" + "MARK@evil.example.test/",
        "https://safe.example.test/go/https%253A%252F%252Fu%253ASYNTHMARK%2540evil.example.test",
    ],
)
def test_sanitize_url_preserves_path_and_query_while_rejecting_authority_userinfo(url: str) -> None:
    result = uniapp_mod._sanitize_url(url)
    assert result is not None
    sanitized, _scheme, host = result
    assert host == "safe.example.test"
    assert sanitized == url
    assert uniapp_mod._sanitize_url("https://user:pass@safe.example.test/path") is None


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://api.example.test/v1?q=hello world",
        "https://api.example.test/v1/my path",
        "https://api.example.test/v1?q=a\tb",
        "https://api.example.test/v1?q=a\nb",
        "https://api.example.test/v1?q=a\u00a0b",
    ],
)
def test_sanitize_url_rejects_raw_whitespace_while_allowing_percent_encoded(bad_url: str) -> None:
    """Red-team regression: raw ASCII/Unicode whitespace in UniApp URLs is rejected cleanly."""
    assert uniapp_mod._sanitize_url(bad_url) is None
    ok = uniapp_mod._sanitize_url("https://api.example.test/v1?q=hello%20world")
    assert ok is not None and ok[0] == "https://api.example.test/v1?q=hello%20world"
