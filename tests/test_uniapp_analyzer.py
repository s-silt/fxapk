"""Unit tests for offline bounded UniApp/DCloud APK analyzer."""

from __future__ import annotations

import json
import pytest

import fxapk.analyzers.uniapp as uniapp_mod
from fxapk.analyzers.uniapp import UniAppAnalyzer
from fxapk.core.models import AnalysisConfig
from fxapk.core.registry import discover_analyzers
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
    assert any(p["provider"] == "aliyun" and p["identifier"] == "mp-example-space" for p in providers)
    assert all("do-not-extract" not in p["identifier"] for p in providers)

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
    assert analyzers["uniapp"].requires == ["apk"]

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
        "https://api.example.test/v1/data",
        "https://api.example.test/token/<redacted>/info",
        "https://cdn.example.org/app.js",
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
    for secret in ("RAW_PASS_123", "RAW_QUERY_SECRET", "RAW_PATH_SECRET", "RAW_JS_SECRET", "leak.example.test"):
        assert secret not in serialized


def test_uniapp_rejects_unknown_and_non_android_platforms_and_bounds_identifiers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bad_platform in ("ios", "unknown", ""):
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
