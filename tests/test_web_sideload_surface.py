"""Tests for M2 WebSideloadSurfaceAnalyzer, HTMLParser hardening, and HAR single-decode cache."""

from __future__ import annotations

import base64
import json
import time

import pytest

from fxapk.analyzers import web_har
from fxapk.analyzers.web_sideload_surface import (
    MAX_DOM_SCAN_CHARS,
    WebSideloadSurfaceAnalyzer,
)
from fxapk.core import pipeline
from fxapk.core.models import AnalysisConfig
from fxapk.core.webctx import WebContext


def _make_har_bytes(entries: list[dict]) -> bytes:
    return json.dumps({"log": {"version": "1.2", "entries": entries}}, ensure_ascii=False).encode("utf-8")


def test_web_sideload_surface_extracts_all_four_families_and_obfuscated_js() -> None:
    b64_ios = base64.b64encode(
        b"itms-services://?action=download-manifest&url=https://ota.portal-alpha.test/m.plist"
    ).decode("ascii")
    apk_sha = "1234567890abcdef" * 4
    html = (
        "<!DOCTYPE html><html><body>"
        "<h2>安装步骤说明</h2>"
        "<p>如系统提示风险，请关闭纯净模式并无视风险继续安装。</p>"
        '<img src="/static/pure_mode_step1.png" alt="pure_mode">'
        '<img src="/static/install_step2.png" alt="install_step">'
        '<a href="https://dl.portal-alpha.test/client.apk" download="client.apk">安卓下载</a>'
        '<div class="kf-float"><button>在线客服</button></div>'
        "<form>"
        '<input type="tel" name="phone" placeholder="手机号">'
        '<input type="password" name="login_pwd" placeholder="登录密码">'
        '<input type="text" name="invite_code" placeholder="请输入邀请码">'
        '<input type="password" name="withdraw_pwd" placeholder="提现密码">'
        '<input type="text" name="usdt_addr" placeholder="TRC20 充币地址">'
        "</form>"
        "<script>"
        f'const iosLink = atob("{b64_ios}");'
        f'const apk_sha256 = "{apk_sha}";'
        'const code = new URLSearchParams(location.search).get("invite_code");'
        'navigator.clipboard.writeText(code || "SYNTH01");'
        "</script>"
        "</body></html>"
    ).encode("utf-8")

    ctx = WebContext(AnalysisConfig(online=False), files={"web/landing.html": html})
    report = pipeline.run(ctx, AnalysisConfig(online=False))
    surface = report.meta["web_sideload_surface"]

    assert surface["anti_intercept"]["detected"] is True
    assert "close_pure_mode" in surface["anti_intercept"]["text_hits"]
    assert len(surface["anti_intercept"]["tutorial_image_hits"]) == 2

    assert surface["clipboard_bridge"]["detected"] is True
    assert surface["clipboard_bridge"]["coupled_attribution"] is True
    assert "navigator_clipboard_write" in surface["clipboard_bridge"]["write_apis"]

    trampoline = surface["dual_platform_trampoline"]
    assert trampoline["android_apk_trigger"] is True
    assert trampoline["ios_ota_or_mobileconfig"] is True
    assert trampoline["dual_platform_cooccurrence"] is True
    assert apk_sha in trampoline["declared_apk_sha256s"]

    biz = surface["business_dom_topology"]
    assert biz["invite_only_auth_form"] is True
    assert biz["fund_cashier_topology"] is True
    assert biz["live_support_widget"] is True

    finding_ids = {f.id for f in report.findings}
    assert {
        "WEB-SIDELOAD-ANTI-INTERCEPT",
        "WEB-SIDELOAD-CLIPBOARD-BRIDGE",
        "WEB-SIDELOAD-DUAL-PLATFORM",
        "WEB-SIDELOAD-BUSINESS-DOM",
    } <= finding_ids


def test_html_parser_hardening_cve_2025_69534_and_cve_2026_15308() -> None:
    # Malformed `<![` triggers AssertionError in unhardened HTMLParser, and 10_000 unclosed `<!`
    # triggers quadratic CPU blowup when chunk-fed or unsanitized.
    malformed = (
        "<![" * 500
        + "<!" * 10_000
        + "<html><body><p>请关闭纯净模式并忽略风险继续安装</p>"
        + '<a href="https://dl.portal-alpha.test/app.apk">dl</a></body></html>'
    ).encode("utf-8")

    ctx = WebContext(AnalysisConfig(online=False), files={"web/malformed.html": malformed})
    t0 = time.monotonic()
    res = WebSideloadSurfaceAnalyzer().analyze(ctx)
    elapsed = time.monotonic() - t0

    assert elapsed < 0.5, f"Hardened HTMLParser took too long: {elapsed:.3f}s"
    assert res.error is None
    assert "malformed_or_excess_declarations" in res.meta["web_sideload_surface"]["parse_gaps"]
    assert res.meta.get("web_sideload_surface_content_truncated") is True
    assert res.meta["web_sideload_surface"]["anti_intercept"]["detected"] is True


def test_html_oversized_file_truncates_at_512kib_and_records_coverage() -> None:
    prefix = b"<html><body>" + b"a" * (MAX_DOM_SCAN_CHARS + 4096)
    tail = b"<p>\xe5\x85\xb3\xe9\x97\xad\xe7\xba\xaf\xe5\x87\x80\xe6\xa8\xa1\xe5\xbc\x8f</p></body></html>"
    ctx = WebContext(AnalysisConfig(online=False), files={"web/huge.html": prefix + tail})
    res = WebSideloadSurfaceAnalyzer().analyze(ctx)
    assert res.meta.get("web_sideload_surface_content_truncated") is True
    assert res.meta["web_sideload_surface"]["anti_intercept"]["detected"] is False


def test_documentation_boilerplate_and_js_comments_do_not_self_pollute() -> None:
    doc_html = (
        "<html><body><article>"
        "<h1>Mobile Security Analysis Notes</h1>"
        "<p>Do not follow instructions like 关闭纯净模式 or 忽略风险继续安装.</p>"
        "<pre><code>navigator.clipboard.writeText(invite_code);</code></pre>"
        "<pre><code>&lt;input name='withdraw_pwd'&gt;</code></pre>"
        "</article></body></html>"
    ).encode("utf-8")
    js_comment_only = (
        "/* Example docs: navigator.clipboard.writeText(invite_code); https://dl.portal-alpha.test/a.apk */\n"
        "// execCommand('copy') itms-services://?action=download-manifest\n"
        "export const version = '1.0.0';\n"
    ).encode("utf-8")

    ctx = WebContext(
        AnalysisConfig(online=False),
        files={"web/docs.html": doc_html, "web/notes.js": js_comment_only},
    )
    res = WebSideloadSurfaceAnalyzer().analyze(ctx)
    surface = res.meta["web_sideload_surface"]
    assert surface["doc_boilerplate_isolated_files"] == 1
    assert surface["anti_intercept"]["detected"] is False
    assert surface["clipboard_bridge"]["coupled_attribution"] is False
    assert surface["dual_platform_trampoline"]["android_apk_trigger"] is False
    assert surface["business_dom_topology"]["fund_cashier_topology"] is False


def test_har_embedded_bodies_scanned_and_decoded_once_without_mutating_ctx(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    har_html = (
        "<html><body><p>请关闭增强防护后继续安装</p>"
        '<a href="https://dl.portal-alpha.test/har.apk">APK</a>'
        '<a href="https://dl.portal-alpha.test/profile.mobileconfig">iOS</a>'
        "</body></html>"
    )
    har_bytes = _make_har_bytes(
        [
            {
                "startedDateTime": "2026-12-11T00:00:00Z",
                "request": {"method": "GET", "url": "https://dl.portal-alpha.test/"},
                "response": {
                    "status": 200,
                    "content": {
                        "mimeType": "text/html",
                        "text": base64.b64encode(har_html.encode("utf-8")).decode("ascii"),
                        "encoding": "base64",
                    },
                },
            }
        ]
    )
    ctx = WebContext(AnalysisConfig(online=False), files={"web/observed.har": har_bytes})
    before_files = list(ctx.list_files())

    call_count = 0
    orig_uncached = web_har._decode_for_analysis_uncached

    def _spy(c: WebContext):
        nonlocal call_count
        call_count += 1
        return orig_uncached(c)

    monkeypatch.setattr(web_har, "_decode_for_analysis_uncached", _spy)
    report = pipeline.run(ctx, AnalysisConfig(online=False))

    assert list(ctx.list_files()) == before_files
    assert call_count == 1, f"Expected single HAR decode across all web analyzers, got {call_count}"
    surface = report.meta["web_sideload_surface"]
    assert surface["anti_intercept"]["detected"] is True
    assert surface["dual_platform_trampoline"]["dual_platform_cooccurrence"] is True


def test_redteam_m2_dos_bombs_and_parser_evasion_regressions() -> None:
    # P0-1: Unclosed <a , <?, </, unbounded <![, _FROM_CHAR_CODE_RE whitespace, and 512 KiB 'a'
    # must all complete strictly within linear bounded milliseconds (< 0.8s total).
    html_bomb = (
        "<a " * 6000
        + "<?" * 6000
        + "</" * 6000
        + "<![" * 4000
        + "<html><body><p>请关闭纯净模式</p></body></html>"
    ).encode("utf-8")
    js_bomb = (
        "String.fromCharCode(" + " " * 2048 + "x);\n" + "a" * (512 * 1024 - 4096)
    ).encode("utf-8")
    ctx = WebContext(
        AnalysisConfig(online=False),
        files={"web/bomb.html": html_bomb, "web/bomb.js": js_bomb},
    )
    t0 = time.monotonic()
    res = WebSideloadSurfaceAnalyzer().analyze(ctx)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0, f"Adversarial HTML/JS DoS exceeded time budget: {elapsed:.3f}s"
    assert res.error is None
    assert "unclosed_or_malformed_tags" in res.meta["web_sideload_surface"]["parse_gaps"]

    # P1-1: 150 HTML5 void <br> elements must NOT exhaust MAX_DOM_DEPTH and blind DOM scanning.
    void_html = (
        "<html><body>"
        + "<br>" * 150
        + '<a href="https://dl.portal-alpha.test/app.apk">DL</a>'
        + '<form><input name="phone"><input type="password" name="pwd">'
        + '<input name="invite_code"></form></body></html>'
    ).encode("utf-8")
    res_void = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/void.html": void_html})
    )
    assert res_void.meta["web_sideload_surface"]["dual_platform_trampoline"]["android_apk_trigger"] is True
    assert res_void.meta["web_sideload_surface"]["business_dom_topology"]["invite_only_auth_form"] is True

    # P1-2: Abrupt HTML5 empty comment <!--> must not blank the rest of the page,
    # and commented-out <!-- <script>...</script> --> must not execute/fire signals.
    comment_html = (
        "<html><body><!--><p>请关闭纯净模式</p>"
        "<!-- <script>navigator.clipboard.writeText(invite_code); "
        "location.href='https://dl.portal-alpha.test/dead.apk';</script> -->"
        "</body></html>"
    ).encode("utf-8")
    res_cmt = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/cmt.html": comment_html})
    )
    s_cmt = res_cmt.meta["web_sideload_surface"]
    assert s_cmt["anti_intercept"]["detected"] is True
    assert s_cmt["clipboard_bridge"]["detected"] is False
    assert s_cmt["dual_platform_trampoline"]["android_apk_trigger"] is False


def test_redteam_m2_url_sanitization_regex_literals_and_blog_search_isolation() -> None:
    # P0-4: Strip credentials, query secrets, fragments, file:/javascript: schemes, and local paths.
    leak_html = (
        "<html><body>"
        '<a href="https://user:placeholder_secret@dl.portal-alpha.test/client.apk?auth=placeholder_tok#frag">DL</a>'
        '<a href="file:///C:/Users/synthetic/client.apk">Local</a>'
        '<a href="javascript:download(\'/internal/x.apk?auth=placeholder\')">JS</a>'
        '<img src="https://cdn.portal-alpha.test/pure_mode_1.png?Signature=placeholder_sig">'
        '<img src="file:///C:/Users/synthetic/pure_mode_2.png" alt="pure_mode_2">'
        "</body></html>"
    ).encode("utf-8")
    res_leak = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/leak.html": leak_html})
    )
    surf = res_leak.meta["web_sideload_surface"]
    assert surf["dual_platform_trampoline"]["apk_urls"] == [
        "https://dl.portal-alpha.test/client.apk"
    ]
    serialized = json.dumps(surf, ensure_ascii=False)
    assert "placeholder_secret" not in serialized
    assert "placeholder_tok" not in serialized
    assert "placeholder_sig" not in serialized
    assert "C:/Users" not in serialized

    # P1-3 & P1-4: Normal JS user.ipAddress/device.iPad and blog <article> with <input type="search">
    # must not false-trigger iOS OTA or sideload signals.
    blog_html = (
        "<html><body><article>"
        '<input type="search" name="q" placeholder="Search docs">'
        "<p>Technical note on 关闭纯净模式, invite_code, and 抢单.</p>"
        '<button data-clipboard-target="#snippet">Copy</button>'
        "<pre><code id='snippet'>const x = user.ipAddress || device.iPad;</code></pre>"
        "<pre><code>// sample</code></pre>"
        '<a href="https://docs.portal-alpha.test/en.ipad/index.html">iPad Guide</a>'
        "</article><script>const ip = user.ipAddress; const pad = device.iPad;</script></body></html>"
    ).encode("utf-8")
    res_blog = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/blog.html": blog_html})
    )
    s_blog = res_blog.meta["web_sideload_surface"]
    assert s_blog["doc_boilerplate_isolated_files"] == 1
    assert s_blog["dual_platform_trampoline"]["ios_ota_or_mobileconfig"] is False
    assert s_blog["anti_intercept"]["detected"] is False
    assert s_blog["clipboard_bridge"]["coupled_attribution"] is False

    # P1-5: JS regex literals containing apostrophe or // must not truncate subsequent code.
    js_regex = (
        "const r1 = /don't/;\n"
        "const r2 = /[//]/;\n"
        "const c = new URLSearchParams(location.search).get('invite_code');\n"
        "navigator.clipboard.writeText(c || 'SYN');\n"
        "const u = 'https://dl.portal-alpha.test/pkg.apk';\n"
    ).encode("utf-8")
    res_rx = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/app.js": js_regex})
    )
    assert res_rx.meta["web_sideload_surface"]["clipboard_bridge"]["coupled_attribution"] is True
    assert res_rx.meta["web_sideload_surface"]["dual_platform_trampoline"]["android_apk_trigger"] is True


def test_redteam3_m2_fromcharcode_overflow_script_comment_and_fragment_regressions() -> None:
    # P0-2: 5,000-digit integer inside String.fromCharCode must never raise ValueError (>4300 digits).
    huge_int_js = f'const x = String.fromCharCode({"9" * 5000});\n'.encode("utf-8")
    res_int = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/huge_int.js": huge_int_js})
    )
    assert res_int.error is None

    # P1-7: 4-byte "<!--" inside <script> must NOT blank trailing DOM, and unclosed "<!--"
    # outside <script> must NOT erase subsequent DOM either.
    script_cmt_html = (
        '<html><body><script>var s = "<!--";</script>'
        "<p>请关闭纯净模式后安装</p>"
        '<a href="https://dl.portal-alpha.test/app.apk">DL</a></body></html>'
    ).encode("utf-8")
    res_sc = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/sc.html": script_cmt_html})
    )
    assert res_sc.meta["web_sideload_surface"]["anti_intercept"]["detected"] is True
    assert res_sc.meta["web_sideload_surface"]["dual_platform_trampoline"]["android_apk_trigger"] is True

    unclosed_cmt_html = (
        '<html><body><!-- unclosed comment\n<p>请关闭纯净模式</p>'
        '<a href="https://dl.portal-alpha.test/u.apk">DL</a></body></html>'
    ).encode("utf-8")
    res_uc = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/uc.html": unclosed_cmt_html})
    )
    assert res_uc.meta["web_sideload_surface"]["anti_intercept"]["detected"] is True
    assert res_uc.meta["web_sideload_surface"]["dual_platform_trampoline"]["android_apk_trigger"] is True

    # P1-7: .body.txt HTML fragments starting with <p> or <!-- must parse as HTML.
    frag = (
        '<p>请关闭增强防护后继续安装</p><a href="https://dl.portal-alpha.test/f.apk">APK</a>'
    ).encode("utf-8")
    res_frag = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/resp.body.txt": frag})
    )
    assert res_frag.meta["web_sideload_surface"]["anti_intercept"]["detected"] is True
    assert res_frag.meta["web_sideload_surface"]["dual_platform_trampoline"]["android_apk_trigger"] is True

    # P0-3: Routine enterprise OA page (unknown-source note without risk/antivirus bypass +
    # static SHA-256 copy button + unrelated ?lang=zh script) must NOT trigger anti_intercept
    # or coupled clipboard attribution.
    oa_html = (
        "<!DOCTYPE html><html><body>"
        "<h2>企业内部 OA 客户端下载</h2>"
        "<p>首次安装请允许安装未知来源应用。</p>"
        '<img src="/static/install_step1.png" alt="step1">'
        '<img src="/static/install_step2.png" alt="step2">'
        '<a href="https://oa.corp-alpha.test/oa.apk">Android 下载</a>'
        '<a href="https://oa.corp-alpha.test/oa.mobileconfig">iOS 描述文件</a>'
        '<button data-clipboard-text="sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855">复制校验码</button>'
        '<div class="online-support">IT 支持</div>'
        '<script>const lang = new URLSearchParams(location.search).get("lang") || "zh";</script>'
        "</body></html>"
    ).encode("utf-8")
    res_oa = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/oa.html": oa_html})
    )
    s_oa = res_oa.meta["web_sideload_surface"]
    assert s_oa["anti_intercept"]["detected"] is False
    assert s_oa["clipboard_bridge"]["coupled_attribution"] is False

    # Delta Red-Team P1: repeated unclosed <!-- and unclosed/malformed <script> must stay O(N).
    linear_bomb = (
        "<!--" * 40_000 + "<script>" * 20_000 + "</script" + " " * 40 + ">"
    ).encode("utf-8")
    t0 = time.monotonic()
    res_lin = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/linear_bomb.html": linear_bomb})
    )
    elapsed_lin = time.monotonic() - t0
    assert res_lin.error is None
    assert elapsed_lin < 0.5, f"Unclosed <!--/<script> sanitizer became quadratic: {elapsed_lin:.3f}s"


def test_blindspot4_2mb_single_line_minified_js_budget_and_postfix_division() -> None:
    # 2 MB single-line minified bundle (0 newlines) containing:
    # - postfix a++/b division followed by https:// URLs (must NOT invert quote polarity)
    # - dense non-.apk URLs + location=1, clauses
    # - an actual .apk URL + clipboard write inside the 512 KiB scan prefix
    prefix = (
        'var x=a++/b,y=c--/d,u1="http://cdn.portal-alpha.test/1.js",'
        'u2="https://dl.portal-alpha.test/client.apk";'
        'navigator.clipboard.writeText(new URLSearchParams(location.search).get("c")||"X");'
    )
    filler = 'var m=location=1,u="https://cdn.portal-alpha.test/chunk.js";'
    repeat_cnt = (2 * 1024 * 1024 - len(prefix)) // len(filler) + 1
    huge_min_js = (prefix + filler * repeat_cnt).encode("utf-8")
    assert len(huge_min_js) >= 2 * 1024 * 1024
    assert b"\n" not in huge_min_js

    t0 = time.monotonic()
    res = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/bundle.min.js": huge_min_js})
    )
    elapsed = time.monotonic() - t0
    assert res.error is None
    assert elapsed < 0.25, f"2 MB single-line minified JS exceeded 250ms budget: {elapsed:.3f}s"
    surf = res.meta["web_sideload_surface"]
    assert surf["dual_platform_trampoline"]["android_apk_trigger"] is True
    assert surf["clipboard_bridge"]["coupled_attribution"] is True

    # Comma-minified JS must NOT allow location.href="/dashboard" to cross `,` into an unrelated call.
    comma_js = b'location.href="/dashboard",renderHelp(docTitle + "/download/apk");'
    res_comma = WebSideloadSurfaceAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/comma.min.js": comma_js})
    )
    assert res_comma.meta["web_sideload_surface"]["dual_platform_trampoline"]["android_apk_trigger"] is False
