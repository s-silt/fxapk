"""死信箱解析器（MITRE T1481.001）、DoH/DNS-TXT 二级配置引导与 uni-app x 编译态 DEX 提取测试。"""

from __future__ import annotations

import base64
import gzip
import json

import time

import pytest

from fxapk.analyzers.endpoints import EndpointsAnalyzer
from fxapk.analyzers.js_bundle import JsBundleAnalyzer
from fxapk.analyzers.remote_config import RemoteConfigAnalyzer
from fxapk.analyzers.uniapp import MAX_APPIDS, UniAppAnalyzer
from fxapk.config.decode import decode_config_blob
from fxapk.config.discover import DiscoveryRules, classify_config_url, classify_dead_drop_url
from fxapk.config.fetch import FetchResult
from fxapk.core import infra, leakscan, pipeline
from fxapk.core.models import (
    ADVICE_INVESTIGATE,
    ADVICE_REVIEW,
    ANALYSIS_MODE_AUTHORIZED_ACTIVE,
    AnalysisConfig,
    Confidence,
    EvidenceScope,
    LeadCategory,
    Severity,
)
from fxapk.core.webctx import WebContext
from fxapk.report import letters
from fxapk.report.json import to_dict
from tests.conftest import FakeContext
from tests.doc_addresses import GLOBAL_FIXTURE_IP


class _TrackingApkCtx(FakeContext):
    """记录被 read_file 打开的成员路径，验证 uni-app x DEX 路径零额外 ZIP 读取。"""

    def __init__(self, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.opened: list[str] = []

    def read_file(self, path: str) -> bytes | None:
        self.opened.append(path)
        return super().read_file(path)


# ---------------------------------------------------------------------------
# 1. classify_dead_drop_url：精准识别与严格拒绝
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected_kind"),
    [
        ("https://raw.githubusercontent.com/cfg-user/boot-repo/main/nodes.json", "github-raw"),
        (
            "https://gist.githubusercontent.com/cfg-user/0123456789abcdef0123456789abcdef/raw/c2.txt",
            "github-gist",
        ),
        (
            "https://gist.githubusercontent.com/cfg-user/abcdef123456/raw",
            "github-gist",
        ),
        ("https://gitee.com/cfg-user/boot-repo/raw/master/api/nodes.json", "gitee-raw"),
        ("https://telegra.ph/App-Nodes-04-15", "telegraph"),
        ("https://pastebin.com/raw/AbCd1234", "pastebin-raw"),
        ("https://cfg-bkt.oss-cn-hangzhou.aliyuncs.com/v1/nodes.dat", "aliyun-oss"),  # leak-scan: allow synthetic Aliyun OSS fixture
        ("https://oss-cfg.oss-cn-hangzhou.aliyuncs.com/nodes.dat", "aliyun-oss"),  # leak-scan: allow synthetic Aliyun OSS fixture
        ("https://oss-cn-beijing.aliyuncs.com/cfg-bkt/v1/nodes.dat", "aliyun-oss"),  # leak-scan: allow synthetic Aliyun OSS fixture
        ("https://cfg-1250000001.cos.ap-guangzhou.myqcloud.com/boot.bin", "tencent-cos"),  # leak-scan: allow synthetic Tencent COS fixture
        ("https://cos.ap-shanghai.myqcloud.com/cfg-1250000001/boot.bin", "tencent-cos"),  # leak-scan: allow synthetic Tencent COS fixture
        ("https://cfg-bkt.obs.cn-north-4.myhuaweicloud.com/app/c2.json", "huawei-obs"),  # leak-scan: allow synthetic Huawei OBS fixture
        ("https://obs.cn-north-4.myhuaweicloud.com/cfg-bkt/app/c2.json", "huawei-obs"),  # leak-scan: allow synthetic Huawei OBS fixture
        ("https://static-cdn.qiniucdn.com/cfg/pool.txt", "qiniu"),  # leak-scan: allow synthetic Qiniu CDN fixture
        ("https://assets.b0.upaiyun.com/cfg/pool.json", "upyun"),  # leak-scan: allow synthetic Upyun CDN fixture
        ("https://cfg-bkt.s3.us-east-1.amazonaws.com/c2/routes.json", "aws-s3"),  # leak-scan: allow synthetic AWS S3 fixture
        ("https://s3.us-east-1.amazonaws.com/cfg-bkt/c2/routes.json", "aws-s3"),  # leak-scan: allow synthetic AWS S3 fixture
        (
            "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/cfg-bkt/nodes.dat",  # leak-scan: allow synthetic Cloudflare R2 fixture
            "cloudflare-r2",
        ),
        (
            "https://cfg-bkt.0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/nodes.dat",  # leak-scan: allow synthetic Cloudflare R2 fixture
            "cloudflare-r2",
        ),
        ("https://pub-0123456789abcdef.r2.dev/v1/nodes.json", "cloudflare-r2"),
    ],
)
def test_classify_dead_drop_url_accepts_specific_dead_drop_objects(
    url: str, expected_kind: str
) -> None:
    assert classify_dead_drop_url(url) == expected_kind


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/cfg-user/boot-repo",
        "https://github.com/cfg-user/boot-repo/blob/main/nodes.json",
        "https://raw.githubusercontent.com/",
        "https://raw.githubusercontent.com/cfg-user/boot-repo",
        "https://raw.githubusercontent.com/cfg-user/boot-repo/main/README.md",
        "https://raw.githubusercontent.com/cfg-user/boot-repo/main/LICENSE",
        "https://raw.githubusercontent.com/cfg-user/boot-repo/main/docs/guide.md",
        "https://raw.githubusercontent.com/google/guava/master/core/config.json",
        "https://gist.githubusercontent.com/cfg-user/0123456789abcdef",
        "https://gitee.com/cfg-user/boot-repo",
        "https://gitee.com/cfg-user/boot-repo/blob/master/nodes.json",
        "https://gitee.com/cfg-user/boot-repo/raw/master/README.md",
        "https://telegra.ph/",
        "https://telegra.ph/api",
        "https://telegra.ph/ab",
        "https://telegra.ph/style.css",
        "https://pastebin.com/",
        "https://pastebin.com/AbCd1234",
        "https://pastebin.com/raw/",
        "https://cfg-bkt.oss-cn-hangzhou.aliyuncs.com/",  # leak-scan: allow synthetic Aliyun OSS fixture
        "https://oss-cn-beijing.aliyuncs.com/cfg-bkt",  # leak-scan: allow synthetic Aliyun OSS fixture
        "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/cfg-bkt",  # leak-scan: allow synthetic Cloudflare R2 fixture
        "https://www.upaiyun.com/products/file-storage",  # leak-scan: allow synthetic Upyun CDN fixture
        "https://user:pass@telegra.ph/App-Nodes-04-15",
        "https://@gitee.com/cfg-user/boot-repo/raw/master/nodes.json",
        "https://telegra.ph:99999/App-Nodes-04-15",
        "https://oss-.aliyuncs.com/cfg-bkt/nodes.dat",  # leak-scan: allow malformed OSS label test
        "https://telegra.ph/%2e%2e",
        "https://gitee.com/cfg-user/boot-repo/raw/master/%2e%2e/nodes.json",
        "https://telegra.ph/App%2fNodes-04-15",
        "https://telegra.ph/App-Nodes\x1b[31m",
        "https://telegra.ph/" + ("a" * 4100),
    ],
)
def test_classify_dead_drop_url_rejects_homepages_viewers_docs_and_bare_buckets(url: str) -> None:
    assert classify_dead_drop_url(url) is None


# ---------------------------------------------------------------------------
# 2. endpoints / js_bundle 豁免与 infra 裸域分级
# ---------------------------------------------------------------------------


def test_endpoints_and_js_bundle_exempt_dead_drop_urls_from_noise_hosts() -> None:
    dd_url = "https://raw.githubusercontent.com/cfg-user/boot-repo/main/nodes.json"
    noise_url = "https://raw.githubusercontent.com/cfg-user/boot-repo/main/README.md"
    repo_url = "https://github.com/cfg-user/boot-repo"

    ep_res = EndpointsAnalyzer().analyze(
        FakeContext(dex_strings=[dd_url, noise_url, repo_url])
    )
    ep_urls = {ep.value for ep in ep_res.endpoints if ep.kind == "url"}
    assert dd_url in ep_urls
    assert noise_url not in ep_urls
    assert repo_url not in ep_urls

    js_payload = (
        f'const a = "{dd_url}";\n'
        f'const b = "{noise_url}";\n'
        f'const c = "{repo_url}";\n'
    ).encode("utf-8")
    js_res = JsBundleAnalyzer().analyze(
        FakeContext(files={"assets/www/app.js": js_payload})
    )
    js_urls = {ep.value for ep in js_res.endpoints if ep.kind == "url"}
    assert dd_url in js_urls
    assert noise_url not in js_urls
    assert repo_url not in js_urls


def test_bare_telegraph_and_pastebin_domains_are_known_infra_skip() -> None:
    for host in ("telegra.ph", "pastebin.com"):
        advice, _reason = infra.classify_domain(host)
        assert advice == infra.ADVICE_SKIP


# ---------------------------------------------------------------------------
# 3. RemoteConfigAnalyzer 多源扫描（DEX/资源/native/Web+HAR）与调证函输出
# ---------------------------------------------------------------------------


def test_remote_config_multi_source_apk_and_domestic_subpoena_letters() -> None:
    gitee_url = "https://gitee.com/cfg-user/boot-repo/raw/master/nodes.json?v=2"
    oss_url = "https://cfg-bkt.oss-cn-hangzhou.aliyuncs.com/app/pool.dat?sig=1"  # leak-scan: allow synthetic Aliyun OSS fixture
    cos_url = "https://cfg-1250000001.cos.ap-guangzhou.myqcloud.com/cfg/routes.bin"  # leak-scan: allow synthetic Tencent COS fixture
    obs_url = "https://cfg-bkt.obs.cn-north-4.myhuaweicloud.com/init/c2.json"  # leak-scan: allow synthetic Huawei OBS fixture
    gh_url = "https://raw.githubusercontent.com/cfg-user/boot-repo/main/nodes.txt"
    tg_url = "https://telegra.ph/App-Nodes-04-15"
    pb_url = "https://pastebin.com/raw/AbCd1234"
    r2_url = "https://pub-0123456789abcdef.r2.dev/v1/nodes.json"

    ctx = FakeContext(
        dex_strings=[gitee_url, gh_url, tg_url],
        files={
            "assets/config.json": json.dumps({"oss": oss_url, "pb": pb_url}).encode("utf-8"),
            "assets/www/boot.js": f'const r2 = "{r2_url}"; const obs = "{obs_url}";'.encode("utf-8"),
            "lib/arm64-v8a/libcore.so": b"\x7fELF\x00" + cos_url.encode("ascii") + b"\x00",
        },
        native_libs=["lib/arm64-v8a/libcore.so"],
    )

    result = RemoteConfigAnalyzer().analyze(ctx)
    assert result.error is None
    assert all(lead.category is LeadCategory.REMOTE_CONFIG for lead in result.leads)
    by_url = {lead.value: lead for lead in result.leads}
    assert {gitee_url, oss_url, cos_url, obs_url, gh_url, tg_url, pb_url, r2_url} <= set(by_url)

    expected_domestic = {
        gitee_url: "深圳市奥思维网络科技有限公司（Gitee 码云）",
        oss_url: "阿里云计算有限公司",
        cos_url: "腾讯云计算（北京）有限责任公司",
        obs_url: "华为云计算技术有限公司",
    }
    for url, recipient in expected_domestic.items():
        lead = by_url[url]
        assert lead.advice == ADVICE_INVESTIGATE
        assert lead.confidence is Confidence.HIGH
        assert lead.where_to_request == recipient
        assert lead.evidence_to_obtain

    for overseas_url in (gh_url, tg_url, pb_url, r2_url):
        lead = by_url[overseas_url]
        assert lead.value == overseas_url
        assert lead.advice == ADVICE_REVIEW

    # build_letters() 直出境内 Gitee / OSS / COS / OBS 调证函，且保留完整原始 URL
    report_dict = {
        "package_name": "com.example.synthetic",
        "meta": {"sample_sha256": "a" * 64},
        "leads": [
            {
                "category": ld.category.value,
                "value": ld.value,
                "subject": ld.subject,
                "where_to_request": ld.where_to_request,
                "evidence_to_obtain": ld.evidence_to_obtain,
                "confidence": ld.confidence.value,
                "advice": ld.advice,
                "source_refs": [
                    {
                        "source": ev.source,
                        "location": ev.location,
                        "snippet": ev.snippet,
                        "scope": EvidenceScope.CASE_EVIDENCE.value,
                    }
                    for ev in ld.source_refs
                ],
            }
            for ld in result.leads
        ],
    }
    generated = letters.build_letters(report_dict)
    letter_by_target = {item["target"]: item for item in generated}
    assert set(expected_domestic) <= set(letter_by_target)
    for url, recipient in expected_domestic.items():
        item = letter_by_target[url]
        assert item["target"] == url
        assert item["recipient"] == recipient
        assert url in item["title"]
        assert recipient in item["body_md"]
        assert letters._md_safe(url) in item["body_md"]


def test_remote_config_scans_web_context_files_and_har_bodies_with_evidence_inputs() -> None:
    tg_url = "https://telegra.ph/Web-Bootstrap-05-01"
    gitee_url = "https://gitee.com/cfg-user/web-repo/raw/main/endpoints.json"
    har = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://portal.example.test/app.js"},
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/javascript",
                            "text": f'window.CFG = "{tg_url}";',
                        },
                    },
                }
            ]
        }
    }
    ctx = WebContext(
        AnalysisConfig(online=False),
        files={
            "web/index.html": f'<script>const mirror = "{gitee_url}";</script>'.encode("utf-8"),
            "web/capture.har": json.dumps(har).encode("utf-8"),
        },
    )
    result = RemoteConfigAnalyzer().analyze(ctx)
    assert result.error is None
    values = {lead.value for lead in result.leads}
    assert tg_url in values
    assert gitee_url in values
    assert result.evidence_inputs, "HAR 正文必须登记到 result.evidence_inputs"
    tg_lead = next(ld for ld in result.leads if ld.value == tg_url)
    assert tg_lead.source_refs[0].location in result.evidence_inputs


# ---------------------------------------------------------------------------
# 4. HTML 死信箱正文剥离（decode_config_blob）与 _stage_remote_config_fetch 闭环
# ---------------------------------------------------------------------------


def test_decode_config_blob_peels_telegraph_html_b64_hex_json_and_filters_chrome() -> None:
    payload_obj = {"domains": ["c2-hidden.example.test"], "ips": [GLOBAL_FIXTURE_IP]}
    payload_json = json.dumps(payload_obj).encode("utf-8")

    # 1) HTML <article><p> 内嵌 Base64(gzip(JSON)) + 干扰 chrome 链接
    b64_gz = base64.b64encode(gzip.compress(payload_json)).decode("ascii")
    html_b64_gz = (
        "<!DOCTYPE html><html><head>"
        '<link rel="canonical" href="https://telegra.ph/App-Nodes-04-15">'
        "</head><body><article>"
        "<h1>Service Notes</h1>"
        f"<p>{b64_gz}</p>"
        "</article>"
        '<footer><a href="https://telegram.org">Telegram</a>'
        '<a href="https://t.me">Channel</a></footer>'
        "</body></html>"
    ).encode("utf-8")
    r1 = decode_config_blob(html_b64_gz)
    assert r1.decoded is True
    assert r1.decode_chain == ("html-peel", "base64", "gzip", "json")
    assert r1.domains == ("c2-hidden.example.test",)
    assert r1.ips == (GLOBAL_FIXTURE_IP,)

    # 2) HTML <main><pre> 内嵌 Hex(JSON)
    hex_payload = payload_json.hex()
    html_hex = f"<html><body><main><pre>{hex_payload}</pre></main></body></html>".encode("utf-8")
    r2 = decode_config_blob(html_hex)
    assert r2.decoded is True
    assert r2.decode_chain == ("html-peel", "hex", "json")
    assert r2.domains == ("c2-hidden.example.test",)

    # 3) HTML <code> 内嵌实体转义 JSON
    escaped_json = json.dumps({"domains": ["code-c2.example.test"]}).replace('"', "&quot;")
    html_json = f"<html><body><article><code>{escaped_json}</code></article></body></html>".encode("utf-8")
    r3 = decode_config_blob(html_json)
    assert r3.decoded is True
    assert r3.decode_chain == ("html-peel", "json")
    assert r3.domains == ("code-c2.example.test",)

    # 4) 纯明文 HTML 正文：过滤 telegra.ph / telegram.org / t.me，只留真实 C2
    html_plain = (
        '<html><body><article><p>Mirror https://plain-c2.example.test/api</p>'
        '<p><a href="https://telegra.ph/other">telegra.ph</a></p></article></body></html>'
    ).encode("utf-8")
    r4 = decode_config_blob(html_plain)
    assert r4.decoded is True
    assert r4.domains == ("plain-c2.example.test",)

    # 5) 仅含平台 chrome 的 HTML 页面不误判为已解码 C2
    html_chrome_only = (
        '<html><body><article><a href="https://telegram.org">telegram.org</a></article></body></html>'
    ).encode("utf-8")
    assert decode_config_blob(html_chrome_only).decoded is False


def test_decode_config_blob_peels_aes_ciphertext_inside_telegraph_html() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    from fxapk.core.appcrypto import CryptoRecipe

    key = b"0123456789abcdef0123456789abcdef"
    iv = b"fedcba9876543210"
    plain = json.dumps({"domains": ["aes-c2.example.test"]}).encode("utf-8")
    pad = 16 - (len(plain) % 16)
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(plain + bytes([pad]) * pad) + enc.finalize()
    b64_ct = base64.b64encode(ct).decode("ascii")
    html = (
        f"<!DOCTYPE html><html><body><article><p>ConnectionFailed AndroidDeveloper</p>"
        f"<p>{b64_ct}</p></article></body></html>"
    ).encode("utf-8")
    recipe = CryptoRecipe(
        algo="AES",
        mode="CBC",
        padding="Pkcs7",
        key=key.decode(),
        key_encoding="utf8",
        iv_derive="fixed",
        iv_value=iv.decode(),
        payload_encoding="base64",
    )
    res = decode_config_blob(html, recipe=recipe)
    assert res.decoded is True
    assert res.decode_chain == ("html-peel", "aes", "json")
    assert res.domains == ("aes-c2.example.test",)


def test_stage_remote_config_fetch_peels_telegraph_and_feeds_both_advice_tiers(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    tg_url = "https://telegra.ph/App-Nodes-04-15"
    gitee_url = "https://gitee.com/cfg-user/boot-repo/raw/master/nodes.json"
    tg_inner = base64.b64encode(json.dumps({"domains": ["peeled-c2.example.com"]}).encode()).decode()
    tg_html = f"<html><body><article><p>{tg_inner}</p></article></body></html>".encode("utf-8")
    gitee_json = json.dumps({"domains": ["gitee-c2.example.com"]}).encode("utf-8")

    # 通过真实 RemoteConfigAnalyzer 产出「建议调证」(gitee) + 「待核」(telegraph) 两条 REMOTE_CONFIG
    rc_res = RemoteConfigAnalyzer().analyze(FakeContext(dex_strings=[gitee_url, tg_url]))
    assert {ld.advice for ld in rc_res.leads} == {ADVICE_INVESTIGATE, ADVICE_REVIEW}

    blobs = {tg_url: tg_html, gitee_url: gitee_json}
    monkeypatch.setattr(
        pipeline,
        "fetch_config_object",
        lambda url, **_kw: FetchResult(url, True, blobs[url], 200, None),
    )

    cfg = AnalysisConfig(online=True, mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE, out_dir=str(tmp_path))
    state = pipeline._PipelineState(ctx=None, config=cfg, platform="android", capabilities=set())  # type: ignore[arg-type]
    state.leads = list(rc_res.leads)

    pipeline._stage_remote_config_fetch(state)
    pipeline._stage_build_leads(state)

    ep_by_val = {ep.value: ep for ep in state.endpoints}
    assert ep_by_val.get("peeled-c2.example.com") is not None
    assert ep_by_val.get("gitee-c2.example.com") is not None
    assert ep_by_val["peeled-c2.example.com"].evidences[0].source == "remote-config"
    assert state.meta["remote_config_fetched"] == 2

    domain_leads = {ld.value: ld for ld in state.leads if ld.category is LeadCategory.DOMAIN}
    assert domain_leads["peeled-c2.example.com"].advice == ADVICE_INVESTIGATE
    assert domain_leads["gitee-c2.example.com"].advice == ADVICE_INVESTIGATE


# ---------------------------------------------------------------------------
# 5. DoH / DNS-TXT 二级配置引导检测
# ---------------------------------------------------------------------------


def test_doh_and_dns_txt_bootstrap_detection_emits_high_finding_endpoints_and_remote_config() -> None:
    custom_doh = "https://doh.c2.example.test/dns-query"
    public_doh_txt = "https://cloudflare-dns.com/dns-query?name=boot.example.test&type=TXT"
    numeric_doh_txt = "https://dns.google/resolve?name=alt-boot.example.test&type=16"
    js_txt = 'dns.resolveTxt("js-boot.example.test", cb);'

    ctx = FakeContext(
        dex_strings=[
            custom_doh,
            public_doh_txt,
            numeric_doh_txt,
            "Ljavax/naming/directory/InitialDirContext;",
            "TXT",
            "dns:///jndi-boot.example.test",
            "DnsResolver.TYPE_TXT",
        ],
        files={"assets/www/bootstrap.js": js_txt.encode("utf-8")},
    )

    result = RemoteConfigAnalyzer().analyze(ctx)
    assert result.error is None
    # 契约锁：分析器绝不直接产出 DOMAIN/IP Lead
    assert not any(ld.category in (LeadCategory.DOMAIN, LeadCategory.IP) for ld in result.leads)

    finding = next(f for f in result.findings if f.id == "DEAD-DROP-DOH-TXT-BOOTSTRAP")
    assert finding.severity is Severity.HIGH

    ep_domains = {ep.value for ep in result.endpoints if ep.kind == "domain"}
    assert {
        "doh.c2.example.test",
        "boot.example.test",
        "alt-boot.example.test",
        "jndi-boot.example.test",
        "js-boot.example.test",
    } <= ep_domains
    assert "cloudflare-dns.com" not in ep_domains
    assert "dns.google" not in ep_domains

    rc_urls = {ld.value for ld in result.leads if ld.category is LeadCategory.REMOTE_CONFIG}
    assert public_doh_txt in rc_urls
    assert numeric_doh_txt in rc_urls


def test_plain_public_doh_url_without_txt_does_not_trigger_dead_drop_finding() -> None:
    ctx = FakeContext(
        dex_strings=[
            "https://dns.google/dns-query",
            "https://cloudflare-dns.com/dns-query",
        ]
    )
    result = RemoteConfigAnalyzer().analyze(ctx)
    assert all(f.id != "DEAD-DROP-DOH-TXT-BOOTSTRAP" for f in result.findings)


# ---------------------------------------------------------------------------
# 6. uni-app x（UTS 编译至 Kotlin/DEX）零额外 ZIP 读取提取
# ---------------------------------------------------------------------------


def test_uniappx_dex_only_extraction_with_zero_extra_zip_reads_and_dcloud_letter() -> None:
    space_id = "mp-12345678-1234-1234-1234-1234567890ab"
    bsp_url = f"https://fc-{space_id}.next.bspapp.com/http/bootstrap"  # leak-scan: allow synthetic uniCloud bspapp fixture
    biz_url = "https://api.uniappx.example.test/v2/config?ch=1"
    ctx = _TrackingApkCtx(
        files={
            "assets/unrelated.json": b'{"url":"https://should-not-open.example.test"}',
        },
        dex_strings=[
            "Lio/dcloud/uniapp/framework/UniApp;",
            "Luts/sdk/modules/DCloudUniPayment/IndexKt;",
            "uts.sdk.modules.customWallet",
            "__UNI__1A2B3C4D",
            space_id,
            bsp_url,
            biz_url,
            "https://developer.android.com/guide",
            "http://schemas.android.com/apk/res/android",
        ],
    )

    result = UniAppAnalyzer().analyze(ctx)
    assert result.error is None
    assert "uniapp_detected" not in result.meta
    assert ctx.opened == [], "uni-app x DEX 路径绝不得额外打开无关 ZIP 成员"
    assert len(result.meta["uniapp_coverage"]) == 13
    assert result.meta["uniapp_coverage"]["files_matched"] == 0

    assert {a["appid"] for a in result.meta["uniapp_appids"]} == {"__UNI__1A2B3C4D"}
    assert any(a["source"] == "dex" for a in result.meta["uniapp_appids"])

    providers = {(p["provider"], p["identifier"]) for p in result.meta["uniapp_providers"]}
    assert ("uniCloud", space_id) in providers
    assert ("uts.sdk.modules", "DCloudUniPayment") in providers
    assert ("uts.sdk.modules", "customWallet") in providers
    assert ("uniCloud.endpoint", f"fc-{space_id}.next.bspapp.com") in providers  # leak-scan: allow synthetic uniCloud bspapp fixture

    urls = {ep.value for ep in result.endpoints if ep.kind == "url"}
    assert bsp_url in urls
    assert biz_url in urls
    assert "https://developer.android.com/guide" not in urls
    assert "http://schemas.android.com/apk/res/android" not in urls
    assert all(ev.source == "uniapp" for ep in result.endpoints for ev in ep.evidences)

    # DCloud CONFIG_KEY 调证线索 → build_letters 直出协查函
    assert not any(ld.category in (LeadCategory.DOMAIN, LeadCategory.IP) for ld in result.leads)
    dcloud_leads = [ld for ld in result.leads if ld.category is LeadCategory.CONFIG_KEY]
    assert len(dcloud_leads) == 1
    dcloud = dcloud_leads[0]
    assert dcloud.value == "DCLOUD_APPID=__UNI__1A2B3C4D"
    assert dcloud.advice == ADVICE_INVESTIGATE
    assert dcloud.where_to_request == "数字天堂（北京）网络技术有限公司（DCloud）"

    report_payload = to_dict(
        pipeline.Report(
            package_name="com.example.uniappx",
            endpoints=result.endpoints,
            findings=result.findings,
            leads=result.leads,
            analyzer_status=[],
            meta={"sample_sha256": "b" * 64},
        )
    )
    gen_letters = letters.build_letters(report_payload)
    assert len(gen_letters) == 1
    assert gen_letters[0]["target"] == "DCLOUD_APPID=__UNI__1A2B3C4D"
    assert gen_letters[0]["recipient"] == "数字天堂（北京）网络技术有限公司（DCloud）"
    assert "__UNI__1A2B3C4D" in gen_letters[0]["title"]
    assert letters._md_safe("__UNI__1A2B3C4D") in gen_letters[0]["body_md"]


def test_uniappx_records_dex_strings_truncated_without_opening_zip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fxapk.analyzers.uniapp as uniapp_mod

    monkeypatch.setattr(uniapp_mod, "_MAX_DEX_STRINGS", 3)
    ctx = _TrackingApkCtx(
        dex_strings=["Lio/dcloud/uniapp/App;", "__UNI__ABCDEF01", "a", "b", "c"],
    )
    result = UniAppAnalyzer().analyze(ctx)
    assert result.meta.get("dex_strings_truncated") is True
    assert "uniapp_detected" not in result.meta
    assert ctx.opened == []


# ---------------------------------------------------------------------------
# 7. 红队审计回归用例（Findings #1-#6）
# ---------------------------------------------------------------------------


def test_leakscan_does_not_wildcard_allow_multi_tenant_cloud_buckets() -> None:
    for tenant_host in (
        "real-tenant.oss-cn-hangzhou.aliyuncs.com",  # leak-scan: allow negative leakscan assertion
        "real-tenant.cos.ap-guangzhou.myqcloud.com",  # leak-scan: allow negative leakscan assertion
        "real-tenant.obs.cn-north-4.myhuaweicloud.com",  # leak-scan: allow negative leakscan assertion
        "real-tenant.s3.us-east-1.amazonaws.com",  # leak-scan: allow negative leakscan assertion
        "acct1234.r2.cloudflarestorage.com",  # leak-scan: allow negative leakscan assertion
        "fc-tenant.next.bspapp.com",  # leak-scan: allow negative leakscan assertion
    ):
        assert leakscan._domain_allowed(tenant_host) is False


def test_oss_prefix_virtual_hosted_bucket_emits_dead_drop_and_investigate_advice() -> None:
    url = "https://oss-cfg.oss-cn-hangzhou.aliyuncs.com/nodes.dat"  # leak-scan: allow synthetic Aliyun OSS fixture
    cand = classify_config_url(url, "dex-string[0]", DiscoveryRules.load())
    assert cand is not None
    assert cand.store_kind == "aliyun-oss"
    assert "dead-drop-url" in cand.reasons

    res = RemoteConfigAnalyzer().analyze(FakeContext(dex_strings=[url]))
    lead = next(ld for ld in res.leads if ld.value == url)
    assert lead.advice == ADVICE_INVESTIGATE
    assert lead.where_to_request == "阿里云计算有限公司"


def test_doh_url_hygiene_and_param_caps_block_abuse() -> None:
    # 1) 5000-param DoH URL (>4096 chars) is rejected cleanly without DoS
    huge_params = "&".join(f"name=d{i}.example.test" for i in range(5000))
    huge_doh = f"https://cloudflare-dns.com/dns-query?type=TXT&{huge_params}"
    # 2) Valid <=4096-byte DoH URL with 40 distinct name= params is capped at 16 q_names
    many_params = "&".join(f"name=q{i}.example.test" for i in range(40))
    capped_doh = f"https://cloudflare-dns.com/dns-query?type=TXT&{many_params}"
    # 3) Userinfo / traversal / invalid port DoH URLs are rejected
    bad_doh_urls = [
        "https://user:pass@doh.c2.example.test/dns-query",
        "https://doh.c2.example.test:99999/dns-query",
        "https://doh.c2.example.test/%2e%2e/dns-query",
    ]
    t0 = time.monotonic()
    res = RemoteConfigAnalyzer().analyze(
        FakeContext(dex_strings=[huge_doh, capped_doh, *bad_doh_urls])
    )
    assert time.monotonic() - t0 < 2.0
    ep_domains = {ep.value for ep in res.endpoints if ep.kind == "domain"}
    assert "doh.c2.example.test" not in ep_domains
    q_domains = {d for d in ep_domains if d.startswith("q") and d.endswith(".example.test")}
    assert len(q_domains) == 16
    assert not any(d.startswith("d") and d.endswith(".example.test") for d in ep_domains)


def test_html_peeling_resists_br_bomb_malformed_lt_unclosed_header_a_and_large_page() -> None:
    # 1) <br> bomb finishes quickly and stays bounded
    br_bomb = (
        "<!DOCTYPE html><html><body><article><p>a"
        + ("<br>" * 150_000)
        + "</p></article></body></html>"
    ).encode("utf-8")
    t0 = time.monotonic()
    r_br = decode_config_blob(br_bomb)
    assert time.monotonic() - t0 < 3.0
    assert r_br.decoded is False
    assert r_br.rejection_reason == "budget_exhausted"

    # 2) 5 MiB malformed '<' flood stops early via chunked event cap
    lt_flood = b"<!DOCTYPE html>" + (b"<" * (5 * 1024 * 1024 - 15))
    t1 = time.monotonic()
    r_lt = decode_config_blob(lt_flood)
    assert time.monotonic() - t1 < 3.0
    assert r_lt.decoded is False
    assert r_lt.rejection_reason == "budget_exhausted"

    # 3) Unclosed chrome <a> inside <header> does not poison <article>
    unclosed_hdr = (
        '<!DOCTYPE html><html><body><header><a href="https://telegra.ph/nav">Nav</header>'
        "<article><p>Mirror https://after-header.example.test/api</p></article></body></html>"
    ).encode("utf-8")
    r_hdr = decode_config_blob(unclosed_hdr)
    assert r_hdr.decoded is True
    assert r_hdr.domains == ("after-header.example.test",)

    # 4) Valid 4.8 MiB HTML page peels without hitting _transport_shape budget_exhausted
    inner_b64 = base64.b64encode(json.dumps({"domains": ["large-page.example.test"]}).encode()).decode()
    padding = "<!-- " + ("p" * (4_800_000 - 200)) + " -->"
    large_html = (
        f"<!DOCTYPE html><html><body>{padding}<article><p>{inner_b64}</p></article></body></html>"
    ).encode("utf-8")
    assert 4_700_000 < len(large_html) < 5 * 1024 * 1024
    r_large = decode_config_blob(large_html)
    assert r_large.decoded is True
    assert r_large.decode_chain == ("html-peel", "base64", "json")
    assert r_large.domains == ("large-page.example.test",)

    # 5) Benign b64/hex token in same <article> does not hide plaintext C2 endpoint
    mixed_html = (
        "<!DOCTYPE html><html><body><article>"
        "<p>Build MTIzNDU2Nzg5MDEy rev 3132333435363738</p>"
        "<p>Endpoint https://not-hidden.example.test/v1</p>"
        "</article></body></html>"
    ).encode("utf-8")
    r_mixed = decode_config_blob(mixed_html)
    assert r_mixed.decoded is True
    assert r_mixed.domains == ("not-hidden.example.test",)


def test_remote_config_text_assets_uses_read_file_bounded_and_charges_spoofed_sizes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fxapk.analyzers.remote_config as rc_mod

    monkeypatch.setattr(rc_mod, "_MAX_RESOURCE_BYTES", 64)
    monkeypatch.setattr(rc_mod, "_MAX_TOTAL_RESOURCE_BYTES", 128)

    class _BoundedSpoofCtx:
        platform = "android"

        def __init__(self) -> None:
            self.bounded_calls: list[tuple[str, int]] = []
            self.unbounded_calls: list[str] = []

        def list_files(self) -> list[str]:
            return [
                "assets/a_bool_decl.json",
                "assets/b_spoof1.json",
                "assets/c_spoof2.json",
                "assets/d_after_budget.json",
            ]

        def declared_size(self, path: str) -> object:
            if path.endswith("a_bool_decl.json"):
                return True  # bool must be rejected
            return 10  # spoofed small declaration

        def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
            self.bounded_calls.append((path, max_bytes))
            if "spoof" in path:
                return None, "actual_over_cap"
            return b'{"url":"https://telegra.ph/Should-Not-Read"}', None

        def read_file(self, path: str) -> bytes | None:
            self.unbounded_calls.append(path)
            return b""

    ctx = _BoundedSpoofCtx()
    res = RemoteConfigAnalyzer().analyze(ctx)  # type: ignore[arg-type]
    assert res.error is None
    assert ctx.unbounded_calls == [], "必须优先使用 read_file_bounded 而非无界 read_file"
    # bool declared_size skipped; two actual_over_cap reads charge 64+64=128 exhausting budget before d_after_budget
    assert [p for p, _ in ctx.bounded_calls] == ["assets/b_spoof1.json", "assets/c_spoof2.json"]
    assert all(ld.value != "https://telegra.ph/Should-Not-Read" for ld in res.leads)


def test_uniappx_boundary_guards_and_classic_no_duplicate_lead_and_lead_cap() -> None:
    # 1) Normal classes containing 'outputs.sdk.' / 'layouts.sdk.' must NOT false-positive
    non_uniapp_ctx = _TrackingApkCtx(
        dex_strings=[
            "com.normal.app.outputs.sdk.Manager",
            "com.example.layouts.sdk.Helper",
            "Lcom/normal/app/outputs/sdk/Manager;",
            "__UNI__1A2B3C4D",
            "https://normal-biz.example.test/api",
        ]
    )
    non_res = UniAppAnalyzer().analyze(non_uniapp_ctx)
    assert non_res.meta["uniapp_appids"] == []
    assert non_res.meta["uniapp_providers"] == []
    assert non_res.leads == []
    assert non_res.endpoints == []

    # 2) Classic UniApp APK with assets/apps/__UNI__*/www/ must NOT emit duplicate DCloud leads from DEX
    class _ClassicBoundedCtx(_TrackingApkCtx):
        def original_declared_size(self, path: str) -> int | None:
            raw = self._files.get(path)
            return len(raw) if raw is not None else None

        def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
            raw = self._files.get(path)
            if raw is None:
                return None, "missing"
            if len(raw) > max_bytes:
                return None, "actual_over_cap"
            return raw, None

    classic_ctx = _ClassicBoundedCtx(
        files={
            "assets/apps/__UNI__11223344/www/manifest.json": json.dumps(
                {"id": "__UNI__11223344", "name": "demo"}
            ).encode("utf-8"),
        },
        dex_strings=[
            "Lio/dcloud/uniapp/framework/UniApp;",
            "__UNI__11223344",
        ],
    )
    classic_res = UniAppAnalyzer().analyze(classic_ctx)
    assert classic_res.leads == []
    assert any(a["appid"] == "__UNI__11223344" for a in classic_res.meta["uniapp_appids"])

    # 3) uni-app x DEX with > MAX_APPIDS AppIDs strictly caps BOTH uniapp_appids and result.leads
    many_appids = [f"__UNI__{i:08X}" for i in range(MAX_APPIDS + 6)]
    cap_ctx = _TrackingApkCtx(
        dex_strings=["Lio/dcloud/uniapp/App;", *many_appids],
    )
    cap_res = UniAppAnalyzer().analyze(cap_ctx)
    assert len(cap_res.meta["uniapp_appids"]) == MAX_APPIDS
    assert len(cap_res.leads) == MAX_APPIDS
    assert cap_res.meta["uniapp_coverage"]["items_omitted"] == 6
