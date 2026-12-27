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
        ("https://gitee.com/cfg-user/boot-repo/raw/master/api/nodes.json", "gitee-raw"),  # leak-scan: allow synthetic Gitee dead-drop fixture
        ("https://telegra.ph/App-Nodes-04-15", "telegraph"),  # leak-scan: allow synthetic Telegraph classify fixture
        ("https://pastebin.com/raw/AbCd1234", "pastebin-raw"),  # leak-scan: allow synthetic Pastebin dead-drop fixture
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
        "https://gitee.com/cfg-user/boot-repo",  # leak-scan: allow synthetic Gitee dead-drop fixture
        "https://gitee.com/cfg-user/boot-repo/blob/master/nodes.json",  # leak-scan: allow synthetic Gitee dead-drop fixture
        "https://gitee.com/cfg-user/boot-repo/raw/master/README.md",  # leak-scan: allow synthetic Gitee dead-drop fixture
        "https://telegra.ph/",
        "https://telegra.ph/api",  # leak-scan: allow synthetic Telegraph classify fixture
        "https://telegra.ph/ab",  # leak-scan: allow synthetic Telegraph classify fixture
        "https://telegra.ph/style.css",  # leak-scan: allow synthetic Telegraph classify fixture
        "https://pastebin.com/",
        "https://pastebin.com/AbCd1234",  # leak-scan: allow synthetic Pastebin dead-drop fixture
        "https://pastebin.com/raw/",  # leak-scan: allow synthetic Pastebin dead-drop fixture
        "https://cfg-bkt.oss-cn-hangzhou.aliyuncs.com/",  # leak-scan: allow synthetic Aliyun OSS fixture
        "https://oss-cn-beijing.aliyuncs.com/cfg-bkt",  # leak-scan: allow synthetic Aliyun OSS fixture
        "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/cfg-bkt",  # leak-scan: allow synthetic Cloudflare R2 fixture
        "https://www.upaiyun.com/products/file-storage",  # leak-scan: allow synthetic Upyun CDN fixture
        "https://user:pass@telegra.ph/App-Nodes-04-15",  # leak-scan: allow synthetic Telegraph classify fixture
        "https://@gitee.com/cfg-user/boot-repo/raw/master/nodes.json",  # leak-scan: allow synthetic Gitee dead-drop fixture
        "https://telegra.ph:99999/App-Nodes-04-15",  # leak-scan: allow synthetic Telegraph classify fixture
        "https://oss-.aliyuncs.com/cfg-bkt/nodes.dat",  # leak-scan: allow malformed OSS label test
        "https://telegra.ph/%2e%2e",  # leak-scan: allow synthetic Telegraph classify fixture
        "https://gitee.com/cfg-user/boot-repo/raw/master/%2e%2e/nodes.json",  # leak-scan: allow synthetic Gitee dead-drop fixture
        "https://telegra.ph/App%2fNodes-04-15",  # leak-scan: allow synthetic Telegraph classify fixture
        "https://telegra.ph/App-Nodes\x1b[31m",  # leak-scan: allow synthetic Telegraph classify fixture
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
    gitee_url = "https://gitee.com/cfg-user/boot-repo/raw/master/nodes.json?v=2"  # leak-scan: allow synthetic Gitee dead-drop fixture
    oss_url = "https://cfg-bkt.oss-cn-hangzhou.aliyuncs.com/app/pool.dat?sig=1"  # leak-scan: allow synthetic Aliyun OSS fixture
    cos_url = "https://cfg-1250000001.cos.ap-guangzhou.myqcloud.com/cfg/routes.bin"  # leak-scan: allow synthetic Tencent COS fixture
    obs_url = "https://cfg-bkt.obs.cn-north-4.myhuaweicloud.com/init/c2.json"  # leak-scan: allow synthetic Huawei OBS fixture
    gh_url = "https://raw.githubusercontent.com/cfg-user/boot-repo/main/nodes.txt"
    tg_url = "https://telegra.ph/App-Nodes-04-15"  # leak-scan: allow synthetic Telegraph HTML/fetch fixture
    pb_url = "https://pastebin.com/raw/AbCd1234"  # leak-scan: allow synthetic Pastebin dead-drop fixture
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
    tg_url = "https://telegra.ph/Web-Bootstrap-05-01"  # leak-scan: allow synthetic Telegraph HTML/fetch fixture
    gitee_url = "https://gitee.com/cfg-user/web-repo/raw/main/endpoints.json"  # leak-scan: allow synthetic Gitee dead-drop fixture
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
        '<link rel="canonical" href="https://telegra.ph/App-Nodes-04-15">'  # leak-scan: allow synthetic Telegraph HTML/fetch fixture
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
        '<p><a href="https://telegra.ph/other">telegra.ph</a></p></article></body></html>'  # leak-scan: allow synthetic Telegraph HTML/fetch fixture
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
    tg_url = "https://telegra.ph/App-Nodes-04-15"  # leak-scan: allow synthetic Telegraph HTML/fetch fixture
    gitee_url = "https://gitee.com/cfg-user/boot-repo/raw/master/nodes.json"  # leak-scan: allow synthetic Gitee dead-drop fixture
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


@pytest.mark.wallclock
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


@pytest.mark.wallclock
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
        '<!DOCTYPE html><html><body><header><a href="https://telegra.ph/nav">Nav</header>'  # leak-scan: allow synthetic Telegraph HTML/fetch fixture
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
            return b'{"url":"https://telegra.ph/Should-Not-Read"}', None  # leak-scan: allow synthetic Telegraph HTML/fetch fixture

        def read_file(self, path: str) -> bytes | None:
            self.unbounded_calls.append(path)
            return b""

    ctx = _BoundedSpoofCtx()
    res = RemoteConfigAnalyzer().analyze(ctx)  # type: ignore[arg-type]
    assert res.error is None
    assert ctx.unbounded_calls == [], "必须优先使用 read_file_bounded 而非无界 read_file"
    # bool declared_size skipped; two actual_over_cap reads charge 64+64=128 exhausting budget before d_after_budget
    assert [p for p, _ in ctx.bounded_calls] == ["assets/b_spoof1.json", "assets/c_spoof2.json"]
    assert all(ld.value != "https://telegra.ph/Should-Not-Read" for ld in res.leads)  # leak-scan: allow synthetic Telegraph HTML/fetch fixture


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


# ---------------------------------------------------------------------------
# 8. Codex Astra 6.3 PR-3 回归用例（19/19）
# ---------------------------------------------------------------------------


def test_codex_pr3_doh_txt_json_envelope_decoding_and_nxdomain() -> None:
    nx = json.dumps(
        {"Status": 3, "Question": [{"name": "missing.example.test.", "type": 16}]}
    ).encode("utf-8")
    r_nx = decode_config_blob(nx)
    assert r_nx.decoded is False
    assert r_nx.domains == ()

    inner = base64.b64encode(json.dumps({"domains": ["txt-c2.example.test"]}).encode()).decode()
    chunk1, chunk2 = inner[:16], inner[16:]
    ok = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "boot.example.test.", "type": 16}],
            "Answer": [
                {"name": "boot.example.test.", "type": 16, "TTL": 60, "data": f'"{chunk1}" "{chunk2}"'}
            ],
        }
    ).encode("utf-8")
    r_ok = decode_config_blob(ok)
    assert r_ok.decoded is True
    assert r_ok.decode_chain == ("doh-txt", "base64", "json")
    assert r_ok.domains == ("txt-c2.example.test",)


def test_codex_pr3_html_block_boundaries_malformed_priority_and_inline_kv() -> None:
    # Block boundary: <div>Note</div><div>domain.example.test</div> must not merge
    html_div = b"<html><body><article><div>Note</div><div>domain.example.test</div></article></body></html>"
    r_div = decode_config_blob(html_div)
    assert r_div.decoded is True
    assert r_div.domains == ("domain.example.test",)

    # Malformed HTML declaration degrades cleanly
    r_bad = decode_config_blob(b"<html><![something]><article>hi</article></html>")
    assert r_bad.decoded is False

    # Encoded payload takes priority over plaintext prose domain
    inner_b64 = base64.b64encode(json.dumps({"domains": ["enc-c2.example.test"]}).encode()).decode()
    html_prio = (
        f"<html><body><article><p>Contact support.example.test</p><p>{inner_b64}</p></article></body></html>"
    ).encode("utf-8")
    r_prio = decode_config_blob(html_prio)
    assert r_prio.decoded is True
    assert r_prio.domains == ("enc-c2.example.test",)

    # Inline Base64 key-value assignment without matching mid-token padding
    html_kv = f"<html><body><article><p>cfg={inner_b64}</p></article></body></html>".encode("utf-8")
    r_kv = decode_config_blob(html_kv)
    assert r_kv.decoded is True
    assert r_kv.domains == ("enc-c2.example.test",)

    html_mid = f"<html><body><article><p>YWJjZA=={inner_b64}</p></article></body></html>".encode("utf-8")
    assert decode_config_blob(html_mid).decoded is False


def test_codex_pr3_repack_quarantine_remote_config_and_exemptions() -> None:
    from fxapk.core.leads import apply_repack_quarantine, is_independent_repack_c2_lead
    from fxapk.core.models import DOWNGRADE_REPACK_IDENTITY, Evidence, Lead

    gitee_url = "https://gitee.com/cfg-user/boot-repo/raw/master/nodes.json"  # leak-scan: allow synthetic Gitee repack quarantine fixture
    meta = {
        "repack_identity": {
            "verdict": "repack_suspected",
            "host_package": "com.legitvendor.wallet",
            "isolated_package_prefix_candidates": ["org.implant.loader"],
        }
    }
    inherited = Lead(
        category=LeadCategory.REMOTE_CONFIG,
        value=gitee_url,
        where_to_request="深圳市奥思维网络科技有限公司（Gitee 码云）",
        evidence_to_obtain=["KYC"],
        confidence=Confidence.HIGH,
        advice=ADVICE_INVESTIGATE,
        source_refs=[Evidence(source="dex", location="dex-string[0]", scope=EvidenceScope.CASE_EVIDENCE)],
    )
    implanted = Lead(
        category=LeadCategory.REMOTE_CONFIG,
        value=gitee_url + "?imp=1",
        where_to_request="深圳市奥思维网络科技有限公司（Gitee 码云）",
        evidence_to_obtain=["KYC"],
        confidence=Confidence.HIGH,
        advice=ADVICE_INVESTIGATE,
        source_refs=[
            Evidence(
                source="dex",
                location="dex-string[1]",
                scope=EvidenceScope.CASE_EVIDENCE,
                provenance={"implant_attributed": True},
            )
        ],
    )
    rd8 = Lead(
        category=LeadCategory.REMOTE_CONFIG,
        value=gitee_url + "?rd8=1",
        where_to_request="深圳市奥思维网络科技有限公司（Gitee 码云）",
        evidence_to_obtain=["KYC"],
        confidence=Confidence.HIGH,
        advice=ADVICE_INVESTIGATE,
        source_refs=[
            Evidence(source="dex", location="Lorg/implant/loader/Cfg;", scope=EvidenceScope.CASE_EVIDENCE)
        ],
    )
    assert is_independent_repack_c2_lead(inherited, meta) is False
    assert is_independent_repack_c2_lead(implanted, meta) is True
    assert is_independent_repack_c2_lead(rd8, meta) is True
    q = apply_repack_quarantine([inherited, implanted, rd8], meta)
    assert q == [gitee_url]
    assert inherited.advice == ADVICE_REVIEW
    assert DOWNGRADE_REPACK_IDENTITY in inherited.downgrades
    assert implanted.advice == ADVICE_INVESTIGATE
    assert rd8.advice == ADVICE_INVESTIGATE


def test_codex_pr3_static_assets_excluded_and_doh_validation_caps_scope_m1_har() -> None:
    from fxapk.core._m1_static_features import STATIC_SLOTS, static_presence

    rules = DiscoveryRules.load()
    for asset_url in (
        "https://assets.b0.upaiyun.com/images/photo.jpg",  # leak-scan: allow synthetic Upyun static asset fixture
        "https://assets.b0.upaiyun.com/media/clip.mp4",  # leak-scan: allow synthetic Upyun static asset fixture
        "https://assets.b0.upaiyun.com/pkg/app.apk",  # leak-scan: allow synthetic Upyun static asset fixture
        "https://gitee.com/cfg-user/repo/raw/main/icon.png",  # leak-scan: allow synthetic Gitee static asset fixture
        "https://gitee.com/cfg-user/repo/raw/main/doc.pdf",  # leak-scan: allow synthetic Gitee static asset fixture
    ):
        assert classify_dead_drop_url(asset_url, rules) is None
        assert classify_config_url(asset_url, "dex-string[0]", rules) is None

    # Invalid DoH query names, non-segment path, bare TYPE_TXT without DNS context
    bad_ctx = FakeContext(
        dex_strings=[
            "https://cloudflare-dns.com/dns-query?name=https%3A%2F%2Ffoo.example.test&type=TXT",
            "https://cloudflare-dns.com/dns-query?name=bad%20host.example.test&type=TXT",
            "https://cloudflare-dns.com/dns-query?name=198.51.100.1&type=TXT",
            "https://cloudflare-dns.com/dns-query?name=%E0%A5%A7.%E0%A5%A8.%E0%A5%A9.%E0%A5%AA&type=TXT",
            "https://docs.example.test/dns-query-guide.html",
            "enum FileType { TYPE_TXT = 1, TYPE_PDF = 2 }",
        ]
    )
    bad_res = RemoteConfigAnalyzer().analyze(bad_ctx)
    assert bad_res.endpoints == []
    assert bad_res.findings == []
    assert bad_res.leads == []

    # DoH 256 cap gates collector.add and sets items_truncated
    many_doh = [f"https://doh{i}.example.test/dns-query" for i in range(260)]
    cap_res = RemoteConfigAnalyzer().analyze(FakeContext(dex_strings=many_doh))
    assert len([ep for ep in cap_res.endpoints if ep.kind == "url"]) == 256
    assert cap_res.meta.get("remote_config_items_truncated") == 4

    # Failing DEX iterator does not claim dex-strings scope and records read_failed
    class _FailDexCtx(FakeContext):
        def dex_strings(self):
            raise RuntimeError("boom")

    fail_res = RemoteConfigAnalyzer().analyze(_FailDexCtx())
    assert "dex-strings" not in fail_res.meta["remote_config_source_scope"].split("+")
    assert fail_res.meta.get("remote_config_read_failed") == 1

    # Resource-only hit must not flip frozen M1 public_config_candidate
    res_only = RemoteConfigAnalyzer().analyze(
        FakeContext(
            dex_strings=[],
            files={"assets/config.json": b'{"u":"https://raw.githubusercontent.com/u/r/main/c.json"}'},
        )
    )
    assert res_only.meta["remote_config_candidate_count"] == 1
    assert res_only.meta["remote_config_dex_candidate_count"] == 0
    idx_slot = STATIC_SLOTS.index("public_config_candidate")
    assert static_presence(res_only.meta)[idx_slot] is None
    # Legacy meta without remote_config_dex_candidate_count stays compatible
    assert static_presence({"remote_config_candidate_count": 1, "remote_config_source_scope": "dex-strings"})[idx_slot] is True

    # .har.json excluded from raw scan (only HAR decoded body used)
    req_only_url = "https://telegra.ph/Req-Only-Should-Skip"  # leak-scan: allow synthetic Telegraph HAR-JSON fixture
    body_url = "https://telegra.ph/Body-Only-Keep"  # leak-scan: allow synthetic Telegraph HAR-JSON fixture
    har = {
        "log": {
            "entries": [
                {
                    "request": {"url": req_only_url},
                    "response": {
                        "status": 200,
                        "content": {"mimeType": "application/javascript", "text": f'var u="{body_url}";'},
                    },
                }
            ]
        }
    }
    har_res = RemoteConfigAnalyzer().analyze(
        WebContext(AnalysisConfig(online=False), files={"web/s.har.json": json.dumps(har).encode("utf-8")})
    )
    assert {ld.value for ld in har_res.leads} == {body_url}
    assert har_res.leads[0].source_refs[0].location in har_res.evidence_inputs

    # Original DEX ordinal preserved after leading empty strings
    ord_url = "https://raw.githubusercontent.com/u/r/main/ord.json"
    ord_res = RemoteConfigAnalyzer().analyze(FakeContext(dex_strings=["", "", ord_url]))
    assert ord_res.leads[0].source_refs[0].location == "dex-string[2]"

    # Oversize resource sets remote_config_budget_exhausted
    ov_res = RemoteConfigAnalyzer().analyze(
        FakeContext(
            files={"assets/huge.json": b"{}"},
            declared_sizes={"assets/huge.json": 3 * 1024 * 1024},
        )
    )
    assert ov_res.meta.get("remote_config_budget_exhausted") is True


def test_codex_pr3_uniapp_ordinals_urls_unicloud_and_dedup_cap() -> None:
    overlong = "https://long.example.test/v1?q=" + ("a" * 2060)
    ctx = _TrackingApkCtx(
        dex_strings=[
            "",
            "Lio/dcloud/uniapp/App;",
            "__UNI__AABBCCDD",
            "https://foo.example.test/v1?a=1,2;b=red",
            "https://evil;user@victim.example.test/x",
            "https://badport.example.test:99999/x",
            "https://zeroport.example.test:0/x",
            overlong,
            "https://notunicloud.example.test/path",
            "https://api.unicloud.example.test/path",
            "https://unicloud.dcloud.net.cn/path",  # leak-scan: allow synthetic DCloud uniCloud fixture
            "https://fc-space1.dcloud.net.cn/path",  # leak-scan: allow synthetic DCloud uniCloud fixture
            "https://ask.dcloud.net.cn/q/1",  # leak-scan: allow synthetic DCloud docs noise fixture
            "https://uniapp.dcloud.io/guide",  # leak-scan: allow synthetic DCloud docs noise fixture
            "https://uniapp.dcloud.net.cn/guide",  # leak-scan: allow synthetic DCloud docs noise fixture
            "https://svc.dcloud.net.cn/path",  # leak-scan: allow synthetic DCloud docs noise fixture
        ]
    )
    res = UniAppAnalyzer().analyze(ctx)
    assert res.meta["uniapp_appids"][0]["location"] == "dex-string[2]"
    urls = {ep.value for ep in res.endpoints if ep.kind == "url"}
    ep_domains = {ep.value for ep in res.endpoints if ep.kind == "domain"}
    assert "https://foo.example.test/v1?a=1,2;b=red" in urls
    assert ep_domains.isdisjoint(
        {
            "long.example.test",
            "victim.example.test",
            "evil",
            "badport.example.test",
            "zeroport.example.test",
            "ask.dcloud.net.cn",  # leak-scan: allow synthetic DCloud docs noise fixture
            "uniapp.dcloud.io",  # leak-scan: allow synthetic DCloud docs noise fixture
            "uniapp.dcloud.net.cn",  # leak-scan: allow synthetic DCloud docs noise fixture
        }
    )

    cloud_eps = {p["identifier"] for p in res.meta["uniapp_providers"] if p["provider"] == "uniCloud.endpoint"}
    assert "notunicloud.example.test" not in cloud_eps
    assert "svc.dcloud.net.cn" not in cloud_eps  # leak-scan: allow synthetic DCloud docs noise fixture
    assert "ask.dcloud.net.cn" not in cloud_eps  # leak-scan: allow synthetic DCloud docs noise fixture
    assert "api.unicloud.example.test" in cloud_eps
    assert "unicloud.dcloud.net.cn" in cloud_eps  # leak-scan: allow synthetic DCloud uniCloud fixture
    assert "fc-space1.dcloud.net.cn" in cloud_eps  # leak-scan: allow synthetic DCloud uniCloud fixture

    # Dedup before 512 cap and record uniapp_items_truncated
    dup_dex = ["Lio/dcloud/uniapp/App;"] + ["https://dup.example.test/a"] * 5 + [
        f"https://u{i}.example.test/x" for i in range(512)
    ]
    cap_res = UniAppAnalyzer().analyze(_TrackingApkCtx(dex_strings=dup_dex))
    assert len([ep for ep in cap_res.endpoints if ep.kind == "url"]) == 512
    assert cap_res.meta["uniapp_coverage"]["items_omitted"] == 1
    assert cap_res.meta.get("uniapp_items_truncated") == 1


def test_codex_pr3_leakscan_flags_path_bearing_tenant_urls() -> None:
    for sample in (
        "https://gitee.com/cfg-user/boot-repo/raw/master/nodes.json",  # leak-scan: allow negative leakscan path-tenant assertion
        "https://www.gitee.com/cfg-user/boot-repo",  # leak-scan: allow negative leakscan path-tenant assertion
        "https://telegra.ph/App-Nodes-04-15",  # leak-scan: allow negative leakscan path-tenant assertion
        "https://pastebin.com/raw/AbCd1234",  # leak-scan: allow negative leakscan path-tenant assertion
        "https://www.pastebin.com/raw/AbCd1234",  # leak-scan: allow negative leakscan path-tenant assertion
    ):
        assert leakscan.scan_text(sample), f"expected finding for {sample}"
    for bare in ("gitee.com", "gitee.com.", "https://gitee.com/", "telegra.ph", "pastebin.com", "https://pastebin.com/"):
        assert leakscan.scan_text(bare) == []
    # Trailing DNS root dot must still flag concrete tenant path
    root_dot_url = "https://gitee.com./cfg-user/boot-repo/raw/main/config.json"  # leak-scan: allow negative leakscan root-dot path assertion
    assert leakscan.scan_text(root_dot_url)


def test_codex_rereview_doh_surrogate_question_binding_and_generic_json() -> None:
    # Lone surrogate in DoH TXT must not raise UnicodeEncodeError
    surrogate_blob = (
        b'{"Status":0,"Question":[{"name":"cfg.example.test.","type":16}],'
        b'"Answer":[{"name":"cfg.example.test.","type":16,"data":"\\"\\ud800\\""}]}'
    )
    r_sur = decode_config_blob(surrogate_blob)
    assert r_sur.decoded is False
    assert r_sur.rejection_reason == "doh_invalid_txt"

    # Empty Question array falls through to normal JSON decoding
    generic_json = json.dumps({"Status": 0, "Question": [], "domains": ["data.example.test"]}).encode("utf-8")
    r_gen = decode_config_blob(generic_json)
    assert r_gen.decoded is True
    assert r_gen.domains == ("data.example.test",)

    # Unrelated TXT owner and non-TXT question are rejected; CNAME chain accepted; cycle safe
    inner = base64.b64encode(json.dumps({"domains": ["bound-c2.example.test"]}).encode()).decode()
    unrelated = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "cfg.example.test.", "type": 16}],
            "Answer": [{"name": "other.example.test.", "type": 16, "data": f'"{inner}"'}],
        }
    ).encode("utf-8")
    assert decode_config_blob(unrelated).decoded is False

    wrong_qtype = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "cfg.example.test.", "type": 1}],
            "Answer": [{"name": "cfg.example.test.", "type": 16, "data": f'"{inner}"'}],
        }
    ).encode("utf-8")
    assert decode_config_blob(wrong_qtype).decoded is False

    cname_ok = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "CFG.EXAMPLE.TEST.", "type": 16}],
            "Answer": [
                {"name": "cfg.example.test.", "type": 5, "data": "alias.example.test."},
                {"name": "alias.example.test.", "type": 16, "data": f'"{inner}"'},
            ],
        }
    ).encode("utf-8")
    r_cname = decode_config_blob(cname_ok)
    assert r_cname.decoded is True
    assert r_cname.domains == ("bound-c2.example.test",)

    cname_cycle = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "a.example.test.", "type": 16}],
            "Answer": [
                {"name": "a.example.test.", "type": 5, "data": "b.example.test."},
                {"name": "b.example.test.", "type": 5, "data": "a.example.test."},
            ],
        }
    ).encode("utf-8")
    assert decode_config_blob(cname_cycle).decoded is False


def test_codex_rereview_html_chrome_link_preserved_across_nested_blocks() -> None:
    html = (
        '<html><body><article><a href="https://telegra.ph/nav"><div>promo.example.test</div></a></article></body></html>'  # leak-scan: allow synthetic Telegraph nested-block fixture
    ).encode("utf-8")
    assert decode_config_blob(html).decoded is False


def test_codex_rereview_repack_url_case_and_rd8_dex_coordinates() -> None:
    from fxapk.core.leads import is_independent_repack_c2_lead
    from fxapk.core.models import Endpoint, Evidence, Lead

    lower_url = "https://gitee.com/cfg-user/boot-repo/raw/master/config.json"  # leak-scan: allow synthetic Gitee case-sensitive quarantine fixture
    upper_url = "https://gitee.com/cfg-user/boot-repo/raw/master/CONFIG.json"  # leak-scan: allow synthetic Gitee case-sensitive quarantine fixture
    host_case_url = "https://GITEE.COM.:443/cfg-user/boot-repo/raw/master/config.json"  # leak-scan: allow synthetic Gitee case-sensitive quarantine fixture
    meta = {
        "repack_identity": {
            "verdict": "repack_suspected",
            "host_package": "com.legitvendor.wallet",
            "isolated_package_prefix_candidates": ["org.implant.loader"],
        }
    }
    ep_lower = Endpoint(
        kind="url",
        value=lower_url,
        evidences=[
            Evidence(
                source="dex",
                location="dex-string[0]",
                scope=EvidenceScope.CASE_EVIDENCE,
                provenance={"implant_attributed": True},
            )
        ],
    )
    def _mk_lead(url: str, ev: Evidence) -> Lead:
        return Lead(
            category=LeadCategory.REMOTE_CONFIG,
            value=url,
            where_to_request="深圳市奥思维网络科技有限公司（Gitee 码云）",
            evidence_to_obtain=["KYC"],
            confidence=Confidence.HIGH,
            advice=ADVICE_INVESTIGATE,
            source_refs=[ev],
        )

    plain_ev = Evidence(source="dex", location="dex-string[1]", scope=EvidenceScope.CASE_EVIDENCE)
    assert is_independent_repack_c2_lead(_mk_lead(upper_url, plain_ev), meta, [ep_lower]) is False
    assert is_independent_repack_c2_lead(_mk_lead(host_case_url, plain_ev), meta, [ep_lower]) is True

    deobf_ev = Evidence(
        source="dex",
        location="dex-string[7]",
        scope=EvidenceScope.CASE_EVIDENCE,
        locator={"class_descriptor": "Lorg/implant/loader/Deobf;"},
    )
    res_ev = Evidence(source="resource", location="org/implant/loader/config.json", scope=EvidenceScope.CASE_EVIDENCE)
    assert is_independent_repack_c2_lead(_mk_lead(upper_url, deobf_ev), meta) is True
    assert is_independent_repack_c2_lead(_mk_lead(upper_url, res_ev), meta) is False


def test_codex_rereview_uniapp_dup_url_evidence_bound_and_deferred_dns_uri_cap() -> None:
    from pathlib import Path

    # Zero inline leak-scan exemptions in uniapp.py
    uniapp_src = (Path(__file__).resolve().parents[1] / "fxapk" / "analyzers" / "uniapp.py").read_text(encoding="utf-8")
    assert "leak-scan:" not in uniapp_src

    # 1,600 repetitions of one URL stay bounded with omission receipt
    rep_url = "https://repeat.example.test/cfg"
    rep_res = UniAppAnalyzer().analyze(
        _TrackingApkCtx(dex_strings=["Lio/dcloud/uniapp/App;", *([rep_url] * 1600)])
    )
    url_ep = next(ep for ep in rep_res.endpoints if ep.kind == "url")
    host_ep = next(ep for ep in rep_res.endpoints if ep.kind == "domain")
    assert len(url_ep.evidences) == 8
    assert len(host_ep.evidences) == 8
    assert rep_res.meta["uniapp_coverage"]["items_omitted"] == 1592
    assert rep_res.meta.get("uniapp_items_truncated") == 1592

    # 1,024 invalid dns:/// strings do not starve a valid deferred dns:/// domain
    noise_dex = (
        ["Ljavax/naming/directory/InitialDirContext;", "TXT"]
        + [f"dns:///invalid_label_{i}" for i in range(1024)]
        + ["dns:///after-noise.example.test"]
    )
    noise_res = RemoteConfigAnalyzer().analyze(FakeContext(dex_strings=noise_dex))
    assert any(ep.value == "after-noise.example.test" for ep in noise_res.endpoints)
    assert "remote_config_items_truncated" not in noise_res.meta

    # > 256 valid distinct dns:/// domains record truncation
    many_dns = ["InitialDirContext", "TXT"] + [f"dns:///d{i}.jndi.example.test" for i in range(260)]
    many_res = RemoteConfigAnalyzer().analyze(FakeContext(dex_strings=many_dns))
    assert len({ep.value for ep in many_res.endpoints if ep.kind == "domain"}) == 256
    assert many_res.meta.get("remote_config_items_truncated") == 4


def test_codex_r3_doh_malformed_cname_budget_octets_and_uniapp_url_list(monkeypatch: pytest.MonkeyPatch) -> None:
    import fxapk.config.decode as decode_mod
    from fxapk.config.models import DecodeBudget

    # NXDOMAIN with unrelated TXT + malformed answer object must NOT fall through to generic JSON
    nx_bad = json.dumps(
        {
            "Status": 3,
            "Question": [{"name": "missing.example.test.", "type": 16}],
            "Answer": [
                {"name": "unrelated.example.test.", "type": 16, "data": '"leak.example.test"'},
                {},
            ],
        }
    ).encode("utf-8")
    r_nx = decode_config_blob(nx_bad)
    assert r_nx.decoded is False
    assert r_nx.domains == ()
    assert r_nx.rejection_reason == "doh_status_nonzero"

    # Status=0 with malformed Answer must return doh_malformed_answer (not generic JSON fallback)
    for bad_answer in ({}, "bad", [{}]):
        bad_blob = json.dumps(
            {
                "Status": 0,
                "Question": [{"name": "cfg.example.test.", "type": 16}],
                "Answer": bad_answer,
                "extra": "leak.example.test",
            }
        ).encode("utf-8")
        r_bad = decode_config_blob(bad_blob)
        assert r_bad.decoded is False
        assert r_bad.domains == ()
        assert r_bad.rejection_reason == "doh_malformed_answer"

    # 32 TXT questions + CNAME q00->q01 succeeds deterministically regardless of Question order; 33rd caps
    inner = base64.b64encode(json.dumps({"domains": ["det-c2.example.test"]}).encode()).decode()
    qs = [{"name": f"q{i:02d}.example.test.", "type": 16} for i in range(32)]
    for ordered_qs in (qs, list(reversed(qs))):
        det_blob = json.dumps(
            {
                "Status": 0,
                "Question": ordered_qs,
                "Answer": [
                    {"name": "q00.example.test.", "type": 5, "data": "q01.example.test."},
                    {"name": "q01.example.test.", "type": 16, "data": f'"{inner}"'},
                ],
            }
        ).encode("utf-8")
        r_det = decode_config_blob(det_blob)
        assert r_det.decoded is True
        assert r_det.domains == ("det-c2.example.test",)

    over_blob = json.dumps(
        {
            "Status": 0,
            "Question": qs,
            "Answer": [
                {"name": "q00.example.test.", "type": 5, "data": "q32.example.test."},
                {"name": "q01.example.test.", "type": 16, "data": f'"{inner}"'},
            ],
        }
    ).encode("utf-8")
    r_over = decode_config_blob(over_blob)
    assert r_over.decoded is False
    assert r_over.rejection_reason == "budget_exhausted"

    # RFC 1035 \DDD escapes are raw octets (\195\169 -> UTF-8 é, not Ã©)
    octet_blob = (
        b'{"Status":0,"Question":[{"name":"oct.example.test.","type":16}],'
        b'"Answer":[{"name":"oct.example.test.","type":16,'
        b'"data":"\\"{\\\\\\"note\\\\\\":\\\\\\"caf\\\\195\\\\169\\\\\\",\\\\\\"host\\\\\\":\\\\\\"octet-c2.example.test\\\\\\"}\\""}]}'
    )
    r_oct = decode_config_blob(octet_blob)
    assert r_oct.decoded is True
    assert r_oct.domains == ("octet-c2.example.test",)
    assert r_oct.text is not None and json.loads(r_oct.text)["note"] == "café"

    # DoH TXT unquoting is deferred until depth, branch slot, output, and work budgets pass
    big_txt_blob = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "big.example.test.", "type": 16}],
            "Answer": [{"name": "big.example.test.", "type": 16, "data": '"' + ("a" * 10_000) + '"'}],
        }
    ).encode("utf-8")
    calls = 0
    orig_unquote = decode_mod._unquote_rfc1035_txt

    def _counting_unquote(raw: str, *, max_bytes: int | None = None) -> tuple[bytes | None, str]:
        nonlocal calls
        calls += 1
        return orig_unquote(raw, max_bytes=max_bytes)

    monkeypatch.setattr(decode_mod, "_unquote_rfc1035_txt", _counting_unquote)
    for b in (
        DecodeBudget(max_depth=0),
        DecodeBudget(max_output_bytes=0),
        DecodeBudget(max_branches_per_node=0),
        DecodeBudget(max_work_bytes=len(big_txt_blob) * 6 + 1),
        DecodeBudget(max_work_bytes=len(big_txt_blob) * 6 + 200),
    ):
        calls = 0
        r_lim = decode_config_blob(big_txt_blob, budget=b)
        assert calls == 0, f"expected 0 unquote calls for {b}, got {calls}"
        assert r_lim.decoded is False
        assert r_lim.rejection_reason == "budget_exhausted"

    # UniApp DEX URL list splits on ,/; before scheme even after '?', keeping ordinary query commas
    u_res = UniAppAnalyzer().analyze(
        _TrackingApkCtx(
            dex_strings=[
                "Lio/dcloud/uniapp/App;",
                "https://a.example.test/x?q=1,https://b.example.test/y?q=2;wss://w.example.test/s",
                "https://c.example.test/z?q=1,2;k=3,4",
            ]
        )
    )
    urls = {ep.value for ep in u_res.endpoints if ep.kind == "url"}
    assert urls == {
        "https://a.example.test/x?q=1",
        "https://b.example.test/y?q=2",
        "wss://w.example.test/s",
        "https://c.example.test/z?q=1,2;k=3,4",
    }


@pytest.mark.wallclock
def test_codex_r4_admission_doh_tc_escapes_html_txt_owner_and_uniapp_bounds() -> None:
    from fxapk.core.leads import apply_repack_quarantine
    from fxapk.core.models import Endpoint, Evidence, Lead

    # 1) comment-only / unreachable endpoint refs must NOT exempt remote-config lead from repack quarantine
    rc_url = "https://gitee.com/cfg-user/boot-repo/raw/master/r4.json"  # leak-scan: allow synthetic Gitee repack quarantine fixture
    meta = {
        "repack_identity": {
            "verdict": "repack_suspected",
            "host_package": "com.legitvendor.wallet",
            "isolated_package_prefix_candidates": ["org.implant.loader"],
        }
    }
    weak_refs = [
        Evidence(
            source="dex",
            location="org.implant.loader.Commented",
            scope=EvidenceScope.CASE_EVIDENCE,
            reference_status="comment-only",
        ),
        Evidence(
            source="dex",
            location="org.implant.loader.Dead",
            scope=EvidenceScope.CASE_EVIDENCE,
            reachability="unreachable",
            provenance={"implant_attributed": True},
        ),
    ]
    for weak_ev in weak_refs:
        lead = Lead(
            category=LeadCategory.REMOTE_CONFIG,
            value=rc_url,
            where_to_request="深圳市奥思维网络科技有限公司（Gitee 码云）",
            evidence_to_obtain=["KYC"],
            confidence=Confidence.HIGH,
            advice=ADVICE_INVESTIGATE,
            source_refs=[Evidence(source="dex", location="dex-string[0]", scope=EvidenceScope.CASE_EVIDENCE)],
        )
        ep = Endpoint(kind="url", value=rc_url, evidences=[weak_ev])
        quarantined = apply_repack_quarantine([lead], meta, [ep])
        assert quarantined == [rc_url]
        assert lead.advice == ADVICE_REVIEW

        lead_direct = Lead(
            category=LeadCategory.REMOTE_CONFIG,
            value=rc_url,
            where_to_request="深圳市奥思维网络科技有限公司（Gitee 码云）",
            evidence_to_obtain=["KYC"],
            confidence=Confidence.HIGH,
            advice=ADVICE_INVESTIGATE,
            source_refs=[weak_ev],
        )
        assert apply_repack_quarantine([lead_direct], meta, []) == [rc_url]
        assert lead_direct.advice == ADVICE_REVIEW

    # 3) DoH TC=true rejected as incomplete/truncated (not accepted as unique decode)
    inner = base64.b64encode(json.dumps({"domains": ["tc-c2.example.test"]}).encode()).decode()
    tc_blob = json.dumps(
        {
            "Status": 0,
            "TC": True,
            "Question": [{"name": "cfg.example.test.", "type": 16}],
            "Answer": [{"name": "cfg.example.test.", "type": 16, "data": f'"{inner}"'}],
        }
    ).encode("utf-8")
    r_tc = decode_config_blob(tc_blob)
    assert r_tc.decoded is False
    assert r_tc.domains == ()
    assert r_tc.rejection_reason == "budget_exhausted"

    # 4) Incomplete/mixed/out-of-range numeric escapes in DNS TXT rejected as doh_invalid_txt
    for bad_txt in (r'"relay\12.example.test"', r'"relay\9a.example.test"', r'"relay\256.example.test"', r'"relay\1"'):
        esc_blob = json.dumps(
            {
                "Status": 0,
                "Question": [{"name": "cfg.example.test.", "type": 16}],
                "Answer": [{"name": "cfg.example.test.", "type": 16, "data": bad_txt}],
            }
        ).encode("utf-8")
        r_esc = decode_config_blob(esc_blob)
        assert r_esc.decoded is False
        assert r_esc.domains == ()
        assert r_esc.rejection_reason == "doh_invalid_txt"

    # 5) Plaintext fallback preserved when encoded JSON yields no endpoints
    build_b64 = base64.b64encode(b'{"build":1234}').decode()
    html_meta_json = (
        f"<html><body><article><p>Build {build_b64}</p>"
        f"<p>Endpoint https://api.example.test/v1</p></article></body></html>"
    ).encode("utf-8")
    r_mj = decode_config_blob(html_meta_json)
    assert r_mj.decoded is True
    assert r_mj.domains == ("api.example.test",)

    # 6) Inline <code> does not split hostname across tags
    html_inline_code = b"<html><body><article><p>https://api.<code>example.test</code></p></article></body></html>"
    r_ic = decode_config_blob(html_inline_code)
    assert r_ic.decoded is True
    assert r_ic.domains == ("api.example.test",)

    # 13) Unclosed chrome anchor inside <p> stops suppressing at </p>
    html_unclosed_a = (
        '<html><body><article><p><a href="https://telegra.ph/nav">Nav</p>'  # leak-scan: allow synthetic Telegraph nested-block fixture
        '<p>api.example.test</p></article></body></html>'
    ).encode("utf-8")
    r_ua = decode_config_blob(html_unclosed_a)
    assert r_ua.decoded is True
    assert r_ua.domains == ("api.example.test",)

    # 7) Underscore-prefixed DNS TXT owner labels allowed for type=TXT/16 and TXT APIs, not invalid forms/type=A
    txt_owner_res = RemoteConfigAnalyzer().analyze(
        FakeContext(
            dex_strings=[
                "https://cloudflare-dns.com/dns-query?name=_boot.example.test&type=TXT",
                "https://dns.google/resolve?name=s1._cfg.example.test&type=16",
                'resolveTxt("_api.example.test")',
                "https://cloudflare-dns.com/dns-query?name=_.example.test&type=TXT",
                "https://cloudflare-dns.com/dns-query?name=foo._bar&type=TXT",
                "https://cloudflare-dns.com/dns-query?name=_aonly.example.test&type=A",
            ]
        )
    )
    txt_domains = {ep.value for ep in txt_owner_res.endpoints if ep.kind == "domain"}
    assert txt_domains == {"_boot.example.test", "s1._cfg.example.test", "_api.example.test"}
    assert any(ld.category is LeadCategory.REMOTE_CONFIG for ld in txt_owner_res.leads)

    # 11) Overlength UniApp DEX URL recorded in items_omitted / uniapp_items_truncated
    overlong_only = UniAppAnalyzer().analyze(
        _TrackingApkCtx(dex_strings=["Lio/dcloud/uniapp/App;", "https://long.example.test/v1?q=" + ("a" * 2060)])
    )
    assert overlong_only.endpoints == []
    assert overlong_only.meta["uniapp_coverage"]["items_omitted"] == 1
    assert overlong_only.meta.get("uniapp_items_truncated") == 1

    # 10) 15,000 distinct UniApp DEX URLs stay bounded with budget_exhausted receipt
    many_urls = ["Lio/dcloud/uniapp/App;", *(f"https://u{i}.bulk.example.test/x" for i in range(15_000))]
    t0 = time.monotonic()
    bulk_res = UniAppAnalyzer().analyze(_TrackingApkCtx(dex_strings=many_urls))
    elapsed = time.monotonic() - t0
    assert len([ep for ep in bulk_res.endpoints if ep.kind == "url"]) == 512
    assert bulk_res.meta.get("uniapp_budget_exhausted") is True
    assert bulk_res.meta["uniapp_coverage"]["items_omitted"] >= 1
    assert bulk_res.meta.get("uniapp_items_truncated", 0) >= 1
    assert elapsed < 3.0, f"expected bounded scan < 3s, got {elapsed:.2f}s"


@pytest.mark.wallclock
def test_codex_r5_chrome_url_scrub_nested_doh_unquoted_escapes_code_frontier_and_bounds() -> None:
    import tracemalloc

    from fxapk.analyzers.uniapp import _iter_dex_url_candidates
    from fxapk.config.models import DecodeBudget
    from fxapk.core.leads import apply_repack_quarantine
    from fxapk.core.models import Endpoint, Evidence, Lead

    # 2) Chrome URL query param containing Base64 JSON is scrubbed before encoded extraction
    fake_b64 = base64.b64encode(json.dumps({"domains": ["decoy.example.test"]}).encode()).decode()
    html_chrome_q = (
        f"<html><body><article><p>https://telegra.ph/view?r={fake_b64}</p>"  # leak-scan: allow synthetic Telegraph nested-block fixture
        "<p>https://real-backend.example.test/v1</p></article></body></html>"
    ).encode("utf-8")
    r_cq = decode_config_blob(html_chrome_q)
    assert r_cq.decoded is True
    assert r_cq.domains == ("real-backend.example.test",)

    # 5) Nested DNS JSON envelope inside TXT is rejected as doh_nested_envelope (never parsed as config)
    nested_nx = json.dumps(
        {
            "Status": 3,
            "Question": [{"name": "inner.example.test.", "type": 16}],
            "Answer": [{"name": "leak.example.test.", "type": 16, "data": '"bad.example.test"'}],
        }
    ).encode("utf-8")
    nested_b64 = base64.b64encode(nested_nx).decode()
    outer_doh = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "outer.example.test.", "type": 16}],
            "Answer": [{"name": "outer.example.test.", "type": 16, "data": f'"{nested_b64}"'}],
        }
    ).encode("utf-8")
    r_nest = decode_config_blob(outer_doh)
    assert r_nest.decoded is False
    assert r_nest.domains == ()
    assert r_nest.rejection_reason == "doh_nested_envelope"

    # 6) Unquoted DNS TXT decodes valid RFC 1035 escapes and rejects malformed escapes / stray quotes
    unq_ok = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "u.example.test.", "type": 16}],
            "Answer": [{"name": "u.example.test.", "type": 16, "data": r"relay\046example.test"}],
        }
    ).encode("utf-8")
    r_uok = decode_config_blob(unq_ok)
    assert r_uok.decoded is True
    assert r_uok.domains == ("relay.example.test",)

    for bad_unq in (r"relay\12.example.test", r"relay\9a.example.test", r"relay\256.example.test", "relay\\", 'relay"bad'):
        unq_bad = json.dumps(
            {
                "Status": 0,
                "Question": [{"name": "u.example.test.", "type": 16}],
                "Answer": [{"name": "u.example.test.", "type": 16, "data": bad_unq}],
            }
        ).encode("utf-8")
        r_ub = decode_config_blob(unq_bad)
        assert r_ub.decoded is False
        assert r_ub.domains == ()
        assert r_ub.rejection_reason == "doh_invalid_txt"

    # 7) Inline <code> inside <p> joins prose; sibling <code> elements keep boundaries
    cases = [
        (b"<html><body><article><p>https://api.<code>example.test</code></p></article></body></html>", ("api.example.test",)),
        (b"<html><body><article><p><code>api</code>.example.test</p></article></body></html>", ("api.example.test",)),
        (b"<html><body><article><code>foo.example.test</code><code>bar.example.test</code></article></body></html>", ("bar.example.test", "foo.example.test")),
        (b"<html><body><article><p><code>foo.example.test</code><code>bar.example.test</code></p></article></body></html>", ("bar.example.test", "foo.example.test")),
    ]
    for blob, expected_domains in cases:
        res_c = decode_config_blob(blob)
        assert res_c.decoded is True
        assert res_c.domains == expected_domains

    # 10) deferred_plain counts against DecodeBudget.max_frontier
    enc_empty = base64.b64encode(b'{"build":1}').decode()
    html1 = f"<html><body><article><p>{enc_empty}</p><p>https://p1.example.test/a</p></article></body></html>"
    html2 = f"<html><body><article><p>{enc_empty}</p><p>https://p2.example.test/b</p></article></body></html>"
    doh_two = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "f.example.test.", "type": 16}],
            "Answer": [
                {"name": "f.example.test.", "type": 16, "data": json.dumps(html1)},
                {"name": "f.example.test.", "type": 16, "data": json.dumps(html2)},
            ],
        }
    ).encode("utf-8")
    r_fr = decode_config_blob(doh_two, budget=DecodeBudget(max_frontier=3))
    assert r_fr.decoded is False
    assert r_fr.rejection_reason == "budget_exhausted"

    # 8) Lazy UniApp URL splitting allocates O(1) for first item & bounds 150k invalid tokens
    huge_invalid = ",".join(f"http://bad{i}:99999" for i in range(150_000))
    tracemalloc.start()
    try:
        first = next(_iter_dex_url_candidates(huge_invalid))
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert first == "http://bad0:99999"
    assert peak < 1_000_000, f"expected lazy O(1) split, peak={peak}"

    t0 = time.monotonic()
    inv_res = UniAppAnalyzer().analyze(_TrackingApkCtx(dex_strings=["Lio/dcloud/uniapp/App;", huge_invalid]))
    assert time.monotonic() - t0 < 2.0
    assert inv_res.meta.get("uniapp_budget_exhausted") is True
    assert inv_res.meta["uniapp_coverage"]["items_omitted"] >= 1

    # 9) apply_repack_quarantine indexes normalized URLs once (256 leads x 2,000 URL endpoints is fast)
    q_meta = {
        "repack_identity": {
            "verdict": "repack_suspected",
            "host_package": "com.legitvendor.wallet",
            "isolated_package_prefix_candidates": ["org.implant.loader"],
        }
    }
    rc_leads = [
        Lead(
            category=LeadCategory.REMOTE_CONFIG,
            value=f"https://cfg{i}.example.test/raw/main/cfg.json",
            where_to_request="Provider",
            evidence_to_obtain=["KYC"],
            confidence=Confidence.HIGH,
            advice=ADVICE_INVESTIGATE,
            source_refs=[Evidence(source="dex", location=f"dex-string[{i}]", scope=EvidenceScope.CASE_EVIDENCE)],
        )
        for i in range(256)
    ]
    url_eps = [
        Endpoint(
            kind="url",
            value=f"https://other{i}.example.test/path/{i}",
            evidences=[Evidence(source="dex", location=f"dex-string[{i}]", scope=EvidenceScope.CASE_EVIDENCE)],
        )
        for i in range(2000)
    ]
    t1 = time.monotonic()
    q_vals = apply_repack_quarantine(rc_leads, q_meta, url_eps)
    assert time.monotonic() - t1 < 1.0
    assert len(q_vals) == 256


def test_codex_r6_inline_json_doh_malformed_q_dir_ctx_boundary_adj_urls_and_alias_cache() -> None:
    # 2) Base64 inside recognized inline cfg={...} rejected DoH JSON is NOT re-extracted as standalone token
    decoy_b64 = base64.b64encode(json.dumps({"domains": ["decoy.example.test"]}).encode()).decode()
    nx_doh_json = json.dumps(
        {
            "Status": 3,
            "Question": [{"name": "x.example.test.", "type": 16}],
            "Answer": [{"name": "x.example.test.", "type": 16, "data": f'"{decoy_b64}"'}],
        }
    )
    html_inline_nx = f"<html><body><article><p>cfg={nx_doh_json}</p></article></body></html>".encode("utf-8")
    r_inx = decode_config_blob(html_inline_nx)
    assert r_inx.decoded is False
    assert r_inx.domains == ()

    unrelated_doh_json = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "want.example.test.", "type": 16}],
            "Answer": [{"name": "other.example.test.", "type": 16, "data": f'"{decoy_b64}"'}],
        }
    )
    html_inline_unrel = f"<html><body><article><p>cfg={unrelated_doh_json}</p></article></body></html>".encode("utf-8")
    r_iun = decode_config_blob(html_inline_unrel)
    assert r_iun.decoded is False
    assert r_iun.domains == ()

    # 3) Malformed Question in recognized DoH envelope returns doh_malformed_question (never generic JSON)
    bad_q_obj = {
        "Status": 3,
        "Question": [{"name": "x.example.test.", "type": 16}, {}],
        "Answer": [{"name": "y.example.test.", "type": 16, "data": '"decoy.example.test"'}],
    }
    r_bq = decode_config_blob(json.dumps(bad_q_obj).encode("utf-8"))
    assert r_bq.decoded is False
    assert r_bq.domains == ()
    assert r_bq.rejection_reason == "doh_malformed_question"

    # Nested malformed Question inside doh-txt is rejected as doh_nested_envelope
    nested_bq = base64.b64encode(json.dumps(bad_q_obj).encode("utf-8")).decode("ascii")
    outer_bq = json.dumps(
        {
            "Status": 0,
            "Question": [{"name": "outer.example.test.", "type": 16}],
            "Answer": [{"name": "outer.example.test.", "type": 16, "data": f'"{nested_bq}"'}],
        }
    ).encode("utf-8")
    r_nbq = decode_config_blob(outer_bq)
    assert r_nbq.decoded is False
    assert r_nbq.domains == ()
    assert r_nbq.rejection_reason == "doh_nested_envelope"

    # Generic non-DNS JSON without DNS shape keys still decodes normally
    gen_q = json.dumps({"Status": 0, "Question": [{"text": "hi"}], "domains": ["ok.example.test"]}).encode("utf-8")
    r_gq = decode_config_blob(gen_q)
    assert r_gq.decoded is True
    assert r_gq.domains == ("ok.example.test",)

    # 4) _DIR_CTX_TXT_DOMAIN_RE requires complete owner boundary (no partial truncation on _invalid or >63-char label)
    long_label = "b" * 70
    dir_res = RemoteConfigAnalyzer().analyze(
        FakeContext(
            dex_strings=[
                "InitialDirContext",
                "TXT",
                "dns:///_a.example.test_invalid",
                f"dns:///sub.example.{long_label}",
                "dns:///_ok.example.test",
                "dns:///_dot.example.test.",
            ]
        )
    )
    dir_domains = {ep.value for ep in dir_res.endpoints if ep.kind == "domain"}
    assert dir_domains == {"_ok.example.test", "_dot.example.test"}

    # 5) Adjacent comma/semicolon URLs split before chrome host filtering; query commas preserved
    html_adj1 = (
        "<html><body><article><p>https://telegra.ph/help,https://api1.example.test</p></article></body></html>"  # leak-scan: allow synthetic Telegraph nested-block fixture
    ).encode("utf-8")
    html_adj2 = (
        f"<html><body><article><p>https://api2.example.test/x?q=1,2;https://telegra.ph/view?r={decoy_b64}</p></article></body></html>"  # leak-scan: allow synthetic Telegraph nested-block fixture
    ).encode("utf-8")
    assert decode_config_blob(html_adj1).domains == ("api1.example.test",)
    r_adj2 = decode_config_blob(html_adj2)
    assert r_adj2.decoded is True
    assert r_adj2.domains == ("api2.example.test",)

    # 6) Repeated raw uppercase/fragment UniApp URL aliases do not exhaust url_inspections
    alias_dex = (
        ["Lio/dcloud/uniapp/App;"]
        + ["https://GitHub.com/help"] * 2048
        + ["https://Dup-Biz.Example.Test/cfg#frag"] * 20
        + ["https://after-alias.example.test/api"]
    )
    alias_res = UniAppAnalyzer().analyze(_TrackingApkCtx(dex_strings=alias_dex))
    alias_urls = {ep.value for ep in alias_res.endpoints if ep.kind == "url"}
    assert "https://after-alias.example.test/api" in alias_urls
    assert "https://dup-biz.example.test/cfg" in alias_urls
    assert alias_res.meta.get("uniapp_budget_exhausted") is None


def test_codex_r7_doh_status_range_dns_corroboration_and_uniapp_raw_cache() -> None:
    # 1) Out-of-range integer DoH Status is rejected with doh_status_nonzero (never generic JSON)
    for bad_status in (-1, 4096):
        blob = json.dumps(
            {
                "Status": bad_status,
                "Question": [{"name": "cfg.example.test.", "type": 16}],
                "Answer": [{"name": "other.example.test.", "type": 16, "data": '"leak.example.test"'}],
            }
        ).encode("utf-8")
        res = decode_config_blob(blob)
        assert res.decoded is False
        assert res.domains == ()
        assert res.rejection_reason == "doh_status_nonzero"

    # 3) Generic JSON with Question/Answer lacking DNS structure decodes normally; corroborated malformed DoH fails
    for obj, want_domain in (
        ({"Status": 200, "Question": [{"type": "checkbox", "text": "Continue?"}], "domains": ["ok.example.test"]}, "ok.example.test"),
        ({"Status": 200, "Question": [{"type": "checkbox"}], "Answer": [{"choice": "yes"}], "domains": ["ok2.example.test"]}, "ok2.example.test"),
    ):
        res_ok = decode_config_blob(json.dumps(obj).encode("utf-8"))
        assert res_ok.decoded is True
        assert res_ok.domains == (want_domain,)

    for bad_obj in (
        {"Status": 0, "TC": False, "Question": [{}]},
        {"Status": 0, "Question": [{}], "Answer": [{"name": "a.example.test.", "type": 16, "data": '"x"'}]},
        {"Status": 3, "Question": [{"name": "a.example.test.", "type": 16}, {}]},
    ):
        res_bad = decode_config_blob(json.dumps(bad_obj).encode("utf-8"))
        assert res_bad.decoded is False
        assert res_bad.domains == ()
        assert res_bad.rejection_reason == "doh_malformed_question"

    # 4) Separate bounded raw alias cache keeps 1,024 uppercase aliases from evicting canonical noise cache
    raw_cache_dex = (
        ["Lio/dcloud/uniapp/App;"]
        + [f"https://LOCALHOST/a{i}" for i in range(1024)]
        + ["https://localhost/b"] * 1024
        + ["https://biz-after-raw.example.test/api"]
    )
    rc_res = UniAppAnalyzer().analyze(_TrackingApkCtx(dex_strings=raw_cache_dex))
    rc_urls = {ep.value for ep in rc_res.endpoints if ep.kind == "url"}
    assert "https://biz-after-raw.example.test/api" in rc_urls
    assert rc_res.meta.get("uniapp_budget_exhausted") is None


def test_codex_r8_doh_qname_semantics_and_string_rr_type() -> None:
    # Out-of-range Status on non-DNS questionnaire text falls through to generic JSON
    for ok_obj, want in (
        ({"Status": -1, "Question": [{"name": "Choose your plan", "type": 1}], "domains": ["ok.example.test"]}, ("ok.example.test",)),
        ({"Status": 0, "Question": [{"name": " a.example.test ", "type": 16}], "domains": ["pad.example.test"]}, ("a.example.test", "pad.example.test")),
        ({"Status": 3, "Question": [{"name": "a.example.test", "type": "TXT"}], "domains": ["uncorr.example.test"]}, ("a.example.test", "uncorr.example.test")),
        (
            {
                "Status": 200,
                "Question": [{"name": "Pick one", "type": "A"}],
                "Answer": [{"name": "Option A", "type": "A", "data": "1"}],
                "domains": ["survey.example.test"],
            },
            ("survey.example.test",),
        ),
    ):
        res_ok = decode_config_blob(json.dumps(ok_obj).encode("utf-8"))
        assert res_ok.decoded is True
        assert res_ok.domains == want

    # Corroborated malformed DoH using string RR types is rejected as doh_malformed_question
    for bad_obj in (
        {
            "Status": 3,
            "Question": [{"name": "a.example.test", "type": "TXT"}],
            "Answer": [{"name": "a.example.test", "type": "TXT", "data": '"wrong.example.test"'}],
        },
        {
            "Status": 0,
            "Question": [{}],
            "Answer": [{"name": "a.example.test.", "type": "txt", "data": '"wrong.example.test"'}],
        },
        {
            "Status": 0,
            "Question": [{"name": "a.example.test", "type": 0}],
            "Answer": [{"name": "a.example.test", "type": 16, "data": '"wrong.example.test"'}],
        },
    ):
        res_bad = decode_config_blob(json.dumps(bad_obj).encode("utf-8"))
        assert res_bad.decoded is False
        assert res_bad.domains == ()
        assert res_bad.rejection_reason == "doh_malformed_question"
