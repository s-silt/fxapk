"""config_keys 分析器测试 —— 用 conftest 的 FakeContext 喂合成数据。

覆盖（任务要求的核心断言）：
- manifest <meta-data> 抠出真实 key=value → CONFIG_KEY Lead，value 含
  'GETUI_APPID=DVRqpR8NztAJAfq8f4dbv3'，subject 指向"个推 / 每日互动"。
- 各 key 的厂商归属（个推 / DCloud / 智数渠道 → 个推）。
- APPSECRET / APPKEY 等敏感凭据 → 额外 Finding(HIGH, secret)。
- uni-app manifest.json：id/name/confusion → meta + uni_encrypted=True + Finding。
- Lead 通用字段：confidence=HIGH、advice="建议调证"、where_to_request==subject。
- resource 引用（@xxx）→ value="@资源引用"。
- 未知 key → subject="待核（应用配置）"。
- 错误韧性：manifest 解析失败 / 无配置 → error 仍为 None。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fxapk.analyzers.config_keys import ConfigKeysAnalyzer
from fxapk.core import infra
from fxapk.core.infra import ADVICE_SKIP
from fxapk.core.models import AnalyzerResult, Confidence, Lead, LeadCategory, Severity
from tests.conftest import FakeContext


def _analyzer() -> ConfigKeysAnalyzer:
    return ConfigKeysAnalyzer()


def _leads_by_value(result: AnalyzerResult) -> dict[str, Lead]:
    return {lead.value: lead for lead in result.leads}


# 真实样本已验证的 <meta-data> 配置。
_REAL_MANIFEST = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
    'package="com.budget.book.deep">\n'
    '  <application>\n'
    '    <meta-data android:name="GETUI_APPID" '
    'android:value="DVRqpR8NztAJAfq8f4dbv3"/>\n'
    '    <meta-data android:name="PUSH_APPID" '
    'android:value="DVRqpR8NztAJAfq8f4dbv3"/>\n'
    '    <meta-data android:name="PUSH_APPKEY" '
    'android:value="xML3o7rBgL6naCbxeYS9m8"/>\n'
    '    <meta-data android:name="PUSH_APPSECRET" '
    'android:value="zwBt8Xsz3V9RCAZJLbfcL5"/>\n'
    '    <meta-data android:name="ZX_APPID_GETUI" '
    'android:value="913e6a50-c3b6-4989-8ac6-1ecb53649be3"/>\n'
    '    <meta-data android:name="ZX_CHANNEL_ID" '
    'android:value="C01-GEztJH0JLdBC"/>\n'
    '    <meta-data android:name="GTSDK_VERSION" android:value="3.2.16.7"/>\n'  # leak-scan: allow SDK 版本号夹具，不是网络地址
    '    <meta-data android:name="DCLOUD_STREAMAPP_CHANNEL" '
    'android:value="com.budget.book.deep|__UNI__F7A0431|128087290804|"/>\n'
    '    <meta-data android:name="THEME_COLOR" android:resource="@color/primary"/>\n'
    '  </application>\n'
    '</manifest>\n'
)


def _uni_manifest_json() -> bytes:
    return json.dumps(
        {
            "id": "__UNI__F7A0431",
            "name": "示例记账",
            "version": {"name": "1.0.0", "code": "100"},
            "description": "记账本",
            "plus": {"confusion": {"resources": "*.html,*.js,*.css"}},
        },
        ensure_ascii=False,
    ).encode("utf-8")


def _real_ctx() -> FakeContext:
    return FakeContext(
        package_name="com.budget.book.deep",
        manifest_xml=_REAL_MANIFEST,
        files={
            "assets/apps/__UNI__F7A0431/www/manifest.json": _uni_manifest_json(),
        },
    )


# ---------------------------------------------------------------------------
# 基本属性
# ---------------------------------------------------------------------------


def test_analyzer_identity() -> None:
    a = _analyzer()
    assert a.name == "config_keys"
    assert a.requires == []


# ---------------------------------------------------------------------------
# ★ 核心：抠出具体值 GETUI_APPID=DVRqpR8NztAJAfq8f4dbv3
# ---------------------------------------------------------------------------


def test_getui_appid_concrete_value_lead() -> None:
    result = _analyzer().analyze(_real_ctx())
    assert result.error is None

    leads = _leads_by_value(result)
    assert "GETUI_APPID=DVRqpR8NztAJAfq8f4dbv3" in leads

    lead = leads["GETUI_APPID=DVRqpR8NztAJAfq8f4dbv3"]
    assert lead.category == LeadCategory.CONFIG_KEY
    assert lead.subject is not None
    assert "个推" in lead.subject or "每日互动" in lead.subject
    assert lead.where_to_request == lead.subject
    assert lead.confidence == Confidence.HIGH
    assert lead.advice == "建议调证"
    assert lead.evidence_to_obtain  # 非空
    # source_refs 指向 manifest，snippet 含真实值。
    ev = lead.source_refs[0]
    assert ev.source == "manifest"
    assert "DVRqpR8NztAJAfq8f4dbv3" in ev.snippet


def test_zx_appid_getui_attributed_to_getui() -> None:
    """ZX_APPID_GETUI 应优先匹配最长前缀，归属个推（智数渠道）。"""
    result = _analyzer().analyze(_real_ctx())
    leads = _leads_by_value(result)

    key = "ZX_APPID_GETUI=913e6a50-c3b6-4989-8ac6-1ecb53649be3"
    assert key in leads
    subject = leads[key].subject
    assert subject is not None and ("个推" in subject or "每日互动" in subject)


def test_dcloud_channel_attributed_to_dcloud() -> None:
    result = _analyzer().analyze(_real_ctx())
    leads = _leads_by_value(result)

    key = "DCLOUD_STREAMAPP_CHANNEL=com.budget.book.deep|__UNI__F7A0431|128087290804|"
    assert key in leads
    subject = leads[key].subject
    assert subject is not None and "DCloud" in subject


# ---------------------------------------------------------------------------
# 敏感凭据 → Finding(HIGH, secret)
# ---------------------------------------------------------------------------


def test_appsecret_produces_secret_finding() -> None:
    result = _analyzer().analyze(_real_ctx())

    secret_findings = [f for f in result.findings if f.category == "secret"]
    assert secret_findings, "PUSH_APPSECRET / PUSH_APPKEY 应产出 secret Finding"
    assert all(f.severity == Severity.HIGH for f in secret_findings)

    titles = " ".join(f.title for f in secret_findings)
    assert "PUSH_APPSECRET" in titles
    assert "PUSH_APPKEY" in titles


def test_plain_appid_is_not_secret_finding() -> None:
    """GETUI_APPID 不含 SECRET/KEY/TOKEN 关键词，不应误判为 secret。"""
    result = _analyzer().analyze(_real_ctx())
    secret_keys = [f.title for f in result.findings if f.category == "secret"]
    assert not any("GETUI_APPID" in t for t in secret_keys)


def test_sdk_constant_appkey_value_not_secret_finding() -> None:
    """C2：value==key（OPPOPUSH_APPKEY=OPPOPUSH_APPKEY）的 meta-data 不应产 secret Finding。

    虽然 key 名含 APPKEY，但 value 是常量名本身（非真凭据），按新语义不产 Finding；
    CONFIG_KEY lead 仍照常产出（无信息损失）。
    """
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.test.app">\n'
        '  <application>\n'
        '    <meta-data android:name="OPPOPUSH_APPKEY" android:value="OPPOPUSH_APPKEY"/>\n'
        '    <meta-data android:name="KEY_DEVICE_TOKEN" android:value="deviceToken"/>\n'
        '    <meta-data android:name="METHOD_CHECK_APPKEY" android:value="dc_checkappkey"/>\n'
        '  </application>\n'
        '</manifest>\n'
    )
    result = _analyzer().analyze(FakeContext(manifest_xml=manifest))
    assert [f for f in result.findings if f.category == "secret"] == []
    # CONFIG_KEY lead 仍产出（无信息损失）。
    leads = _leads_by_value(result)
    assert "OPPOPUSH_APPKEY=OPPOPUSH_APPKEY" in leads


# ---------------------------------------------------------------------------
# uni-app manifest.json：confusion → 加密 Finding + meta
# ---------------------------------------------------------------------------


def test_uni_app_encrypted_and_meta() -> None:
    result = _analyzer().analyze(_real_ctx())

    assert result.meta.get("uni_encrypted") is True
    assert result.meta.get("uni_appid") == "__UNI__F7A0431"
    assert result.meta.get("uni_app_name") == "示例记账"

    enc_findings = [f for f in result.findings if f.id == "CONFIG-UNIAPP-ENCRYPTED"]
    assert len(enc_findings) == 1
    f = enc_findings[0]
    assert f.severity == Severity.MEDIUM
    assert "脱壳" in f.description


def test_uni_app_without_confusion_sets_false() -> None:
    ctx = FakeContext(
        files={
            "assets/apps/__UNI__ABC/www/manifest.json": json.dumps(
                {"id": "__UNI__ABC", "name": "clean"}
            ).encode("utf-8"),
        },
    )
    result = _analyzer().analyze(ctx)
    assert result.meta.get("uni_encrypted") is False
    assert not [f for f in result.findings if f.id == "CONFIG-UNIAPP-ENCRYPTED"]


# ---------------------------------------------------------------------------
# resource 引用 → "@资源引用"
# ---------------------------------------------------------------------------


def test_resource_reference_value() -> None:
    result = _analyzer().analyze(_real_ctx())
    leads = _leads_by_value(result)
    assert "THEME_COLOR=@资源引用" in leads


# ---------------------------------------------------------------------------
# 未知 key → 待核
# ---------------------------------------------------------------------------


def test_unknown_key_subject_is_pending() -> None:
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.test.app">\n'
        '  <application>\n'
        '    <meta-data android:name="MY_CUSTOM_FLAG" android:value="42"/>\n'
        '  </application>\n'
        '</manifest>\n'
    )
    result = _analyzer().analyze(FakeContext(manifest_xml=manifest))
    leads = _leads_by_value(result)
    assert "MY_CUSTOM_FLAG=42" in leads
    assert leads["MY_CUSTOM_FLAG=42"].subject == "待核（应用配置）"


# ---------------------------------------------------------------------------
# meta：config_key_count
# ---------------------------------------------------------------------------


def test_config_key_count_meta() -> None:
    result = _analyzer().analyze(_real_ctx())
    assert result.meta["config_key_count"] == len(result.leads)
    assert result.meta["config_key_count"] >= 9  # 9 个 meta-data + uni 字段


# ---------------------------------------------------------------------------
# 额外配置文件：strings.xml / dcloud_uniplugins.json
# ---------------------------------------------------------------------------


def test_strings_xml_key_values() -> None:
    strings = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<resources>\n'
        '  <string name="UMENG_APPKEY">5f0a1b2c3d4e</string>\n'
        '  <string name="app_name">记账</string>\n'
        '</resources>\n'
    )
    ctx = FakeContext(
        files={"res/values/strings.xml": strings.encode("utf-8")},
    )
    result = _analyzer().analyze(ctx)
    leads = _leads_by_value(result)
    assert "UMENG_APPKEY=5f0a1b2c3d4e" in leads
    subject = leads["UMENG_APPKEY=5f0a1b2c3d4e"].subject
    assert subject is not None and "友盟" in subject
    # APPKEY → secret Finding
    assert any(
        f.category == "secret" and "UMENG_APPKEY" in f.title for f in result.findings
    )


# ---------------------------------------------------------------------------
# 错误韧性 / 空输入
# ---------------------------------------------------------------------------


def test_empty_context_clean_return() -> None:
    result = _analyzer().analyze(FakeContext())
    assert result.error is None
    assert result.leads == []
    assert result.meta["config_key_count"] == 0


def test_malformed_manifest_does_not_crash() -> None:
    result = _analyzer().analyze(FakeContext(manifest_xml="<manifest><broken"))
    # 单源失败被吞内部并记日志，analyze 不抛、error 仍 None。
    assert result.error is None
    assert result.meta["config_key_count"] == 0


def test_config_key_lead_common_fields_and_advice_grading() -> None:
    result = _analyzer().analyze(_real_ctx())
    assert result.leads
    for lead in result.leads:
        assert lead.category == LeadCategory.CONFIG_KEY
        assert lead.confidence == Confidence.HIGH
        assert lead.where_to_request == lead.subject
        # advice 三态之一（凭据=建议调证、框架样板=无需调证、其余=待核）。
        assert lead.advice in ("建议调证", "无需调证", "待核")

    by_val = _leads_by_value(result)
    # 凭据 / AppID / 渠道 / __UNI__ → 建议调证
    assert by_val["GETUI_APPID=DVRqpR8NztAJAfq8f4dbv3"].advice == "建议调证"
    assert by_val["PUSH_APPSECRET=zwBt8Xsz3V9RCAZJLbfcL5"].advice == "建议调证"
    assert by_val["ZX_CHANNEL_ID=C01-GEztJH0JLdBC"].advice == "建议调证"
    # 版本号等框架/系统样板 → 降噪档（不淹没真凭据线索）
    assert by_val["GTSDK_VERSION=3.2.16.7"].advice == ADVICE_SKIP

# ---------------------------------------------------------------------------
# 厂商推送凭据的**归属**：拿到值还不够，得知道该向谁调取
# ---------------------------------------------------------------------------
#
# ★这一组锁的是 subject，不是「能不能提取」：未命中任何规则的 <meta-data> 照样会成为
#   CONFIG_KEY 线索（分析器对全部 meta-data 一视同仁），只是 subject 落到「待核（应用配置）」。
#   差别在于那条线索能不能落地——「MIPUSH_APPID=<值>，向谁调取？待核」是废线索。


def _ctx(manifest_body: str) -> FakeContext:
    return FakeContext(
        package_name="com.example.app",
        manifest_xml=(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="com.example.app">\n'
            f'  <application>\n{manifest_body}  </application>\n'
            '</manifest>\n'
        ),
        files={},
    )


def _meta(name: str, value: str) -> str:
    return f'    <meta-data android:name="{name}" android:value="{value}"/>\n'


@pytest.mark.parametrize(("key_name", "expect_in_subject"), [
    # 各家 SDK 的标准连写形态——原先只有下划线前缀（MI_/OPPO_/VIVO_），接不住这些。
    ("MIPUSH_APPID", "小米"),
    ("MIPUSH_APPKEY", "小米"),
    ("OPPOPUSH_APPKEY", "OPPO"),
    ("VIVOPUSH_APPID", "vivo"),
    # 魅族/荣耀此前整家无归属规则，只收已见过形态的具体键名。
    ("MEIZU_APPID", "魅族"),
    ("FLYME_APPID", "魅族"),
    ("HONOR_APPID", "荣耀"),
])
def test_vendor_push_credential_is_attributed_to_the_vendor(
    key_name: str, expect_in_subject: str
) -> None:
    """★走真入口：厂商推送凭据要带**具体归属**，否则拿到值也不知道向谁调取。

    规则退回原状（去掉连写前缀 / 删掉魅族荣耀两家），本测试即红——那时这些键仍会产出线索，
    但 subject 是「待核（应用配置）」。
    """
    result = _analyzer().analyze(_ctx(_meta(key_name, "Abc123Xyz789Def456")))
    assert result.error is None

    lead = _leads_by_value(result).get(f"{key_name}=Abc123Xyz789Def456")
    assert lead is not None, f"{key_name} 没产出线索"
    assert lead.subject and expect_in_subject in lead.subject, (
        f"{key_name} 的归属是 {lead.subject!r}——拿到值却不知道向谁调取，线索落不了地"
    )
    assert lead.where_to_request == lead.subject
    assert lead.advice == infra.ADVICE_INVESTIGATE


@pytest.mark.parametrize("key_name", [
    # ★负例：厂商命名空间下的**非凭据**配置。它们与推送无关，绝不能被归成「推送」——
    #   _advice_for 对命中规则的键一律给最高档，误归属会直接产出错误的调取落点。
    "HONOR_THEME",
    "MEIZU_CHANNEL_CONFIG",
    "FLYME_FEATURE_FLAG",
])
def test_vendor_namespace_non_credential_keys_are_not_attributed_to_push(key_name: str) -> None:
    """厂商命名空间 ≠ 推送凭据形态。收 `MEIZU_` / `HONOR_` 这类宽前缀就会踩这里。"""
    result = _analyzer().analyze(_ctx(_meta(key_name, "some_value_here")))
    assert result.error is None

    lead = _leads_by_value(result).get(f"{key_name}=some_value_here")
    assert lead is not None
    # ★断言的是 subject（归属主体），不是 notes 里的 SDK 名：subject 才是文书的受文对象。
    #   未命中任何规则时它是兜底的「待核（应用配置）」——那正是我们要的结果：拿到了值，
    #   但不冒充知道该找谁。误归属后 subject 会变成厂商公司全称，据此就会发出错误的函。
    assert lead.subject == "待核（应用配置）", (
        f"{key_name} 被误归给了 {lead.subject!r}——厂商命名空间不等于推送凭据形态，"
        f"据此产出的是指向该厂商的错误落点"
    )


def test_vendor_push_credential_end_to_end_has_concrete_value_and_recipient() -> None:
    """端到端：两家的凭据同时在场时，各自带对的具体值与受文对象。"""
    result = _analyzer().analyze(
        _ctx(_meta("MIPUSH_APPID", "2882303761520123456")
             + _meta("MEIZU_APPKEY", "xML3o7rBgL6naCbxeYS9m8"))
    )
    assert result.error is None

    by_val = _leads_by_value(result)
    mi = by_val.get("MIPUSH_APPID=2882303761520123456")
    mz = by_val.get("MEIZU_APPKEY=xML3o7rBgL6naCbxeYS9m8")
    assert mi is not None and mz is not None

    assert mi.category == LeadCategory.CONFIG_KEY
    assert mi.subject and "小米" in mi.subject
    assert mz.subject and "魅族" in mz.subject, "魅族归属没锁住——删光魅族规则这条才会红"
    assert mi.advice == infra.ADVICE_INVESTIGATE


def test_arsc_and_strings_xml_reference_resolution_and_protected_cloud_raw_output() -> None:
    from tests.test_arsc_strings import _build_arsc, _build_type_chunk

    raw_arsc = _build_arsc(
        global_strings=[
            "SYNTH_GETUI_FROM_ARSC_1234",
            "SYNTH_ALIYUN_FROM_ARSC_5678",
            "普通欢迎文案",
        ],
        key_strings=["getui_appid_ref", "aliyun_access_key_secret", "hello_title"],
        type_chunks=[
            _build_type_chunk(
                type_id=1,
                entries=[(0, 0x03, 0, 0), (1, 0x03, 1, 1), (2, 0x03, 2, 2)],
            )
        ],
    )
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.synthetic">\n'
        "  <application>\n"
        '    <meta-data android:name="GETUI_APPID" android:value="@string/getui_appid_ref"/>\n'
        '    <meta-data android:name="PUSH_APPID" android:value="@7F010000"/>\n'
        '    <meta-data android:name="ZX_APPID_GETUI" android:resource="2130771968"/>\n'
        '    <meta-data android:name="THEME_COLOR" android:resource="@color/primary"/>\n'
        '    <meta-data android:name="tencent_secret_key" android:value="SYNTH_TENCENT_RAW_9999"/>\n'
        "  </application>\n"
        "</manifest>\n"
    )
    zh_strings = (
        '<resources>'
        '<string name="UMENG_APPKEY">SYNTH_UMENG_LOCALE_7777</string>'
        '<string name="app_greeting">你好世界</string>'
        '</resources>'
    )
    ctx = FakeContext(
        package_name="com.example.synthetic",
        manifest_xml=manifest,
        files={
            "resources.arsc": raw_arsc,
            "res/values-zh-rCN/strings.xml": zh_strings.encode("utf-8"),
        },
    )
    result = _analyzer().analyze(ctx)
    leads = _leads_by_value(result)

    # Manifest references resolved from resources.arsc (@string/, @7F..., decimal)
    assert "GETUI_APPID=SYNTH_GETUI_FROM_ARSC_1234" in leads
    assert "PUSH_APPID=SYNTH_GETUI_FROM_ARSC_1234" in leads
    assert "ZX_APPID_GETUI=SYNTH_GETUI_FROM_ARSC_1234" in leads
    # Non-string ref stays @资源引用
    assert "THEME_COLOR=@资源引用" in leads
    # Locale strings.xml filtered (UMENG_APPKEY kept, ordinary UI string skipped)
    assert "UMENG_APPKEY=SYNTH_UMENG_LOCALE_7777" in leads
    assert not any("app_greeting" in v or "hello_title" in v for v in leads)
    # Protected cloud keys emit raw value, corporate recipient, and key-name-only Finding title
    tencent = leads["tencent_secret_key=SYNTH_TENCENT_RAW_9999"]
    assert tencent.advice == "建议调证"
    assert tencent.where_to_request == "腾讯云计算（北京）有限责任公司（腾讯云）"
    assert "SYNTH_TENCENT_RAW_9999" not in (tencent.notes or "")
    aliyun = leads["aliyun_access_key_secret=SYNTH_ALIYUN_FROM_ARSC_5678"]
    assert aliyun.where_to_request == "阿里云计算有限公司（阿里云）"
    assert aliyun.source_refs[0].location == "resources.arsc:string/aliyun_access_key_secret"

    secret_findings = [f for f in result.findings if f.category == "secret"]
    assert any("tencent_secret_key" in f.title for f in secret_findings)
    assert any("aliyun_access_key_secret" in f.title for f in secret_findings)
    assert all(
        "SYNTH_TENCENT_RAW_9999" not in f.title and "SYNTH_ALIYUN_FROM_ARSC_5678" not in f.title
        for f in secret_findings
    )


def test_deep_nested_uniapp_manifest_and_oversized_config_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red-team regression: 1500-deep JSON never raises RecursionError and oversized configs are capped."""
    from fxapk.analyzers import config_keys as ck_mod

    # Genuine 1500-deep nested JSON object (reaches json.loads under default 8 MiB cap)
    deep_json = ('{"a":' * 1500 + "1" + "}" * 1500).encode("utf-8")
    valid_manifest = b'{"id": "__UNI__OK1500", "name": "SyntheticApp"}'
    ctx_deep = FakeContext(
        package_name="com.example.synthetic",
        files={
            "assets/apps/__UNI__DEEP1500/www/manifest.json": deep_json,
            "assets/apps/__UNI__OK1500/www/manifest.json": valid_manifest,
            "assets/data/dcloud_uniplugins.json": deep_json,
        },
    )
    deep_result = _analyzer().analyze(ctx_deep)
    assert deep_result.error is None
    assert deep_result.meta.get("uni_appid") == "__UNI__OK1500"

    # Oversized config file is skipped cleanly under MAX_CONFIG_FILE_BYTES
    oversized_xml = (
        b'<resources><string name="GETUI_APPID">' + b"X" * 512 + b"</string></resources>"
    )
    monkeypatch.setattr(ck_mod, "MAX_CONFIG_FILE_BYTES", 256)
    ctx_oversize = FakeContext(
        package_name="com.example.synthetic",
        files={
            "assets/apps/__UNI__OK1500/www/manifest.json": valid_manifest,
            "res/values/strings.xml": oversized_xml,
        },
    )
    oversize_result = _analyzer().analyze(ctx_oversize)
    assert oversize_result.error is None
    assert oversize_result.meta.get("uni_appid") == "__UNI__OK1500"
    assert oversize_result.meta.get("config_keys_input_errors", {}).get("OversizedConfigFile") == 1

    # Iterative _detect_confusion handles 1500-deep nested dicts without RecursionError
    deep_dict: dict[str, object] = {}
    cursor = deep_dict
    for _ in range(1500):
        nxt: dict[str, object] = {}
        cursor["child"] = nxt
        cursor = nxt
    assert ck_mod.ConfigKeysAnalyzer._detect_confusion(deep_dict) is False
    assert ck_mod.ConfigKeysAnalyzer._detect_confusion({"app-plus": {"confusion": {"x": True}}}) is True


def test_arsc_scalar_and_xml_metadata_resolution_emits_zero_non_string_noise() -> None:
    """ARSC @integer/@bool/@xml and hex/decimal IDs resolve in <meta-data>; @color falls back and _from_arsc_strings ignores non-strings."""
    from tests.test_arsc_strings import _build_arsc, _build_type_chunk

    raw_arsc = _build_arsc(
        global_strings=["res/xml/synth_provider_paths.xml"],
        key_strings=[
            "retry_limit",
            "neg_offset",
            "hex_mask",
            "GETUI_APPID",
            "push_enabled",
            "debug_enabled",
            "provider_paths",
            "accent_color",
        ],
        type_strings=["integer", "bool", "xml", "color"],
        type_chunks=[
            _build_type_chunk(
                type_id=1,
                entries=[
                    (0, 0x10, 5, 0),           # 0x7F010000 -> "5"
                    (1, 0x10, 0xFFFFFFF9, 1),  # 0x7F010001 -> "-7"
                    (2, 0x11, 0x2A, 2),        # 0x7F010002 -> "0x2a"
                    # Unreferenced integer named like a vendor key must NOT leak via _from_arsc_strings
                    (3, 0x10, 123456, 3),
                ],
            ),
            _build_type_chunk(
                type_id=2,
                entries=[
                    (4, 0x12, 1, 0),  # 0x7F020000 -> "true"
                    (5, 0x12, 0, 1),  # 0x7F020001 -> "false"
                ],
            ),
            _build_type_chunk(
                type_id=3,
                entries=[(6, 0x03, 0, 0)],  # 0x7F030000 -> "res/xml/synth_provider_paths.xml"
            ),
            _build_type_chunk(
                type_id=4,
                entries=[(7, 0x1C, 0xFF00AAFF, 0)],  # 0x7F040000 -> unsupported color
            ),
        ],
    )
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.synthetic">\n'
        "  <application>\n"
        '    <meta-data android:name="SYNTH_RETRY" android:value="@integer/retry_limit"/>\n'
        '    <meta-data android:name="SYNTH_NEG" android:value="@7F010001"/>\n'
        f'    <meta-data android:name="SYNTH_LITERAL_NUM" android:value="{0x7F010000}"/>\n'
        f'    <meta-data android:name="SYNTH_HEX" android:resource="{0x7F010002}"/>\n'
        '    <meta-data android:name="SYNTH_PUSH" android:value="@bool/push_enabled"/>\n'
        '    <meta-data android:name="SYNTH_DEBUG" android:value="@bool/debug_enabled"/>\n'
        '    <meta-data android:name="SYNTH_PATHS" android:resource="@xml/provider_paths"/>\n'
        '    <meta-data android:name="SYNTH_COLOR" android:resource="@color/accent_color"/>\n'
        '    <meta-data android:name="SYNTH_COLOR_ID" android:resource="@7F040000"/>\n'
        "  </application>\n"
        "</manifest>\n"
    )
    ctx = FakeContext(
        package_name="com.example.synthetic",
        manifest_xml=manifest,
        files={
            "resources.arsc": raw_arsc,
            "res/xml/synth_provider_paths.xml": b"<paths/>",
        },
    )
    result = _analyzer().analyze(ctx)
    assert result.error is None
    leads = _leads_by_value(result)

    assert "SYNTH_RETRY=5" in leads
    assert "SYNTH_NEG=-7" in leads
    # Plain integer literal in android:value matching an integer resource ID MUST stay literal!
    assert f"SYNTH_LITERAL_NUM={0x7F010000}" in leads
    assert "SYNTH_LITERAL_NUM=5" not in leads
    assert "SYNTH_HEX=0x2a" in leads
    assert "SYNTH_PUSH=true" in leads
    assert "SYNTH_DEBUG=false" in leads
    assert "SYNTH_PATHS=res/xml/synth_provider_paths.xml" in leads
    assert "SYNTH_COLOR=@资源引用" in leads
    assert "SYNTH_COLOR_ID=@资源引用" in leads
    # Unreferenced integer named GETUI_APPID must NOT be emitted by _from_arsc_strings.
    assert "GETUI_APPID=123456" not in leads
    assert all(not ref.location.startswith("resources.arsc:") for l in result.leads for ref in l.source_refs)


def test_protected_cloud_keys_referencing_non_credential_typed_resources_do_not_emit_cloud_leads() -> None:
    """Protected cloud keys resolving to bool/integer/xml stay low-confidence ordinary evidence (never HIGH/建议调证/vendor)."""
    from tests.test_arsc_strings import _build_arsc, _build_type_chunk

    raw_arsc = _build_arsc(
        global_strings=["res/xml/synth_cloud_cfg.xml", "SYNTH_REAL_ALIYUN_SECRET_987654"],
        key_strings=["flag_on", "int_code", "cloud_xml", "real_secret"],
        type_strings=["bool", "integer", "xml", "string"],
        type_chunks=[
            _build_type_chunk(type_id=1, entries=[(0, 0x12, 1, 0)]),          # 0x7F010000 -> true
            _build_type_chunk(type_id=2, entries=[(1, 0x10, 12345678, 0)]),   # 0x7F020000 -> 12345678
            _build_type_chunk(type_id=3, entries=[(2, 0x03, 0, 0)]),          # 0x7F030000 -> res/xml/synth_cloud_cfg.xml
            _build_type_chunk(type_id=4, entries=[(3, 0x03, 1, 0)]),          # 0x7F040000 -> real string
        ],
    )
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.cloudtyped">\n'
        "  <application>\n"
        '    <meta-data android:name="aliyun_access_key_secret" android:value="@bool/flag_on"/>\n'
        '    <meta-data android:name="tencent_secret_key" android:value="@7F020000"/>\n'
        '    <meta-data android:name="qiniu_secret_key" android:resource="@xml/cloud_xml"/>\n'
        '    <meta-data android:name="huawei_secret_access_key" android:value="@string/real_secret"/>\n'
        "  </application>\n"
        "</manifest>\n"
    )
    ctx = FakeContext(
        package_name="com.example.cloudtyped",
        manifest_xml=manifest,
        files={
            "resources.arsc": raw_arsc,
            "res/xml/synth_cloud_cfg.xml": b"<cfg/>",
        },
    )
    result = _analyzer().analyze(ctx)
    leads = _leads_by_value(result)

    for non_cred_val, expected_type in (
        ("aliyun_access_key_secret=true", "@bool"),
        ("tencent_secret_key=12345678", "@integer"),
        ("qiniu_secret_key=res/xml/synth_cloud_cfg.xml", "@xml"),
    ):
        lead = leads[non_cred_val]
        assert lead.confidence is Confidence.LOW
        assert lead.advice == "待核"
        assert lead.where_to_request == "待核（应用配置）"
        assert expected_type in lead.notes

    # No secret Findings for bool/integer/xml; real string secret still produces HIGH vendor lead + Finding.
    secret_titles = [f.title for f in result.findings if f.category == "secret"]
    assert all("ALIYUN_ACCESS_KEY_SECRET" not in t.upper() for t in secret_titles)
    assert all("TENCENT_SECRET_KEY" not in t.upper() for t in secret_titles)
    assert all("QINIU_SECRET_KEY" not in t.upper() for t in secret_titles)
    real_lead = leads["huawei_secret_access_key=SYNTH_REAL_ALIYUN_SECRET_987654"]
    assert real_lead.confidence is Confidence.HIGH
    assert real_lead.advice == "建议调证"
    assert "华为" in (real_lead.where_to_request or "")
    assert any("huawei_secret_access_key" in t for t in secret_titles)


def test_unbound_missing_unsafe_and_ambiguous_xml_refs_preserve_ref_and_record_gap(
    tmp_path: Path,
) -> None:
    """XML refs must match an exact unique APK member; missing/unsafe/host/ambiguous stay unbound and block no_remote_config."""
    from fxapk.core import visibility
    from tests.test_arsc_strings import _build_arsc, _build_type_chunk

    host_file = tmp_path / "host_decoy.xml"
    host_file.write_text("<decoy/>", encoding="utf-8")

    raw_arsc = _build_arsc(
        global_strings=[
            "res/xml/missing.xml",
            "../evil.xml",
            str(host_file),
            "res/xml/dup.xml",
            "res/xml/alias_missing.xml",
        ],
        key_strings=[
            "xml_missing",
            "xml_traversal",
            "xml_host",
            "xml_dup",
            "str_alias_target",
            "xml_alias_missing",
        ],
        type_strings=["string", "xml"],
        type_chunks=[
            _build_type_chunk(type_id=1, entries=[(4, 0x03, 4, 0)]),  # 0x7F010000 -> res/xml/alias_missing.xml
            _build_type_chunk(
                type_id=2,
                entries=[
                    (0, 0x03, 0, 0),           # 0x7F020000 -> missing
                    (1, 0x03, 1, 1),           # 0x7F020001 -> traversal
                    (2, 0x03, 2, 2),           # 0x7F020002 -> host filesystem path
                    (3, 0x03, 3, 3),           # 0x7F020003 -> ambiguous duplicate member
                    (5, 0x01, 0x7F010000, 4),  # 0x7F020004 -> xml->string alias to missing member
                ],
            ),
        ],
    )
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.xmlbind">\n'
        "  <application>\n"
        '    <meta-data android:name="XML_MISSING" android:resource="@xml/xml_missing"/>\n'
        '    <meta-data android:name="XML_TRAVERSAL" android:resource="@xml/xml_traversal"/>\n'
        '    <meta-data android:name="XML_HOST" android:resource="@xml/xml_host"/>\n'
        '    <meta-data android:name="XML_DUP" android:resource="@7F020003"/>\n'
        '    <meta-data android:name="XML_ALIAS_MISSING" android:resource="@xml/xml_alias_missing"/>\n'
        "  </application>\n"
        "</manifest>\n"
    )

    class _DupListContext(FakeContext):
        def list_files(self) -> list[str]:
            return ["resources.arsc", "res/xml/dup.xml", "res/xml/dup.xml"]

    ctx = _DupListContext(
        package_name="com.example.xmlbind",
        manifest_xml=manifest,
        files={"resources.arsc": raw_arsc, "res/xml/dup.xml": b"<dup/>"},
    )
    result = _analyzer().analyze(ctx)
    leads = _leads_by_value(result)

    assert "XML_MISSING=@xml/xml_missing" in leads
    assert "未绑定" in leads["XML_MISSING=@xml/xml_missing"].notes
    assert "XML_TRAVERSAL=@xml/xml_traversal" in leads
    assert "未绑定" in leads["XML_TRAVERSAL=@xml/xml_traversal"].notes
    assert "XML_HOST=@xml/xml_host" in leads
    assert str(host_file) not in leads["XML_HOST=@xml/xml_host"].value
    assert "XML_DUP=@7F020003" in leads
    assert "ambiguous" in leads["XML_DUP=@7F020003"].notes
    assert "XML_ALIAS_MISSING=@xml/xml_alias_missing" in leads
    assert "missing" in leads["XML_ALIAS_MISSING=@xml/xml_alias_missing"].notes

    errs = result.meta.get("config_keys_input_errors", {})
    assert errs.get("arsc_xml_unbound_missing") == 2
    assert errs.get("arsc_xml_unbound_unsafe_path") == 2
    assert errs.get("arsc_xml_unbound_ambiguous") == 1
    assert result.meta.get("config_keys_read_failed") == 5

    vis = visibility.assess(
        {"meta": {**result.meta, "resource_files_scanned": 3, "dex_strings_count": 50}}
    )
    assert vis["sources"]["resource"]["visibility"] == visibility.VIS_PARTIAL
    assert vis["claims"]["no_remote_config"]["eligible"] is False
    assert "no_remote_config" in vis.get("blocked_claims", [])


def test_unbound_cloud_xml_preserved_and_non_cloud_sdk_xml_bool_downgraded() -> None:
    """Unbound XML on protected cloud key stays visible as low-confidence unbound item; non-cloud SDK XML/bool stays ordinary evidence."""
    from tests.test_arsc_strings import _build_arsc, _build_type_chunk

    raw_arsc = _build_arsc(
        global_strings=["res/xml/bound_sdk.xml", "res/xml/missing_cloud.xml"],
        key_strings=["bound_sdk_xml", "missing_cloud_xml", "sdk_flag"],
        type_strings=["xml", "bool"],
        type_chunks=[
            _build_type_chunk(
                type_id=1,
                entries=[
                    (0, 0x03, 0, 0),  # 0x7F010000 -> bound
                    (1, 0x03, 1, 1),  # 0x7F010001 -> missing
                ],
            ),
            _build_type_chunk(type_id=2, entries=[(2, 0x12, 1, 0)]),  # 0x7F020000 -> true
        ],
    )
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.sdktyped">\n'
        "  <application>\n"
        '    <meta-data android:name="aliyun_access_key_secret" android:resource="@xml/missing_cloud_xml"/>\n'
        '    <meta-data android:name="GETUI_APPID" android:resource="@xml/bound_sdk_xml"/>\n'
        '    <meta-data android:name="UMENG_APPKEY" android:value="@bool/sdk_flag"/>\n'
        "  </application>\n"
        "</manifest>\n"
    )
    ctx = FakeContext(
        package_name="com.example.sdktyped",
        manifest_xml=manifest,
        files={
            "resources.arsc": raw_arsc,
            "res/xml/bound_sdk.xml": b"<cfg/>",
        },
    )
    result = _analyzer().analyze(ctx)
    leads = _leads_by_value(result)

    # Protected cloud key pointing to missing XML is NOT dropped; stays visible with location + unbound reason, never vendor/HIGH.
    cloud_unbound = leads["aliyun_access_key_secret=@xml/missing_cloud_xml"]
    assert cloud_unbound.confidence is Confidence.LOW
    assert cloud_unbound.advice == "待核"
    assert cloud_unbound.where_to_request == "待核（应用配置）"
    assert cloud_unbound.source_refs[0].location == "meta-data[aliyun_access_key_secret]"
    assert "missing" in cloud_unbound.notes
    assert result.meta.get("config_keys_read_failed") == 1

    # Non-cloud SDK keys referencing bound XML / bool stay ordinary low-confidence config evidence (not vendor/HIGH/建议调证).
    for sdk_val, expected_type in (
        ("GETUI_APPID=res/xml/bound_sdk.xml", "@xml"),
        ("UMENG_APPKEY=true", "@bool"),
    ):
        sdk_lead = leads[sdk_val]
        assert sdk_lead.confidence is Confidence.LOW
        assert sdk_lead.advice == "待核"
        assert sdk_lead.where_to_request == "待核（应用配置）"
        assert expected_type in sdk_lead.notes
    assert all(f.category != "secret" for f in result.findings)


def test_split_apk_xml_binding_scopes_to_arsc_owner_split_via_loader(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Via the real dual-split APK loader (unmodified merged manifest), each split resolves XML strictly against its own ARSC and members."""
    import hashlib
    import io
    import struct
    import zipfile

    from fxapk.core import apk, visibility
    from fxapk.core.axml_stream import AXML_NO_INDEX
    from fxapk.core.models import AnalysisConfig
    from fxapk.core.snapshot import SnapshotContext
    from tests.test_arsc_strings import _build_arsc, _build_type_chunk
    from tests.test_axml_stream import (
        _build_string_pool as _build_axml_pool,
        _chunk as _axml_chunk,
        _end_elem,
        _ns_chunk,
        _start_elem,
        _wrap_axml,
    )
    from tests.test_sideload_m1_trust_gate import _make_key_and_cert, _sign_zip_v2_v3

    def _build_split_axml(split_name: str | None, meta_refs: list[tuple[str, int]]) -> bytes:
        strings = [
            "versionCode",
            "name",
            "value",
            "resource",
            "http://schemas.android.com/apk/res/android",
            "android",
            "manifest",
            "package",
            "com.example.splitcfg",
            "split",
            split_name or "",
            "application",
            "meta-data",
        ]
        meta_indices: list[tuple[int, int]] = []
        for mname, mres in meta_refs:
            idx = len(strings)
            strings.append(mname)
            meta_indices.append((idx, mres))
        sp = _build_axml_pool(strings)
        res_map = _axml_chunk(
            0x0180,
            b"",
            struct.pack("<IIII", 0x0101021B, 0x01010003, 0x01010024, 0x01010025),
        )
        m_attrs: list[tuple[int, int, int, int, int]] = [
            (AXML_NO_INDEX, 7, 8, 0x03, 8),
            (4, 0, AXML_NO_INDEX, 0x10, 1),
        ]
        if split_name:
            m_attrs.append((AXML_NO_INDEX, 9, 10, 0x03, 10))
        body = bytearray()
        body.extend(sp)
        body.extend(res_map)
        body.extend(_ns_chunk(0x0100, 5, 4))
        body.extend(_start_elem(6, m_attrs))
        body.extend(_start_elem(11, []))
        for name_idx, res_id in meta_indices:
            body.extend(
                _start_elem(
                    12,
                    [
                        (4, 1, name_idx, 0x03, name_idx),
                        (4, 3, AXML_NO_INDEX, 0x01, res_id),
                    ],
                )
            )
            body.extend(_end_elem(12))
        body.extend(_end_elem(11))
        body.extend(_end_elem(6))
        body.extend(_ns_chunk(0x0101, 5, 4))
        return _wrap_axml(bytes(body))

    def _signed_split_apk(files: dict[str, bytes], key: object, cert_der: bytes) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fname, fdata in files.items():
                zf.writestr(fname, fdata)
        return _sign_zip_v2_v3(buf.getvalue(), key, cert_der, include_v2=True, include_v3=False)

    key, cert_der, _ = _make_key_and_cert(kind="rsa")
    cert_sha256 = hashlib.sha256(cert_der).hexdigest()

    # Base defines 0x7F010000 -> res/xml/base_cfg.xml (present in base.apk) + GETUI_APPID string.
    base_arsc = _build_arsc(
        global_strings=["res/xml/base_cfg.xml", "SYNTH_SHARED_GETUI_APPID_01"],
        key_strings=["base_xml", "GETUI_APPID"],
        type_strings=["xml", "string"],
        type_chunks=[
            _build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0)]),
            _build_type_chunk(type_id=2, entries=[(1, 0x03, 1, 0)]),
        ],
    )
    # Feature uses type_id_offset=2 (so local type_id=1 -> 0x7F03xxxx, local type_id=2 -> 0x7F04xxxx):
    # - 0x7F030000 -> res/xml/feat_cfg.xml (present in feature.apk; pre-offset 0x7F010000 MUST NOT match!)
    # - 0x7F030001 -> res/xml/base_cfg.xml (present ONLY in base.apk -> cross-split missing!)
    # - 0x7F040000 -> identical GETUI_APPID=SYNTH_SHARED_GETUI_APPID_01 to verify split provenance survives _dedup!
    feat_arsc = _build_arsc(
        global_strings=["res/xml/feat_cfg.xml", "res/xml/base_cfg.xml", "SYNTH_SHARED_GETUI_APPID_01"],
        key_strings=["feat_xml", "cross_base_xml", "GETUI_APPID"],
        type_strings=["xml", "string"],
        type_chunks=[
            _build_type_chunk(
                type_id=1,
                entries=[
                    (0, 0x03, 0, 0),  # 0x7F030000 -> res/xml/feat_cfg.xml
                    (1, 0x03, 1, 1),  # 0x7F030001 -> res/xml/base_cfg.xml (cross-split!)
                ],
            ),
            _build_type_chunk(type_id=2, entries=[(2, 0x03, 2, 0)]),
        ],
        type_id_offset=2,
    )

    base_apk = _signed_split_apk(
        {
            "AndroidManifest.xml": _build_split_axml(None, [("BASE_XML", 0x7F010000)]),
            "resources.arsc": base_arsc,
            "res/xml/base_cfg.xml": b"<base/>",
        },
        key,
        cert_der,
    )
    feat_apk = _signed_split_apk(
        {
            "AndroidManifest.xml": _build_split_axml(
                "feature",
                [
                    ("FEAT_OWN_XML", 0x7F030000),
                    ("FEAT_PRE_OFFSET", 0x7F010000),
                    ("FEAT_CROSS_XML", 0x7F030001),
                ],
            ),
            "resources.arsc": feat_arsc,
            "res/xml/feat_cfg.xml": b"<feat/>",
        },
        key,
        cert_der,
    )
    bundle_path = tmp_path / "dual_split_cfg.xapk"
    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        zout.writestr("base.apk", base_apk)
        zout.writestr("feature.apk", feat_apk)

    monkeypatch.setattr(apk.tools, "resolve_apksigner", lambda: (["fake-apksigner"], {}))

    def _fake_verify(args: list[str], **kwargs: object) -> apk.proctree.OwnedRun:
        stdout = (
            "Verified using v2 scheme (APK Signature Scheme v2): true\n"
            "Verified using v3 scheme (APK Signature Scheme v3): false\n"
            f"Number of signers: 1\nSigner #1 certificate SHA-256 digest: {cert_sha256}\n"
        )
        return apk.proctree.OwnedRun(0, stdout, "", False, True, True, False, ())

    monkeypatch.setattr(apk.proctree, "run_owned", _fake_verify)

    ctx = apk.load_apk(str(bundle_path), AnalysisConfig(online=False))
    assert isinstance(ctx, SnapshotContext)
    # Do NOT mutate ctx.manifest_xml or ctx._files — exercise the real loaded split bundle directly!
    result = _analyzer().analyze(ctx)
    leads = _leads_by_value(result)

    assert "BASE_XML=res/xml/base_cfg.xml" in leads
    # Feature's offset @7F030000 resolves to feature's OWN XML, while pre-offset @7F010000 MUST NOT hit base or feature XML!
    assert "FEAT_OWN_XML=res/xml/feat_cfg.xml" in leads
    assert "FEAT_PRE_OFFSET=@资源引用" in leads
    assert "FEAT_PRE_OFFSET=res/xml/feat_cfg.xml" not in leads
    assert "FEAT_PRE_OFFSET=res/xml/base_cfg.xml" not in leads
    # Feature's @7F030001 targets res/xml/base_cfg.xml (only in base.apk) -> stays unbound missing!
    assert "FEAT_CROSS_XML=@7F030001" in leads
    assert "missing" in leads["FEAT_CROSS_XML=@7F030001"].notes
    assert result.meta.get("config_keys_read_failed") == 1
    assert result.meta.get("config_keys_input_errors", {}).get("arsc_xml_unbound_missing") == 1

    # Identical GETUI_APPID in BOTH splits must NOT collapse in _dedup and MUST retain distinct split SHA-256 locations!
    getui_leads = [l for l in result.leads if l.value == "GETUI_APPID=SYNTH_SHARED_GETUI_APPID_01"]
    assert len(getui_leads) == 2
    getui_locs = {l.source_refs[0].location for l in getui_leads}
    base_sha12 = hashlib.sha256(base_apk).hexdigest()[:12]
    feat_sha12 = hashlib.sha256(feat_apk).hexdigest()[:12]
    assert f"resources.arsc[sha256={base_sha12}]:string/GETUI_APPID" in getui_locs
    assert f"__fxapk_splits__/feature/resources.arsc[sha256={feat_sha12}]:string/GETUI_APPID" in getui_locs

    vis = visibility.assess(
        {"meta": {**result.meta, "resource_files_scanned": 3, "dex_strings_count": 50}}
    )
    assert vis["sources"]["resource"]["visibility"] == visibility.VIS_PARTIAL
    assert vis["claims"]["no_remote_config"]["eligible"] is False

    # Oversized feature split resources.arsc with literal-only manifest MUST emit config_keys_oversize_skipped & block no_remote_config.
    from fxapk.core import arsc_strings as arsc_mod

    lit_base = _signed_split_apk(
        {"AndroidManifest.xml": _build_split_axml(None, []), "resources.arsc": base_arsc},
        key,
        cert_der,
    )
    lit_feat = _signed_split_apk(
        {"AndroidManifest.xml": _build_split_axml("feature", []), "resources.arsc": feat_arsc},
        key,
        cert_der,
    )
    ovf_bundle = tmp_path / "split_oversize_arsc.xapk"
    with zipfile.ZipFile(ovf_bundle, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        zout.writestr("base.apk", lit_base)
        zout.writestr("feature.apk", lit_feat)
    ctx_ovf = apk.load_apk(str(ovf_bundle), AnalysisConfig(online=False))
    assert isinstance(ctx_ovf, SnapshotContext)
    # Lower MAX_ARSC_BYTES smaller than feat_arsc so feature ARSC is rejected as oversize.
    monkeypatch.setattr(arsc_mod, "MAX_ARSC_BYTES", len(feat_arsc) - 1)
    res_ovf = _analyzer().analyze(ctx_ovf)
    assert res_ovf.meta.get("config_keys_oversize_skipped", 0) >= 1
    vis_ovf = visibility.assess(
        {"meta": {**res_ovf.meta, "resource_files_scanned": 3, "dex_strings_count": 50}}
    )
    assert vis_ovf["sources"]["resource"]["visibility"] == visibility.VIS_PARTIAL
    assert vis_ovf["claims"]["no_remote_config"]["eligible"] is False

    # Missing split provenance fails closed with split_source_unknown.
    ctx_no_src = FakeContext(
        package_name="com.example.nosrc",
        manifest_xml=(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.nosrc">\n'
            '  <application><meta-data android:name="BASE_XML_REF" android:resource="@xml/base_xml"/></application>\n'
            "</manifest>\n"
        ),
        files={"resources.arsc": base_arsc, "res/xml/base_cfg.xml": b"<base/>"},
    )
    setattr(ctx_no_src, "main_dex_report", {"split_bundle": {"input_kind": "xapk"}})
    res_no_src = _analyzer().analyze(ctx_no_src)
    leads_no_src = _leads_by_value(res_no_src)
    assert "BASE_XML_REF=@xml/base_xml" in leads_no_src
    assert "split_source_unknown" in leads_no_src["BASE_XML_REF=@xml/base_xml"].notes
    assert res_no_src.meta.get("config_keys_read_failed") == 1


def test_default_strings_xml_filters_ui_noise_and_keeps_config_keys() -> None:
    """默认 res/values/strings.xml 须与 locale strings.xml 一样过滤普通 UI 文案，仅保留配置/凭据键。"""
    strings = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<resources>\n"
        '  <string name="app_name">测试示例应用</string>\n'
        '  <string name="btn_confirm">确认提交</string>\n'
        '  <string name="app_id_hint">请输入应用ID</string>\n'
        '  <string name="UMENG_APPKEY">5f0a1b2c3d4e9999</string>\n'
        '  <string name="aliyun_access_key_id">SYNTH_ALIYUN_AK_ID_0001</string>\n'
        '  <string name="API_SECRET_TOKEN">s3cr3t-v4lu3-synth-987654</string>\n'
        '  <string name="startup_api_token">s3cr3t-st4rtup-t0k3n-9911</string>\n'
        '  <string name="startup_mch_id">1600999888</string>\n'
        '  <string name="mch_id">1600123456</string>\n'
        '  <string name="custom_appid">app-synth-998877</string>\n'
        '  <string name="oss_signed_cfg">https://bucket.example.test/c.json?OSSAccessKeyId=SYNTHTESTAK0000&amp;Signature=abc</string>\n'
        "</resources>\n"
    )
    ctx = FakeContext(files={"res/values/strings.xml": strings.encode("utf-8")})
    result = _analyzer().analyze(ctx)
    leads = _leads_by_value(result)
    assert "UMENG_APPKEY=5f0a1b2c3d4e9999" in leads
    assert "aliyun_access_key_id=SYNTH_ALIYUN_AK_ID_0001" in leads
    assert "API_SECRET_TOKEN=s3cr3t-v4lu3-synth-987654" in leads
    assert "startup_api_token=s3cr3t-st4rtup-t0k3n-9911" in leads
    assert "startup_mch_id=1600999888" in leads
    assert "mch_id=1600123456" in leads
    assert "custom_appid=app-synth-998877" in leads
    assert any(v.startswith("oss_signed_cfg=https://bucket.example.test/") for v in leads)
    assert any(f.category == "secret" and "startup_api_token" in f.title for f in result.findings)
    assert not any(v.startswith(("app_name=", "btn_confirm=", "app_id_hint=")) for v in leads)


def test_boilerplate_named_ui_text_in_arsc_and_locale_strings_is_not_reported_as_secret() -> None:
    """resources.arsc 与 values-xx/strings.xml 里样板键名下的 UI 文案不因键名含凭据词被报成硬编码凭据；单个标识符形态的真凭据（含样板键名）照常保留。"""
    from tests.test_arsc_strings import _build_arsc, _build_type_chunk

    raw_arsc = _build_arsc(
        global_strings=[
            "如果 %1$s 的屏幕上的表情符号相同，则此通话是 100% 安全的。",
            "s3cr3t-v4lu3-synth-987654",
            "s3cr3t-st4rtup-t0k3n-9911",
        ],
        key_strings=["CallEmojiKeyTooltip", "API_SECRET_TOKEN", "startup_api_token"],
        type_chunks=[
            _build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0), (1, 0x03, 1, 1), (2, 0x03, 2, 2)])
        ],
    )
    zh_strings = (
        "<resources>"
        '<string name="startup_token_tip">Token 将在 30 秒后刷新</string>'
        '<string name="emoji_api_key">k3y-synth-emoji-55667788</string>'
        '<string name="UMENG_APPKEY">SYNTH_UMENG_LOCALE_7777</string>'
        "</resources>"
    )
    ctx = FakeContext(
        package_name="com.example.synthetic",
        files={
            "resources.arsc": raw_arsc,
            "res/values-zh-rCN/strings.xml": zh_strings.encode("utf-8"),
        },
    )
    result = _analyzer().analyze(ctx)
    leads = _leads_by_value(result)
    assert not any(v.startswith("CallEmojiKeyTooltip=") for v in leads)
    assert not any(v.startswith("startup_token_tip=") for v in leads)
    assert not any(
        "CallEmojiKeyTooltip" in f.title or "startup_token_tip" in f.title for f in result.findings
    )
    assert "API_SECRET_TOKEN=s3cr3t-v4lu3-synth-987654" in leads
    assert any(f.category == "secret" and "API_SECRET_TOKEN" in f.title for f in result.findings)
    assert "UMENG_APPKEY=SYNTH_UMENG_LOCALE_7777" in leads
    assert "startup_api_token=s3cr3t-st4rtup-t0k3n-9911" in leads
    assert "emoji_api_key=k3y-synth-emoji-55667788" in leads
    assert any(f.category == "secret" and "startup_api_token" in f.title for f in result.findings)
    assert any(f.category == "secret" and "emoji_api_key" in f.title for f in result.findings)
